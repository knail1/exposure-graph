import base64
import hashlib
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from exposure_graph.auth import google, oauth
from fixtures.fake_google import (
    CLIENT_ID, USER_EMAIL, USER_SUB, FakeHttp, json_response, make_id_token, query,
)

CLIENT = google.ClientConfig(CLIENT_ID, "desktop-secret")


def test_pkce_challenge_is_s256_of_verifier():
    verifier, challenge = google.pkce_pair()
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert challenge == expected
    assert 43 <= len(verifier) <= 128


def test_auth_url_has_pkce_state_nonce_offline_and_login_hint():
    req = google.build_auth_request(CLIENT, "http://127.0.0.1:5555", login_hint=USER_EMAIL)
    q = query(req.url)
    assert req.url.startswith(google.AUTH_URL)
    assert q["client_id"] == CLIENT_ID
    assert q["response_type"] == "code"
    assert q["code_challenge_method"] == "S256"
    assert q["state"] == req.state and q["nonce"] == req.nonce
    assert q["access_type"] == "offline"
    assert q["login_hint"] == USER_EMAIL
    assert set(q["scope"].split()) == {"openid", "email", google.GMAIL_READONLY}
    assert "client_secret" not in q


@pytest.mark.parametrize("override,msg", [
    ({"aud": "someone-else"}, "audience"),
    ({"iss": "https://evil.example"}, "issuer"),
    ({"nonce": "other"}, "nonce"),
    ({"exp": time.time() - 3600}, "expired"),
    ({"email_verified": False}, "verified email"),
])
def test_id_token_validation_rejects(override, msg):
    with pytest.raises(google.OAuthError, match=msg):
        google.validate_id_token(make_id_token(**override), CLIENT_ID, "n")


def test_id_token_validation_accepts_and_lowercases():
    ident = google.validate_id_token(make_id_token(email="Alice@Example.com"), CLIENT_ID, "n")
    assert ident == google.Identity("alice@example.com", USER_SUB)


def _token_ok(nonce, email=USER_EMAIL):
    return json_response(200, {
        "access_token": "at-1", "expires_in": 3599, "refresh_token": "rt-1",
        "scope": f"openid email {google.GMAIL_READONLY}",
        "id_token": make_id_token(nonce=nonce, email=email),
    })


def test_finish_authorization_sends_verifier_and_returns_identity():
    req = google.build_auth_request(CLIENT, "http://127.0.0.1:5555")
    http = FakeHttp().route(google.TOKEN_URL, _token_ok(req.nonce))
    ident, tokens = google.finish_authorization(CLIENT, req, "code-1", USER_EMAIL, http)
    assert ident.email == USER_EMAIL and tokens.refresh_token == "rt-1"
    form = http.calls_to(google.TOKEN_URL)[0][2]
    assert form["code_verifier"] == req.code_verifier
    assert form["grant_type"] == "authorization_code"


def test_wrong_account_is_rejected_and_revoked():
    req = google.build_auth_request(CLIENT, "http://127.0.0.1:5555")
    http = (FakeHttp()
            .route(google.TOKEN_URL, _token_ok(req.nonce, email="bob@example.com"))
            .route(google.REVOKE_URL, json_response(200, {})))
    with pytest.raises(google.OAuthError, match="different account"):
        google.finish_authorization(CLIENT, req, "code-1", USER_EMAIL, http)
    assert http.calls_to(google.REVOKE_URL)[0][2] == {"token": "rt-1"}


def test_refresh_invalid_grant_requires_reauth():
    http = FakeHttp().route(google.TOKEN_URL, json_response(400, {"error": "invalid_grant"}))
    with pytest.raises(google.ReauthRequired):
        google.refresh(CLIENT, "rt-dead", http)


def test_loopback_flow_end_to_end():
    captured = {}

    def fake_browser(url):
        q = query(url)
        captured.update(q)
        cb = f"{q['redirect_uri']}/?code=code-xyz&state={q['state']}"
        urllib.request.urlopen(cb, timeout=5).read()

    def token_handler(method, url, form, headers):
        return _token_ok(captured["nonce"])

    http = FakeHttp().route(google.TOKEN_URL, token_handler)
    ident, tokens = google.run_loopback_flow(
        CLIENT, expected_email=USER_EMAIL, open_browser=fake_browser, http=http, timeout=10
    )
    assert ident.email == USER_EMAIL
    assert captured["redirect_uri"].startswith("http://127.0.0.1:")
    assert captured["login_hint"] == USER_EMAIL
    assert http.calls_to(google.TOKEN_URL)[0][2]["code"] == "code-xyz"


def test_loopback_flow_rejects_bad_state():
    def fake_browser(url):
        q = query(url)
        urllib.request.urlopen(f"{q['redirect_uri']}/?code=c&state=forged", timeout=5).read()

    with pytest.raises(google.OAuthError, match="state mismatch"):
        google.run_loopback_flow(CLIENT, open_browser=fake_browser, http=FakeHttp(), timeout=10)


def test_loopback_flow_stops_waiting_once_cancelled_and_closes_its_port():
    seen, cancel = {}, threading.Event()

    def fake_browser(url):  # the consent page never answers (an error page, a closed tab): give up
        seen.update(query(url))
        cancel.set()

    started = time.monotonic()
    with pytest.raises(oauth.ConsentCancelled):
        google.run_loopback_flow(CLIENT, open_browser=fake_browser, http=FakeHttp(), timeout=30,
                                 cancelled=cancel.is_set)
    assert time.monotonic() - started < 5
    with pytest.raises(urllib.error.URLError):  # a late answer finds nothing listening
        urllib.request.urlopen(f"{seen['redirect_uri']}/?code=late&state={seen['state']}", timeout=2)


def test_a_cancel_while_the_receiver_is_polling_ends_the_wait():
    opened, cancel = threading.Event(), threading.Event()

    def give_up_later():  # the person looks at the consent page for a while, then cancels
        assert opened.wait(5)
        time.sleep(0.8)
        cancel.set()

    threading.Thread(target=give_up_later, daemon=True).start()
    started = time.monotonic()
    with pytest.raises(oauth.ConsentCancelled):
        google.run_loopback_flow(CLIENT, open_browser=lambda url: opened.set(), http=FakeHttp(), timeout=10,
                                 cancelled=cancel.is_set)
    assert 0.7 < time.monotonic() - started < 3


@pytest.mark.parametrize("sent", [b"", b"GET /?code=abc"])
@pytest.mark.parametrize("ending", ["cancel", "timeout"])
def test_a_connection_that_sends_no_request_doesnt_hold_up_the_wait(sent, ending):
    """A browser's unused preconnect, or any local process, connecting and sending nothing (or half a
    request line): the wait still ends on a cancel or at its timeout, not when that connection closes."""
    cancel, held = threading.Event(), []

    def fake_browser(url):
        q = query(url)
        port = int(q["redirect_uri"].rsplit(":", 1)[1])
        conn = socket.create_connection(("127.0.0.1", port), timeout=5)
        held.append(conn)
        conn.sendall(sent)
        timers = [threading.Timer(10, conn.close)]  # so a regression fails instead of hanging
        if ending == "cancel":
            timers.append(threading.Timer(0.5, cancel.set))
        for timer in timers:
            timer.daemon = True
            timer.start()

    started = time.monotonic()
    try:
        error = oauth.ConsentCancelled if ending == "cancel" else google.OAuthError
        with pytest.raises(error) as e:
            google.run_loopback_flow(CLIENT, open_browser=fake_browser, http=FakeHttp(),
                                     timeout=30 if ending == "cancel" else 1, cancelled=cancel.is_set)
        assert time.monotonic() - started < 5
        if ending == "timeout":
            assert str(e.value) == "timed out waiting for the browser consent"
    finally:
        for conn in held:
            conn.close()


def test_a_cancel_after_the_answer_came_back_still_finishes():
    captured, cancel = {}, threading.Event()

    def fake_browser(url):
        captured.update(query(url))
        urllib.request.urlopen(f"{captured['redirect_uri']}/?code=code-xyz&state={captured['state']}",
                               timeout=5).read()

    def token_handler(method, url, form, headers):
        cancel.set()  # cancelled while the code is being exchanged: too late, the consent is given
        return _token_ok(captured["nonce"])

    http = FakeHttp().route(google.TOKEN_URL, token_handler)
    ident, tokens = google.run_loopback_flow(CLIENT, expected_email=USER_EMAIL, open_browser=fake_browser,
                                             http=http, timeout=10, cancelled=cancel.is_set)
    assert ident.email == USER_EMAIL and tokens.refresh_token == "rt-1"
