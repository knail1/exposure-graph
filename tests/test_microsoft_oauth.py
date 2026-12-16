import threading
import time
import urllib.request

import pytest

from exposure_graph.auth import google, microsoft, oauth
from exposure_graph.auth.accounts import (
    Account, AccountStore, GoogleCredentials, MemoryBackend, MicrosoftCredentials, credentials_for,
)
from fixtures.fake_google import FakeHttp, json_response, make_id_token, query

MS_CLIENT = microsoft.ClientConfig("ms-client-id")
TID = microsoft.CONSUMER_TENANT_ID
ISS = f"{microsoft.AUTHORITY}/{TID}/v2.0"


def ms_token(**overrides):
    # email=None: Microsoft tokens often carry only preferred_username (the shared
    # fixture would otherwise add a Google-style email claim).
    claims = dict(iss=ISS, tid=TID, aud="ms-client-id", sub="ms-sub-1", nonce="n", email=None,
                  email_verified=None, preferred_username="Carol@Example.com", exp=time.time() + 3600)
    claims.update(overrides)
    return make_id_token(**claims)


def test_auth_url_is_pkce_public_client_with_offline_access():
    req = microsoft.build_auth_request(MS_CLIENT, "http://localhost:5555", login_hint="carol@example.com")
    q = query(req.url)
    assert req.url.startswith(f"{microsoft.AUTHORITY}/common/oauth2/v2.0/authorize")
    assert q["code_challenge_method"] == "S256" and q["response_type"] == "code"
    assert {"offline_access", "Files.Read", "openid"} <= set(q["scope"].split())
    assert q["login_hint"] == "carol@example.com" and q["state"] == req.state
    assert "client_secret" not in q


def test_id_token_accepts_consumer_account_and_lowercases():
    ident = microsoft.validate_id_token(ms_token(), MS_CLIENT, "n")
    assert ident == google.Identity("carol@example.com", "ms-sub-1")


@pytest.mark.parametrize("override,client,msg", [
    ({"iss": "https://login.microsoftonline.com/other/v2.0"}, MS_CLIENT, "issuer"),
    ({"iss": "https://evil.example/v2.0"}, MS_CLIENT, "issuer"),
    ({"aud": "someone-else"}, MS_CLIENT, "audience"),
    ({"nonce": "x"}, MS_CLIENT, "nonce"),
    ({"exp": time.time() - 3600}, MS_CLIENT, "expired"),
    ({"preferred_username": "no-at-sign"}, MS_CLIENT, "email"),
    ({}, microsoft.ClientConfig("ms-client-id", tenant="organizations"), "personal"),
    ({}, microsoft.ClientConfig("ms-client-id", tenant="1111-2222"), "tenant"),
])
def test_id_token_rejections(override, client, msg):
    with pytest.raises(google.OAuthError, match=msg):
        microsoft.validate_id_token(ms_token(**override), client, "n")


def _ms_token_ok(nonce, **claims):
    return json_response(200, {
        "access_token": "ms-at", "expires_in": 3600, "refresh_token": "ms-rt",
        "scope": "Files.Read openid profile email", "id_token": ms_token(nonce=nonce, **claims),
    })


def test_finish_authorization_sends_verifier_and_no_secret():
    req = microsoft.build_auth_request(MS_CLIENT, "http://localhost:5555")
    http = FakeHttp().route(MS_CLIENT.token_url, _ms_token_ok(req.nonce))
    ident, tokens = microsoft.finish_authorization(MS_CLIENT, req, "code-1", "carol@example.com", http)
    form = http.calls_to(MS_CLIENT.token_url)[0][2]
    assert form["code_verifier"] == req.code_verifier and "client_secret" not in form
    assert "offline_access" in form["scope"]
    assert ident.email == "carol@example.com" and tokens.refresh_token == "ms-rt"


def test_wrong_account_is_refused_and_nothing_else_is_called():
    req = microsoft.build_auth_request(MS_CLIENT, "http://localhost:5555")
    wrong = _ms_token_ok(req.nonce, preferred_username="dave@example.com")
    http = FakeHttp().route(MS_CLIENT.token_url, wrong)
    with pytest.raises(google.OAuthError, match="nothing was stored"):
        microsoft.finish_authorization(MS_CLIENT, req, "code-1", "carol@example.com", http)
    assert len(http.calls) == 1  # no revocation endpoint exists; FakeHttp would fail on any other call


@pytest.mark.parametrize("err", ["invalid_grant", "interaction_required"])
def test_refresh_errors_that_need_sign_in(err):
    http = FakeHttp().route(MS_CLIENT.token_url, json_response(400, {"error": err}))
    with pytest.raises(google.ReauthRequired):
        microsoft.refresh(MS_CLIENT, "rt", http)


def test_refresh_other_errors_are_not_reauth():
    http = FakeHttp().route(MS_CLIENT.token_url, json_response(500, {"error": "server_error"}))
    with pytest.raises(google.OAuthError) as e:
        microsoft.refresh(MS_CLIENT, "rt", http)
    assert not isinstance(e.value, google.ReauthRequired)


def test_loopback_flow_uses_registered_localhost_redirect():
    captured = {}

    def fake_browser(url):
        q = query(url)
        captured.update(q)
        urllib.request.urlopen(f"{q['redirect_uri']}/?code=c1&state={q['state']}", timeout=5).read()

    http = FakeHttp().route(MS_CLIENT.token_url, lambda m, u, f, h: _ms_token_ok(captured["nonce"]))
    ident, _ = microsoft.run_loopback_flow(
        MS_CLIENT, expected_email="carol@example.com", open_browser=fake_browser, http=http, timeout=10)
    assert captured["redirect_uri"].startswith("http://localhost:")
    assert ident.sub == "ms-sub-1"


def test_loopback_flow_can_be_cancelled():
    cancel = threading.Event()
    started = time.monotonic()
    with pytest.raises(oauth.ConsentCancelled):
        microsoft.run_loopback_flow(MS_CLIENT, open_browser=lambda url: cancel.set(), http=FakeHttp(),
                                    timeout=30, cancelled=cancel.is_set)
    assert time.monotonic() - started < 5


def test_microsoft_credentials_store_rotated_refresh_tokens(tmp_path):
    store = AccountStore(MemoryBackend(), home=tmp_path)
    acct = Account("microsoft", "carol@example.com", "ms-sub-1", ["Files.Read"])
    store.add(acct, "rt-1")
    rotated = json_response(200, {"access_token": "at-1", "expires_in": 3600, "refresh_token": "rt-2"})
    http = FakeHttp().route(MS_CLIENT.token_url, rotated)
    creds = MicrosoftCredentials(MS_CLIENT, acct, store, http=http)
    assert creds.access_token() == "at-1"
    assert store.refresh_token(acct) == "rt-2"
    assert http.calls[0][2]["grant_type"] == "refresh_token"


def test_credentials_for_picks_provider(tmp_path):
    store = AccountStore(MemoryBackend(), home=tmp_path)
    g = Account("google", "a@example.com", "1")
    m = Account("microsoft", "c@example.com", "2")
    gclient = google.ClientConfig("g")
    assert isinstance(credentials_for(g, store, gclient, MS_CLIENT), GoogleCredentials)
    assert isinstance(credentials_for(m, store, gclient, MS_CLIENT), MicrosoftCredentials)
    with pytest.raises(google.OAuthError, match="no OAuth client"):
        credentials_for(m, store, gclient, None)


def test_microsoft_revoke_is_unsupported():
    assert microsoft.revoke("anything", FakeHttp()) is False
