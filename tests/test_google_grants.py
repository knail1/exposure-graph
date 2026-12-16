import pytest

from exposure_graph.auth import google
from fixtures.fake_google import CLIENT_ID, FakeHttp, json_response, make_id_token, query

CLIENT = google.ClientConfig(CLIENT_ID, "desktop-secret")


def test_scopes_for_named_grants():
    assert google.scopes_for(["gmail"]) == google.DEFAULT_SCOPES
    assert google.scopes_for(["gmail", "drive"]) == (
        "openid", "email", google.GMAIL_READONLY, google.DRIVE_METADATA_READONLY)
    with pytest.raises(ValueError, match="unknown grant"):
        google.scopes_for(["calendar"])


def test_grants_in_recognizes_broader_scopes():
    assert google.grants_in(["openid", google.GMAIL_READONLY]) == {"gmail"}
    assert google.grants_in(["https://www.googleapis.com/auth/drive.readonly"]) == {"drive"}
    assert google.grants_in(["openid", "email"]) == set()


def test_incremental_consent_parameter():
    req = google.build_auth_request(CLIENT, "http://127.0.0.1:1", google.scopes_for(["drive"]),
                                    include_granted_scopes=True)
    q = query(req.url)
    assert q["include_granted_scopes"] == "true"
    assert google.DRIVE_METADATA_READONLY in q["scope"].split()
    assert "include_granted_scopes" not in query(google.build_auth_request(CLIENT, "http://127.0.0.1:1").url)


def test_grant_for_a_different_google_account_is_revoked():
    req = google.build_auth_request(CLIENT, "http://127.0.0.1:1")
    token = json_response(200, {
        "access_token": "at", "refresh_token": "rt-other", "expires_in": 3600,
        "id_token": make_id_token(nonce=req.nonce, sub="someone-else"),
    })
    http = FakeHttp().route(google.TOKEN_URL, token).route(google.REVOKE_URL, json_response(200, {}))
    with pytest.raises(google.OAuthError, match="different account"):
        google.finish_authorization(CLIENT, req, "code", http=http, expected_sub="100000000000000000001-x")
    assert http.calls_to(google.REVOKE_URL)[0][2] == {"token": "rt-other"}


def test_client_secret_is_not_in_repr():
    assert "desktop-secret" not in repr(CLIENT)
