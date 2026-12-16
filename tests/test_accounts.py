import stat

import pytest

from exposure_graph.auth import google
from exposure_graph.auth.accounts import Account, AccountStore, GoogleCredentials, MemoryBackend
from fixtures.fake_google import CLIENT_ID, FakeHttp, json_response

CLIENT = google.ClientConfig(CLIENT_ID)


@pytest.fixture
def store(tmp_path):
    return AccountStore(MemoryBackend(), home=tmp_path / "eg")


def test_multiple_accounts_and_index_has_no_secrets(store):
    store.add(Account("google", "Alice@Example.com", "1"), "rt-alice")
    store.add(Account("google", "bob@example.com", "2"), "rt-bob")
    assert [a.email for a in store.list()] == ["alice@example.com", "bob@example.com"]
    text = store.index_path.read_text()
    assert "rt-alice" not in text and "rt-bob" not in text
    assert stat.S_IMODE(store.index_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.home.stat().st_mode) == 0o700


def test_readd_same_sub_replaces(store):
    store.add(Account("google", "alice@example.com", "1"), "rt-old")
    store.add(Account("google", "alice@example.com", "1"), "rt-new")
    assert len(store.list()) == 1
    assert store.refresh_token(store.get("alice@example.com")) == "rt-new"


def test_remove_returns_token_and_forgets(store):
    store.add(Account("google", "alice@example.com", "1"), "rt-alice")
    a = store.get("ALICE@example.com")
    assert store.remove(a) == "rt-alice"
    assert store.list() == [] and store.secrets.data == {}


def test_credentials_cache_refresh_and_rotation(store):
    acct = Account("google", "alice@example.com", "1")
    store.add(acct, "rt-1")
    now = [1000.0]
    http = FakeHttp().route(google.TOKEN_URL,
        json_response(200, {"access_token": "at-a", "expires_in": 3600}),
        json_response(200, {"access_token": "at-b", "expires_in": 3600, "refresh_token": "rt-2"}),
    )
    creds = GoogleCredentials(CLIENT, acct, store, http=http, clock=lambda: now[0])
    # expires_at comes from time.time(); pin the clock relative to that
    assert creds.access_token() == "at-a"
    now[0] = creds._expires_at - 120
    assert creds.access_token() == "at-a"  # cached
    assert len(http.calls_to(google.TOKEN_URL)) == 1
    now[0] = creds._expires_at - 10  # inside skew window
    assert creds.access_token() == "at-b"
    assert store.refresh_token(acct) == "rt-2"


def test_credentials_without_token_require_reauth(store):
    acct = Account("google", "ghost@example.com", "9")
    with pytest.raises(google.ReauthRequired):
        GoogleCredentials(CLIENT, acct, store, http=FakeHttp()).access_token()


class LockedKeychain(MemoryBackend):
    def get(self, key):
        raise RuntimeError("keychain locked: /Users/alice/Library/Keychains/login.keychain-db")


def test_keychain_failure_is_an_oauth_error_without_details(tmp_path):
    store = AccountStore(LockedKeychain(), home=tmp_path / "eg")
    acct = Account("google", "alice@example.com", "1", [google.GMAIL_READONLY])
    with pytest.raises(google.OAuthError) as e:
        GoogleCredentials(CLIENT, acct, store, http=FakeHttp()).access_token()
    assert "Keychain (RuntimeError)" in str(e.value) and "/Users" not in str(e.value)
    assert not isinstance(e.value, google.ReauthRequired)
