"""Multi-account storage and per-account credentials.

Refresh tokens live in the OS secret store (macOS Keychain via `keyring`),
keyed by provider and the account's stable subject ID. A small index file
(`~/.exposure-graph/accounts.json`, mode 0600) lists connected accounts so
they can be enumerated; it never contains tokens. Access tokens are kept in
memory only.

athena kept one account's access and refresh tokens in a plaintext
`~/.athena/tokens.json`; this replaces that.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from ..http import Transport, urllib_transport
from . import google, microsoft

KEYRING_SERVICE = "exposure-graph"
DEFAULT_HOME = Path(os.environ.get("EXPOSURE_GRAPH_HOME", Path.home() / ".exposure-graph"))


class SecretBackend(Protocol):
    def get(self, key: str) -> str | None: ...
    def set(self, key: str, value: str) -> None: ...
    def delete(self, key: str) -> None: ...


class KeyringBackend:
    """macOS Keychain (or the platform's secret store) through `keyring`."""

    def __init__(self, service: str = KEYRING_SERVICE):
        import keyring  # imported lazily so tests don't need a keychain

        self._kr = keyring
        self._service = service

    def get(self, key: str) -> str | None:
        return self._kr.get_password(self._service, key)

    def set(self, key: str, value: str) -> None:
        self._kr.set_password(self._service, key, value)

    def delete(self, key: str) -> None:
        try:
            self._kr.delete_password(self._service, key)
        except self._kr.errors.PasswordDeleteError:
            pass


class MemoryBackend:
    """In-memory secrets, for tests."""

    def __init__(self):
        self.data: dict[str, str] = {}

    def get(self, key: str) -> str | None:
        return self.data.get(key)

    def set(self, key: str, value: str) -> None:
        self.data[key] = value

    def delete(self, key: str) -> None:
        self.data.pop(key, None)


@dataclass
class Account:
    provider: str
    email: str
    sub: str
    scopes: list[str] = field(default_factory=list)
    added_at: float = 0.0

    @property
    def secret_key(self) -> str:
        return f"{self.provider}:{self.sub}"


class AccountStore:
    def __init__(self, secrets: SecretBackend, home: Path = DEFAULT_HOME):
        self.secrets = secrets
        self.home = Path(home)
        self.index_path = self.home / "accounts.json"

    # --- index file (no secrets) ---

    def _read(self) -> list[Account]:
        if not self.index_path.exists():
            return []
        raw = json.loads(self.index_path.read_text())
        return [Account(**a) for a in raw.get("accounts", [])]

    def _write(self, accounts: list[Account]) -> None:
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.home, prefix=".accounts.")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump({"accounts": [asdict(a) for a in accounts]}, f, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.index_path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    # --- public API ---

    def list(self) -> list[Account]:
        return self._read()

    def get(self, email: str, provider: str = "google") -> Account | None:
        email = email.lower()
        return next(
            (a for a in self._read() if a.email == email and a.provider == provider), None
        )

    def add(self, account: Account, refresh_token: str) -> None:
        """Add or replace an account (matched by provider + sub)."""
        account.email = account.email.lower()
        account.added_at = account.added_at or time.time()
        self.secrets.set(account.secret_key, refresh_token)
        others = [
            a for a in self._read()
            if not (a.provider == account.provider and a.sub == account.sub)
        ]
        self._write(others + [account])

    def refresh_token(self, account: Account) -> str | None:
        return self.secrets.get(account.secret_key)

    def remove(self, account: Account) -> str | None:
        """Forget an account. Returns its refresh token so the caller can revoke it."""
        token = self.secrets.get(account.secret_key)
        self.secrets.delete(account.secret_key)
        self._write([a for a in self._read() if a.secret_key != account.secret_key])
        return token


class OAuthCredentials:
    """Hands out a valid access token for one account, refreshing when needed.

    Refreshes when less than `skew` seconds remain or when a caller saw a 401
    (`force_refresh`). If the provider rotates the refresh token, the new one
    replaces the stored one. Subclasses supply the provider's refresh call.
    """

    def __init__(
        self,
        account: Account,
        store: AccountStore,
        http: Transport = urllib_transport,
        clock: Callable[[], float] = time.time,
        skew: float = 60,
    ):
        self.account = account
        self.store = store
        self.http = http
        self.clock = clock
        self.skew = skew
        self._access_token: str | None = None
        self._expires_at = 0.0

    def _refresh(self, refresh_token: str) -> google.TokenSet:
        raise NotImplementedError

    def seed(self, tokens: google.TokenSet) -> None:
        """Use the access token from a fresh consent instead of refreshing right away."""
        self._access_token = tokens.access_token
        self._expires_at = tokens.expires_at

    def access_token(self, force_refresh: bool = False) -> str:
        if (
            not force_refresh
            and self._access_token
            and self.clock() < self._expires_at - self.skew
        ):
            return self._access_token
        try:
            rt = self.store.refresh_token(self.account)
        except Exception as e:  # noqa: BLE001 - a locked or unavailable Keychain raises many types
            raise google.OAuthError(
                f"couldn't read the saved sign-in for {self.account.email} from the Keychain "
                f"({type(e).__name__})") from None
        if not rt:
            raise google.ReauthRequired(f"no refresh token stored for {self.account.email}")
        tokens = self._refresh(rt)
        self._access_token = tokens.access_token
        self._expires_at = tokens.expires_at
        if tokens.refresh_token and tokens.refresh_token != rt:
            try:
                self.store.add(self.account, tokens.refresh_token)  # rotation
            except Exception as e:  # noqa: BLE001
                # The provider may already have retired the old refresh token, so say so now
                # rather than fail mysteriously on the next scan.
                raise google.OAuthError(
                    f"couldn't save the renewed sign-in for {self.account.email} to the Keychain "
                    f"({type(e).__name__}); reconnect the account if the next scan fails") from None
        return self._access_token


class GoogleCredentials(OAuthCredentials):
    def __init__(
        self,
        client: google.ClientConfig,
        account: Account,
        store: AccountStore,
        http: Transport = urllib_transport,
        clock: Callable[[], float] = time.time,
        skew: float = 60,
    ):
        super().__init__(account, store, http, clock, skew)
        self.client = client

    def _refresh(self, refresh_token: str) -> google.TokenSet:
        return google.refresh(self.client, refresh_token, self.http)


class MicrosoftCredentials(OAuthCredentials):
    def __init__(
        self,
        client: microsoft.ClientConfig,
        account: Account,
        store: AccountStore,
        http: Transport = urllib_transport,
        clock: Callable[[], float] = time.time,
        skew: float = 60,
    ):
        super().__init__(account, store, http, clock, skew)
        self.client = client

    def _refresh(self, refresh_token: str) -> google.TokenSet:
        return microsoft.refresh(self.client, refresh_token, self.http)


def credentials_for(
    account: Account,
    store: AccountStore,
    google_client: google.ClientConfig | None = None,
    microsoft_client: microsoft.ClientConfig | None = None,
    http: Transport = urllib_transport,
) -> OAuthCredentials:
    """The right credentials object for an account's provider."""
    if account.provider == "google" and google_client:
        return GoogleCredentials(google_client, account, store, http)
    if account.provider == "microsoft" and microsoft_client:
        return MicrosoftCredentials(microsoft_client, account, store, http)
    raise google.OAuthError(
        f"no OAuth client configured for {account.provider}; see docs/specs/email-oauth-connector.md"
    )
