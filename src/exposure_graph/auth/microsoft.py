"""Microsoft identity platform (v2.0) OAuth for installed apps: OneDrive via Microsoft Graph.

Same shape as `google.py`: authorization code + PKCE (S256) on a loopback
redirect, identity from a validated OIDC ID token, refresh token in the
Keychain, access token in memory. Differences that matter:

- Public client. Register the app under "Mobile and desktop applications";
  there is no client secret at all.
- Redirect URI: register `http://localhost` (the portal accepts it as is, and
  Microsoft ignores the port for loopback redirects). The socket still binds
  127.0.0.1. To use `http://127.0.0.1` instead, register it in the app
  manifest and set `redirect_host="127.0.0.1"`.
- The issuer is per tenant: `https://login.microsoftonline.com/{tid}/v2.0`.
  With the `common`, `consumers` or `organizations` authority we accept the
  tenant named by the token's own `tid` claim (personal Microsoft accounts
  all share the consumer tenant id below).
- No `email_verified` claim. The address comes from `email`, else
  `preferred_username` (the sign-in name). It's used only to check that the
  account you signed in with is the one you meant to connect (R1), never to
  grant access to anything.
- No token revocation endpoint. Disconnecting deletes the local refresh
  token; the user removes the grant at `REVOKE_HELP_URL`.
- Refresh tokens rotate on every refresh; the new one replaces the stored one
  (`accounts.OAuthCredentials` handles rotation).
"""

from __future__ import annotations

import time
import urllib.parse
import webbrowser
from dataclasses import dataclass
from typing import Callable, Sequence

from ..http import Transport, urllib_transport
from .oauth import (
    AuthRequest,
    Identity,
    OAuthError,
    ReauthRequired,
    TokenSet,
    check_id_token_basics,
    decode_jwt_claims,
    error_code,
    new_state_and_nonce,
    pkce_pair,
    run_browser_flow,
    token_set,
)

AUTHORITY = "https://login.microsoftonline.com"
CONSUMER_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad"
MULTI_TENANT_AUTHORITIES = {"common", "consumers", "organizations"}

FILES_READ = "Files.Read"
DEFAULT_SCOPES: tuple[str, ...] = ("openid", "email", "profile", "offline_access", FILES_READ)

REVOKE_HELP_URL = {
    "personal": "https://account.live.com/consent/Manage",
    "work_or_school": "https://myapps.microsoft.com",
}

# Token errors that mean the user has to sign in again.
_REAUTH_ERRORS = {"invalid_grant", "interaction_required", "consent_required", "login_required"}


@dataclass(frozen=True)
class ClientConfig:
    """A Microsoft Entra app registration (public client, no secret)."""

    client_id: str
    tenant: str = "common"  # common | consumers | organizations | a tenant id
    redirect_host: str = "localhost"  # must match the redirect URI registered for the app

    @property
    def authorize_url(self) -> str:
        return f"{AUTHORITY}/{self.tenant}/oauth2/v2.0/authorize"

    @property
    def token_url(self) -> str:
        return f"{AUTHORITY}/{self.tenant}/oauth2/v2.0/token"


def build_auth_request(
    client: ClientConfig,
    redirect_uri: str,
    scopes: Sequence[str] = DEFAULT_SCOPES,
    login_hint: str | None = None,
) -> AuthRequest:
    state, nonce = new_state_and_nonce()
    verifier, challenge = pkce_pair()
    params = {
        "client_id": client.client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "response_mode": "query",
        "scope": " ".join(scopes),
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    if login_hint:
        params["login_hint"] = login_hint  # pre-selects only; the ID token is checked afterwards
    return AuthRequest(
        url=f"{client.authorize_url}?{urllib.parse.urlencode(params)}",
        state=state,
        nonce=nonce,
        code_verifier=verifier,
        redirect_uri=redirect_uri,
        login_hint=login_hint,
    )


def validate_id_token(
    id_token: str, client: ClientConfig, nonce: str, now: float | None = None
) -> Identity:
    """Validate an ID token received directly from the token endpoint over TLS (OIDC Core §3.1.3.7)."""
    c = decode_jwt_claims(id_token)
    tid = str(c.get("tid", ""))
    if not tid or c.get("iss") != f"{AUTHORITY}/{tid}/v2.0":
        raise OAuthError("ID token issuer is not Microsoft")
    if client.tenant == "consumers" and tid != CONSUMER_TENANT_ID:
        raise OAuthError("ID token is not from a personal Microsoft account")
    if client.tenant == "organizations" and tid == CONSUMER_TENANT_ID:
        raise OAuthError("ID token is from a personal account; this app accepts work or school accounts")
    if client.tenant not in MULTI_TENANT_AUTHORITIES and tid != client.tenant:
        raise OAuthError("ID token is from a different tenant")
    check_id_token_basics(c, client.client_id, nonce, now)
    email = str(c.get("email") or c.get("preferred_username") or "").lower()
    if "@" not in email:
        raise OAuthError("ID token has no email address")
    return Identity(email=email, sub=str(c["sub"]))


def _token_request(client: ClientConfig, form: dict, http: Transport) -> TokenSet:
    resp = http("POST", client.token_url, form=form)
    if not resp.ok:
        err = error_code(resp)
        if err in _REAUTH_ERRORS:
            raise ReauthRequired("Microsoft sign-in expired or was revoked; reconnect the account")
        raise OAuthError(f"Microsoft token request failed: HTTP {resp.status} {err}")
    return token_set(resp.json(), time.time())


def exchange_code(
    client: ClientConfig,
    req: AuthRequest,
    code: str,
    http: Transport = urllib_transport,
    scopes: Sequence[str] = DEFAULT_SCOPES,
) -> TokenSet:
    try:
        return _token_request(client, {
            "client_id": client.client_id,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": req.redirect_uri,
            "code_verifier": req.code_verifier,
            "scope": " ".join(scopes),
        }, http)
    except ReauthRequired as e:  # a bad code is a failed sign-in, not an expired grant
        raise OAuthError("code exchange failed; try connecting again") from e


def refresh(
    client: ClientConfig,
    refresh_token: str,
    http: Transport = urllib_transport,
    scopes: Sequence[str] = DEFAULT_SCOPES,
) -> TokenSet:
    return _token_request(client, {
        "client_id": client.client_id,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": " ".join(scopes),
    }, http)


def revoke(token: str, http: Transport = urllib_transport) -> bool:
    """Microsoft has no OAuth revocation endpoint for this flow. Always False; see REVOKE_HELP_URL."""
    return False


def finish_authorization(
    client: ClientConfig,
    req: AuthRequest,
    code: str,
    expected_email: str | None = None,
    http: Transport = urllib_transport,
    scopes: Sequence[str] = DEFAULT_SCOPES,
) -> tuple[Identity, TokenSet]:
    """Exchange the code, validate identity, and enforce the expected account."""
    tokens = exchange_code(client, req, code, http, scopes)
    if not tokens.id_token:
        raise OAuthError("no ID token returned; is the 'openid' scope requested?")
    identity = validate_id_token(tokens.id_token, client, req.nonce)
    if expected_email and identity.email != expected_email.lower():
        # Nothing is stored. Microsoft offers no revocation call, so say where to remove it.
        raise OAuthError(
            f"signed in as a different account than requested ({identity.email}); nothing was "
            f"stored. To remove the app's access, visit {REVOKE_HELP_URL['personal']} "
            f"or {REVOKE_HELP_URL['work_or_school']}"
        )
    if not tokens.refresh_token:
        raise OAuthError("no refresh token returned; is the 'offline_access' scope requested?")
    return identity, tokens


def run_loopback_flow(
    client: ClientConfig,
    scopes: Sequence[str] = DEFAULT_SCOPES,
    login_hint: str | None = None,
    expected_email: str | None = None,
    open_browser: Callable[[str], object] = webbrowser.open,
    http: Transport = urllib_transport,
    timeout: float = 300,
    cancelled: Callable[[], bool] | None = None,
) -> tuple[Identity, TokenSet]:
    """Run the consent flow in the user's browser and return identity + tokens.

    `cancelled` ends the wait for the browser early (oauth.ConsentCancelled).
    """
    return run_browser_flow(
        build_request=lambda redirect_uri: build_auth_request(
            client, redirect_uri, scopes, login_hint or expected_email
        ),
        finish=lambda req, code: finish_authorization(client, req, code, expected_email, http, scopes),
        open_browser=open_browser,
        timeout=timeout,
        redirect_host=client.redirect_host,
        cancelled=cancelled,
    )
