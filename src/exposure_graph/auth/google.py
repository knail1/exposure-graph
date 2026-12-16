"""Google OAuth 2.0 + OpenID Connect for installed (desktop) apps.

Flow: authorization code + PKCE (S256) via a loopback redirect on 127.0.0.1.
Identity comes from the OIDC ID token (`openid email` scopes), so we know
which mailbox a token belongs to without an extra userinfo call.

Ported from athena's `internal/email/oauth.go` and `cmd/scanner`, with these
changes: PKCE, a nonce and validated ID token instead of userinfo-by-query-string,
`login_hint` plus an expected-email check to target a specific mailbox, and
explicit refresh/revoke helpers.

Grants: each source asks for its own scope, so the base grant stays minimal
(`gmail` → gmail.readonly, `drive` → drive.metadata.readonly). A source can be
added to a connected account later with incremental consent
(`include_granted_scopes`); the new refresh token then covers both.

The provider-neutral pieces (PKCE, ID-token decoding, the loopback receiver,
error types) live in `oauth.py` and are re-exported here.
"""

from __future__ import annotations

import time
import urllib.parse
import webbrowser
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from ..http import Transport, urllib_transport
from .oauth import (
    AuthRequest,
    Identity,
    OAuthError,
    ReauthRequired,
    TokenSet,
    b64url,
    check_id_token_basics,
    decode_jwt_claims,
    error_code,
    new_state_and_nonce,
    pkce_pair,
    run_browser_flow,
    token_set,
)

__all__ = [
    "AUTH_URL", "TOKEN_URL", "REVOKE_URL", "ISSUERS", "GMAIL_READONLY", "DRIVE_METADATA_READONLY",
    "DEFAULT_SCOPES", "GRANTS", "OAuthError", "ReauthRequired", "ClientConfig", "AuthRequest",
    "Identity", "TokenSet", "pkce_pair", "scopes_for", "grants_in", "build_auth_request",
    "decode_jwt_claims", "validate_id_token", "exchange_code", "refresh", "revoke",
    "finish_authorization", "run_loopback_flow",
]

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
REVOKE_URL = "https://oauth2.googleapis.com/revoke"
ISSUERS = {"accounts.google.com", "https://accounts.google.com"}

GMAIL_READONLY = "https://www.googleapis.com/auth/gmail.readonly"
DRIVE_METADATA_READONLY = "https://www.googleapis.com/auth/drive.metadata.readonly"
IDENTITY_SCOPES: tuple[str, ...] = ("openid", "email")
DEFAULT_SCOPES: tuple[str, ...] = (*IDENTITY_SCOPES, GMAIL_READONLY)

# Named grants a user opts into, one per source. Both scopes are Google
# "restricted" scopes (README §1, §2): verification needed before publishing.
GRANTS: dict[str, tuple[str, ...]] = {
    "gmail": (GMAIL_READONLY,),
    "drive": (DRIVE_METADATA_READONLY,),
}
# Scopes that also satisfy a grant (a broader grant made some other way still works).
_SATISFIES: dict[str, set[str]] = {
    "gmail": {GMAIL_READONLY, "https://mail.google.com/", "https://www.googleapis.com/auth/gmail.modify"},
    "drive": {
        DRIVE_METADATA_READONLY,
        "https://www.googleapis.com/auth/drive.readonly",
        "https://www.googleapis.com/auth/drive.metadata",
        "https://www.googleapis.com/auth/drive",
    },
}

# Kept for callers of the pre-refactor private names.
_b64url = b64url
_token_set = token_set
_error_code = error_code


@dataclass(frozen=True)
class ClientConfig:
    """An OAuth client of type 'Desktop app' from Google Cloud Console.

    For installed apps Google still issues a client secret, but it cannot be
    kept confidential; PKCE is what protects the code exchange.
    """

    client_id: str
    client_secret: str = field(default="", repr=False)


def scopes_for(grants: Iterable[str]) -> tuple[str, ...]:
    """Identity scopes plus the scopes for each named grant, e.g. ("gmail", "drive")."""
    out = list(IDENTITY_SCOPES)
    for g in grants:
        if g not in GRANTS:
            raise ValueError(f"unknown grant {g!r}; choose from {', '.join(GRANTS)}")
        out += [s for s in GRANTS[g] if s not in out]
    return tuple(out)


def grants_in(scopes: Iterable[str]) -> set[str]:
    """Which named grants a set of granted scopes satisfies."""
    have = set(scopes)
    return {g for g, ok in _SATISFIES.items() if have & ok}


def build_auth_request(
    client: ClientConfig,
    redirect_uri: str,
    scopes: Sequence[str] = DEFAULT_SCOPES,
    login_hint: str | None = None,
    include_granted_scopes: bool = False,
) -> AuthRequest:
    state, nonce = new_state_and_nonce()
    verifier, challenge = pkce_pair()
    params = {
        "client_id": client.client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(scopes),
        "access_type": "offline",  # we need a refresh token
        "prompt": "consent",  # make Google re-issue the refresh token
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if login_hint:
        # Pre-selects the account; the user can still pick another, so we
        # verify the ID token email afterwards.
        params["login_hint"] = login_hint
    if include_granted_scopes:
        # Incremental authorization: the new tokens also cover earlier grants.
        params["include_granted_scopes"] = "true"
    return AuthRequest(
        url=f"{AUTH_URL}?{urllib.parse.urlencode(params)}",
        state=state,
        nonce=nonce,
        code_verifier=verifier,
        redirect_uri=redirect_uri,
        login_hint=login_hint,
    )


def validate_id_token(
    id_token: str, client_id: str, nonce: str, now: float | None = None
) -> Identity:
    """Validate the claims of an ID token received directly from the token endpoint.

    OIDC Core §3.1.3.7 allows TLS server validation of the token endpoint in
    place of signature verification for tokens obtained this way. Do not use
    this for ID tokens that arrive by any other channel.
    """
    c = decode_jwt_claims(id_token)
    if c.get("iss") not in ISSUERS:
        raise OAuthError("ID token issuer is not Google")
    check_id_token_basics(c, client_id, nonce, now)
    if not c.get("email") or c.get("email_verified") is not True:
        raise OAuthError("ID token has no verified email")
    return Identity(email=c["email"].lower(), sub=str(c["sub"]))


def exchange_code(
    client: ClientConfig, req: AuthRequest, code: str, http: Transport = urllib_transport
) -> TokenSet:
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": client.client_id,
        "redirect_uri": req.redirect_uri,
        "code_verifier": req.code_verifier,
    }
    if client.client_secret:
        form["client_secret"] = client.client_secret
    resp = http("POST", TOKEN_URL, form=form)
    if not resp.ok:
        raise OAuthError(f"code exchange failed: HTTP {resp.status} {error_code(resp)}")
    return token_set(resp.json(), time.time())


def refresh(
    client: ClientConfig, refresh_token: str, http: Transport = urllib_transport
) -> TokenSet:
    form = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client.client_id,
    }
    if client.client_secret:
        form["client_secret"] = client.client_secret
    resp = http("POST", TOKEN_URL, form=form)
    if not resp.ok:
        err = error_code(resp)
        if err == "invalid_grant":
            raise ReauthRequired("refresh token revoked or expired; reconnect the account")
        raise OAuthError(f"token refresh failed: HTTP {resp.status} {err}")
    return token_set(resp.json(), time.time())


def revoke(token: str, http: Transport = urllib_transport) -> bool:
    """Revoke a refresh or access token. Revoking a refresh token revokes the grant."""
    return http("POST", REVOKE_URL, form={"token": token}).ok


def finish_authorization(
    client: ClientConfig,
    req: AuthRequest,
    code: str,
    expected_email: str | None = None,
    http: Transport = urllib_transport,
    expected_sub: str | None = None,
) -> tuple[Identity, TokenSet]:
    """Exchange the code, validate identity, and enforce the expected mailbox.

    `expected_sub` is set when adding a grant to an already-connected account:
    a token for any other Google account is revoked and refused.
    """
    tokens = exchange_code(client, req, code, http)
    if not tokens.id_token:
        raise OAuthError("no ID token returned; is the 'openid' scope requested?")
    identity = validate_id_token(tokens.id_token, client.client_id, req.nonce)
    wrong_email = expected_email and identity.email != expected_email.lower()
    wrong_sub = expected_sub and identity.sub != expected_sub
    if wrong_email or wrong_sub:
        revoke(tokens.refresh_token or tokens.access_token, http)
        raise OAuthError(
            f"signed in as a different account than requested ({identity.email}); "
            "the grant was revoked"
        )
    if not tokens.refresh_token:
        raise OAuthError("no refresh token returned; remove the app's access and retry")
    return identity, tokens


def run_loopback_flow(
    client: ClientConfig,
    scopes: Sequence[str] = DEFAULT_SCOPES,
    login_hint: str | None = None,
    expected_email: str | None = None,
    open_browser: Callable[[str], object] = webbrowser.open,
    http: Transport = urllib_transport,
    timeout: float = 300,
    include_granted_scopes: bool = False,
    expected_sub: str | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> tuple[Identity, TokenSet]:
    """Run the full consent flow in the user's browser and return identity + tokens.

    `cancelled` ends the wait for the browser early (oauth.ConsentCancelled).
    """
    return run_browser_flow(
        build_request=lambda redirect_uri: build_auth_request(
            client, redirect_uri, scopes, login_hint or expected_email, include_granted_scopes
        ),
        finish=lambda req, code: finish_authorization(
            client, req, code, expected_email, http, expected_sub
        ),
        open_browser=open_browser,
        timeout=timeout,
        cancelled=cancelled,
    )
