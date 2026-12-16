"""Google OAuth 2.0 + OpenID Connect for installed (desktop) apps.

Flow: authorization code + PKCE (S256) via a loopback redirect on 127.0.0.1.
Identity comes from the OIDC ID token (`openid email` scopes), so we know
which mailbox a token belongs to without an extra userinfo call.

Ported from athena's `internal/email/oauth.go` and `cmd/scanner`, with these
changes: PKCE, a nonce and validated ID token instead of userinfo-by-query-string,
`login_hint` plus an expected-email check to target a specific mailbox, and
explicit refresh/revoke helpers.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from dataclasses import dataclass, field
from typing import Callable, Sequence

from ..http import Transport, urllib_transport

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
REVOKE_URL = "https://oauth2.googleapis.com/revoke"
ISSUERS = {"accounts.google.com", "https://accounts.google.com"}

GMAIL_READONLY = "https://www.googleapis.com/auth/gmail.readonly"
DEFAULT_SCOPES: tuple[str, ...] = ("openid", "email", GMAIL_READONLY)


class OAuthError(Exception):
    """The provider refused a request or returned something we can't trust."""


class ReauthRequired(OAuthError):
    """The refresh token is revoked or expired; the user must consent again."""


@dataclass(frozen=True)
class ClientConfig:
    """An OAuth client of type 'Desktop app' from Google Cloud Console.

    For installed apps Google still issues a client secret, but it cannot be
    kept confidential; PKCE is what protects the code exchange.
    """

    client_id: str
    client_secret: str = ""


@dataclass(frozen=True)
class AuthRequest:
    url: str
    state: str
    nonce: str
    code_verifier: str
    redirect_uri: str
    login_hint: str | None = None


@dataclass(frozen=True)
class Identity:
    email: str
    sub: str  # stable Google account ID; survives email changes


@dataclass
class TokenSet:
    access_token: str
    expires_at: float
    refresh_token: str | None = None
    scopes: list[str] = field(default_factory=list)
    id_token: str | None = None


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) per RFC 7636, method S256."""
    verifier = _b64url(secrets.token_bytes(32))
    challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


def build_auth_request(
    client: ClientConfig,
    redirect_uri: str,
    scopes: Sequence[str] = DEFAULT_SCOPES,
    login_hint: str | None = None,
) -> AuthRequest:
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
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
    return AuthRequest(
        url=f"{AUTH_URL}?{urllib.parse.urlencode(params)}",
        state=state,
        nonce=nonce,
        code_verifier=verifier,
        redirect_uri=redirect_uri,
        login_hint=login_hint,
    )


def decode_jwt_claims(token: str) -> dict:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError) as e:
        raise OAuthError("malformed ID token") from e


def validate_id_token(
    id_token: str, client_id: str, nonce: str, now: float | None = None
) -> Identity:
    """Validate the claims of an ID token received directly from the token endpoint.

    OIDC Core §3.1.3.7 allows TLS server validation of the token endpoint in
    place of signature verification for tokens obtained this way. Do not use
    this for ID tokens that arrive by any other channel.
    """
    now = time.time() if now is None else now
    c = decode_jwt_claims(id_token)
    if c.get("iss") not in ISSUERS:
        raise OAuthError("ID token issuer is not Google")
    aud = c.get("aud")
    if aud != client_id and not (isinstance(aud, list) and client_id in aud):
        raise OAuthError("ID token audience does not match this client")
    if float(c.get("exp", 0)) < now - 60:
        raise OAuthError("ID token expired")
    if c.get("nonce") != nonce:
        raise OAuthError("ID token nonce mismatch")
    if not c.get("email") or c.get("email_verified") is not True:
        raise OAuthError("ID token has no verified email")
    if not c.get("sub"):
        raise OAuthError("ID token has no subject")
    return Identity(email=c["email"].lower(), sub=str(c["sub"]))


def _token_set(body: dict, now: float) -> TokenSet:
    if "access_token" not in body:
        raise OAuthError("token response missing access_token")
    return TokenSet(
        access_token=body["access_token"],
        expires_at=now + int(body.get("expires_in", 3600)),
        refresh_token=body.get("refresh_token"),
        scopes=body.get("scope", "").split(),
        id_token=body.get("id_token"),
    )


def _error_code(resp) -> str:
    try:
        return str(resp.json().get("error", ""))
    except ValueError:
        return ""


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
        raise OAuthError(f"code exchange failed: HTTP {resp.status} {_error_code(resp)}")
    return _token_set(resp.json(), time.time())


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
        err = _error_code(resp)
        if err == "invalid_grant":
            raise ReauthRequired("refresh token revoked or expired; reconnect the account")
        raise OAuthError(f"token refresh failed: HTTP {resp.status} {err}")
    return _token_set(resp.json(), time.time())


def revoke(token: str, http: Transport = urllib_transport) -> bool:
    """Revoke a refresh or access token. Revoking a refresh token revokes the grant."""
    return http("POST", REVOKE_URL, form={"token": token}).ok


def finish_authorization(
    client: ClientConfig,
    req: AuthRequest,
    code: str,
    expected_email: str | None = None,
    http: Transport = urllib_transport,
) -> tuple[Identity, TokenSet]:
    """Exchange the code, validate identity, and enforce the expected mailbox."""
    tokens = exchange_code(client, req, code, http)
    if not tokens.id_token:
        raise OAuthError("no ID token returned; is the 'openid' scope requested?")
    identity = validate_id_token(tokens.id_token, client.client_id, req.nonce)
    if expected_email and identity.email != expected_email.lower():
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
) -> tuple[Identity, TokenSet]:
    """Run the full consent flow in the user's browser and return identity + tokens."""
    result: dict[str, str] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
            if "code" not in q and "error" not in q:
                self.send_response(404)
                self.end_headers()
                return
            result.update(q)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b"<!doctype html><title>exposure-graph</title>"
                b"<p>Done. You can close this tab and return to the terminal.</p>"
            )

        def log_message(self, *args):  # keep codes out of logs
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.timeout = 0.5
    redirect_uri = f"http://127.0.0.1:{server.server_port}"
    req = build_auth_request(client, redirect_uri, scopes, login_hint or expected_email)
    try:
        threading.Thread(target=open_browser, args=(req.url,), daemon=True).start()
        deadline = time.monotonic() + timeout
        while not result and time.monotonic() < deadline:
            server.handle_request()
    finally:
        server.server_close()

    if not result:
        raise OAuthError("timed out waiting for the browser consent")
    if "error" in result:
        raise OAuthError(f"consent was not granted: {result['error']}")
    if not secrets.compare_digest(result.get("state", ""), req.state):
        raise OAuthError("state mismatch; possible CSRF, aborting")
    return finish_authorization(client, req, result["code"], expected_email, http)
