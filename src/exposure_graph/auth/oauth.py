"""Provider-neutral OAuth 2.0 / OpenID Connect pieces for installed apps.

Shared by the Google flow (`google.py`) and the Microsoft flow
(`microsoft.py`): error types, PKCE (RFC 7636), JWT claim decoding, token
responses, and the single-use loopback redirect receiver (RFC 8252 §7.3).
These were factored out of the Gmail connector unchanged; see
docs/specs/email-oauth-connector.md §5 for the protocol decisions.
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
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable, TypeVar

T = TypeVar("T")


class OAuthError(Exception):
    """The provider refused a request or returned something we can't trust."""


class ReauthRequired(OAuthError):
    """The refresh token is revoked or expired; the user must consent again."""


class ConsentCancelled(OAuthError):
    """The caller stopped waiting for the browser consent before an answer came back."""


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
    sub: str  # stable account ID from the provider; survives email changes


@dataclass
class TokenSet:
    access_token: str
    expires_at: float
    refresh_token: str | None = None
    scopes: list[str] = field(default_factory=list)
    id_token: str | None = None


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) per RFC 7636, method S256."""
    verifier = b64url(secrets.token_bytes(32))
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


def new_state_and_nonce() -> tuple[str, str]:
    return secrets.token_urlsafe(24), secrets.token_urlsafe(24)


def decode_jwt_claims(token: str) -> dict:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError) as e:
        raise OAuthError("malformed ID token") from e
    if not isinstance(claims, dict):
        raise OAuthError("malformed ID token")
    return claims


def token_set(body: dict, now: float) -> TokenSet:
    if "access_token" not in body:
        raise OAuthError("token response missing access_token")
    return TokenSet(
        access_token=body["access_token"],
        expires_at=now + int(body.get("expires_in", 3600)),
        refresh_token=body.get("refresh_token"),
        scopes=body.get("scope", "").split(),
        id_token=body.get("id_token"),
    )


def error_code(resp) -> str:
    """The OAuth `error` field of a failed response. Never the description, which may echo input."""
    try:
        body = resp.json()
    except ValueError:
        return ""
    return str(body.get("error", "")) if isinstance(body, dict) else ""


def check_id_token_basics(claims: dict, client_id: str, nonce: str, now: float | None = None) -> None:
    """Audience, expiry, nonce and subject checks common to every OIDC provider."""
    now = time.time() if now is None else now
    aud = claims.get("aud")
    if aud != client_id and not (isinstance(aud, list) and client_id in aud):
        raise OAuthError("ID token audience does not match this client")
    if float(claims.get("exp", 0)) < now - 60:
        raise OAuthError("ID token expired")
    if claims.get("nonce") != nonce:
        raise OAuthError("ID token nonce mismatch")
    if not claims.get("sub"):
        raise OAuthError("ID token has no subject")


class LoopbackReceiver:
    """Receives one OAuth redirect on 127.0.0.1 at a random port.

    It answers only requests that carry `code` or `error`, never logs the
    request line (it contains the authorization code), and stops after one
    hit or the timeout. A connection that sends no request within 2 seconds
    is dropped, so it can't hold up the wait. `redirect_host` lets a
    provider use a registered name such as "localhost" while the socket
    stays bound to 127.0.0.1.
    """

    def __init__(self, bind_host: str = "127.0.0.1", redirect_host: str | None = None):
        result: dict[str, str] = {}
        self.result = result

        class Handler(BaseHTTPRequestHandler):
            # Seconds a connection gets to send its request. Without a limit, a connection that sends
            # nothing (a browser's unused preconnect, any local process) would hold the single-threaded
            # wait, and with it the timeout and a cancel, for as long as it stayed open.
            timeout = 2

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

        self._server = HTTPServer((bind_host, 0), Handler)
        self._server.timeout = 0.5
        self.redirect_uri = f"http://{redirect_host or bind_host}:{self._server.server_port}"

    def wait(self, timeout: float, cancelled: Callable[[], bool] | None = None) -> dict[str, str]:
        """The redirect's query, or {} after `timeout` seconds or once `cancelled()` is true.

        `cancelled` is checked between polls, so about twice a second.
        """
        deadline = time.monotonic() + timeout
        while not self.result and time.monotonic() < deadline:
            if cancelled is not None and cancelled():
                break
            self._server.handle_request()
        return dict(self.result)

    def close(self) -> None:
        self._server.server_close()

    def __enter__(self) -> LoopbackReceiver:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def run_browser_flow(
    build_request: Callable[[str], AuthRequest],
    finish: Callable[[AuthRequest, str], T],
    open_browser: Callable[[str], object] = webbrowser.open,
    timeout: float = 300,
    redirect_host: str | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> T:
    """Open the consent page, wait for the redirect, check `state`, then finish the exchange.

    Once `cancelled()` is true the wait ends with ConsentCancelled, and the loopback port closes. An
    answer that has already come back is still finished.
    """
    with LoopbackReceiver(redirect_host=redirect_host) as rx:
        req = build_request(rx.redirect_uri)
        threading.Thread(target=open_browser, args=(req.url,), daemon=True).start()
        result = rx.wait(timeout, cancelled)
    if not result:
        if cancelled is not None and cancelled():
            raise ConsentCancelled("the browser consent was cancelled")
        raise OAuthError("timed out waiting for the browser consent")
    if "error" in result:
        raise OAuthError(f"consent was not granted: {result['error']}")
    if not secrets.compare_digest(result.get("state", ""), req.state):
        raise OAuthError("state mismatch; possible CSRF, aborting")
    return finish(req, result["code"])
