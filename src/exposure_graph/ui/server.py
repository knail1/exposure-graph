"""HTTP server for the local test UI (`exposure-graph ui`): the static page plus a JSON API.

The API (service.py) runs scans and serves exposure profiles, which map the
user's weakest points, so the server is locked down:

- It binds 127.0.0.1 only, and answers only requests whose Host is
  127.0.0.1:<port> or localhost:<port> (so a DNS-rebinding page can't reach
  it) and whose Origin, when sent, is this server.
- Every /api/ request carries the token from the printed link in X-EG-Token,
  compared in constant time. The page reads it from the URL fragment, which
  browsers never send to a server.
- POST bodies are JSON objects of at most 64 KiB.
- Every response carries a strict Content-Security-Policy (no inline script or
  style, nothing remote), no MIME sniffing, no framing, no referrer, no
  caching, and same-origin isolation.
- Errors are {"error": "<plain sentence>"}: never a traceback or an
  exception's text, only its type name.
- Nothing about requests is logged: paths carry scan ids, and bodies carry
  addresses.

Static files come from ui/static next to this module, by exact file name only
(no folders, no dot files, no other extensions).
"""

from __future__ import annotations

import hmac
import json
import re
import secrets
import socketserver
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .service import ApiError, BadRequest, NotFound

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}
TOKEN_HEADER = "X-EG-Token"
MAX_BODY = 64 * 1024
MAX_DRAIN = 1024 * 1024  # bytes of an unused body read and dropped, so closing doesn't reset the reply
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_NAME = re.compile(r"[a-z0-9][a-z0-9.-]*\.(html|js|css|svg)")
CONTENT_TYPES = {
    "html": "text/html; charset=utf-8",
    "js": "text/javascript; charset=utf-8",
    "css": "text/css; charset=utf-8",
    "svg": "image/svg+xml; charset=utf-8",
}
TOKEN = re.compile(r"[A-Za-z0-9_-]{16,128}")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")  # scan and job ids
CONTENT_LENGTH = re.compile(r"[0-9]{1,12}")
# Messages for the errors http.server raises itself, before a request reaches the router.
PLAIN = {
    400: "The request is malformed.",
    404: "Not found.",
    405: "That method isn't allowed here.",
    408: "The request took too long to arrive.",
    411: "A Content-Length header is required.",
    413: "The request body is larger than 64 KiB.",
    414: "The request line is too long.",
    415: "Send the request body as application/json.",
    431: "The request headers are too large.",
    501: "That method isn't supported.",
    505: "That HTTP version isn't supported.",
}


class UIServer(ThreadingHTTPServer):
    """A threaded HTTP server on 127.0.0.1 that knows its service, token and accepted names."""

    daemon_threads = True

    def __init__(self, service, token: str, port: int = 0, static_dir: Path | None = None):
        super().__init__(("127.0.0.1", port), _Handler)
        self.service = service
        self.token = token
        self.static_dir = Path(static_dir or STATIC_DIR)
        bound = self.server_address[1]
        names = ("127.0.0.1", "localhost")
        self.allowed_hosts = {f"{n}:{bound}" for n in names}
        self.allowed_origins = {f"http://{n}:{bound}" for n in names}
        if bound == 80:  # browsers leave the default port out
            self.allowed_hosts |= set(names)
            self.allowed_origins |= {f"http://{n}" for n in names}

    def server_bind(self) -> None:
        # HTTPServer.server_bind looks the address up in DNS (getfqdn); nothing here needs the name.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address) -> None:
        # The default prints a traceback and the client's address. The handler answers its own
        # errors, so what reaches here is a client that went away, which needs no report.
        pass


def make_server(service, *, port: int = 0, token: str | None = None) -> tuple[UIServer, str]:
    """Bind the test UI on 127.0.0.1 without serving yet. Returns the server and the link to open.

    The token is random unless given (tests pass one); the link carries it in the fragment.
    """
    token = secrets.token_urlsafe(32) if token is None else token
    if not TOKEN.fullmatch(token):
        raise ValueError("the token must be 16 to 128 letters, digits, '-' or '_'")
    if not 0 <= port <= 65535:
        raise ValueError("the port must be from 0 to 65535")
    server = UIServer(service, token, port)
    return server, f"http://127.0.0.1:{server.server_port}/#token={token}"


class _Handler(BaseHTTPRequestHandler):
    server: UIServer
    server_version = "exposure-graph-ui"
    sys_version = ""
    timeout = 30  # seconds; a client that stalls mid-request doesn't hold a thread for long

    # --- http.server hooks ---

    def handle_one_request(self) -> None:
        self._responded = False
        self._unread = 0  # bytes of request body not read yet
        super().handle_one_request()

    def log_message(self, *args: Any) -> None:
        """Log nothing: request lines carry scan ids and query strings."""

    def version_string(self) -> str:
        return self.server_version

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Errors raised by http.server itself (bad request line, unknown method) as JSON with our headers."""
        self.close_connection = True
        self._reply_error(code, PLAIN.get(code, f"The request failed (HTTP {int(code)})."))

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch()

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch()

    # --- dispatch ---

    def _dispatch(self) -> None:
        try:
            self._unread = self._declared_length()
            self._route()
        except ApiError as e:
            self._reply_error(e.status, e.message, e.headers)
        except Exception as e:  # noqa: BLE001 - answer with the type only; never a traceback or the text
            self._reply_error(500, f"The server hit an unexpected error ({type(e).__name__}).")
        finally:
            self._drain_body()

    def _route(self) -> None:
        if self.request_version == "HTTP/0.9":  # refused; _send answers it as HTTP/1.0, with the policy
            raise BadRequest("HTTP/1.0 or later is required.")
        self._check_host()
        self._check_origin()
        path, _, query = self.path.partition("?")
        if path.startswith("/api/"):
            self._check_token()
            self._api(path, query)
        elif path == "/" or path.startswith("/static/"):
            self._allow("GET")
            self._static("index.html" if path == "/" else path[len("/static/"):])
        else:
            raise NotFound("Not found.")

    def _check_host(self) -> None:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0].strip().lower() not in self.server.allowed_hosts:
            raise BadRequest("This server answers only to 127.0.0.1 or localhost on its own port.")

    def _check_origin(self) -> None:
        origins = self.headers.get_all("Origin") or []
        if origins and (len(origins) > 1 or origins[0].strip().lower() not in self.server.allowed_origins):
            raise ApiError("Requests from other sites are refused.", 403)

    def _check_token(self) -> None:
        given = (self.headers.get(TOKEN_HEADER) or "").encode("utf-8")
        if not hmac.compare_digest(given, self.server.token.encode("utf-8")):
            raise ApiError("Missing or wrong token. Open the link printed by exposure-graph ui.", 401)

    def _allow(self, *methods: str) -> None:
        if self.command not in methods:
            raise ApiError("That method isn't allowed here.", 405, {"Allow": ", ".join(methods)})

    # --- the API ---

    def _api(self, path: str, query: str) -> None:
        service = self.server.service
        if path == "/api/state":
            self._allow("GET")
            self._send_json(200, service.state())
        elif path == "/api/scans":
            self._allow("POST", "DELETE")
            if self.command == "POST":
                body = self._json_body()
                self._send_json(202, service.start_scan(body))
            else:
                self._send_json(200, service.delete_all())
        elif path.startswith("/api/scans/"):
            scan_id = _ident(path[len("/api/scans/"):], "There is no scan with that id.")
            self._allow("GET", "DELETE")
            if self.command == "GET":
                self._send_json(200, service.get_scan(scan_id))
            else:
                self._send_json(200, service.delete_scan(scan_id))
        elif path == "/api/diff":
            self._allow("GET")
            params = _diff_params(query)
            self._send_json(200, service.diff(params.get("from"), params.get("to")))
        elif path.startswith("/api/jobs/"):
            job_id, _, action = path[len("/api/jobs/"):].partition("/")
            job_id = _ident(job_id, "There is no job with that id.")
            if action == "cancel":
                self._allow("POST")
                self._json_body()  # {} (checked like every POST body, though nothing in it is used)
                self._send_json(202, service.cancel_job(job_id))
            elif action:
                raise NotFound("There is no such API endpoint.")
            else:
                self._allow("GET")
                self._send_json(200, service.get_job(job_id))
        elif path in ("/api/accounts", "/api/accounts/grant", "/api/accounts/remove", "/api/open"):
            self._allow("POST")
            body = self._json_body()
            if path == "/api/accounts":
                self._send_json(202, service.add_account(body))
            elif path == "/api/accounts/grant":
                self._send_json(202, service.grant_account(body))
            elif path == "/api/accounts/remove":
                self._send_json(200, service.remove_account(body))
            else:
                self._send_json(200, service.open_url(body))
        else:
            raise NotFound("There is no such API endpoint.")

    def _json_body(self) -> dict:
        mime, _, params = (self.headers.get("Content-Type") or "").partition(";")
        if mime.strip().lower() != "application/json":
            raise ApiError("Send the request body as application/json.", 415)
        charset = _charset(params)
        if charset not in (None, "utf-8", "utf8"):
            raise ApiError("Send the request body as UTF-8 JSON.", 415)
        if self.headers.get("Transfer-Encoding"):
            raise ApiError("Send the body with a Content-Length; chunked bodies aren't accepted.", 411)
        values = self.headers.get_all("Content-Length") or []
        if not values:
            raise ApiError("A Content-Length header is required.", 411)
        if len(values) > 1 or not CONTENT_LENGTH.fullmatch(values[0].strip()):
            raise BadRequest("The Content-Length header is malformed.")
        length = int(values[0].strip())
        if length > MAX_BODY:
            raise ApiError("The request body is larger than 64 KiB.", 413)
        data = self.rfile.read(length) if length else b""
        self._unread = 0
        if len(data) != length:
            raise BadRequest("The request body ended early.")
        try:
            payload = json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):  # bad UTF-8, bad JSON, or absurd nesting
            raise BadRequest("The request body isn't valid JSON.") from None
        if not isinstance(payload, dict):
            raise BadRequest("The request body must be a JSON object.")
        return payload

    # --- static files ---

    def _static(self, name: str) -> None:
        match = STATIC_NAME.fullmatch(name)
        if not match:
            raise NotFound("Not found.")
        base = self.server.static_dir.resolve()
        try:
            path = (base / name).resolve(strict=True)
            if path.parent != base or not path.is_file():  # a link out of the folder, or a folder
                raise NotFound("Not found.")
            body = path.read_bytes()
        except OSError:
            raise NotFound("Not found.") from None
        self._send(200, body, CONTENT_TYPES[match.group(1)])

    # --- responses ---

    def _send_json(self, status: int, payload: Any, headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, allow_nan=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", headers)

    def _send(self, status: int, body: bytes, content_type: str,
              headers: dict[str, str] | None = None) -> None:
        self._responded = True
        if self.request_version == "HTTP/0.9":
            # The request line didn't parse (http.server still has its HTTP/0.9 default), or it was
            # HTTP/0.9. send_response and send_header would then write nothing, leaving a bare body
            # without the policy headers, so answer as HTTP/1.0 like every other reply.
            self.request_version = "HTTP/1.0"
        self.send_response(status)
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply_error(self, status: int, message: str, headers: dict[str, str] | None = None) -> None:
        if getattr(self, "_responded", False):  # a reply already started; all we can do is hang up
            self.close_connection = True
            return
        try:
            self._send_json(status, {"error": message}, headers)
        except OSError:  # the client went away
            self.close_connection = True

    def _declared_length(self) -> int:
        value = (self.headers.get("Content-Length") or "").strip()
        return int(value) if CONTENT_LENGTH.fullmatch(value) else 0

    def _drain_body(self) -> None:
        """Read and drop a body we didn't use, so closing the socket doesn't reset the connection
        before the client has read the reply."""
        left, self._unread = min(self._unread, MAX_DRAIN), 0
        if left <= 0:
            return
        try:
            self.connection.settimeout(2)
            while left > 0:
                chunk = self.rfile.read(min(left, 65536))
                if not chunk:
                    break
                left -= len(chunk)
        except OSError:
            self.close_connection = True


def _ident(raw: str, missing: str) -> str:
    if not IDENT.fullmatch(raw):
        raise NotFound(missing)
    return raw


def _charset(params: str) -> str | None:
    for param in params.split(";"):
        key, _, value = param.partition("=")
        if key.strip().lower() == "charset":
            return value.strip().strip('"').lower()
    return None


def _diff_params(query: str) -> dict[str, str]:
    """`from` and `to` scan ids from the query string; blank means the default."""
    try:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True, max_num_fields=20)
    except ValueError:
        raise BadRequest("The query string is malformed.") from None
    params: dict[str, str] = {}
    for key, value in pairs:
        if key not in ("from", "to"):
            continue
        if key in params:
            raise BadRequest("Give from and to at most once each.")
        params[key] = value
    for key, value in list(params.items()):
        if not value:
            del params[key]
        elif not IDENT.fullmatch(value):
            raise NotFound("There is no scan with that id.")
    return params
