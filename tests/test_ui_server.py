"""The test UI's HTTP server, its services and the `ui` command, over fakes.

Nothing here touches the Keychain, ~/.exposure-graph, a browser, the network
or this Mac: stores are in memory (MemoryBackend under tmp_path), collectors
are stubs or the synthetic demo, and the OAuth flows, token revocation and the
System Settings opener are fakes. Servers bind 127.0.0.1 and stop after each test.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from exposure_graph import cli
from exposure_graph.auth import accounts as accounts_mod
from exposure_graph.auth import google, microsoft
from exposure_graph.auth.accounts import Account, AccountStore, MemoryBackend
from exposure_graph.auth.oauth import Identity, TokenSet
from exposure_graph.model import Breadth, CollectorResult, Finding, Remediation, SourceStatus
from exposure_graph.store import ProfileStore, StoreError
from exposure_graph.ui import server as ui_server_module
from exposure_graph.ui import service as service_mod
from exposure_graph.ui.server import CSP, SECURITY_HEADERS, UIServer, make_server
from exposure_graph.ui.service import DemoService, MemoryProfileStore, RealService
from fixtures.fake_google import USER_SUB, FakeHttp, json_response, make_id_token, query

TOKEN = "test-token-0123456789abcdef"
SETTINGS_LINK = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
SECRETS = ("refresh-secret", "access-secret", "desktop-client-secret")
GOOGLE_CLIENT = google.ClientConfig("cid.apps.example", "desktop-client-secret")


# --- a client and a server per test ---------------------------------------------------


@dataclass
class Reply:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self):
        assert self.headers["content-type"] == "application/json; charset=utf-8"
        return json.loads(self.body)

    @property
    def error(self) -> str:
        data = self.json()
        assert set(data) == {"error"}
        return data["error"]


class Client:
    def __init__(self, port: int, token: str):
        self.port, self.token = port, token

    def request(self, method, path, body=None, *, token=True, headers=None, content_type="application/json"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            sent = {}
            if token:
                sent["X-EG-Token"] = self.token if token is True else token
            data = None
            if body is not None:
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                if content_type:
                    sent["Content-Type"] = content_type
            sent.update(headers or {})
            conn.request(method, path, body=data, headers=sent)
            resp = conn.getresponse()
            return Reply(resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read())
        finally:
            conn.close()

    def get(self, path, **kw) -> Reply:
        return self.request("GET", path, **kw)

    def post(self, path, body=None, **kw) -> Reply:
        return self.request("POST", path, {} if body is None else body, **kw)

    def delete(self, path, **kw) -> Reply:
        return self.request("DELETE", path, **kw)

    def raw(self, data: bytes) -> bytes:
        """Send bytes as they are, for requests http.client won't make."""
        chunks = []
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            s.sendall(data)
            try:
                while chunk := s.recv(65536):
                    chunks.append(chunk)
            except ConnectionResetError:  # the server hung up on bytes it never read, after replying
                pass
        return b"".join(chunks)

    def wait(self, job_id: str, timeout: float = 10.0) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            reply = self.get(f"/api/jobs/{job_id}")
            assert reply.status == 200
            job = reply.json()["job"]
            if job["state"] != "running":
                return job
            assert time.monotonic() < deadline, "the job didn't finish"
            time.sleep(0.01)


@pytest.fixture(autouse=True)
def static_dir(tmp_path, monkeypatch):
    """A synthetic static folder, so these tests don't depend on the page being built next door."""
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<!doctype html><title>test page</title>")
    (static / "app.js").write_text("// app")
    (static / "app.css").write_text("body {}")
    (static / "icon.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>")
    (static / "notes.txt").write_text("not served")
    (static / ".hidden").write_text("not served")
    (static / "folder.js").mkdir()
    (tmp_path / "outside.js").write_text("outside the static folder")
    (static / "link.js").symlink_to(tmp_path / "outside.js")
    monkeypatch.setattr("exposure_graph.ui.server.STATIC_DIR", static)
    return static


@pytest.fixture
def serve():
    running = []

    def start(service, token=TOKEN) -> Client:
        server, url = make_server(service, token=token)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        running.append((server, thread))
        assert url == f"http://127.0.0.1:{server.server_port}/#token={token}"
        return Client(server.server_port, token)

    yield start
    for server, thread in running:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# --- fakes for real mode --------------------------------------------------------------


class FakeFlow:
    """Stands in for google/microsoft.run_loopback_flow: no browser, no loopback, no network."""

    def __init__(self, email="alice@example.com", sub="sub-alice"):
        self.email, self.sub = email, sub
        self.scopes = None  # None: grant what was asked for
        self.error = None
        self.gate = None
        self.calls = []
        self.cancelled = []  # the `cancelled` check each call was given (see RealService._flows)

    def __call__(self, client, cancelled=None, **kwargs):
        self.calls.append((client, kwargs))
        self.cancelled.append(cancelled)
        if self.gate is not None:
            assert self.gate.wait(10)
        if self.error is not None:
            raise self.error
        scopes = self.scopes if self.scopes is not None else list(kwargs.get("scopes") or
                                                                    microsoft.DEFAULT_SCOPES)
        return (Identity(self.email, self.sub),
                TokenSet("access-secret", time.time() + 3600, "refresh-secret", list(scopes)))


def _finding() -> Finding:
    return Finding("macos", "firewall_off", "The firewall is off", "device:test", 0.6, Breadth.LOCAL, 0.7,
                   Remediation("Turn on the firewall", SETTINGS_LINK))


class Stub:
    def __init__(self, name, env):
        self.name, self.env = name, env

    def collect(self, ctx):
        ctx.report(self.name, "checking", items=3)
        if self.env.gate is not None:
            assert self.env.gate.wait(10)
        if self.name in self.env.boom:
            raise RuntimeError("secret detail /Users/someone/Library token=abc")
        found = self.name == "macos" and self.name not in self.env.clean
        return CollectorResult(self.name, findings=[_finding()] if found else [])


@pytest.fixture
def real(tmp_path):
    home = tmp_path / "home"
    backend = MemoryBackend()
    env = SimpleNamespace(
        backend=backend, home=home,
        accounts=AccountStore(backend, home=home), profiles=ProfileStore(backend, home=home),
        google_flow=FakeFlow(), microsoft_flow=FakeFlow("carol@example.com", "sub-carol"),
        google_client=GOOGLE_CLIENT, microsoft_client=microsoft.ClientConfig("mid"),
        revoked=[], opened=[], built=[], boom=set(), clean=set(), gate=None, factory_error=None,
    )

    def factory(sources, accounts, store, google_client, microsoft_client, args):
        if env.factory_error is not None:
            raise env.factory_error
        env.built.append(SimpleNamespace(sources=sources, accounts=accounts, store=store,
                                         google_client=google_client, microsoft_client=microsoft_client,
                                         args=args))
        return [Stub(s, env) for s in sources]

    def revoke(token):
        env.revoked.append(token)
        return True

    env.service = RealService(
        accounts=env.accounts, profiles=env.profiles, collector_factory=factory,
        google_client=lambda: env.google_client, microsoft_client=lambda: env.microsoft_client,
        google_flow=env.google_flow, microsoft_flow=env.microsoft_flow, revoke=revoke,
        opener=env.opened.append, device_id=lambda: "device:test",
    )
    return env


def _no_secrets(*replies: Reply) -> None:
    for reply in replies:
        for secret in SECRETS:
            assert secret.encode() not in reply.body


# --- safety ---------------------------------------------------------------------------


class MemoryOnly:
    """A service whose every call fails: for requests that must never reach the service."""

    mode = "real"

    def __getattr__(self, name):
        raise AssertionError(f"the request reached the service ({name})")


def test_make_server_binds_loopback_with_a_random_token():
    first, url = make_server(MemoryOnly())
    second, other = make_server(MemoryOnly())
    try:
        assert first.server_address[0] == "127.0.0.1"
        assert re.fullmatch(rf"http://127\.0\.0\.1:{first.server_port}/#token=[A-Za-z0-9_-]{{43}}", url)
        assert other.split("#token=")[1] != url.split("#token=")[1]
    finally:
        first.server_close()
        second.server_close()
    for bad in ("short", "has spaces and is long enough", "x" * 129):
        with pytest.raises(ValueError, match="token"):
            make_server(MemoryOnly(), token=bad)


def test_api_needs_the_token(serve):
    client = serve(MemoryOnly())
    for reply in (
        client.get("/api/state", token=False),
        client.get("/api/state", token="wrong-token-0123456789abcdef"),
        client.get("/api/state", token=TOKEN + "x"),
        client.get(f"/api/state?token={TOKEN}", token=False),
        client.post("/api/scans", {}, token=False),
        client.delete("/api/scans", token=False),
        client.get("/api/nope", token=False),  # unknown endpoints don't answer without the token either
        client.get("/api/state", token=False, headers={"Authorization": f"Bearer {TOKEN}"}),
    ):
        assert reply.status == 401
        assert reply.error == "Missing or wrong token. Open the link printed by exposure-graph ui."
    assert client.get("/").status == 200  # the page itself holds no data and needs no token


def test_host_must_name_this_server(serve):
    client = serve(MemoryOnly())
    port = client.port
    for host in (f"evil.example:{port}", f"127.0.0.1:{port + 1}", "127.0.0.1",
                 f"localhost.evil.example:{port}", f"127.0.0.1:{port}.evil.example", ""):
        for path in ("/api/state", "/", "/static/app.js"):
            reply = client.get(path, headers={"Host": host})
            assert reply.status == 400, (host, path)
            assert "127.0.0.1 or localhost" in reply.error
    assert client.get("/", headers={"Host": f"localhost:{port}"}).status == 200
    assert client.get("/", headers={"Host": f"LOCALHOST:{port}"}).status == 200
    two = client.raw(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: evil.example\r\n\r\n".encode())
    assert two.startswith(b"HTTP/1.0 400 ")
    no_host = client.raw(b"GET / HTTP/1.0\r\n\r\n")
    assert no_host.startswith(b"HTTP/1.0 400 ")


def test_foreign_origin_is_refused(serve):
    service = DemoService(delay=0)
    client = serve(service)
    for origin in ("http://evil.example", "null", f"http://127.0.0.1:{client.port + 1}",
                   f"https://127.0.0.1:{client.port}", f"http://127.0.0.1:{client.port}.evil.example"):
        reply = client.post("/api/scans", {"sources": ["macos"]}, headers={"Origin": origin})
        assert reply.status == 403, origin
        assert reply.error == "Requests from other sites are refused."
        assert client.get("/api/state", headers={"Origin": origin}).status == 403
    assert client.get("/api/state").json()["job"] is None  # nothing was started
    same = client.post("/api/scans", {"sources": ["macos"]}, headers={"Origin": f"http://localhost:{client.port}"})
    assert same.status == 202
    assert client.wait(same.json()["job"]["id"])["state"] == "done"


def test_every_response_carries_the_security_headers(serve):
    client = serve(DemoService(delay=0))
    replies = {
        "html": client.get("/"),
        "static": client.get("/static/app.js"),
        "api": client.get("/api/state"),
        "401": client.get("/api/state", token=False),
        "404": client.get("/static/missing.js"),
        "405": client.get("/api/accounts"),
        "415": client.post("/api/scans", b"{}", content_type="text/plain"),
        "501": client.request("PUT", "/api/state"),
    }
    for kind, reply in replies.items():
        for name, value in SECURITY_HEADERS.items():
            assert reply.headers.get(name.lower()) == value, (kind, name)
        assert reply.headers["x-content-type-options"] == "nosniff"
        assert "python" not in reply.headers.get("server", "").lower()
    assert replies["html"].headers["content-security-policy"] == CSP
    assert "'unsafe-inline'" not in CSP and "http" not in CSP
    assert replies["405"].headers["allow"] == "POST"
    assert replies["501"].error == "That method isn't supported."


def test_static_files_are_served_by_exact_name_only(serve, static_dir):
    client = serve(MemoryOnly())
    index = client.get("/")
    assert index.status == 200 and index.body == (static_dir / "index.html").read_bytes()
    assert index.headers["content-type"] == "text/html; charset=utf-8"
    expected = {"/static/index.html": "text/html; charset=utf-8",
                "/static/app.js": "text/javascript; charset=utf-8",
                "/static/app.css": "text/css; charset=utf-8",
                "/static/icon.svg": "image/svg+xml; charset=utf-8",
                "/static/app.js?v=2": "text/javascript; charset=utf-8"}
    for path, content_type in expected.items():
        reply = client.get(path)
        assert reply.status == 200 and reply.headers["content-type"] == content_type, path

    for path in (
        "/static/../server.py", "/static/%2e%2e/server.py", "/static/%2E%2E%2Fserver.py",
        "/static/..%2fserver.py", "/static/..%5cserver.py", "/static/.%2e/service.py",
        "/static/app.js/../../x", "/static/app.js%00.css", "/static/app.js%20", "/static/.hidden",
        "/static/notes.txt", "/static/APP.JS", "/static/", "/static", "/static//app.js",
        "/static/../../outside.js", "/static/link.js", "/static/folder.js", "/static/missing.js",
        "/index.html", "/server.py", "/favicon.ico", "/static/%61pp.js", "/static/app.js#x",
    ):
        reply = client.get(path)
        assert reply.status == 404, path
        assert reply.error == "Not found."
        assert b"outside the static folder" not in reply.body and b"not served" not in reply.body
    assert client.post("/", {}).status == 405 and client.delete("/static/app.js").status == 405


def test_traversal_never_reaches_the_package_files_next_to_static():
    package = Path(ui_server_module.__file__).resolve().parent  # server.py really is one folder up
    server = UIServer(MemoryOnly(), TOKEN, 0, static_dir=package / "static")
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        client = Client(server.server_port, TOKEN)
        for path in ("/static/../server.py", "/static/..%2fserver.py", "/static/%2e%2e/service.py",
                     "/static/%2e%2e%2f__init__.py", "/static/../../cli.py",
                     "/static/app.js/../../server.py"):
            reply = client.get(path)
            assert reply.status == 404, path
            assert b"import" not in reply.body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_post_bodies_must_be_small_json_objects(serve):
    client = serve(MemoryOnly())
    for content_type in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data",
                         "application/json; charset=latin-1", "application/jsonx", None):
        reply = client.post("/api/scans", b'{"sources": ["macos"]}', content_type=content_type)
        assert reply.status == 415, content_type
    big = json.dumps({"sources": ["macos"], "pad": "x" * (64 * 1024)}).encode()
    reply = client.post("/api/scans", big)
    assert reply.status == 413 and reply.error == "The request body is larger than 64 KiB."
    for body in (b"{not json", b"[]", b'"text"', b"null", b"\xff\xfe{}", b"[" * 50000, b""):
        reply = client.post("/api/open", body)
        assert reply.status == 400, body[:10]
    no_length = client.raw(
        f"POST /api/open HTTP/1.0\r\nHost: 127.0.0.1:{client.port}\r\nX-EG-Token: {TOKEN}\r\n"
        "Content-Type: application/json\r\n\r\n".encode())
    assert no_length.startswith(b"HTTP/1.0 411 ")
    chunked = client.raw(  # refused on the headers alone, so the chunks are never sent
        f"POST /api/open HTTP/1.1\r\nHost: 127.0.0.1:{client.port}\r\nX-EG-Token: {TOKEN}\r\n"
        "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".encode())
    assert chunked.startswith(b"HTTP/1.0 411 ")


def test_methods_and_unknown_paths(serve):
    client = serve(MemoryOnly())
    assert client.get("/api/nope").status == 404
    assert client.get("/api/").status == 404
    assert client.get("/nope").status == 404
    assert client.get("/api/jobs/../state").status == 404
    assert client.get("/api/jobs/a%2fb").status == 404
    assert client.get("/api/scans/").status == 404
    reply = client.request("PATCH", "/api/scans")
    assert reply.status == 501 and reply.error == "That method isn't supported."
    reply = client.get("/api/accounts/remove")
    assert reply.status == 405 and reply.headers["allow"] == "POST"
    reply = client.get("/api/scans")
    assert reply.status == 405 and reply.headers["allow"] == "POST, DELETE"
    assert client.post("/api/state").status == 405
    # http.server's own errors come back as JSON too.
    reply = client.raw(b"GET /" + b"a" * 65532)  # one byte over the limit, and nothing after it
    assert reply.startswith(b"HTTP/1.0 414 ") and b'{"error": "The request line is too long."}' in reply


@pytest.mark.parametrize("line", [b"GET / HTTP/2.0", b"GET / FOO/1.1", b"GET / HTTP/1.1.1", b"GET",
                                  b"POST /api/scans", b"GET / HTTP/1.1 extra", b"GET /"])
def test_unparsable_request_lines_still_get_the_security_headers(serve, line):
    """http.server refuses these before it has read an HTTP version, and "GET /" is HTTP/0.9, which the
    router refuses. Each reply is still an HTTP/1.0 status line with every policy header, not a bare body."""
    client = serve(MemoryOnly())
    # Send only what the server reads (an HTTP/0.9 request goes on to read headers), so the
    # connection closes cleanly after the reply.
    reply = client.raw(line + (b"\r\n\r\n" if line == b"GET /" else b"\r\n"))
    head, _, body = reply.partition(b"\r\n\r\n")
    assert re.match(rb"HTTP/1\.0 (400|505) ", head), reply[:80]
    for name, value in SECURITY_HEADERS.items():
        assert f"{name}: {value}".encode() in head, name
    assert b"Content-Type: application/json; charset=utf-8" in head
    assert json.loads(body)["error"]


class Exploding(MemoryOnly):
    def state(self):
        raise RuntimeError("secret detail /Users/someone/Library token=abc")


def test_errors_never_leak_exception_text_or_tracebacks(serve, capfd):
    client = serve(Exploding())
    reply = client.get("/api/state")
    assert reply.status == 500
    assert reply.error == "The server hit an unexpected error (RuntimeError)."
    for _ in range(3):
        client.get("/api/state?from=secret-query", token=False)
        client.get("/static/secret-path.js")
    captured = capfd.readouterr()
    assert captured.out == "" and captured.err == ""  # nothing about requests is logged


# --- demo mode ------------------------------------------------------------------------


def test_demo_state(serve, monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "cid.apps.example")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "desktop-client-secret")
    monkeypatch.delenv("MICROSOFT_CLIENT_ID", raising=False)
    client = serve(DemoService(delay=0))
    state = client.get("/api/state").json()
    assert state["mode"] == "demo"
    assert state["sources"] == ["macos", "chrome", "icloud", "gmail", "gdrive", "onedrive"]
    assert state["local_sources"] == ["macos", "chrome", "icloud"]
    assert state["account_sources"] == ["gmail", "gdrive", "onedrive"]
    # As the contract says: whether the client variables are set, in demo mode too.
    assert state["clients"] == {"google": True, "microsoft": False}
    monkeypatch.delenv("GOOGLE_CLIENT_SECRET")  # Google needs the secret as well as the id
    assert client.get("/api/state").json()["clients"] == {"google": False, "microsoft": False}
    assert state["job"] is None
    assert {a["provider"] for a in state["accounts"]} == {"google", "microsoft"}
    for account in state["accounts"]:
        assert set(account) == {"provider", "email", "grants", "added_at"}
        assert account["email"].endswith("example.com")
    assert sorted(g for a in state["accounts"] for g in a["grants"]) == ["drive", "gmail", "onedrive"]
    scans = state["scans"]
    assert len(scans) == 2 and scans[0]["created_at"] > scans[1]["created_at"]
    for s in scans:
        assert set(s) == {"scan_id", "created_at", "saved", "score", "sources"}
        assert s["saved"] is True and isinstance(s["score"], float)
        assert s["sources"] == {"macos": "partial", "chrome": "ok", "icloud": "ok", "gmail": "ok",
                                "gdrive": "ok", "onedrive": "partial"}


def test_demo_scan_job_runs_and_its_profile_is_served(serve):
    client = serve(DemoService(delay=0))
    reply = client.post("/api/scans", {"sources": ["gmail", "macos"], "max_messages": 100})
    assert reply.status == 202
    started = reply.json()["job"]
    assert started["kind"] == "scan" and started["state"] == "running" and started["finished_at"] is None
    job = client.wait(started["id"])
    assert job["state"] == "done" and job["saved"] is True and job["finished_at"] >= job["started_at"]
    assert job["message"].startswith("Scan finished: score ")
    assert {(e["source"], e["stage"]) for e in job["events"]} >= {("macos", "starting"), ("macos", "done"),
                                                                 ("gmail", "starting"), ("gmail", "done")}
    assert all(set(e) == {"source", "stage", "counts", "t", "seq"} for e in job["events"])
    assert [e["seq"] for e in job["events"]] == list(range(len(job["events"])))

    scan = client.get(f"/api/scans/{job['scan_id']}").json()
    assert scan["saved"] is True and scan["hints"] == job["hints"]
    assert scan["profile"]["schema"] == "exposure-graph.profile.v1"
    assert scan["profile"]["scan_id"] == job["scan_id"]
    assert list(scan["profile"]["sources"]) == ["macos", "gmail"]
    state = client.get("/api/state").json()
    assert state["scans"][0]["scan_id"] == job["scan_id"] and len(state["scans"]) == 3
    assert state["job"]["id"] == job["id"] and state["job"]["state"] == "done"
    assert client.get("/api/scans/20000101T000000Z-000000").status == 404


def test_demo_rescan_matches_the_latest_seeded_scan(serve):
    """A demo scan shows the synthetic person as they are now, after the fixes, not as they were."""
    client = serve(DemoService(delay=0))
    latest = client.get("/api/state").json()["scans"][0]
    job = client.wait(client.post("/api/scans", {}).json()["job"]["id"])
    assert job["state"] == "done"
    diff = client.get("/api/diff").json()
    assert (diff["from"], diff["to"]) == (latest["scan_id"], job["scan_id"])
    assert diff["new"] == diff["resolved"] == diff["severity_changed"] == []
    assert diff["score"]["change"] == 0
    profile = client.get(f"/api/scans/{job['scan_id']}").json()["profile"]
    seeded = client.get(f"/api/scans/{latest['scan_id']}").json()["profile"]
    # first_seen carries over from the history, so nothing looks new.
    assert {f["id"]: f["first_seen"] for f in profile["findings"]} == {
        f["id"]: f["first_seen"] for f in seeded["findings"]}


class Spy:
    name = "macos"

    def __init__(self):
        self.ctx = None

    def collect(self, ctx):
        self.ctx = ctx
        return CollectorResult(self.name)


def test_demo_scans_get_a_context_that_reaches_nothing_real(serve):
    from exposure_graph import demo

    spy = Spy()
    client = serve(DemoService(collector_factory=lambda sources, now: [spy]))
    job = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    assert job["state"] == "done"
    assert spy.ctx.device_id == demo.DEMO_DEVICE_ID
    assert not spy.ctx.home.exists()
    assert spy.ctx.runner(["ioreg", "-rd1"]).returncode != 0
    with pytest.raises(ConnectionRefusedError):
        spy.ctx.http("GET", "https://www.example.com/")


def test_demo_diff_default_and_explicit(serve):
    client = serve(DemoService(delay=0))
    newer, older = [s["scan_id"] for s in client.get("/api/state").json()["scans"]]
    diff = client.get("/api/diff").json()
    assert (diff["from"], diff["to"]) == (older, newer)
    assert set(diff) == {"from", "to", "score", "new", "resolved", "severity_changed", "unchanged",
                         "not_compared"}
    assert diff["not_compared"] == {}  # both seeded scans ran every source
    assert diff["score"]["change"] == round(diff["score"]["to"] - diff["score"]["from"], 1)
    back = client.get(f"/api/diff?from={newer}&to={older}").json()
    assert (back["from"], back["to"]) == (newer, older)
    assert len(back["new"]) == len(diff["resolved"]) and len(back["resolved"]) == len(diff["new"])
    assert client.get(f"/api/diff?from={older}").json()["to"] == newer
    assert client.get(f"/api/diff?from={older}&to=").json()["to"] == newer
    assert client.get(f"/api/diff?to={newer}&from=nope").status == 404
    assert client.get("/api/diff?from=../../etc").status == 404
    assert client.get(f"/api/diff?from={older}&from={newer}").status == 400


def test_demo_delete_one_and_all(serve):
    service = DemoService(delay=0)
    client = serve(service)
    newer, older = [s["scan_id"] for s in client.get("/api/state").json()["scans"]]
    assert client.delete(f"/api/scans/{older}").json() == {"deleted": [older]}
    assert [s["scan_id"] for s in client.get("/api/state").json()["scans"]] == [newer]
    assert client.delete(f"/api/scans/{older}").status == 404
    assert client.get(f"/api/scans/{older}").status == 404
    assert client.get("/api/diff").status == 400  # one scan left
    assert client.delete("/api/scans").json() == {"deleted": "all"}
    assert client.get("/api/state").json()["scans"] == []
    assert client.get("/api/diff").status == 400


def test_demo_refuses_account_changes(serve):
    client = serve(DemoService(delay=0))
    requests = {
        "/api/accounts": {"provider": "google", "email": "alice@example.com", "grants": ["gmail"]},
        "/api/accounts/grant": {"email": "alice@example.com", "grant": "drive"},
        "/api/accounts/remove": {"provider": "google", "email": "alice@example.com"},
    }
    before = client.get("/api/state").json()["accounts"]
    for path, body in requests.items():
        reply = client.post(path, body)
        assert reply.status == 403 and reply.error == "Not available in demo mode."
    assert client.get("/api/state").json()["accounts"] == before


# --- real mode: scans -----------------------------------------------------------------


def test_real_scan_wires_the_collectors_and_saves(serve, real):
    real.accounts.add(Account("google", "alice@example.com", "sub-alice", list(google.scopes_for(["gmail"])),
                              1.0), "refresh-secret")
    client = serve(real.service)
    body = {"sources": ["chrome", "macos"], "offline": True, "max_messages": 50, "save": True}
    job = client.wait(client.post("/api/scans", body).json()["job"]["id"])
    assert job["state"] == "done" and job["saved"] is True, job["message"]
    (built,) = real.built
    assert built.sources == ["macos", "chrome"]  # the standard order
    assert built.args.offline is True and built.args.max_messages == 50
    assert [a.email for a in built.accounts] == ["alice@example.com"] and built.store is real.accounts
    assert built.google_client == real.google_client and built.microsoft_client == real.microsoft_client
    events = [(e["source"], e["stage"], e["counts"]) for e in job["events"]]
    assert ("macos", "checking", {"items": 3}) in events
    assert [s for s, _ in real.profiles.list()] == [job["scan_id"]]
    scan = client.get(f"/api/scans/{job['scan_id']}").json()
    assert scan["saved"] is True and scan["profile"]["findings"][0]["asset"] == "device:test"
    summary = client.get("/api/state").json()["scans"]
    assert summary == [{"scan_id": job["scan_id"], "created_at": scan["profile"]["created_at"], "saved": True,
                        "score": scan["profile"]["score"]["overall"],
                        "sources": {"macos": "ok", "chrome": "ok"}}]

    default = client.wait(client.post("/api/scans", {}).json()["job"]["id"])
    assert real.built[-1].sources == list(cli.ALL_SOURCES)
    assert real.built[-1].args.offline is False and real.built[-1].args.max_messages == 2000
    assert default["saved"] is True and len(real.profiles.list()) == 2


def test_unsaved_scans_stay_in_memory_and_never_reach_the_store(serve, real):
    client = serve(real.service)
    job = client.wait(client.post("/api/scans", {"sources": ["macos"], "save": False})
                      .json()["job"]["id"])
    assert job["state"] == "done" and job["saved"] is False
    assert "Not saved" in job["message"]
    assert real.profiles.list() == [] and not (real.home / "profiles.db").exists()
    assert "store-key" not in real.backend.data
    scans = client.get("/api/state").json()["scans"]
    assert [(s["scan_id"], s["saved"]) for s in scans] == [(job["scan_id"], False)]
    scan = client.get(f"/api/scans/{job['scan_id']}").json()
    assert scan["saved"] is False and scan["profile"]["scan_id"] == job["scan_id"]

    saved = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    assert [s["saved"] for s in client.get("/api/state").json()["scans"]] == [True, False]
    diff = client.get("/api/diff").json()  # unsaved scans can be compared too
    assert (diff["from"], diff["to"]) == (job["scan_id"], saved["scan_id"])
    assert client.delete(f"/api/scans/{job['scan_id']}").json() == {"deleted": [job["scan_id"]]}
    assert [s["scan_id"] for s in client.get("/api/state").json()["scans"]] == [saved["scan_id"]]


def test_scan_failures_name_only_the_exception_type(serve, real):
    client = serve(real.service)
    real.boom = {"chrome"}
    job = client.wait(client.post("/api/scans", {"sources": ["macos", "chrome"]}).json()["job"]["id"])
    assert job["state"] == "done" and "Failed: chrome" in job["message"]  # one source failing isn't fatal
    profile = client.get(f"/api/scans/{job['scan_id']}")
    assert b"secret detail" not in profile.body and b"/Users/someone" not in profile.body

    real.factory_error = RuntimeError("secret detail /Users/someone/Library token=abc")
    reply = client.post("/api/scans", {"sources": ["macos"]})
    job = client.wait(reply.json()["job"]["id"])
    assert job["state"] == "error"
    assert job["message"] == "The scan failed unexpectedly (RuntimeError)."
    assert "secret" not in json.dumps(job)
    assert client.get("/api/state").json()["job"]["state"] == "error"
    # The server is still usable after a failed job.
    real.factory_error = None
    again = client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"]
    assert client.wait(again)["state"] == "done"


def test_bad_scan_requests_are_refused(serve, real):
    client = serve(real.service)
    for body in (
        {"sources": ["macos", "floppy"]}, {"sources": "macos"}, {"sources": []}, {"sources": [1]},
        {"max_messages": 0}, {"max_messages": 20001}, {"max_messages": "5"}, {"max_messages": True},
        {"max_messages": 2.5}, {"offline": "yes"}, {"offline": 1}, {"save": "false"},
    ):
        reply = client.post("/api/scans", body)
        assert reply.status == 400, body
        assert reply.error
    assert real.built == []
    assert client.get("/api/state").json()["job"] is None
    edge = client.post("/api/scans", {"sources": ["macos"], "max_messages": 20000, "offline": None})
    assert edge.status == 202
    client.wait(edge.json()["job"]["id"])


def test_one_job_at_a_time(serve, real):
    client = serve(real.service)
    real.gate = threading.Event()
    running = client.post("/api/scans", {"sources": ["macos"]})
    assert running.status == 202
    try:
        busy = [
            client.post("/api/scans", {"sources": ["macos"]}),
            client.post("/api/accounts", {"provider": "google", "email": "alice@example.com"}),
            client.post("/api/accounts/remove", {"provider": "google", "email": "alice@example.com"}),
            client.delete("/api/scans"),
            client.delete("/api/scans/some-scan"),
        ]
        for reply in busy:
            assert reply.status == 409
            assert reply.error == "Wait for the running scan to finish, then try again."
    finally:
        real.gate.set()
    assert client.wait(running.json()["job"]["id"])["state"] == "done"
    assert len(real.built) == 1 and real.google_flow.calls == []

    real.gate = None
    real.google_flow.gate = threading.Event()
    connecting = client.post("/api/accounts", {"provider": "google", "email": "alice@example.com"})
    try:
        assert connecting.status == 202
        reply = client.post("/api/scans", {})
        assert reply.status == 409 and "account connection" in reply.error
        remove = client.post("/api/accounts/remove", {"provider": "google", "email": "x@example.com"})
        assert remove.status == 409
        assert client.get("/api/diff").status == 400  # reading isn't blocked
    finally:
        real.google_flow.gate.set()
    assert client.wait(connecting.json()["job"]["id"])["state"] == "done"


# --- cancelling jobs ------------------------------------------------------------------


def test_a_running_scan_can_be_cancelled_and_nothing_is_saved(serve, real):
    client = serve(real.service)
    real.gate = threading.Event()
    job_id = client.post("/api/scans", {"sources": ["macos", "chrome"]}).json()["job"]["id"]
    try:
        reply = client.post(f"/api/jobs/{job_id}/cancel")
        assert reply.status == 202
        job = reply.json()["job"]
        assert job["id"] == job_id and job["state"] == "running" and job["cancel_requested"] is True
    finally:
        real.gate.set()
    job = client.wait(job_id)
    assert job["state"] == "cancelled" and job["message"] == service_mod.CANCELLED["scan"]
    assert job["scan_id"] is None and job["finished_at"] is not None and job["cancel_requested"] is True
    assert real.profiles.list() == [] and client.get("/api/state").json()["scans"] == []
    assert client.get("/api/state").json()["job"]["state"] == "cancelled"
    # Nothing is left blocked: the next scan runs and is saved.
    job = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    assert job["state"] == "done" and job["cancel_requested"] is False and len(real.profiles.list()) == 1


def test_a_demo_scan_can_be_cancelled(serve):
    service = DemoService(delay=0.2)
    client = serve(service)
    before = len(client.get("/api/state").json()["scans"])
    job_id = client.post("/api/scans", {}).json()["job"]["id"]
    assert client.post(f"/api/jobs/{job_id}/cancel").status == 202
    job = client.wait(job_id)
    assert job["state"] == "cancelled"
    assert len(client.get("/api/state").json()["scans"]) == before


@pytest.mark.parametrize("provider", ["google", "microsoft"])
def test_a_consent_wait_can_be_cancelled_and_stores_nothing(serve, real, provider):
    """The real loopback flow, with a consent page that never answers (Google's "Access blocked" page,
    say): cancelling ends the wait within a second instead of after its timeout."""
    client = serve(real.service)
    email = "alice@example.com" if provider == "google" else "carol@example.com"
    flow = loopback(answer="nothing", timeout=30, provider=provider)
    setattr(real.service, f"_{provider}_flow", flow)
    job_id = client.post("/api/accounts", {"provider": provider, "email": email}).json()["job"]["id"]
    begun = time.monotonic()
    assert client.post(f"/api/jobs/{job_id}/cancel").status == 202
    job = client.wait(job_id, timeout=10)
    assert time.monotonic() - begun < 5
    assert job["state"] == "cancelled" and job["message"] == service_mod.CANCELLED["account"]
    assert [e["stage"] for e in job["events"]] == ["waiting_for_consent"]
    assert real.accounts.list() == [] and flow.http.calls == []  # no code was exchanged

    # The next connection runs, and its flow was given a cancel check that isn't set.
    setattr(real.service, f"_{provider}_flow", getattr(real, f"{provider}_flow"))
    again = client.post("/api/accounts", {"provider": provider, "email": email})
    job = client.wait(again.json()["job"]["id"])
    assert job["state"] == "done"
    check = getattr(real, f"{provider}_flow").cancelled[-1]
    assert callable(check) and check() is False


@pytest.mark.parametrize("provider", ["google", "microsoft"])
def test_a_cancel_after_the_wait_has_begun_ends_it_within_a_second(serve, real, provider):
    """The usual case: the consent page has been open a while when the person gives up."""
    client = serve(real.service)
    email = "alice@example.com" if provider == "google" else "carol@example.com"
    setattr(real.service, f"_{provider}_flow", loopback(answer="nothing", timeout=10, provider=provider))
    job_id = client.post("/api/accounts", {"provider": provider, "email": email}).json()["job"]["id"]
    time.sleep(1.0)  # the receiver is polling by now
    begun = time.monotonic()
    assert client.post(f"/api/jobs/{job_id}/cancel").status == 202
    job = client.wait(job_id, timeout=15)
    assert job["state"] == "cancelled" and time.monotonic() - begun < 2
    assert real.accounts.list() == []


def test_a_grant_consent_can_be_cancelled_and_the_account_keeps_its_access(serve, real):
    gmail_only = list(google.scopes_for(["gmail"]))
    real.accounts.add(Account("google", "alice@example.com", "sub-alice", gmail_only, 1.0), "refresh-old")
    client = serve(real.service)
    real.service._google_flow = loopback(answer="nothing", timeout=30)
    reply = client.post("/api/accounts/grant", {"email": "alice@example.com", "grant": "drive"})
    job_id = reply.json()["job"]["id"]
    assert client.post(f"/api/jobs/{job_id}/cancel").status == 202
    job = client.wait(job_id, timeout=10)
    assert job["state"] == "cancelled"
    (account,) = real.accounts.list()
    assert account.scopes == gmail_only and real.accounts.refresh_token(account) == "refresh-old"


def test_cancel_requests_are_checked(serve, real):
    client = serve(real.service)
    job = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    assert job["state"] == "done" and job["cancel_requested"] is False
    path = f"/api/jobs/{job['id']}/cancel"
    finished = client.post(path)
    assert finished.status == 409 and finished.error == "That job has already finished."
    assert client.post("/api/jobs/no-such-job/cancel").status == 404
    assert client.post("/api/jobs/../cancel").status == 404
    assert client.post(f"/api/jobs/{job['id']}/stop").status == 404
    assert client.post(f"/api/jobs/{job['id']}/cancel/more").status == 404
    refused = client.get(path)
    assert refused.status == 405 and refused.headers["allow"] == "POST"
    assert client.post(path, token=False).status == 401
    # A JSON body ({}) is still required, as for every POST.
    assert client.request("POST", path).status == 415
    assert client.request("POST", path, headers={"Content-Type": "application/json"}).status == 400  # empty
    assert client.post(path, b"{}", content_type="text/plain").status == 415
    assert client.get(f"/api/jobs/{job['id']}").json()["job"]["state"] == "done"  # unchanged


# --- real mode: accounts --------------------------------------------------------------


def test_real_account_add_runs_the_consent_flow_in_a_job(serve, real):
    client = serve(real.service)
    reply = client.post("/api/accounts", {"provider": "google", "email": " Alice@Example.com ",
                                          "grants": ["drive", "gmail"]})
    assert reply.status == 202
    job = client.wait(reply.json()["job"]["id"])
    assert job["kind"] == "account" and job["state"] == "done"
    assert job["message"] == "Connected alice@example.com with drive and gmail access."
    assert [e["stage"] for e in job["events"]] == ["waiting_for_consent", "connected"]
    ((cfg, kwargs),) = real.google_flow.calls
    assert cfg == real.google_client
    assert kwargs == {"scopes": google.scopes_for(["gmail", "drive"]), "login_hint": "Alice@Example.com",
                      "expected_email": "Alice@Example.com"}
    assert real.accounts.refresh_token(real.accounts.get("alice@example.com")) == "refresh-secret"
    state = client.get("/api/state")
    (account,) = state.json()["accounts"]
    assert account["provider"] == "google" and account["email"] == "alice@example.com"
    assert account["grants"] == ["drive", "gmail"] and account["added_at"] > 0
    _no_secrets(reply, state, client.get(f"/api/jobs/{job['id']}"))

    ms = client.post("/api/accounts", {"provider": "microsoft", "email": "carol@example.com",
                                       "grants": ["ignored"]})
    job = client.wait(ms.json()["job"]["id"])
    assert job["state"] == "done" and job["message"] == "Connected carol@example.com with onedrive access."
    ((cfg, kwargs),) = real.microsoft_flow.calls
    assert cfg == real.microsoft_client
    assert kwargs == {"login_hint": "carol@example.com", "expected_email": "carol@example.com"}
    assert {a.provider for a in real.accounts.list()} == {"google", "microsoft"}

    real.google_flow.scopes = ["openid", "email"]  # the person unticked Gmail on the consent screen
    job = client.wait(client.post("/api/accounts", {"email": "alice@example.com"}).json()["job"]["id"])
    assert job["state"] == "done"
    assert job["message"] == ("Connected alice@example.com. Gmail access was not granted (it may have been "
                              "unticked on the consent screen).")
    assert real.google_flow.calls[-1][1]["scopes"] == google.scopes_for(["gmail"])  # the CLI's default


def test_failed_consent_ends_in_error_without_the_exception_text(serve, real):
    client = serve(real.service)
    real.google_flow.error = google.OAuthError("consent was not granted: secret-detail /Users/someone")
    job = client.wait(client.post("/api/accounts", {"email": "alice@example.com"}).json()["job"]["id"])
    assert job["state"] == "error" and job["finished_at"] is not None
    assert job["message"] == ("The sign-in ended with an error this app doesn't recognise, so nothing was "
                              "stored. Try again.")
    assert "secret-detail" not in json.dumps(job) and "/Users" not in json.dumps(job)
    for text in ("code exchange failed: HTTP 400 <img src=x>secret-detail", "secret-detail /Users/someone",
                 "signed in as a different account than requested (secret-detail /Users/x); the grant was "
                 "revoked"):
        real.google_flow.error = google.OAuthError(text)
        job = client.wait(client.post("/api/accounts", {"email": "alice@example.com"}).json()["job"]["id"])
        assert job["state"] == "error" and "secret-detail" not in json.dumps(job), text
        assert "<img" not in job["message"] and "/Users" not in job["message"], text
    assert real.accounts.list() == []

    real.microsoft_flow.error = ValueError("secret-detail")
    job = client.wait(client.post("/api/accounts", {"provider": "microsoft", "email": "carol@example.com"})
                      .json()["job"]["id"])
    assert job["state"] == "error"
    assert job["message"] == "Connecting the account failed unexpectedly (ValueError)."
    assert real.accounts.list() == []


def loopback(token_reply=None, *, answer="code", timeout=10.0, provider="google"):
    """The provider's real run_loopback_flow (its listener on 127.0.0.1 and all of its checks) with a
    fake browser and a fake token endpoint: no network, no browser, no Keychain.

    answer: "code" (consent given), "forged" (a code with the wrong state), "nothing" (the tab was
    closed), or the `error` value the redirect carries.
    """
    seen = {}

    def browser(url):
        q = query(url)
        seen.update(q)
        if answer == "nothing":
            return
        params = {"state": "forged-state" if answer == "forged" else q["state"]}
        params.update({"code": "code-1"} if answer in ("code", "forged") else {"error": answer})
        urllib.request.urlopen(f"{q['redirect_uri']}/?{urllib.parse.urlencode(params)}", timeout=5).read()

    def token(method, url, form, headers):
        return token_reply(seen["nonce"]) if callable(token_reply) else token_reply

    http = (FakeHttp().route(google.TOKEN_URL, token).route(microsoft.AUTHORITY, token)
            .route(google.REVOKE_URL, json_response(200, {})))
    module = google if provider == "google" else microsoft

    def flow(client, **kwargs):
        return module.run_loopback_flow(client, open_browser=browser, http=http, timeout=timeout, **kwargs)

    flow.http = http
    return flow


def google_tokens(email="alice@example.com", refresh=True):
    def reply(nonce):
        body = {"access_token": "access-secret", "expires_in": 3599,
                "scope": f"openid email {google.GMAIL_READONLY}",
                "id_token": make_id_token(nonce=nonce, email=email, aud=GOOGLE_CLIENT.client_id)}
        if refresh:
            body["refresh_token"] = "refresh-secret"
        return json_response(200, body)
    return reply


# An error_description can echo input, so it must never be shown (auth/oauth.py error_code).
DESCRIPTION = "secret-detail /Users/someone"
SIGN_IN_FAILURES = {
    "unknown client": (
        {"token_reply": json_response(401, {"error": "invalid_client", "error_description": DESCRIPTION})},
        ["Google refused this app's OAuth client while finishing the sign-in (HTTP 401 invalid_client)",
         "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET", "start exposure-graph ui again"]),
    "secret refused": (
        {"token_reply": json_response(400, {"error": "invalid_request", "error_description": DESCRIPTION})},
        ["(HTTP 400 invalid_request)", "GOOGLE_CLIENT_SECRET"]),
    "stale code": (
        {"token_reply": json_response(400, {"error": "invalid_grant"})},
        ["Google refused the sign-in code (HTTP 400 invalid_grant)"]),
    "token endpoint down": (
        {"token_reply": json_response(503, {"error": DESCRIPTION})},
        ["Google couldn't finish the sign-in (HTTP 503)"]),
    "declined": ({"answer": "access_denied"}, ["The sign-in was declined in the browser (access_denied)"]),
    "refused at consent": ({"answer": "admin_policy_enforced"},
                           ["Google refused the sign-in (admin_policy_enforced)"]),
    "hostile redirect": ({"answer": "<b>" + DESCRIPTION}, ["an error this app doesn't recognise"]),
    "tab closed": ({"answer": "nothing", "timeout": 0.3},
                   ["no answer came back from the browser within 5 minutes", "Access blocked"]),
    "forged state": ({"answer": "forged"}, ["(state mismatch)"]),
    "no refresh token": ({"token_reply": google_tokens(refresh=False)},
                         ["Google didn't return a refresh token", "https://myaccount.google.com/permissions"]),
    "another account": ({"token_reply": google_tokens("a.lice@example.com")},
                        ["You signed in as a.lice@example.com, not alice@example.com, so that sign-in was "
                         "revoked", "Gmail ignores dots"]),
}


@pytest.mark.parametrize("case", list(SIGN_IN_FAILURES))
def test_sign_in_failures_say_what_went_wrong_and_nothing_unsafe(serve, real, case):
    """Each way a first Google sign-in fails gets its own sentence, naming only an OAuth error code from a
    fixed list, the HTTP status and the address the person signed in with, as the CLI shows them."""
    kwargs, expected = SIGN_IN_FAILURES[case]
    real.service._google_flow = flow = loopback(**kwargs)
    client = serve(real.service)
    reply = client.post("/api/accounts", {"email": "alice@example.com"})
    job = client.wait(reply.json()["job"]["id"], timeout=20)
    assert job["state"] == "error", job["message"]
    for text in expected:
        assert text in job["message"], (case, job["message"])
    dumped = json.dumps(job)
    for leak in ("secret-detail", "/Users", "<b>", "code-1", "forged-state", *SECRETS):
        assert leak not in dumped, (case, leak)
    assert real.accounts.list() == []
    revoked = [form for _, _, form, _ in flow.http.calls_to(google.REVOKE_URL)]
    assert revoked == ([{"token": "refresh-secret"}] if case == "another account" else [])


def test_grant_as_another_account_names_it_and_keeps_the_account(serve, real):
    gmail_only = list(google.scopes_for(["gmail"]))
    real.accounts.add(Account("google", "alice@example.com", USER_SUB, gmail_only, 1.0), "refresh-old")
    real.service._google_flow = loopback(google_tokens("bob@example.com"))
    client = serve(real.service)
    job = client.wait(client.post("/api/accounts/grant", {"email": "alice@example.com", "grant": "drive"})
                      .json()["job"]["id"], timeout=20)
    assert job["state"] == "error"
    assert job["message"].startswith("You signed in as bob@example.com, not alice@example.com, so that "
                                     "sign-in was revoked and nothing was stored.")
    (account,) = real.accounts.list()
    assert real.accounts.refresh_token(account) == "refresh-old"


def test_grant_as_a_new_account_with_the_same_address_says_so(serve, real):
    gmail_only = list(google.scopes_for(["gmail"]))
    real.accounts.add(Account("google", "alice@example.com", "sub-of-a-deleted-account", gmail_only, 1.0),
                      "refresh-old")
    real.service._google_flow = loopback(google_tokens("alice@example.com"))
    client = serve(real.service)
    job = client.wait(client.post("/api/accounts/grant", {"email": "alice@example.com", "grant": "drive"})
                      .json()["job"]["id"], timeout=20)
    assert job["state"] == "error"
    assert job["message"].startswith("You signed in as alice@example.com, but not as the account connected "
                                     "before (its account id differs), so that sign-in was revoked")


def test_microsoft_sign_in_as_another_account_says_where_to_remove_its_access(serve, real):
    def ms_tokens(nonce):
        claims = {"iss": f"{microsoft.AUTHORITY}/{microsoft.CONSUMER_TENANT_ID}/v2.0",
                  "tid": microsoft.CONSUMER_TENANT_ID, "aud": "mid", "sub": "ms-sub-1", "nonce": nonce,
                  "email": None, "email_verified": None, "preferred_username": "Dave@Example.com"}
        return json_response(200, {"access_token": "access-secret", "expires_in": 3600,
                                   "refresh_token": "refresh-secret",
                                   "scope": "Files.Read openid profile email",
                                   "id_token": make_id_token(**claims)})

    real.service._microsoft_flow = loopback(ms_tokens, provider="microsoft")
    client = serve(real.service)
    job = client.wait(client.post("/api/accounts", {"provider": "microsoft", "email": "carol@example.com"})
                      .json()["job"]["id"], timeout=20)
    assert job["state"] == "error"
    assert job["message"].startswith("You signed in as dave@example.com, not carol@example.com, so nothing "
                                     "was stored.")
    assert microsoft.REVOKE_HELP_URL["personal"] in job["message"]
    assert real.accounts.list() == []


def test_account_requests_are_checked_before_any_flow_starts(serve, real):
    client = serve(real.service)
    real.google_client = None
    reply = client.post("/api/accounts", {"provider": "google", "email": "alice@example.com"})
    assert reply.status == 400 and reply.error.startswith("GOOGLE_CLIENT_ID is not set.")
    reply = client.post("/api/accounts/grant", {"email": "alice@example.com", "grant": "drive"})
    assert reply.status == 400 and "GOOGLE_CLIENT_ID" in reply.error
    real.microsoft_client = None
    reply = client.post("/api/accounts", {"provider": "microsoft", "email": "carol@example.com"})
    assert reply.status == 400 and reply.error.startswith("MICROSOFT_CLIENT_ID is not set.")
    assert client.get("/api/state").json()["clients"] == {"google": False, "microsoft": False}

    # The id without its secret: Google refuses the code exchange, so no consent is started for it.
    real.google_client = google.ClientConfig("cid.apps.example")
    real.accounts.add(Account("google", "alice@example.com", "sub-alice", ["openid"], 1.0), "refresh-secret")
    reply = client.post("/api/accounts", {"provider": "google", "email": "alice@example.com"})
    assert reply.status == 400 and reply.error.startswith("GOOGLE_CLIENT_SECRET is not set.")
    reply = client.post("/api/accounts/grant", {"email": "alice@example.com", "grant": "drive"})
    assert reply.status == 400 and reply.error.startswith("GOOGLE_CLIENT_SECRET is not set.")
    assert client.get("/api/state").json()["clients"]["google"] is False
    real.accounts.remove(real.accounts.get("alice@example.com"))

    real.google_client = GOOGLE_CLIENT
    for body in (
        {"provider": "yahoo", "email": "alice@example.com"},
        {"provider": ["google"], "email": "a@example.com"},
        {"email": "not-an-address"}, {"email": "alice@example.com\nbcc@example.com"}, {"email": 7}, {},
        {"email": "alice@localhost"}, {"email": "a" * 250 + "@example.com"},
        {"email": "alice@example.com", "grants": ["calendar"]}, {"email": "alice@example.com", "grants": []},
        {"email": "alice@example.com", "grants": "gmail"},
    ):
        reply = client.post("/api/accounts", body)
        assert reply.status == 400, body
    for body in ({"email": "alice@example.com", "grant": "calendar"},
                 {"email": "alice@example.com", "grant": []}, {"email": "alice@example.com"}):
        assert client.post("/api/accounts/grant", body).status == 400, body
    reply = client.post("/api/accounts/grant", {"email": "nobody@example.com", "grant": "drive"})
    assert reply.status == 404 and reply.error == "That Google account isn't connected. Add it first."
    assert real.google_flow.calls == [] and real.microsoft_flow.calls == []
    assert client.get("/api/state").json()["job"] is None


def test_grant_uses_incremental_consent_for_the_same_account(serve, real):
    gmail_only = list(google.scopes_for(["gmail"]))
    real.accounts.add(Account("google", "alice@example.com", "sub-alice", gmail_only, 1.0), "refresh-old")
    client = serve(real.service)
    real.google_flow.scopes = list(google.scopes_for(["gmail", "drive"]))
    job = client.wait(client.post("/api/accounts/grant", {"email": "ALICE@example.com", "grant": "drive"})
                      .json()["job"]["id"])
    assert job["state"] == "done" and job["message"] == "Added drive access for alice@example.com."
    ((cfg, kwargs),) = real.google_flow.calls
    assert cfg == real.google_client
    assert kwargs == {"scopes": google.scopes_for(["drive"]), "login_hint": "alice@example.com",
                      "expected_email": "alice@example.com", "include_granted_scopes": True,
                      "expected_sub": "sub-alice"}
    (account,) = real.accounts.list()
    assert account.added_at == 1.0 and sorted(google.grants_in(account.scopes)) == ["drive", "gmail"]
    assert real.accounts.refresh_token(account) == "refresh-secret"

    real.google_flow.scopes = gmail_only  # the person unticked Drive
    job = client.wait(client.post("/api/accounts/grant", {"email": "alice@example.com", "grant": "drive"})
                      .json()["job"]["id"])
    assert job["state"] == "error"
    assert job["message"] == ("Drive access was not granted (it may have been unticked on the consent "
                              "screen); the account keeps its other access.")


def test_remove_account_revokes_google_and_explains_microsoft(serve, real):
    real.accounts.add(Account("google", "alice@example.com", "sub-alice", ["openid"], 1.0), "refresh-alice")
    real.accounts.add(Account("microsoft", "carol@example.com", "sub-carol", ["Files.Read"], 2.0),
                      "refresh-carol")
    client = serve(real.service)
    reply = client.post("/api/accounts/remove", {"provider": "google", "email": "alice@example.com"})
    assert reply.json() == {"removed": True, "message": "Removed alice@example.com and revoked access"}
    assert real.revoked == ["refresh-alice"]
    reply = client.post("/api/accounts/remove", {"provider": "microsoft", "email": "carol@example.com"})
    assert reply.status == 200 and microsoft.REVOKE_HELP_URL["personal"] in reply.json()["message"]
    assert real.revoked == ["refresh-alice"] and real.accounts.list() == [] and real.backend.data == {}
    reply = client.post("/api/accounts/remove", {"provider": "google", "email": "alice@example.com"})
    assert reply.status == 404 and reply.error == "That account isn't connected."
    assert client.post("/api/accounts/remove", {"email": "alice@example.com"}).status == 400  # no provider


def test_remove_account_when_revoking_fails(serve, real):
    real.accounts.add(Account("google", "alice@example.com", "sub-alice", ["openid"], 1.0), "refresh-alice")

    def offline(token):
        raise OSError("network down: secret detail")

    real.service._revoke = offline
    client = serve(real.service)
    reply = client.post("/api/accounts/remove", {"provider": "google", "email": "alice@example.com"})
    assert reply.status == 200
    assert reply.json()["message"] == ("Removed alice@example.com (revoke failed or no token; check "
                                       "https://myaccount.google.com/permissions)")
    assert real.accounts.list() == []


def test_real_state_lists_accounts_and_reads_client_ids_from_the_environment(serve, tmp_path, monkeypatch):
    backend = MemoryBackend()
    accounts = AccountStore(backend, home=tmp_path)
    accounts.add(Account("google", "alice@example.com", "g-1", list(google.scopes_for(["gmail"])), 5.0), "rt")
    service = RealService(accounts=accounts, profiles=ProfileStore(backend, home=tmp_path),
                          device_id=lambda: "device:test")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "cid.apps.example")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "desktop-client-secret")
    monkeypatch.delenv("MICROSOFT_CLIENT_ID", raising=False)
    client = serve(service)
    state = client.get("/api/state")
    data = state.json()
    assert data["mode"] == "real" and data["clients"] == {"google": True, "microsoft": False}
    _no_secrets(state)
    assert data["accounts"] == [{"provider": "google", "email": "alice@example.com", "grants": ["gmail"],
                                 "added_at": 5.0}]
    assert data["scans"] == [] and data["job"] is None
    assert b'"rt"' not in state.body and b"scopes" not in state.body

    monkeypatch.delenv("GOOGLE_CLIENT_SECRET")  # the id alone can't finish a Google sign-in
    assert client.get("/api/state").json()["clients"] == {"google": False, "microsoft": False}
    reply = client.post("/api/accounts", {"email": "bob@example.com"})
    assert reply.status == 400 and reply.error.startswith("GOOGLE_CLIENT_SECRET is not set.")


# --- real mode: history ---------------------------------------------------------------


def test_real_diff_and_delete_all(serve, real):
    client = serve(real.service)
    assert client.get("/api/diff").status == 400
    first = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    reply = client.get("/api/diff")
    assert reply.status == 400 and reply.error == "Comparing needs two scans. Run another scan first."
    real.clean = {"macos"}  # the rescan runs and finds nothing: the finding is resolved
    second = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    diff = client.get("/api/diff").json()
    assert (diff["from"], diff["to"]) == (first["scan_id"], second["scan_id"])
    assert len(diff["resolved"]) == 1 and diff["new"] == [] and diff["not_compared"] == {}
    assert client.get(f"/api/diff?from={second['scan_id']}&to={first['scan_id']}").json()["new"] != []
    assert client.get(f"/api/diff?from={first['scan_id']}&to=missing-scan").status == 404
    real.boom = {"macos"}  # a rescan that fails says nothing about the finding
    third = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    diff = client.get(f"/api/diff?from={first['scan_id']}&to={third['scan_id']}").json()
    assert diff["resolved"] == diff["new"] == [] and diff["unchanged"] == 0
    assert diff["not_compared"] == {"macos": {"from": "ok", "to": "error"}}

    assert "store-key" in real.backend.data
    assert client.delete("/api/scans").json() == {"deleted": "all"}
    assert real.profiles.list() == [] and "store-key" not in real.backend.data
    assert client.get("/api/state").json()["scans"] == []
    assert client.delete(f"/api/scans/{first['scan_id']}").status == 404


def test_a_long_scan_keeps_numbering_its_events_after_the_oldest_are_dropped(serve, real):
    """Past MAX_EVENTS the list stops growing, so the page needs each event's seq to see the new ones."""
    total = service_mod.MAX_EVENTS + 50

    class Chatty:
        name = "macos"

        def collect(self, ctx):
            for i in range(total - 2):  # with run_collectors' "starting" and "done"
                ctx.report("macos", "checking", items=i)
            return CollectorResult("macos")

    real.service._collector_factory = lambda *args: [Chatty()]
    client = serve(real.service)
    job = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    events = job["events"]
    assert len(events) == service_mod.MAX_EVENTS
    assert [e["seq"] for e in events] == list(range(total - service_mod.MAX_EVENTS, total))
    assert (events[-1]["source"], events[-1]["stage"], events[-1]["seq"]) == ("macos", "done", total - 1)
    assert events[-2]["counts"] == {"items": total - 3}


def test_the_full_disk_access_hint_says_to_restart_the_terminal_and_this_server(serve, real):
    class NoFullDiskAccess:
        name = "macos"

        def collect(self, ctx):
            return CollectorResult("macos", SourceStatus.PARTIAL, stats={"needs_full_disk_access": 1})

    real.service._collector_factory = lambda *args: [NoFullDiskAccess()]
    client = serve(real.service)
    job = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    assert job["hints"] == [service_mod.UI_FULL_DISK_ACCESS_HINT] != [cli.FULL_DISK_ACCESS_HINT]
    assert client.get(f"/api/scans/{job['scan_id']}").json()["hints"] == job["hints"]
    for words in ("Full Disk Access", "Quit & Reopen", "start exposure-graph ui again", "the new link",
                  "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET"):
        assert words in job["hints"][0], words


class Skipped:
    """A source that couldn't run, as cli.build_collectors reports one (no account, no OAuth client)."""

    def __init__(self, name):
        self.name = name

    def collect(self, ctx):
        return CollectorResult(self.name, SourceStatus.SKIPPED, notes=["GOOGLE_CLIENT_ID is not set."])


def demo_with_skips(skipped: set):
    """A DemoService whose scans skip the sources in `skipped` (changed between scans by the test)."""
    from exposure_graph import demo

    def factory(sources, now):
        ran = [s for s in sources if s not in skipped]
        return demo.demo_collectors(now=now, after_fixes=True, sources=ran) + [Skipped(s) for s in skipped]

    return DemoService(delay=0, seed=False, collector_factory=factory)


def first_seen(client, scan_id) -> dict:
    profile = client.get(f"/api/scans/{scan_id}").json()["profile"]
    return {f["id"]: f["first_seen"] for f in profile["findings"]}


def test_a_scan_of_fewer_sources_compares_and_dates_only_what_it_checked(serve):
    """A source left out of a scan says nothing about its findings: they aren't "resolved" in the diff,
    and the next full scan keeps their first_seen from the last scan that did check them."""
    client = serve(DemoService(delay=0, seed=False))
    full = client.wait(client.post("/api/scans", {}).json()["job"]["id"])
    mac = client.wait(client.post("/api/scans", {"sources": ["macos"]}).json()["job"]["id"])
    before = first_seen(client, full["scan_id"])
    assert len(set(before.values())) == 1  # all first seen in the first scan

    diff = client.get("/api/diff").json()  # the latest two: the full scan, then macOS alone
    assert (diff["from"], diff["to"]) == (full["scan_id"], mac["scan_id"])
    assert diff["new"] == diff["resolved"] == diff["severity_changed"] == []
    assert diff["unchanged"] == len(first_seen(client, mac["scan_id"])) > 0
    left_out = {"chrome": "ok", "icloud": "ok", "gmail": "ok", "gdrive": "ok", "onedrive": "partial"}
    assert diff["not_compared"] == {s: {"from": status, "to": "absent"} for s, status in left_out.items()}
    assert list(diff["not_compared"]) == list(left_out)  # in the standard order
    scans = {s["scan_id"]: s["sources"] for s in client.get("/api/state").json()["scans"]}
    assert scans[mac["scan_id"]] == {"macos": "partial"} and len(scans[full["scan_id"]]) == 6

    again = client.wait(client.post("/api/scans", {}).json()["job"]["id"])
    assert first_seen(client, again["scan_id"]) == before
    unsaved = client.wait(client.post("/api/scans", {"save": False}).json()["job"]["id"])
    assert first_seen(client, unsaved["scan_id"]) == before  # unsaved scans read the history too
    back = client.get(f"/api/diff?from={mac['scan_id']}&to={again['scan_id']}").json()
    assert back["new"] == back["resolved"] == [] and set(back["not_compared"]) == {
        "chrome", "icloud", "gmail", "gdrive", "onedrive"}


def test_a_source_skipped_in_a_later_scan_is_not_compared_and_keeps_its_history(serve):
    skipped: set = set()
    client = serve(demo_with_skips(skipped))
    full = client.wait(client.post("/api/scans", {}).json()["job"]["id"])
    before = first_seen(client, full["scan_id"])
    findings = client.get(f"/api/scans/{full['scan_id']}").json()["profile"]["findings"]
    assert any(f["source"] == "gmail" for f in findings)

    skipped.add("gmail")  # say, a shell without GOOGLE_CLIENT_ID
    no_gmail = client.wait(client.post("/api/scans", {}).json()["job"]["id"])
    diff = client.get("/api/diff").json()
    assert diff["to"] == no_gmail["scan_id"] and diff["resolved"] == diff["new"] == []
    assert diff["not_compared"] == {"gmail": {"from": "ok", "to": "skipped"}}

    skipped.clear()
    back = client.wait(client.post("/api/scans", {}).json()["job"]["id"])
    assert first_seen(client, back["scan_id"]) == before
    assert client.get("/api/diff").json()["not_compared"] == {"gmail": {"from": "skipped", "to": "ok"}}


def test_history_reads_skip_an_unreadable_older_scan_but_not_the_newest(serve, real):
    client = serve(real.service)

    def run(sources):
        return client.wait(client.post("/api/scans", {"sources": sources}).json()["job"]["id"])

    first, _, third = run(["macos", "chrome"]), run(["chrome"]), run(["chrome"])
    real.profiles.load = broken = _broken_load(real.profiles.load, {first["scan_id"]})
    job = run(["macos"])
    assert job["state"] == "done"  # the older scan only adds history; without it macOS looks new
    # The newest is read for the profile; the second ran no macOS, as its listed statuses say: not read.
    assert broken.calls == [third["scan_id"], first["scan_id"]]

    real.profiles.load = _broken_load(broken.real, {job["scan_id"]})
    job = run(["macos"])
    assert job["state"] == "error" and job["message"].startswith("The encrypted scan store can't be used")
    reply = client.post("/api/scans", {"sources": ["macos"], "save": False})
    assert client.wait(reply.json()["job"]["id"])["state"] == "done"  # nothing to save, so no store needed


def _broken_load(load, broken_ids):
    def fake(scan_id):
        fake.calls.append(scan_id)
        if scan_id in broken_ids:
            raise StoreError("damaged")
        return load(scan_id)

    fake.calls, fake.real = [], load
    return fake


# --- System Settings links -------------------------------------------------------------


def test_open_accepts_only_system_settings_links(serve, real):
    client = serve(real.service)
    reply = client.post("/api/open", {"url": SETTINGS_LINK})
    assert reply.json() == {"opened": True}
    plain = "x-apple.systempreferences:com.apple.Software-Update-Settings.extension"
    assert client.post("/api/open", {"url": plain}).status == 200
    for url in (
        "https://example.com/", "http://127.0.0.1/", "chrome://settings/passwords", "javascript:alert(1)",
        "file:///etc/passwd", "x-apple.systempreferences:foo;rm", "x-apple.systempreferences:foo bar",
        "x-apple.systempreferences:foo\nbar", "x-apple.systempreferences:", "X-APPLE.SYSTEMPREFERENCES:foo",
        "x-apple-systempreferences:foo", "x-apple.systempreferencesXfoo", "x-apple.systempreferences:a?b=1;c",
        "x-apple.systempreferences:a?b=$(id)", "x-apple.systempreferences:a#b", " " + plain, plain + "\n",
        "x-apple.systempreferences:a/../b", "x-apple.systempreferences:" + "a" * 600, 7, None, [plain],
    ):
        reply = client.post("/api/open", {"url": url})
        assert reply.status == 400, url
        assert reply.error == "Only System Settings links (x-apple.systempreferences:) can be opened."
    assert client.post("/api/open", {}).status == 400
    assert real.opened == [SETTINGS_LINK, plain]


def test_open_works_in_demo_mode_and_reports_a_failed_open(serve):
    opened = []
    client = serve(DemoService(delay=0, opener=lambda url: opened.append(url) or True))
    assert client.post("/api/open", {"url": SETTINGS_LINK}).status == 200 and opened == [SETTINGS_LINK]
    client = serve(DemoService(delay=0, opener=lambda url: False))
    reply = client.post("/api/open", {"url": SETTINGS_LINK})
    assert reply.status == 500 and reply.error == "System Settings didn't open."


def test_default_opener_runs_open_without_a_shell(monkeypatch):
    calls = []

    def runner(argv, *, timeout=30.0):
        calls.append((list(argv), timeout))
        return service_mod.CommandResult(0)

    monkeypatch.setattr(service_mod, "subprocess_runner", runner)
    assert service_mod.open_system_settings(SETTINGS_LINK) is True
    assert calls == [(["open", SETTINGS_LINK], 10)]
    for url in ("https://example.com", "x-apple.systempreferences:foo;rm", "-a Terminal"):
        assert service_mod.open_system_settings(url) is False
    assert len(calls) == 1


# --- the in-memory store and the command ----------------------------------------------


def test_memory_profile_store_matches_the_real_interface():
    store = MemoryProfileStore()
    assert store.list() == [] and store.latest() is None and store.delete("x") is False
    store.save("a", 1.0, {"profile": {"n": 1}})
    store.save("b", 2.0, {"profile": {"n": 2}})
    assert store.list() == [("b", 2.0), ("a", 1.0)]
    loaded = store.load("a")
    loaded["profile"]["n"] = 99  # callers get copies
    assert store.load("a") == {"profile": {"n": 1}} and store.latest() == ("b", {"profile": {"n": 2}})
    with pytest.raises(KeyError):
        store.load("missing")
    assert store.delete("a") is True and store.list() == [("b", 2.0)]
    store.delete_all()
    assert store.list() == []


def _interrupt(self, *args, **kwargs):
    raise KeyboardInterrupt


@pytest.fixture
def no_keychain(monkeypatch):
    def refuse(self, *args, **kwargs):
        raise AssertionError("a KeyringBackend was constructed")

    monkeypatch.setattr(accounts_mod.KeyringBackend, "__init__", refuse)


def test_cli_ui_demo_prints_the_link_and_never_builds_a_keychain_backend(monkeypatch, capsys, no_keychain):
    opened = []
    monkeypatch.setattr(webbrowser, "open", lambda url, *a, **k: opened.append(url))
    monkeypatch.setattr(UIServer, "serve_forever", _interrupt)
    assert cli.main(["ui", "--demo", "--no-browser"]) == 0
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert re.fullmatch(r"Exposure Graph test UI: http://127\.0\.0\.1:\d+/#token=[A-Za-z0-9_-]{43}", lines[0])
    assert "synthetic" in lines[1]
    assert opened == []
    assert "Ctrl-C" in captured.err and "Stopped." in captured.err

    assert cli.main(["ui", "--demo"]) == 0
    url = capsys.readouterr().out.splitlines()[0].split(": ", 1)[1]
    assert opened == [url]


def test_cli_ui_real_mode_uses_the_cli_stores(monkeypatch, capsys, tmp_path, no_keychain):
    backend = MemoryBackend()
    monkeypatch.setattr(cli, "_store", lambda: AccountStore(backend, home=tmp_path))
    monkeypatch.setattr(cli, "_profiles", lambda: ProfileStore(backend, home=tmp_path))
    monkeypatch.setattr(UIServer, "serve_forever", _interrupt)
    assert cli.main(["ui", "--no-browser", "--port", "0"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Exposure Graph test UI: http://127.0.0.1:") and "synthetic" not in out


def test_cli_ui_reports_a_busy_or_bad_port(capsys, no_keychain):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        assert cli.main(["ui", "--demo", "--no-browser", "--port", str(port)]) == 2
    assert f"couldn't start the test UI on port {port}" in capsys.readouterr().err
    for bad in ("70000", "-1", "http"):
        with pytest.raises(SystemExit):
            cli.main(["ui", "--demo", "--port", bad])


def test_cli_account_commands_print_what_they_did_before(tmp_path, monkeypatch, capsys):
    """The account commands moved their logic to auth.connect; their behaviour and output didn't change."""
    store = AccountStore(MemoryBackend(), home=tmp_path)
    monkeypatch.setattr(cli, "_store", lambda: store)
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "cid.apps.example")
    monkeypatch.setenv("MICROSOFT_CLIENT_ID", "mid")
    flow, ms_flow, revoked = FakeFlow(), FakeFlow("carol@example.com", "sub-carol"), []
    monkeypatch.setattr(google, "run_loopback_flow", flow)
    monkeypatch.setattr(microsoft, "run_loopback_flow", ms_flow)
    monkeypatch.setattr(google, "revoke", lambda token, *a, **k: revoked.append(token) or True)

    assert cli.main(["accounts", "add", "--email", "alice@example.com"]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"Connected alice@example.com (scopes: {' '.join(google.scopes_for(['gmail']))})\n"
    assert captured.err == "Opening your browser for consent...\n"
    assert flow.calls[-1][1] == {"scopes": google.scopes_for(["gmail"]), "login_hint": "alice@example.com",
                                 "expected_email": "alice@example.com"}

    flow.scopes = list(google.scopes_for(["gmail", "drive"]))
    assert cli.main(["accounts", "grant", "alice@example.com", "drive"]) == 0
    assert capsys.readouterr().out == "Added drive access for alice@example.com\n"
    assert flow.calls[-1][1]["include_granted_scopes"] is True
    assert flow.calls[-1][1]["expected_sub"] == "sub-alice"
    flow.scopes = list(google.scopes_for(["gmail"]))
    assert cli.main(["accounts", "grant", "alice@example.com", "drive"]) == 1
    assert "warning: drive access was not granted" in capsys.readouterr().err

    assert cli.main(["accounts", "add", "--provider", "microsoft", "--email", "carol@example.com"]) == 0
    scopes = " ".join(microsoft.DEFAULT_SCOPES)
    assert capsys.readouterr().out == f"Connected carol@example.com (scopes: {scopes})\n"
    assert ms_flow.calls[-1][1] == {"login_hint": "carol@example.com", "expected_email": "carol@example.com"}

    assert cli.main(["accounts", "remove", "alice@example.com"]) == 0
    assert capsys.readouterr().out == "Removed alice@example.com and revoked access\n"
    assert revoked == ["refresh-secret"] and [a.email for a in store.list()] == ["carol@example.com"]
