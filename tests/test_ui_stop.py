"""Stopping `exposure-graph ui` while a scan runs: the scan's temporary copies are removed.

Scans run in a daemon thread. Without help, Ctrl-C (or SIGTERM, or the terminal closing) ends the
process with that thread frozen mid-way, and the `finally` blocks that delete the temporary copies of
Chrome's Cookies and Login Data or TCC.db (system.private_tempdir) never run. These tests use in-memory
stores only: no Keychain, no ~/.exposure-graph, no browser.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from exposure_graph import system, ui
from exposure_graph.auth.accounts import AccountStore, MemoryBackend
from exposure_graph.model import CollectorResult
from exposure_graph.store import ProfileStore
from exposure_graph.ui import service as service_mod
from exposure_graph.ui.server import UIServer, make_server
from exposure_graph.ui.service import RealService

SRC = Path(__file__).resolve().parents[1] / "src"


def _service(home: Path, collector) -> RealService:
    backend = MemoryBackend()
    return RealService(
        accounts=AccountStore(backend, home=home), profiles=ProfileStore(backend, home=home),
        collector_factory=lambda *args: [collector], google_client=lambda: None,
        microsoft_client=lambda: None, revoke=lambda token: True, opener=lambda url: True,
        device_id=lambda: "device:test",
    )


def _call(port: int, token: str, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        headers = {"X-EG-Token": token}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read() or b"{}")
    finally:
        conn.close()


def test_a_stopping_server_cancels_its_scan_at_the_next_report_and_starts_no_more_jobs(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    copies, inside, release, after = [], threading.Event(), threading.Event(), []

    class Copying:
        name = "macos"

        def collect(self, ctx):
            ctx.report("macos", "copying")
            with system.private_tempdir() as tmp:
                copies.append(tmp)
                inside.set()
                assert release.wait(10)
            ctx.report("macos", "read")  # the first report once the copy is gone: the scan stops here
            after.append("ran on")
            return CollectorResult("macos")

    service = _service(tmp_path / "home", Copying())
    server, url = make_server(service)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    token = url.split("#token=")[1]
    try:
        status, reply = _call(server.server_port, token, "POST", "/api/scans", {"sources": ["macos"]})
        assert status == 202
        assert inside.wait(10)
        assert service.wait_idle(0.05) is False  # still running
        assert service.stop_jobs() == "scan"
        status, refused = _call(server.server_port, token, "POST", "/api/scans", {})
        assert status == 409 and refused["error"] == service_mod.STOPPING
        release.set()
        assert service.wait_idle(10) is True
        status, job = _call(server.server_port, token, "GET", f"/api/jobs/{reply['job']['id']}")
        assert job["job"]["state"] == "error" and job["job"]["message"].startswith("Stopped")
        assert after == [] and not copies[0].exists()
        assert service.scans() == []  # a stopped scan isn't saved
        assert service.stop_jobs() is None  # nothing is running now
    finally:
        release.set()
        server.shutdown()
        server.server_close()


def test_serve_waits_for_a_running_scan_after_ctrl_c_and_a_second_one_quits(monkeypatch, capsys):
    calls = []

    class Busy:
        mode = "real"

        def stop_jobs(self):
            calls.append("stop")
            return "scan"

        def wait_idle(self, timeout):
            calls.append(("wait", timeout))
            raise KeyboardInterrupt  # the second Ctrl-C, while waiting

    def interrupt(self, poll_interval=0.5):
        raise KeyboardInterrupt

    monkeypatch.setattr(UIServer, "serve_forever", interrupt)
    ui.serve(Busy(), open_browser=False)
    assert calls == ["stop", ("wait", ui.STOP_WAIT)]
    err = capsys.readouterr().err
    assert "Stopping the running scan so it can remove its temporary files" in err and "Stopped." in err


SERVE_A_SCAN = """
import signal, sys, time
from pathlib import Path

from exposure_graph import system, ui
from exposure_graph.auth.accounts import AccountStore, MemoryBackend
from exposure_graph.store import ProfileStore
from exposure_graph.ui.service import RealService


class Copying:
    name = "macos"

    def collect(self, ctx):
        while True:  # copy a database, read it, remove the copy, report: as the Chrome collector does
            with system.private_tempdir() as tmp:
                (tmp / "Cookies").write_bytes(b"a copy")
                time.sleep(0.3)
            ctx.report("macos", "checking")


home, backend = Path(sys.argv[1]), MemoryBackend()
service = RealService(
    accounts=AccountStore(backend, home=home), profiles=ProfileStore(backend, home=home),
    collector_factory=lambda *args: [Copying()], google_client=lambda: None, microsoft_client=lambda: None,
    revoke=lambda token: True, opener=lambda url: True, device_id=lambda: "device:test",
)
signal.signal(signal.SIGINT, signal.default_int_handler)  # even if the test runner ignores SIGINT
ui.serve(service, open_browser=False)
"""


def _line(stream, timeout: float = 15.0) -> str:
    ready, _, _ = select.select([stream], [], [], timeout)
    assert ready, "the server printed nothing"
    return stream.readline()


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="POSIX signals")
@pytest.mark.parametrize("signame", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_stopping_the_server_mid_scan_removes_the_scans_temporary_copy(tmp_path, signame):
    temp = tmp_path / "tmp"
    temp.mkdir()
    script = tmp_path / "serve.py"
    script.write_text(SERVE_A_SCAN)
    env = {**os.environ, "TMPDIR": str(temp), "EXPOSURE_GRAPH_HOME": str(tmp_path / "home"),
           "PYTHONPATH": os.pathsep.join(filter(None, [str(SRC), os.environ.get("PYTHONPATH")]))}
    proc = subprocess.Popen([sys.executable, str(script), str(tmp_path / "home")], env=env, cwd=tmp_path,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        url = _line(proc.stdout).strip().split(": ", 1)[1]
        port, token = int(re.search(r":(\d+)/", url).group(1)), url.split("#token=")[1]
        assert _call(port, token, "POST", "/api/scans", {"sources": ["macos"]})[0] == 202
        deadline = time.monotonic() + 15
        while not list(temp.glob("exposure-graph-*")):
            assert time.monotonic() < deadline, "the scan never made its copy"
            time.sleep(0.02)
        proc.send_signal(getattr(signal, signame))
        _, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    assert proc.returncode == 0, err
    assert list(temp.glob("exposure-graph-*")) == []
    assert "Stopping the running scan" in err and "Stopped." in err, err
