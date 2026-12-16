"""Local web test harness for the backend: `exposure-graph ui`.

A page on 127.0.0.1 for running scans and reading their results by hand
(score, top fixes, findings, attack paths, key assets, the graph, rescan
diffs) and for managing connected accounts. It's a developer tool for
testing the backend, not the product UI, which will be a native macOS app.

- server.py: the HTTP server, its safety rules, and the JSON API.
- service.py: what the API does, for real (RealService) or with synthetic
  data (DemoService).
- static/: the page itself, plain HTML, CSS and JavaScript.
"""

from __future__ import annotations

import signal
import sys
import threading
import webbrowser
from typing import Callable

from .server import make_server

DEMO_NOTE = ("Demo mode: every scan, account and finding shown is synthetic (example.com). "
             "Nothing on this Mac, in the Keychain or in your accounts is read.")
STOP_WAIT = 15.0  # seconds a running scan gets, after Ctrl-C, to stop and remove its temporary files


def serve(service, *, port: int = 0, open_browser: bool = True) -> None:
    """Serve the test UI on 127.0.0.1 until Ctrl-C. Prints the link, which carries the access token.

    SIGTERM and SIGHUP (the terminal closing) stop it the same way. Either way a running scan is
    stopped first, so its temporary copies of Chrome's and the system's databases are removed: jobs run
    in daemon threads, which the interpreter would otherwise freeze mid-way on exit.
    """
    server, url = make_server(service, port=port)
    restore = _stop_on_signals()
    try:
        print(f"Exposure Graph test UI: {url}", flush=True)
        if getattr(service, "mode", None) == "demo":
            print(DEMO_NOTE, flush=True)
        print("Press Ctrl-C to stop.", file=sys.stderr, flush=True)
        if open_browser:
            webbrowser.open(url)
        server.serve_forever()
    except KeyboardInterrupt:
        _stop_jobs(service)
        _say("Stopped.")
    finally:
        restore()
        server.server_close()


def _stop_jobs(service, wait: float = STOP_WAIT) -> None:
    """Stop a running scan and wait for it to clean up; a second Ctrl-C quits at once."""
    try:
        stop = getattr(service, "stop_jobs", None)
        if stop is None or stop() != "scan":
            return
        _say("Stopping the running scan so it can remove its temporary files (press Ctrl-C again to "
             "quit now)...")
        if not service.wait_idle(wait):
            _say("The scan didn't stop in time; it may have left temporary files in the system's "
                 "temporary folder (exposure-graph-*).")
    except KeyboardInterrupt:
        pass


def _stop_on_signals() -> Callable[[], None]:
    """Make SIGTERM and SIGHUP stop the server as Ctrl-C does, so serve() winds down the same way.

    Only possible in the main thread; a signal the process was started to ignore (nohup) stays ignored.
    Returns a function that puts the previous handlers back.
    """
    if threading.current_thread() is not threading.main_thread():
        return lambda: None
    previous = {}

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is None or signal.getsignal(sig) == signal.SIG_IGN:
            continue
        try:
            previous[sig] = signal.signal(sig, interrupt)
        except (OSError, ValueError):
            continue

    def restore() -> None:
        for sig, handler in previous.items():
            try:
                signal.signal(sig, handler if handler is not None else signal.SIG_DFL)
            except (OSError, TypeError, ValueError):
                pass

    return restore


def _say(text: str) -> None:
    try:
        print(text, file=sys.stderr, flush=True)
    except (OSError, ValueError):  # the terminal is gone (SIGHUP) or stderr is closed
        pass


__all__ = ["DEMO_NOTE", "make_server", "serve"]
