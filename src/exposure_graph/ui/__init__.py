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

import sys
import webbrowser

from .server import make_server

DEMO_NOTE = ("Demo mode: every scan, account and finding shown is synthetic (example.com). "
             "Nothing on this Mac, in the Keychain or in your accounts is read.")


def serve(service, *, port: int = 0, open_browser: bool = True) -> None:
    """Serve the test UI on 127.0.0.1 until Ctrl-C. Prints the link, which carries the access token."""
    server, url = make_server(service, port=port)
    try:
        print(f"Exposure Graph test UI: {url}", flush=True)
        if getattr(service, "mode", None) == "demo":
            print(DEMO_NOTE, flush=True)
        print("Press Ctrl-C to stop.", file=sys.stderr, flush=True)
        if open_browser:
            webbrowser.open(url)
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr, flush=True)
    finally:
        server.server_close()


__all__ = ["DEMO_NOTE", "make_server", "serve"]
