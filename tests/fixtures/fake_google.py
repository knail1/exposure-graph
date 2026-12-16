"""Synthetic Google endpoints for tests. No real accounts or tokens."""

from __future__ import annotations

import base64
import json
import time
import urllib.parse

from exposure_graph.http import Response

CLIENT_ID = "test-client.apps.googleusercontent.com"
USER_EMAIL = "alice@example.com"
USER_SUB = "100000000000000000001"


def make_id_token(**overrides) -> str:
    claims = {
        "iss": "https://accounts.google.com",
        "aud": CLIENT_ID,
        "sub": USER_SUB,
        "email": USER_EMAIL,
        "email_verified": True,
        "exp": time.time() + 3600,
        "nonce": "n",
    }
    claims.update(overrides)
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'RS256'})}.{enc(claims)}.sig"


def json_response(status: int, body: dict) -> Response:
    return Response(status, json.dumps(body).encode())


class FakeHttp:
    """Records calls and answers from a queue of handlers keyed by URL prefix."""

    def __init__(self):
        self.calls: list[tuple[str, str, dict | None, dict | None]] = []
        self.routes: list[tuple[str, list]] = []

    def route(self, prefix: str, *responses):
        self.routes.append((prefix, list(responses)))
        return self

    def __call__(self, method, url, *, form=None, headers=None):
        self.calls.append((method, url, form, headers))
        for prefix, queue in self.routes:
            if url.startswith(prefix) and queue:
                r = queue.pop(0) if len(queue) > 1 else queue[0]
                return r(method, url, form, headers) if callable(r) else r
        raise AssertionError(f"unexpected request {method} {url}")

    def calls_to(self, prefix):
        return [c for c in self.calls if c[1].startswith(prefix)]


def query(url: str) -> dict:
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
