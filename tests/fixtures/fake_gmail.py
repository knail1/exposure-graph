"""A synthetic Gmail API for collector tests. No real mail, addresses or tokens.

One `FakeGmail` serves several mailboxes. Requests are routed by bearer token,
the way the real API scopes `users/me` to the token's account. It fails the
test on anything but GET and on any message read that isn't
`format=metadata`, so a collector that asks for a body can't pass.

Searches are answered by exact query string: tests register the collector's
own query constants, so no Gmail search semantics are simulated.
"""

from __future__ import annotations

import urllib.parse
from email.utils import formatdate

from exposure_graph.auth.accounts import Account
from exposure_graph.auth.google import ReauthRequired
from exposure_graph.collectors.gmail import GMAIL_API
from fixtures.fake_google import FakeHttp, json_response

DAY = 86400
NOW = 1_800_000_000.0  # fixed scan clock: 2027-01-15

DENIED = {"error": {"code": 403, "errors": [{"reason": "insufficientPermissions"}]}}


def account(email: str, sub: str) -> Account:
    return Account("google", email, sub, ["openid", "email", "gmail.readonly"], NOW - 100 * DAY)


class StaticToken:
    def __init__(self, token: str):
        self.token = token

    def access_token(self, force_refresh: bool = False) -> str:
        return self.token


class RevokedToken:
    def access_token(self, force_refresh: bool = False) -> str:
        raise ReauthRequired("refresh token revoked or expired; reconnect the account")


class FakeMailbox:
    def __init__(self, email: str):
        self.email = email
        self.messages: dict[str, dict] = {}
        self.searches: dict[tuple[str, bool], tuple[list[str], int | None]] = {}
        self.search_status = 200
        self.settings: dict[str, tuple[int, dict]] = {
            "autoForwarding": (200, {"enabled": False}),
            "forwardingAddresses": (200, {}),
            "filters": (200, {}),
        }

    def message(self, mid: str, sender: str, subject: str, *, days_ago: float, queries=(),
                labels=("INBOX",), dkim: str = "", unsubscribe: str = "") -> FakeMailbox:
        """Add a message; `queries` are the exact searches that return it."""
        at = NOW - days_ago * DAY
        headers = [
            {"name": "From", "value": sender},
            {"name": "Subject", "value": subject},
            {"name": "Date", "value": formatdate(at)},
        ]
        if dkim:
            headers.append({"name": "DKIM-Signature", "value": f"v=1; a=rsa-sha256; d={dkim}; s=s1"})
        if unsubscribe:
            headers.append({"name": "List-Unsubscribe", "value": unsubscribe})
        self.messages[mid] = {
            "id": mid, "threadId": "t" + mid, "internalDate": str(int(at * 1000)),
            "labelIds": list(labels), "payload": {"headers": headers},
        }
        for q in queries:
            self.searches.setdefault((q, False), ([], None))[0].append(mid)
        return self

    def search(self, query: str, ids=(), estimate: int | None = None, spam: bool = False) -> FakeMailbox:
        self.searches[(query, spam)] = (list(ids), estimate)
        return self

    def forwarding(self, address: str, disposition: str = "leaveInInbox") -> FakeMailbox:
        self.settings["autoForwarding"] = (
            200, {"enabled": True, "emailAddress": address, "disposition": disposition})
        return self

    def forwarding_address(self, address: str, status: str = "accepted") -> FakeMailbox:
        body = self.settings["forwardingAddresses"][1]
        body.setdefault("forwardingAddresses", []).append(
            {"forwardingEmail": address, "verificationStatus": status})
        return self

    def filter(self, fid: str, criteria: dict, action: dict) -> FakeMailbox:
        self.settings["filters"][1].setdefault("filter", []).append(
            {"id": fid, "criteria": criteria, "action": action})
        return self

    def deny_settings(self) -> FakeMailbox:
        for name in self.settings:
            self.settings[name] = (403, DENIED)
        return self

    def handle(self, method: str, url: str):
        assert method == "GET", f"Gmail access must be read-only, got {method} {url}"
        parts = urllib.parse.urlsplit(url)
        path = parts.path.split("/gmail/v1", 1)[1]
        params = urllib.parse.parse_qs(parts.query)
        one = {k: v[0] for k, v in params.items()}
        assert "full" not in params.get("format", []) and "raw" not in params.get("format", [])
        if path == "/users/me/messages":
            if self.search_status != 200:
                return json_response(self.search_status, DENIED)
            key = (one.get("q", ""), one.get("includeSpamTrash") == "true")
            ids, estimate = self.searches.get(key, ([], None))
            start, size = int(one.get("pageToken") or 0), int(one.get("maxResults", 100))
            body: dict = {"resultSizeEstimate": len(ids) if estimate is None else estimate}
            if ids[start:start + size]:
                body["messages"] = [{"id": i, "threadId": "t" + i} for i in ids[start:start + size]]
            if start + size < len(ids):
                body["nextPageToken"] = str(start + size)
            return json_response(200, body)
        if path.startswith("/users/me/messages/"):
            assert one.get("format") == "metadata", "message bodies must never be requested"
            mid = urllib.parse.unquote(path.rsplit("/", 1)[1])
            return json_response(200, self.messages[mid]) if mid in self.messages else json_response(404, {})
        if path.startswith("/users/me/settings/"):
            status, body = self.settings[path.rsplit("/", 1)[1]]
            return json_response(status, body)
        raise AssertionError(f"unexpected Gmail request {url}")


class FakeGmail:
    """Mailboxes by bearer token, behind a FakeHttp that records every call."""

    def __init__(self):
        self.mailboxes: dict[str, FakeMailbox] = {}
        self.http = FakeHttp().route(GMAIL_API, self._dispatch)

    def add(self, token: str, mailbox: FakeMailbox) -> FakeMailbox:
        self.mailboxes[token] = mailbox
        return mailbox

    def _dispatch(self, method, url, form, headers):
        token = (headers or {}).get("Authorization", "").removeprefix("Bearer ")
        box = self.mailboxes.get(token)
        if box is None:
            return json_response(401, {"error": {"code": 401}})
        return box.handle(method, url)
