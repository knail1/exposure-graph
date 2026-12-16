"""Gmail metadata collector.

Reads message headers only (`format=metadata`), never bodies. Ported from
athena's `internal/email/gmail.go` and `cmd/scanner`, with retries and
backoff, refresh-and-retry on 401 at any page (athena only did it on page 0),
and one client per account so several mailboxes can be scanned.
"""

from __future__ import annotations

import re
import time
import urllib.parse
from dataclasses import asdict, dataclass
from email.utils import parseaddr
from typing import Callable, Iterator, Protocol

from ..http import Response, Transport, urllib_transport

GMAIL_API = "https://gmail.googleapis.com/gmail/v1"

# athena's account-discovery query: mail that signals an account exists.
ACCOUNT_SIGNAL_QUERY = (
    'subject:(welcome OR verify OR confirm OR subscribe OR "reset your password" '
    'OR "your account" OR "your order")'
)

METADATA_HEADERS = ("From", "Subject", "Date", "List-Unsubscribe", "DKIM-Signature")


class TokenSource(Protocol):
    def access_token(self, force_refresh: bool = False) -> str: ...


class GmailError(Exception):
    pass


@dataclass
class EmailMetadata:
    account: str
    message_id: str
    thread_id: str
    from_address: str
    from_domain: str
    subject: str
    date: str
    internal_date_ms: int
    list_unsubscribe: str
    dkim_domain: str
    label_ids: list[str]
    provider: str = "gmail"

    def to_dict(self) -> dict:
        return asdict(self)


def extract_domain(from_header: str) -> str:
    addr = parseaddr(from_header)[1] or from_header
    return addr.rsplit("@", 1)[-1].strip().strip(">").lower() if "@" in addr else ""


_DKIM_D = re.compile(r"(?:^|;)\s*d\s*=\s*([^;\s]+)", re.IGNORECASE)


def extract_dkim_domain(header: str) -> str:
    m = _DKIM_D.search(header or "")
    return m.group(1).lower() if m else ""


def parse_message(account: str, msg: dict) -> EmailMetadata:
    headers: dict[str, str] = {}
    for h in msg.get("payload", {}).get("headers", []):
        name = h.get("name", "").lower()
        headers.setdefault(name, h.get("value", ""))  # first wins (top-most DKIM)
    from_addr = headers.get("from", "")
    return EmailMetadata(
        account=account,
        message_id=msg.get("id", ""),
        thread_id=msg.get("threadId", ""),
        from_address=from_addr,
        from_domain=extract_domain(from_addr),
        subject=headers.get("subject", ""),
        date=headers.get("date", ""),
        internal_date_ms=int(msg.get("internalDate", 0) or 0),
        list_unsubscribe=headers.get("list-unsubscribe", ""),
        dkim_domain=extract_dkim_domain(headers.get("dkim-signature", "")),
        label_ids=list(msg.get("labelIds", [])),
    )


class GmailClient:
    """Gmail client for one mailbox."""

    def __init__(
        self,
        account: str,
        tokens: TokenSource,
        http: Transport = urllib_transport,
        base_url: str = GMAIL_API,
        max_retries: int = 5,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.account = account
        self.tokens = tokens
        self.http = http
        self.base_url = base_url.rstrip("/")
        self.max_retries = max_retries
        self.sleep = sleep

    def _get(self, path: str, params: list[tuple[str, str]]) -> dict:
        url = f"{self.base_url}{path}?{urllib.parse.urlencode(params)}"
        refreshed = False
        for attempt in range(self.max_retries + 1):
            resp: Response = self.http(
                "GET", url, headers={"Authorization": f"Bearer {self.tokens.access_token()}"}
            )
            if resp.ok:
                return resp.json()
            if resp.status == 401 and not refreshed:
                self.tokens.access_token(force_refresh=True)
                refreshed = True
                continue
            if _retryable(resp) and attempt < self.max_retries:
                self.sleep(min(2**attempt, 32))
                continue
            raise GmailError(f"GET {path} failed: HTTP {resp.status}")
        raise GmailError(f"GET {path} failed after retries")

    def profile(self) -> dict:
        return self._get("/users/me/profile", [])

    def iter_message_ids(
        self, query: str | None = None, max_messages: int | None = None
    ) -> Iterator[str]:
        page_token = ""
        seen = 0
        while True:
            params = [("maxResults", "500")]
            if query:
                params.append(("q", query))
            if page_token:
                params.append(("pageToken", page_token))
            data = self._get("/users/me/messages", params)
            for ref in data.get("messages", []):
                if max_messages is not None and seen >= max_messages:
                    return
                seen += 1
                yield ref["id"]
            page_token = data.get("nextPageToken", "")
            if not page_token:
                return

    def get_metadata(self, message_id: str) -> EmailMetadata:
        params = [("format", "metadata")] + [("metadataHeaders", h) for h in METADATA_HEADERS]
        msg = self._get(f"/users/me/messages/{urllib.parse.quote(message_id)}", params)
        return parse_message(self.account, msg)

    def scan(
        self, query: str | None = ACCOUNT_SIGNAL_QUERY, max_messages: int | None = None
    ) -> Iterator[EmailMetadata]:
        for mid in self.iter_message_ids(query, max_messages):
            yield self.get_metadata(mid)


def _retryable(resp: Response) -> bool:
    if resp.status == 429 or resp.status >= 500:
        return True
    if resp.status == 403:
        try:
            reasons = {e.get("reason") for e in resp.json()["error"].get("errors", [])}
        except (ValueError, KeyError, TypeError, AttributeError):
            return False
        return bool(reasons & {"rateLimitExceeded", "userRateLimitExceeded"})
    return False
