"""Gmail metadata collector.

Reads message headers only (`format=metadata`), never bodies. Ported from
athena's `internal/email/gmail.go` and `cmd/scanner`, with retries and
backoff, refresh-and-retry on 401 at any page (athena only did it on page 0),
and one client per account so several mailboxes can be scanned.

Besides listing and reading headers, the client can count search results
(`messages.list` `resultSizeEstimate`) and read the forwarding and filter
settings. All of it is GET-only and works under `gmail.readonly` (spec R3).
"""

from __future__ import annotations

import re
import time
import urllib.parse
from dataclasses import asdict, dataclass
from email.utils import parseaddr
from typing import Callable, Iterator, NamedTuple, Protocol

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
    """A Gmail API request failed. `status` is the HTTP status when there was one."""

    def __init__(self, message: str = "", status: int | None = None):
        super().__init__(message)
        self.status = status


class SearchResult(NamedTuple):
    estimate: int  # Gmail's resultSizeEstimate: approximate for large results
    ids: list[str]  # the newest matching message ids, at most the requested limit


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
            raise GmailError(f"GET {path} failed: HTTP {resp.status}", resp.status)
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

    # --- search counts (ids and Gmail's estimate only; no headers, no bodies) ---

    def search(self, query: str, limit: int = 50, include_spam_trash: bool = False) -> SearchResult:
        """One `messages.list` page: the estimated match count and up to `limit` newest ids.

        Gmail leaves spam and trash out unless `include_spam_trash` is set, even
        when the query says `in:spam`.
        """
        params = [("maxResults", str(max(1, min(int(limit), 500)))), ("q", query)]
        if include_spam_trash:
            params.append(("includeSpamTrash", "true"))
        data = self._get("/users/me/messages", params)
        ids = [ref["id"] for ref in data.get("messages", []) if ref.get("id")][: max(0, int(limit))]
        estimate = int(data.get("resultSizeEstimate", 0) or 0)
        return SearchResult(max(estimate, len(ids)), ids)

    def count(self, query: str, include_spam_trash: bool = False) -> int:
        """Gmail's estimate of how many messages match `query` (`maxResults=1`)."""
        return self.search(query, limit=1, include_spam_trash=include_spam_trash).estimate

    # --- settings (readable with gmail.readonly; a missing scope raises GmailError 403) ---

    def auto_forwarding(self) -> dict:
        """{enabled, emailAddress, disposition} from settings.getAutoForwarding."""
        data = self._get("/users/me/settings/autoForwarding", [])
        return {
            "enabled": bool(data.get("enabled", False)),
            "emailAddress": str(data.get("emailAddress", "") or ""),
            "disposition": str(data.get("disposition", "") or ""),
        }

    def forwarding_addresses(self) -> list[dict]:
        """[{forwardingEmail, verificationStatus}] from settings.forwardingAddresses.list."""
        data = self._get("/users/me/settings/forwardingAddresses", [])
        return [a for a in data.get("forwardingAddresses", []) if isinstance(a, dict)]

    def filters(self) -> list[dict]:
        """[{id, criteria, action}] from settings.filters.list. Empty when there are none."""
        data = self._get("/users/me/settings/filters", [])
        return [f for f in data.get("filter", []) if isinstance(f, dict)]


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
