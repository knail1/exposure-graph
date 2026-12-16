"""Google Drive sharing collector, plus the cloud-file assessment OneDrive reuses.

Reads file metadata and sharing permissions through the Drive API v3
(`files.list` with a `fields` mask). File contents are never downloaded,
exported or opened, so the narrowest scope, `drive.metadata.readonly`, is
enough.

Per connected Google account it reports:
- sensitive files (by name and type, `classify.files`) that are public, shared
  with a whole domain, or shared with other people, including through a
  shared parent folder (one finding per file, at most 50, then one roll-up);
- ordinary files and folders that are public, as one aggregate finding;
- shares on files nobody has opened or changed for a year, as one aggregate.

Only files the account owns count for sharing findings. Files shared *with*
the user are someone else's exposure and are only counted in the stats.
Third-party app access isn't available from the Drive API for consumer
accounts; a note points the user to Google's own page instead.
"""

from __future__ import annotations

import time
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.client import HTTPException
from typing import Any, Callable, Iterable, Sequence

from ..auth.accounts import Account
from ..auth.google import OAuthError, ReauthRequired
from ..classify.files import FileSensitivity, classify_file
from ..graph.model import Edge, EdgeType, Node, NodeType
from ..http import Response, Transport
from ..model import (
    BREADTH_WEIGHT, Breadth, CollectorResult, Effort, Finding, Remediation, ScanContext, SourceStatus,
)
from .gmail import TokenSource

DRIVE_API = "https://www.googleapis.com/drive/v3"
DRIVE_SCOPES = frozenset({
    "https://www.googleapis.com/auth/drive.metadata.readonly",
    "https://www.googleapis.com/auth/drive.metadata",
    "https://www.googleapis.com/auth/drive.readonly",
    "https://www.googleapis.com/auth/drive",
})
FOLDER_MIME = "application/vnd.google-apps.folder"
LIST_FIELDS = (
    "nextPageToken,files(id,name,mimeType,size,createdTime,modifiedTime,viewedByMeTime,ownedByMe,"
    "shared,webViewLink,parents,permissions(id,type,role,domain,emailAddress,allowFileDiscovery,"
    "expirationTime,deleted))"
)
MY_DRIVE_URL = "https://drive.google.com/drive/my-drive"
CONNECTIONS_URL = "https://myaccount.google.com/connections"
THIRD_PARTY_NOTE = (
    "Google doesn't let this tool list which third-party apps can open your Drive files. "
    f"Review them at {CONNECTIONS_URL}"
)

DEFAULT_MAX_FILES = 100_000
PER_FILE_FINDINGS = 50  # per account; the rest roll up into one finding
EVIDENCE_ITEMS = 50
STALE_AFTER = 365 * 86400.0
MAX_RETRY_AFTER = 120.0  # never sleep longer than this on a server's Retry-After
STAT_KEYS = ("files", "folders", "owned", "shared", "public", "sensitive", "shared_with_me")

_RANK = {Breadth.LOCAL: 0, Breadth.PRIVATE: 0, Breadth.PEOPLE: 1, Breadth.DOMAIN: 2, Breadth.PUBLIC: 3}
# Account failures, most actionable first: sign in again, then grant access, then a plain error.
_FAILED = (SourceStatus.REAUTH_REQUIRED, SourceStatus.PERMISSION_DENIED, SourceStatus.ERROR)


# --- small parsers ---------------------------------------------------------------------------


def parse_time(value: Any) -> float | None:
    """RFC 3339 timestamp to epoch seconds. None if missing, unreadable, or a year-1 sentinel."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ts = dt.timestamp()
    return ts if ts > 0 else None


def to_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def header(resp: Response, name: str) -> str:
    for k, v in (resp.headers or {}).items():
        if k.lower() == name.lower():
            return str(v)
    return ""


def retry_after(resp: Response) -> float | None:
    """Seconds from a Retry-After header, if it holds a number (HTTP dates are ignored)."""
    try:
        value = float(header(resp, "Retry-After"))
    except ValueError:
        return None
    return value if value >= 0 else None


def same_origin(url: str, base: str) -> bool:
    """Paging links must stay on the API host, or the bearer token would go somewhere else."""
    a, b = urllib.parse.urlsplit(url), urllib.parse.urlsplit(base)
    return a.scheme == "https" and (a.scheme, a.netloc) == (b.scheme, b.netloc)


# --- HTTP with auth, retries and backoff ----------------------------------------------------


class ApiError(Exception):
    """A provider API call failed. The message carries the HTTP status only, never a URL or token."""

    def __init__(self, what: str, status: int | None = None):
        super().__init__(f"{what} failed: " + (f"HTTP {status}" if status else "no usable response"))
        self.status = status


class ApiClient:
    """GET JSON with a bearer token, refresh-once on 401, and backoff on rate limits and 5xx.

    The pattern is GmailClient._get: up to `max_retries` retries sleeping 1, 2, 4, 8, 16 s
    (capped at 32 s), or the server's Retry-After when it sends one. The token goes in the
    Authorization header only. Network errors count as retryable.
    """

    def __init__(
        self,
        tokens: TokenSource,
        http: Transport,
        retryable: Callable[[Response], bool],
        max_retries: int = 5,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.tokens = tokens
        self.http = http
        self.retryable = retryable
        self.max_retries = max_retries
        self.sleep = sleep

    def get(self, url: str, what: str) -> dict:
        refreshed = False
        attempt = 0
        while True:
            token = self.tokens.access_token()
            try:
                resp: Response | None = self.http("GET", url, headers={"Authorization": f"Bearer {token}"})
            except (OSError, HTTPException):
                resp = None  # network trouble: retry like a 5xx
            if resp is not None and resp.ok:
                try:
                    data = resp.json()
                except ValueError:
                    raise ApiError(what) from None
                if not isinstance(data, dict):
                    raise ApiError(what)
                return data
            if resp is not None and resp.status == 401 and not refreshed:
                self.tokens.access_token(force_refresh=True)
                refreshed = True
                continue
            if (resp is None or self.retryable(resp)) and attempt < self.max_retries:
                wait = retry_after(resp) if resp is not None else None
                self.sleep(min(wait, MAX_RETRY_AFTER) if wait is not None else min(2**attempt, 32))
                attempt += 1
                continue
            raise ApiError(what, resp.status if resp is not None else None)


def drive_retryable(resp: Response) -> bool:
    if resp.status == 429 or resp.status >= 500:
        return True
    if resp.status == 403:
        try:
            reasons = {e.get("reason") for e in resp.json()["error"].get("errors", [])}
        except (ValueError, KeyError, TypeError, AttributeError):
            return False
        return bool(reasons & {"rateLimitExceeded", "userRateLimitExceeded"})
    return False


# --- provider-neutral model of a drive -------------------------------------------------------


@dataclass
class Grant:
    """One way an item is shared beyond its owner: a link, a domain, or a person or group."""

    share_id: str  # graph node id: share:<source>:<holder id>:<permission id>
    holder: str  # id of the item the grant is set on: the item itself or an ancestor folder
    perm_id: str
    breadth: Breadth
    label: str  # share node label: "Anyone with the link", a domain, or a grantee address
    audience: str  # for titles: "anyone with the link", "everyone at example.org", "other people"
    role: str = ""
    exploitability: float = 0.6
    discoverable: bool = False
    expires: float | None = None
    inferred: bool = False  # the item is shared, but the details couldn't be read


@dataclass
class CloudItem:
    id: str
    name: str
    is_folder: bool
    sensitivity: FileSensitivity
    owned: bool = True
    mime: str = ""
    size: int | None = None
    modified: float | None = None
    viewed: float | None = None
    shared_at: float | None = None  # when the owner last shared it, if the provider says
    shared_scope: str | None = None  # the provider's own sharing summary (OneDrive's `shared` facet)
    url: str = ""
    parents: list[str] = field(default_factory=list)
    grants: list[Grant] = field(default_factory=list)


@dataclass(frozen=True)
class Wording:
    """Provider-specific words and links for the shared findings."""

    source: str  # "gdrive"
    service: str  # "Google Drive"
    node_prefix: str  # "file:gdrive:"
    home_url: str  # where aggregate fixes happen
    unshare_action: str  # "Turn off link sharing for {target}"
    unshare_detail: str
    bulk_unshare_action: str
    review_action: str  # "Review who has access to {target}"
    review_detail: str
    item_url: Callable[[CloudItem], str]


@dataclass
class Assessment:
    findings: list[Finding] = field(default_factory=list)
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    stats: Counter = field(default_factory=Counter)


def widest(grants: Iterable[Grant]) -> Grant | None:
    best = None
    for g in grants:
        if best is None or (_RANK[g.breadth], g.exploitability) > (_RANK[best.breadth], best.exploitability):
            best = g
    return best


class Tree:
    """Folder ancestry within one listing. Sharing on a folder reaches everything inside it."""

    def __init__(self, items: dict[str, CloudItem]):
        self.items = items
        self._ancestors: dict[str, list[str]] = {}

    def ancestors(self, item_id: str) -> list[str]:
        """Ancestor ids inside the listing, nearest first. Safe against cycles."""
        cached = self._ancestors.get(item_id)
        if cached is not None:
            return cached
        out: list[str] = []
        seen = {item_id}
        queue = list(self.items[item_id].parents)
        while queue:
            pid = queue.pop(0)
            if pid in seen or pid not in self.items:
                continue
            seen.add(pid)
            out.append(pid)
            queue.extend(self.items[pid].parents)
        self._ancestors[item_id] = out
        return out

    def mark_inherited(self) -> None:
        """Attribute a grant that also sits on an ancestor to the farthest such ancestor.

        Drive copies a folder's permissions onto the files inside it, with the same
        permission id. Treating those copies as the folder's grant points the fix at
        the folder and keeps one share node per real share.
        """
        for item in self.items.values():
            own = [g for g in item.grants if g.holder == item.id and not g.inferred]
            anc = self.ancestors(item.id) if own else []
            for g in own:
                for a in reversed(anc):
                    match = next(
                        (h for h in self.items[a].grants
                         if h.perm_id == g.perm_id and h.breadth == g.breadth and not h.inferred),
                        None,
                    )
                    if match is not None:
                        g.holder, g.share_id = match.holder, match.share_id
                        break

    def effective(self, item: CloudItem) -> list[Grant]:
        """Grants that reach an item: its own plus every ancestor folder's, one per share."""
        seen: set[str] = set()
        out: list[Grant] = []
        for holder in (item.id, *self.ancestors(item.id)):
            for g in self.items[holder].grants:
                if g.share_id not in seen:
                    seen.add(g.share_id)
                    out.append(g)
        return out


def is_stale(item: CloudItem, now: float) -> bool:
    """Shared, and neither changed, opened, nor (re)shared by the owner for over a year."""
    if item.modified is None or now - item.modified <= STALE_AFTER:
        return False
    return all(t is None or now - t > STALE_AFTER for t in (item.viewed, item.shared_at))


def _count_phrase(files: int, folders: int) -> str:
    n = files + folders
    if folders and files:
        return f"{n} files and folders"
    if folders:
        return "1 folder" if n == 1 else f"{n} folders"
    return "1 file" if n == 1 else f"{n} files"


def _quoted(item: CloudItem) -> str:
    name = item.name or "Untitled"
    return f"the folder \"{name}\"" if item.is_folder else f"\"{name}\""


def _risk(item: CloudItem, grant: Grant) -> float:
    return item.sensitivity.score * BREADTH_WEIGHT[grant.breadth] * min(1.0, grant.exploitability)


# --- findings, nodes and edges for one account ---------------------------------------------


def assess(
    items: dict[str, CloudItem], account: Account, account_node: Node, wording: Wording, now: float
) -> Assessment:
    """Turn one account's listing into findings, graph nodes and edges, and counts."""
    tree = Tree(items)
    tree.mark_inherited()
    out = Assessment(stats=Counter(dict.fromkeys(STAT_KEYS, 0)))
    nodes: dict[str, Node] = {account_node.id: account_node}
    edges: dict[tuple, Edge] = {}
    risky: list[tuple[CloudItem, Grant, list[Grant]]] = []
    public_plain: list[tuple[CloudItem, Grant]] = []
    stale: list[tuple[CloudItem, Grant]] = []

    for item in items.values():
        out.stats["folders" if item.is_folder else "files"] += 1
        if not item.owned:
            out.stats["shared_with_me"] += 1
            continue
        out.stats["owned"] += 1
        grants = tree.effective(item)
        best = widest(grants)
        sensitive = item.sensitivity.sensitive
        direct = any(g.holder == item.id for g in item.grants)
        out.stats["sensitive"] += int(sensitive)
        out.stats["shared"] += int(best is not None)
        out.stats["public"] += int(best is not None and best.breadth == Breadth.PUBLIC)
        if sensitive or direct:
            _emit(item, grants, best, account_node.id, wording, nodes, edges)
        if best is None:
            continue
        if sensitive:
            risky.append((item, best, grants))
        elif best.breadth == Breadth.PUBLIC:
            public_plain.append((item, best))
        if direct and is_stale(item, now):
            stale.append((item, best))

    risky.sort(key=lambda r: (-_risk(r[0], r[1]), r[0].name, r[0].id))
    for item, best, grants in risky[:PER_FILE_FINDINGS]:
        out.findings.append(_file_finding(item, best, grants, items, account, wording))
    if len(risky) > PER_FILE_FINDINGS:
        out.findings.append(_overflow_finding(risky[PER_FILE_FINDINGS:], account, account_node, wording))
    if public_plain:
        out.findings.append(_public_files_finding(public_plain, account, account_node, wording))
    if stale:
        out.findings.append(_stale_finding(stale, account, account_node, wording))
    out.nodes = list(nodes.values())
    out.edges = list(edges.values())
    return out


def _emit(
    item: CloudItem,
    grants: list[Grant],
    best: Grant | None,
    account_id: str,
    wording: Wording,
    nodes: dict[str, Node],
    edges: dict[tuple, Edge],
) -> None:
    nid = wording.node_prefix + item.id
    attrs: dict[str, Any] = {
        "sensitivity": item.sensitivity.score,
        "labels": list(item.sensitivity.labels),
        "breadth": (best.breadth if best else Breadth.PRIVATE).value,
    }
    for key, value in (("mime", item.mime or None), ("size", item.size),
                       ("modified", item.modified), ("viewed", item.viewed)):
        if value is not None:
            attrs[key] = value
    nodes[nid] = Node(nid, NodeType.FOLDER if item.is_folder else NodeType.FILE, item.name, attrs)
    edges.setdefault((account_id, nid, EdgeType.CONTROLS), Edge(account_id, nid, EdgeType.CONTROLS))
    for g in grants:
        if g.share_id not in nodes:
            share_attrs: dict[str, Any] = {
                "breadth": g.breadth.value,
                "role": g.role,
                "discoverable": g.discoverable,
                "expires": g.expires,
            }
            if g.inferred:
                share_attrs["inferred"] = True
            nodes[g.share_id] = Node(g.share_id, NodeType.SHARE, g.label, share_attrs)
        etype = EdgeType.PUBLIC_VIA if g.breadth == Breadth.PUBLIC else EdgeType.SHARED_WITH
        edge_attrs = {"inherited": True} if g.holder != item.id else {}
        edges.setdefault((g.share_id, nid, etype), Edge(g.share_id, nid, etype, edge_attrs))


def _file_finding(
    item: CloudItem,
    best: Grant,
    grants: list[Grant],
    items: dict[str, CloudItem],
    account: Account,
    wording: Wording,
) -> Finding:
    inherited = best.holder != item.id
    holder = items.get(best.holder) if inherited else None
    target = holder if holder is not None else item
    subject = f"\"{item.name or 'Untitled'}\"" + (" folder" if item.is_folder else "")
    reason = item.sensitivity.reason or "its name suggests sensitive content"
    reason = reason[:1].upper() + reason[1:]

    if best.breadth == Breadth.PUBLIC:
        exposure_type = "sensitive_file_public"
        if best.discoverable:
            title = f"{subject} is public and can be found by searching"
            why = f"{reason}; anyone can find it and open it without signing in."
        else:
            title = f"{subject} is public to anyone with the link"
            why = f"{reason}; anyone with the link can open it without signing in."
        action = wording.unshare_action.format(target=_quoted(target))
        detail = wording.unshare_detail
    else:
        exposure_type = "sensitive_file_shared"
        people = sum(1 for g in grants if g.breadth == Breadth.PEOPLE and not g.inferred)
        if best.breadth == Breadth.DOMAIN:
            title = f"{subject} is shared with {best.audience}"
            why = f"{reason}; {best.audience} can open it."
        else:
            who = f"{people} {'person' if people == 1 else 'people'}" if people else best.audience
            title = f"{subject} is shared with {who}"
            why = f"{reason}; every account it's shared with is one more place it can leak from."
        action = wording.review_action.format(target=_quoted(target))
        detail = wording.review_detail
    if inherited:
        via = _quoted(holder) if holder is not None else "a folder it's in"
        detail = (f"{subject} is shared because {via} is shared. Change sharing on the folder, "
                  "or move the file out of it.")

    evidence: dict[str, Any] = {
        "account": account.email,
        "file_id": item.id,
        "kind": "folder" if item.is_folder else "file",
        "labels": list(item.sensitivity.labels),
        "reason": item.sensitivity.reason,
        "shares": len(grants),
        "role": best.role,
        "discoverable": best.discoverable,
    }
    if inherited:
        evidence["inherited_from"] = best.holder
        if holder is not None:
            evidence["inherited_from_name"] = holder.name
    if best.inferred:
        evidence["scope_unknown"] = True
    if best.expires is not None:
        evidence["expires"] = best.expires
    return Finding(
        source=wording.source,
        exposure_type=exposure_type,
        title=title,
        asset=wording.node_prefix + item.id,
        sensitivity=item.sensitivity.score,
        breadth=best.breadth,
        exploitability=min(1.0, best.exploitability),
        remediation=Remediation(action, wording.item_url(target), Effort.LOW, detail),
        why=why,
        evidence=evidence,
    )


def _listed(entries: list[tuple[CloudItem, Grant]], **extra: Callable[[CloudItem, Grant], Any]) -> list[dict]:
    out = []
    for item, grant in entries[:EVIDENCE_ITEMS]:
        kind = "folder" if item.is_folder else "file"
        row: dict[str, Any] = {"id": item.id, "name": item.name, "kind": kind}
        for key, fn in extra.items():
            value = fn(item, grant)
            if value is not None:
                row[key] = value
        out.append(row)
    return out


def _overflow_finding(
    rest: list[tuple[CloudItem, Grant, list[Grant]]], account: Account, account_node: Node, wording: Wording
) -> Finding:
    best = widest(g for _, g, _ in rest)
    assert best is not None
    n = len(rest)
    return Finding(
        source=wording.source,
        exposure_type="more_sensitive_files_shared",
        title=f"{n} more sensitive {'file is' if n == 1 else 'files are'} shared beyond your account",
        asset=account_node.id,
        entry_points=(),  # a summary kept on the account; the links, not the account, are exposed
        sensitivity=max(i.sensitivity.score for i, _, _ in rest),
        breadth=best.breadth,
        exploitability=min(1.0, best.exploitability),
        remediation=Remediation(
            f"Review sharing on your other sensitive files in {wording.service}",
            wording.home_url,
            Effort.MEDIUM,
            "They're listed in this finding's evidence, widest sharing first. Open each one and remove "
            "links and people that don't need access.",
        ),
        why="Their names suggest sensitive content, and links or other people can reach them.",
        evidence={
            "account": account.email,
            "count": n,
            "public": sum(1 for _, g, _ in rest if g.breadth == Breadth.PUBLIC),
            "items": _listed([(i, g) for i, g, _ in rest], breadth=lambda i, g: g.breadth.value),
        },
    )


def _public_files_finding(
    entries: list[tuple[CloudItem, Grant]], account: Account, account_node: Node, wording: Wording
) -> Finding:
    entries = sorted(entries, key=lambda e: (e[1].holder != e[0].id, not e[0].is_folder, e[0].name))
    n = len(entries)
    folders = sum(1 for i, _ in entries if i.is_folder)
    discoverable = sum(1 for _, g in entries if g.discoverable)
    return Finding(
        source=wording.source,
        exposure_type="public_files",
        title=f"{_count_phrase(n - folders, folders)} {'is' if n == 1 else 'are'} public to anyone "
              "with the link",
        asset=account_node.id,
        entry_points=(),
        sensitivity=max(i.sensitivity.score for i, _ in entries),
        breadth=Breadth.PUBLIC,
        exploitability=1.0 if discoverable else 0.8,
        remediation=Remediation(
            wording.bulk_unshare_action,
            wording.home_url,
            Effort.MEDIUM,
            "They're listed in this finding's evidence. Start with folders, since everything inside a "
            "public folder is public too, and keep links only on things meant to be public.",
        ),
        why="The names don't look sensitive, but anyone who has a link can open what's behind it, and "
            "links get passed on.",
        evidence={
            "account": account.email,
            "count": n,
            "folders": folders,
            "discoverable": discoverable,
            "links": len({g.holder for _, g in entries}),
            "items": _listed(entries, via=lambda i, g: g.holder if g.holder != i.id else None),
        },
    )


def _stale_finding(
    entries: list[tuple[CloudItem, Grant]], account: Account, account_node: Node, wording: Wording
) -> Finding:
    entries = sorted(entries, key=lambda e: (e[0].modified or 0.0, e[0].name))
    best = widest(g for _, g in entries)
    assert best is not None
    n = len(entries)
    folders = sum(1 for i, _ in entries if i.is_folder)
    sensitive = sum(1 for i, _ in entries if i.sensitivity.sensitive)
    return Finding(
        source=wording.source,
        exposure_type="stale_shares",
        title=f"{_count_phrase(n - folders, folders)} you shared {'hasn' if n == 1 else 'haven'}'t been "
              "used in over a year",
        asset=account_node.id,
        entry_points=(),
        sensitivity=0.5 if sensitive else 0.25,
        breadth=best.breadth,
        exploitability=0.6,
        remediation=Remediation(
            "Stop sharing files you no longer need to share",
            wording.home_url,
            Effort.MEDIUM,
            "They're listed in this finding's evidence, oldest first. Open each one and remove links "
            "and people that no longer need access.",
        ),
        why="Old links and old collaborators keep their access until you remove it.",
        evidence={
            "account": account.email,
            "count": n,
            "sensitive": sensitive,
            "public": sum(1 for _, g in entries if g.breadth == Breadth.PUBLIC),
            "items": _listed(entries, modified=lambda i, g: i.modified, breadth=lambda i, g: g.breadth.value),
        },
    )


# --- the account loop both API collectors share ----------------------------------------------


@dataclass
class AccountScan:
    """State for scanning one account."""

    account: Account
    client: ApiClient
    now: float
    result: CollectorResult
    report: Callable[[int], None]  # progress: items listed so far in this account
    items: dict[str, CloudItem] = field(default_factory=dict)
    home_url: str = ""
    degraded: bool = False

    def degrade(self, note: str) -> None:
        self.result.degrade(note)
        self.degraded = True


def settle(result: CollectorResult, outcomes: Sequence[SourceStatus]) -> None:
    """If every account failed, the source's status says how; otherwise degrade() already did.

    With mixed reasons, the most actionable one wins (reconnect, then grant access); each
    account's own reason is in the notes.
    """
    failed = [s for s in outcomes if s in _FAILED]
    if outcomes and len(failed) == len(outcomes):
        result.status = next(s for s in _FAILED if s in failed)


def merge(result: CollectorResult, part: Assessment) -> None:
    seen_nodes = {n.id for n in result.nodes}
    seen_edges = {e.key for e in result.edges}
    for n in part.nodes:
        if n.id not in seen_nodes:
            seen_nodes.add(n.id)
            result.nodes.append(n)
    for e in part.edges:
        if e.key not in seen_edges:
            seen_edges.add(e.key)
            result.edges.append(e)
    result.findings.extend(part.findings)
    for k, v in part.stats.items():
        result.stats[k] = result.stats.get(k, 0) + v


class CloudCollector:
    """One scan per connected account; a failing account degrades the result and the rest go on."""

    name = ""
    provider = ""  # Account.provider, and the namespace of the account node id
    service = ""  # "Google Drive"
    short = ""  # "Drive"
    signin = ""  # "Google"
    default_base_url = ""
    grant_command = ""  # how to grant file access, with {email}
    reconnect_command = ""  # how to sign in again, with {email}

    def __init__(
        self,
        accounts: Sequence[tuple[Account, TokenSource]],
        *,
        max_files: int = DEFAULT_MAX_FILES,
        sleep: Callable[[float], None] = time.sleep,
        base_url: str | None = None,
        max_retries: int = 5,
    ):
        self.accounts = list(accounts)
        self.max_files = max_files
        self.sleep = sleep
        self.base_url = (base_url or self.default_base_url).rstrip("/")
        self.max_retries = max_retries

    # --- provider hooks ---

    def has_scope(self, account: Account) -> bool:
        raise NotImplementedError

    def retryable(self, resp: Response) -> bool:
        raise NotImplementedError

    def list_items(self, ctx: ScanContext, scan: AccountScan) -> None:
        raise NotImplementedError

    def enrich(self, ctx: ScanContext, scan: AccountScan) -> None:
        """Extra per-item calls after listing (OneDrive reads permissions here)."""

    def wording(self, scan: AccountScan) -> Wording:
        raise NotImplementedError

    def finish(self, result: CollectorResult, outcomes: Sequence[SourceStatus]) -> None:
        """Notes that apply to the whole source."""

    # --- shared flow ---

    def collect(self, ctx: ScanContext) -> CollectorResult:
        result = CollectorResult(self.name, stats=dict.fromkeys(STAT_KEYS, 0))
        accounts = [(a, t) for a, t in self.accounts if a.provider == self.provider]
        if not accounts:
            result.status = SourceStatus.SKIPPED
            result.notes.append(f"No {self.signin} account is connected, so {self.service} wasn't scanned.")
            return result
        outcomes: list[SourceStatus] = []
        listed = 0
        for account, tokens in accounts:
            outcomes.append(self._scan_account(ctx, result, account, tokens, listed))
            listed = sum(result.stats.get(k, 0) for k in ("files", "folders"))
        self.finish(result, outcomes)
        settle(result, outcomes)
        return result

    def _truncated(self, scan: AccountScan) -> None:
        scan.degrade(f"Stopped after {self.max_files:,} items in {scan.account.email}'s {self.service}; "
                     "items past that weren't checked.")

    def _scan_account(
        self, ctx: ScanContext, result: CollectorResult, account: Account, tokens: TokenSource, listed: int
    ) -> SourceStatus:
        email = account.email
        if not self.has_scope(account):
            result.degrade(f"{self.short} access isn't granted for {email}; run: "
                           + self.grant_command.format(email=email))
            return SourceStatus.PERMISSION_DENIED
        scan = AccountScan(
            account=account,
            client=ApiClient(tokens, ctx.http, self.retryable, self.max_retries, self.sleep),
            now=ctx.clock(),
            result=result,
            report=lambda n: ctx.report(self.name, "listing", files=listed + n),
        )
        failure: tuple[SourceStatus, str] | None = None
        try:
            self.list_items(ctx, scan)
            self.enrich(ctx, scan)
        except ReauthRequired:
            failure = (SourceStatus.REAUTH_REQUIRED,
                       f"{self.signin} sign-in for {email} expired or was revoked; reconnect it with: "
                       + self.reconnect_command.format(email=email))
        except OAuthError:
            failure = (SourceStatus.ERROR,
                       f"Couldn't get a {self.signin} access token for {email}, so its {self.service} "
                       "wasn't fully scanned.")
        except ApiError as e:
            failure = self._api_failure(email, e)
        except (OSError, HTTPException):
            failure = (SourceStatus.ERROR, f"Couldn't reach {self.service} for {email} (network error).")

        if failure is not None:
            status, note = failure
            if not scan.items:
                result.degrade(note)
                return status
            scan.degrade(f"{note} Results cover only what was read before that.")
        node = Node(f"email:{self.provider}:{account.sub}", NodeType.EMAIL_ACCOUNT, email,
                    {"provider": self.provider})
        merge(result, assess(scan.items, account, node, self.wording(scan), scan.now))
        return SourceStatus.PARTIAL if scan.degraded else SourceStatus.OK

    def _api_failure(self, email: str, err: ApiError) -> tuple[SourceStatus, str]:
        if err.status == 401:
            return (SourceStatus.REAUTH_REQUIRED,
                    f"{self.service} rejected the sign-in for {email} (HTTP 401); reconnect it with: "
                    + self.reconnect_command.format(email=email))
        if err.status == 403:
            return (SourceStatus.PERMISSION_DENIED,
                    f"{self.service} refused access for {email} (HTTP 403). If {self.short} access isn't "
                    "granted, run: " + self.grant_command.format(email=email))
        if err.status:
            return SourceStatus.ERROR, f"{self.service} scan for {email} failed (HTTP {err.status})."
        return (SourceStatus.ERROR,
                f"{self.service} couldn't be reached or gave an unreadable answer for {email}.")


# --- Google Drive ---------------------------------------------------------------------------


def has_drive_scope(scopes: Iterable[str]) -> bool:
    for s in scopes:
        s = s.strip()
        if s in DRIVE_SCOPES or f"https://www.googleapis.com/auth/{s}" in DRIVE_SCOPES:
            return True
    return False


def drive_item(raw: Any, account_email: str, now: float) -> CloudItem | None:
    """One `files.list` entry as a CloudItem, with its sharing as grants."""
    if not isinstance(raw, dict) or not raw.get("id"):
        return None
    fid = str(raw["id"])
    name = str(raw.get("name") or "")
    mime = str(raw.get("mimeType") or "")
    item = CloudItem(
        id=fid,
        name=name,
        is_folder=mime == FOLDER_MIME,
        sensitivity=classify_file(name, mime),
        owned=raw.get("ownedByMe") is True,
        mime=mime,
        size=to_int(raw.get("size")),
        modified=parse_time(raw.get("modifiedTime")),
        viewed=parse_time(raw.get("viewedByMeTime")),
        url=str(raw.get("webViewLink") or ""),
        parents=[p for p in raw.get("parents") or [] if isinstance(p, str)],
    )
    perms = raw.get("permissions")
    if isinstance(perms, list):
        item.grants = [g for g in (drive_grant(fid, p, account_email, now) for p in perms) if g]
    elif raw.get("shared") is True:
        # Shared, but the permission list isn't visible to this account: who is unknown.
        item.grants = [Grant(
            share_id=f"share:gdrive:{fid}:unknown", holder=fid, perm_id="unknown", breadth=Breadth.PEOPLE,
            label="Other people", audience="other people", inferred=True,
        )]
    return item


def drive_grant(fid: str, perm: Any, account_email: str, now: float) -> Grant | None:
    """A Drive permission as a Grant; None for the owner, deleted or expired permissions."""
    if not isinstance(perm, dict) or perm.get("deleted") is True:
        return None
    role = str(perm.get("role") or "")
    if role == "owner":
        return None
    expires = parse_time(perm.get("expirationTime"))
    if expires is not None and expires <= now:
        return None
    ptype = perm.get("type")
    pid = str(perm.get("id") or ptype or "unknown")
    base = dict(share_id=f"share:gdrive:{fid}:{pid}", holder=fid, perm_id=pid, role=role, expires=expires)
    if ptype == "anyone":
        discoverable = perm.get("allowFileDiscovery") is True
        return Grant(**base, breadth=Breadth.PUBLIC, label="Anyone with the link",
                     audience="anyone with the link", exploitability=1.0 if discoverable else 0.8,
                     discoverable=discoverable)
    if ptype == "domain":
        domain = str(perm.get("domain") or "")
        audience = f"everyone at {domain}" if domain else "everyone in your organization"
        return Grant(**base, breadth=Breadth.DOMAIN, label=domain or "Your organization", audience=audience,
                     exploitability=0.8, discoverable=perm.get("allowFileDiscovery") is True)
    address = str(perm.get("emailAddress") or "").lower()
    if address and address == account_email.lower():
        return None
    label = address or ("A group" if ptype == "group" else "Other people")
    return Grant(**base, breadth=Breadth.PEOPLE, label=label, audience=address or "other people",
                 exploitability=0.6)


class GoogleDriveCollector(CloudCollector):
    """Sharing exposure in each connected Google account's Drive (metadata and permissions only)."""

    name = "gdrive"
    provider = "google"
    service = "Google Drive"
    short = "Drive"
    signin = "Google"
    default_base_url = DRIVE_API
    grant_command = "exposure-graph accounts grant {email} drive"
    reconnect_command = "exposure-graph accounts add --email {email}"

    def has_scope(self, account: Account) -> bool:
        return has_drive_scope(account.scopes)

    def retryable(self, resp: Response) -> bool:
        return drive_retryable(resp)

    def list_items(self, ctx: ScanContext, scan: AccountScan) -> None:
        page_token = ""
        while True:
            params = [("pageSize", "1000"), ("q", "trashed = false"), ("spaces", "drive"),
                      ("corpora", "user"), ("fields", LIST_FIELDS)]
            if page_token:
                params.append(("pageToken", page_token))
            url = f"{self.base_url}/files?{urllib.parse.urlencode(params)}"
            data = scan.client.get(url, "Listing Drive files")
            for raw in data.get("files") or []:
                if len(scan.items) >= self.max_files:
                    return self._truncated(scan)
                item = drive_item(raw, scan.account.email, scan.now)
                if item is not None:
                    scan.items[item.id] = item
            scan.report(len(scan.items))
            previous, page_token = page_token, str(data.get("nextPageToken") or "")
            if not page_token:
                return
            if page_token == previous:
                return scan.degrade(f"Google Drive repeated a page for {scan.account.email}, "
                                    "so listing stopped early.")
            if len(scan.items) >= self.max_files:
                return self._truncated(scan)

    def wording(self, scan: AccountScan) -> Wording:
        return Wording(
            source=self.name,
            service=self.service,
            node_prefix="file:gdrive:",
            home_url=MY_DRIVE_URL,
            unshare_action="Turn off link sharing for {target}",
            unshare_detail="Open it in Google Drive, choose Share, and under General access pick Restricted. "
                           "People you added by name keep their access.",
            bulk_unshare_action="Turn off link sharing on files that don't need it",
            review_action="Review who has access to {target}",
            review_detail="Open it in Google Drive, choose Share, and remove people who no longer need it. "
                          "If it's open to a whole organization, set General access to Restricted.",
            item_url=lambda i: i.url or f"https://drive.google.com/open?id={urllib.parse.quote(i.id)}",
        )

    def finish(self, result: CollectorResult, outcomes: Sequence[SourceStatus]) -> None:
        if any(s in (SourceStatus.OK, SourceStatus.PARTIAL) for s in outcomes):
            result.notes.append(THIRD_PARTY_NOTE)
