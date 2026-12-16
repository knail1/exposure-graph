"""OneDrive sharing collector through Microsoft Graph v1.0. Metadata and permissions only.

Lists every item in the signed-in user's drive with `/me/drive/root/delta`
(`$select` keeps it to metadata; contents are never downloaded), then reads
the permissions of items that carry a `shared` facet, sensitive files and
folders first, up to a cap. Items past the cap, and items whose permissions
can't be read, are judged from the `shared` facet's scope instead.

Findings mirror Google Drive (see `gdrive.py`, which holds the shared
assessment): sensitive files behind an anyone link, sensitive files shared
with the organization or specific people, other public files, and shares on
files untouched for a year.
"""

from __future__ import annotations

import time
import urllib.parse
from collections import Counter
from typing import Any, Callable, Iterable, Sequence

from ..auth.accounts import Account
from ..classify.files import classify_file
from ..http import Response
from ..model import Breadth, ScanContext
from .gdrive import (
    DEFAULT_MAX_FILES,
    AccountScan,
    ApiError,
    CloudCollector,
    CloudItem,
    Grant,
    Wording,
    parse_time,
    same_origin,
    to_int,
)
from .gmail import TokenSource

GRAPH_API = "https://graph.microsoft.com/v1.0"
# `root` and `remoteItem` are added to the documented minimum: they mark the drive root
# (whose webUrl is the best "fix it here" link) and items shared with the user.
DELTA_SELECT = (
    "id,name,size,file,folder,package,parentReference,shared,createdDateTime,lastModifiedDateTime,"
    "webUrl,deleted,root,remoteItem"
)
ONEDRIVE_HOME = "https://onedrive.live.com/"
DEFAULT_MAX_PERMISSION_CHECKS = 500
MAX_PERMISSION_PAGES = 10
# Files.ReadWrite.AppFolder and the *.Selected scopes are left out: they can't list the whole drive.
_FILES_SCOPES = {"files.read", "files.read.all", "files.readwrite", "files.readwrite.all"}


def has_files_scope(scopes: Iterable[str]) -> bool:
    """Files.Read(.All) or Files.ReadWrite(.All), any case, bare or as a Graph resource URL."""
    return any(s.strip().rsplit("/", 1)[-1].lower() in _FILES_SCOPES for s in scopes)


def graph_retryable(resp: Response) -> bool:
    return resp.status == 429 or resp.status >= 500


def graph_item(raw: dict) -> CloudItem:
    name = str(raw.get("name") or "")
    file_facet = raw.get("file") if isinstance(raw.get("file"), dict) else {}
    mime = str(file_facet.get("mimeType") or "")
    ref = raw.get("parentReference")
    parent = ref.get("id") if isinstance(ref, dict) else None
    item = CloudItem(
        id=str(raw["id"]),
        name=name,
        is_folder=raw.get("folder") is not None,
        sensitivity=classify_file(name, mime),
        owned=raw.get("remoteItem") is None,
        mime=mime,
        size=to_int(raw.get("size")),
        modified=parse_time(raw.get("lastModifiedDateTime")),
        url=str(raw.get("webUrl") or ""),
        parents=[str(parent)] if parent else [],
    )
    shared = raw.get("shared")
    if isinstance(shared, dict):
        item.shared_scope = str(shared.get("scope") or "").lower()
        item.shared_at = parse_time(shared.get("sharedDateTime"))
    return item


def scope_grant(item_id: str, scope: str) -> Grant:
    """What the `shared` facet alone says, used when the permission list wasn't read."""
    pid = scope or "shared"
    base = dict(share_id=f"share:onedrive:{item_id}:{pid}", holder=item_id, perm_id=pid, inferred=True)
    if scope == "anonymous":
        return Grant(**base, breadth=Breadth.PUBLIC, label="Anyone with the link",
                     audience="anyone with the link", exploitability=0.8)
    if scope == "organization":
        return Grant(**base, breadth=Breadth.DOMAIN, label="People in your organization",
                     audience="everyone in your organization", exploitability=0.8)
    return Grant(**base, breadth=Breadth.PEOPLE, label="Specific people", audience="other people",
                 exploitability=0.6)


def _identities(perm: dict) -> list[str]:
    """Grantee addresses (or display names) on a permission."""
    found: list[str] = []
    sets = [perm.get("grantedToV2")] + list(perm.get("grantedToIdentitiesV2") or [])
    for s in sets:
        if not isinstance(s, dict):
            continue
        for kind in ("user", "siteUser", "group", "siteGroup"):
            ident = s.get(kind)
            if isinstance(ident, dict):
                who = ident.get("email") or ident.get("loginName") or ident.get("displayName")
                if who and str(who) not in found:
                    found.append(str(who))
                break
    invitation = perm.get("invitation")
    if not found and isinstance(invitation, dict) and invitation.get("email"):
        found.append(str(invitation["email"]))
    return found


def graph_grant(item_id: str, perm: Any, account_email: str, now: float) -> Grant | None:
    """A Graph permission as a Grant; None for the owner and expired links."""
    if not isinstance(perm, dict):
        return None
    roles = [str(r).lower() for r in perm.get("roles") or []]
    if "owner" in roles:
        return None
    expires = parse_time(perm.get("expirationDateTime"))
    if expires is not None and expires <= now:
        return None
    inherited = perm.get("inheritedFrom")
    holder = str(inherited.get("id")) if isinstance(inherited, dict) and inherited.get("id") else item_id
    pid = str(perm.get("id") or "unknown")
    link = perm.get("link") if isinstance(perm.get("link"), dict) else None
    role = "write" if "write" in roles else (roles[0] if roles else "read")
    base = dict(share_id=f"share:onedrive:{holder}:{pid}", holder=holder, perm_id=pid, expires=expires)

    if link is not None:
        scope = str(link.get("scope") or "").lower()
        edit = str(link.get("type") or "").lower() == "edit"
        role = "write" if edit else role
        if scope == "anonymous":
            exploitability = (0.4 if perm.get("hasPassword") else 0.8) + (0.1 if edit else 0.0)
            return Grant(**base, role=role, breadth=Breadth.PUBLIC, label="Anyone with the link",
                         audience="anyone with the link", exploitability=round(exploitability, 2))
        if scope == "organization":
            return Grant(**base, role=role, breadth=Breadth.DOMAIN, label="People in your organization",
                         audience="everyone in your organization", exploitability=0.8)
        if scope == "existingaccess":
            return None  # works only for people who already have access
    grantees = _identities(perm)
    who = [w for w in grantees if w.lower() != account_email.lower()]
    if link is None and grantees and not who:
        return None  # a direct grant to the account itself
    label = who[0] if len(who) == 1 else (f"{len(who)} people" if who else "Specific people")
    audience = who[0] if len(who) == 1 else "other people"
    return Grant(**base, role=role, breadth=Breadth.PEOPLE, label=label, audience=audience,
                 exploitability=0.6)


class OneDriveCollector(CloudCollector):
    """Sharing exposure in each connected Microsoft account's OneDrive (metadata and permissions only)."""

    name = "onedrive"
    provider = "microsoft"
    service = "OneDrive"
    short = "OneDrive"
    signin = "Microsoft"
    default_base_url = GRAPH_API
    grant_command = "exposure-graph accounts add --provider microsoft"
    reconnect_command = "exposure-graph accounts add --provider microsoft"

    def __init__(
        self,
        accounts: Sequence[tuple[Account, TokenSource]],
        *,
        max_files: int = DEFAULT_MAX_FILES,
        max_permission_checks: int = DEFAULT_MAX_PERMISSION_CHECKS,
        sleep: Callable[[float], None] = time.sleep,
        base_url: str | None = None,
        max_retries: int = 5,
    ):
        super().__init__(
            accounts, max_files=max_files, sleep=sleep, base_url=base_url, max_retries=max_retries
        )
        self.max_permission_checks = max_permission_checks

    def has_scope(self, account: Account) -> bool:
        return has_files_scope(account.scopes)

    def retryable(self, resp: Response) -> bool:
        return graph_retryable(resp)

    def list_items(self, ctx: ScanContext, scan: AccountScan) -> None:
        url = f"{self.base_url}/me/drive/root/delta?$select={DELTA_SELECT}"
        seen = {url}
        while True:
            data = scan.client.get(url, "Listing OneDrive items")
            for raw in data.get("value") or []:
                if not isinstance(raw, dict) or not raw.get("id"):
                    continue
                iid = str(raw["id"])
                if raw.get("deleted") is not None:
                    scan.items.pop(iid, None)
                    continue
                if raw.get("root") is not None:
                    scan.home_url = str(raw.get("webUrl") or "")
                    continue
                if iid not in scan.items and len(scan.items) >= self.max_files:
                    return self._truncated(scan)
                scan.items[iid] = graph_item(raw)
            scan.report(len(scan.items))
            if data.get("@odata.deltaLink"):
                return
            nxt = data.get("@odata.nextLink")
            if not isinstance(nxt, str) or not nxt:
                return
            if not same_origin(nxt, self.base_url) or nxt in seen:
                return scan.degrade(f"OneDrive answered with an unexpected paging link for "
                                    f"{scan.account.email}, so listing stopped early.")
            seen.add(nxt)
            url = nxt

    def enrich(self, ctx: ScanContext, scan: AccountScan) -> None:
        """Read permissions of shared items; until then each one keeps its `shared` facet's scope."""
        candidates = [i for i in scan.items.values() if i.owned and i.shared_scope is not None]
        candidates.sort(key=lambda i: (not i.sensitivity.sensitive, not i.is_folder, i.name, i.id))
        for item in candidates:
            item.grants = [scope_grant(item.id, item.shared_scope or "")]
        checked = candidates[: self.max_permission_checks]
        failed: Counter = Counter()
        for n, item in enumerate(checked, 1):
            try:
                perms = self._permissions(scan, item.id)
            except ApiError as e:
                failed[e.status or 0] += 1
            else:
                item.grants = [
                    g for g in (graph_grant(item.id, p, scan.account.email, scan.now) for p in perms) if g
                ]
            if n % 50 == 0 or n == len(checked):
                ctx.report(self.name, "permissions", checked=n)
        email = scan.account.email
        if len(candidates) > len(checked):
            scan.degrade(f"Checked sharing details on {len(checked)} of {len(candidates)} shared items in "
                         f"{email}'s OneDrive; the rest were judged from OneDrive's sharing summary.")
        if failed:
            total = sum(failed.values())
            codes = ", ".join(f"HTTP {c}" if c else "no response" for c in sorted(failed))
            scan.degrade(f"Couldn't read sharing details for {total} item{'s' if total != 1 else ''} in "
                         f"{email}'s OneDrive ({codes}); they were judged from OneDrive's sharing summary.")

    def _permissions(self, scan: AccountScan, item_id: str) -> list[dict]:
        url = f"{self.base_url}/me/drive/items/{urllib.parse.quote(item_id, safe='!')}/permissions"
        out: list[dict] = []
        for _ in range(MAX_PERMISSION_PAGES):
            data = scan.client.get(url, "Reading OneDrive sharing")
            out.extend(p for p in data.get("value") or [] if isinstance(p, dict))
            nxt = data.get("@odata.nextLink")
            if not isinstance(nxt, str) or not nxt or not same_origin(nxt, self.base_url):
                break
            url = nxt
        return out

    def wording(self, scan: AccountScan) -> Wording:
        return Wording(
            source=self.name,
            service=self.service,
            node_prefix="file:onedrive:",
            home_url=scan.home_url or ONEDRIVE_HOME,
            unshare_action="Remove the anyone link for {target}",
            unshare_detail="Open it in OneDrive, choose Manage access, and delete the link that anyone can "
                           "use. If you still need to share it, share it with specific people instead.",
            bulk_unshare_action="Remove anyone links from files that don't need them",
            review_action="Review who has access to {target}",
            review_detail="Open it in OneDrive, choose Manage access, and stop sharing with people and "
                          "links that no longer need it.",
            item_url=lambda i: i.url or scan.home_url or ONEDRIVE_HOME,
        )
