"""Synthetic Google Drive and Microsoft Graph payloads for tests. No real accounts, files or tokens."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from exposure_graph.auth.accounts import Account
from exposure_graph.auth.google import ReauthRequired
from exposure_graph.graph.model import Graph
from exposure_graph.http import Response
from exposure_graph.model import CollectorResult

NOW = 1_765_000_000.0  # fixed scan time (early December 2025)
DAY = 86_400.0
DRIVE_API = "https://www.googleapis.com/drive/v3"
GRAPH_API = "https://graph.microsoft.com/v1.0"
DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.metadata.readonly"
FOLDER_MIME = "application/vnd.google-apps.folder"


def iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


RECENT = iso(NOW - 10 * DAY)
OLD = iso(NOW - 800 * DAY)


def json_response(status: int, body: dict, headers: dict | None = None) -> Response:
    return Response(status, json.dumps(body).encode(), headers or {})


# --- accounts and tokens ---


class FakeTokens:
    """Hands out synthetic access tokens and counts forced refreshes."""

    def __init__(self, prefix: str = "at"):
        self.prefix, self.refreshes = prefix, 0

    @property
    def token(self) -> str:
        return f"{self.prefix}-{self.refreshes + 1}"

    def access_token(self, force_refresh: bool = False) -> str:
        if force_refresh:
            self.refreshes += 1
        return self.token


class ExpiredGrant:
    """A token source whose refresh token was revoked."""

    def access_token(self, force_refresh: bool = False) -> str:
        raise ReauthRequired("refresh token revoked or expired; reconnect the account")


def google_account(email="alice@example.com", sub="100000000000000000001", scopes=None):
    return Account("google", email, sub, list(scopes or ("openid", "email", DRIVE_SCOPE)), 0.0)


def microsoft_account(email="alice@contoso.example", sub="ms-sub-0001", scopes=None):
    return Account("microsoft", email, sub, list(scopes or ("openid", "offline_access", "Files.Read")), 0.0)


# --- Google Drive files.list ---


def anyone(discoverable=False, role="reader", expires=None):
    p = {"id": "anyoneWithLink", "type": "anyone", "role": role, "allowFileDiscovery": discoverable}
    if expires:
        p["expirationTime"] = expires
    return p


def domain(name="example.org", role="reader"):
    return {"id": f"domain-{name}", "type": "domain", "role": role, "domain": name,
            "allowFileDiscovery": False}


def user(email, role="reader", pid=None):
    return {"id": pid or f"perm-{email.split('@')[0]}", "type": "user", "role": role, "emailAddress": email}


def owner(email="alice@example.com"):
    return {"id": "perm-owner", "type": "user", "role": "owner", "emailAddress": email}


def drive_file(fid, name, *perms, mime="application/pdf", owned=True, parents=("root0",), modified=RECENT,
               viewed=RECENT, permissions=True, shared=None, size="2048"):
    f = {
        "id": fid, "name": name, "mimeType": mime, "ownedByMe": owned, "createdTime": modified,
        "modifiedTime": modified, "webViewLink": f"https://drive.google.com/file/d/{fid}/view",
        "parents": list(parents),
        "shared": bool(perms) if shared is None else shared,
    }
    if size is not None:
        f["size"] = size
    if viewed:
        f["viewedByMeTime"] = viewed
    if permissions:
        f["permissions"] = [owner(), *perms]
    return f


def drive_folder(fid, name, *perms, **kw):
    kw.setdefault("size", None)
    f = drive_file(fid, name, *perms, mime=FOLDER_MIME, **kw)
    f["webViewLink"] = f"https://drive.google.com/drive/folders/{fid}"
    return f


def drive_page(files, next_token=None):
    body = {"files": list(files)}
    if next_token:
        body["nextPageToken"] = next_token
    return json_response(200, body)


# --- Microsoft Graph delta and permissions ---


def graph_root():
    return {"id": "ROOT!1", "name": "root", "root": {}, "folder": {"childCount": 3},
            "webUrl": "https://onedrive.live.com/?id=root&cid=SYNTHETIC"}


def graph_item(iid, name, *, folder=False, parent="ROOT!1", scope=None, modified=RECENT, shared_at=None,
               mime="application/pdf", size=2048, deleted=False, remote=False):
    item = {
        "id": iid, "name": name, "size": size, "createdDateTime": modified, "lastModifiedDateTime": modified,
        "webUrl": f"https://onedrive.live.com/?id={iid}",
        "parentReference": {"id": parent, "driveType": "personal"},
    }
    if folder:
        item["folder"] = {"childCount": 1}
    else:
        item["file"] = {"mimeType": mime}
    if scope is not None:
        item["shared"] = {"scope": scope, **({"sharedDateTime": shared_at} if shared_at else {})}
    if deleted:
        item = {"id": iid, "deleted": {"state": "deleted"}, "parentReference": {"id": parent}}
    if remote:
        item["remoteItem"] = {"id": "REMOTE!" + iid}
    return item


def graph_page(items, next_link=None, delta_link=f"{GRAPH_API}/me/drive/root/delta?token=synthetic-delta"):
    body = {"value": list(items)}
    if next_link:
        body["@odata.nextLink"] = next_link
    else:
        body["@odata.deltaLink"] = delta_link
    return json_response(200, body)


def anon_link(pid="anon-1", link_type="view", password=False, expires=None, inherited_from=None):
    p = {"id": pid, "roles": ["write" if link_type == "edit" else "read"], "hasPassword": password,
         "link": {"scope": "anonymous", "type": link_type, "webUrl": "https://1drv.ms/synthetic"}}
    if expires:
        p["expirationDateTime"] = expires
    if inherited_from:
        p["inheritedFrom"] = {"id": inherited_from}
    return p


def org_link(pid="org-1", link_type="view"):
    return {"id": pid, "roles": ["read"], "link": {"scope": "organization", "type": link_type}}


def users_link(*emails, pid="users-1"):
    return {"id": pid, "roles": ["read"], "link": {"scope": "users", "type": "view"},
            "grantedToIdentitiesV2": [{"user": {"email": e, "displayName": e}} for e in emails]}


def direct_grant(email, pid=None, roles=("read",)):
    return {"id": pid or f"grant-{email.split('@')[0]}", "roles": list(roles),
            "grantedToV2": {"user": {"email": email, "displayName": email}}}


def owner_grant(email="alice@contoso.example"):
    return {"id": "owner-1", "roles": ["owner"], "grantedToV2": {"user": {"email": email}}}


def permissions(*perms):
    return json_response(200, {"value": list(perms)})


def permissions_by_item(table: dict):
    """A FakeHttp handler answering /items/{id}/permissions from `table` (id -> Response)."""

    def handler(method, url, form, headers):
        item_id = url.split("/items/", 1)[1].split("/permissions", 1)[0]
        from urllib.parse import unquote

        return table.get(unquote(item_id), permissions())

    return handler


# --- checks every collector result must pass ---


def assert_well_formed(result: CollectorResult) -> None:
    ids = [n.id for n in result.nodes]
    assert len(ids) == len(set(ids)), "duplicate node ids"
    known = set(ids)
    for e in result.edges:
        assert e.src in known and e.dst in known, f"edge {e.type.value} {e.src} -> {e.dst} has a missing end"
    for f in result.findings:
        assert f.title and f.why, f.exposure_type
        assert f.remediation.action, f.exposure_type
        assert f.asset in known, f"finding {f.exposure_type} on unknown node {f.asset}"
    keys = [(f.source, f.exposure_type, f.asset, f.key) for f in result.findings]
    assert len(keys) == len(set(keys)), "two findings share an id"
    Graph().merge(result.nodes, result.edges)  # raises on bad ends or self-loops
    json.dumps(result.to_dict())  # serializable


def assert_requests_clean(http, *tokens: str) -> None:
    """Tokens only ever travel in the Authorization header, and no request reads file contents."""
    for method, url, _form, headers in http.calls:
        assert method == "GET"
        for t in tokens:
            assert t not in url
        assert "alt=media" not in url and "/content" not in url and "export" not in url
        assert (headers or {}).get("Authorization", "").startswith("Bearer ")


def find(result: CollectorResult, exposure_type: str, asset: str | None = None):
    matches = [f for f in result.findings
               if f.exposure_type == exposure_type and (asset is None or f.asset == asset)]
    assert len(matches) == 1, (exposure_type, asset, [(f.exposure_type, f.asset) for f in result.findings])
    return matches[0]


def node(result: CollectorResult, node_id: str):
    matches = [n for n in result.nodes if n.id == node_id]
    assert matches, f"no node {node_id}"
    return matches[0]


def edge_set(result: CollectorResult) -> set:
    return {(e.src, e.dst, e.type) for e in result.edges}
