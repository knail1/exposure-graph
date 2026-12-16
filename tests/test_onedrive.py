import json

import pytest

from exposure_graph.collectors.gdrive import MAX_RETRY_AFTER
from exposure_graph.collectors.onedrive import DELTA_SELECT, OneDriveCollector, has_files_scope
from exposure_graph.graph.model import EdgeType, NodeType
from exposure_graph.model import Breadth, ScanContext, Severity, SourceStatus
from fixtures.fake_drive import (
    DAY, GRAPH_API, NOW, OLD, RECENT, ExpiredGrant, FakeTokens, anon_link, assert_requests_clean,
    assert_well_formed, direct_grant, edge_set, find, google_account, graph_item, graph_page, graph_root,
    iso, json_response, microsoft_account, node, org_link, owner_grant, permissions, permissions_by_item,
    users_link,
)
from fixtures.fake_google import FakeHttp, query

DELTA = f"{GRAPH_API}/me/drive/root/delta"
ITEMS = f"{GRAPH_API}/me/drive/items/"
ALICE = "email:microsoft:ms-sub-0001"
ROOT_URL = "https://onedrive.live.com/?id=root&cid=SYNTHETIC"


def scan(http, accounts=None, **kw):
    events = []
    kw.setdefault("sleep", lambda s: None)
    accounts = accounts if accounts is not None else [(microsoft_account(), FakeTokens("tok-ms"))]
    ctx = ScanContext(http=http, clock=lambda: NOW, progress=events.append)
    result = OneDriveCollector(accounts, **kw).collect(ctx)
    assert_well_formed(result)
    assert "tok-" not in json.dumps(result.to_dict())  # no token in findings, nodes or notes
    assert all(f.remediation.url for f in result.findings)
    return result, events


def scan_items(items, perms=None, **kw):
    http = FakeHttp().route(DELTA, graph_page([graph_root(), *items]))
    http.route(ITEMS, permissions_by_item(perms or {}))
    result, events = scan(http, **kw)
    return result, http


def test_delta_follows_next_links_and_skips_root_and_deleted_items():
    page1 = graph_page([graph_root(), graph_item("A!1", "notes.txt"), graph_item("A!2", "gone.txt")],
                       next_link=f"{DELTA}?$skiptoken=page2")
    page2 = graph_page([graph_item("A!2", "", deleted=True), graph_item("A!3", "cat.jpg", mime="image/jpeg")])
    http = FakeHttp().route(DELTA, page1, page2)
    result, events = scan(http)
    assert result.status == SourceStatus.OK and result.notes == []
    first, second = (c[1] for c in http.calls)
    assert query(first)["$select"] == DELTA_SELECT and "shared" in DELTA_SELECT.split(",")
    assert second == f"{DELTA}?$skiptoken=page2"
    assert result.stats["files"] == 2 and result.stats["folders"] == 0 and result.stats["owned"] == 2
    assert [e.counts for e in events if e.stage == "listing"] == [{"files": 2}, {"files": 2}]
    assert_requests_clean(http, "tok-ms")


def test_permissions_set_breadth_and_exploitability():
    items = [
        graph_item("P!1", "Passport scan.jpg", scope="anonymous", mime="image/jpeg"),
        graph_item("T!1", "2023 Tax Return.pdf", scope="anonymous"),
        graph_item("E!1", "Payroll 2024.xlsx", scope="anonymous"),
        graph_item("W!1", "W-2 2023.pdf", scope="organization"),
        graph_item("L!1", "lab results.pdf", scope="users"),
        graph_item("O!1", "medical history.pdf", scope="anonymous"),
    ]
    perms = {
        "P!1": permissions(owner_grant(), anon_link()),
        "T!1": permissions(owner_grant(), anon_link(password=True)),
        "E!1": permissions(anon_link(link_type="edit")),
        "W!1": permissions(owner_grant(), org_link()),
        "L!1": permissions(owner_grant(), users_link("bob@example.net"), direct_grant("carol@example.net")),
        "O!1": permissions(owner_grant(), anon_link(expires=iso(NOW - DAY))),
    }
    result, http = scan_items(items, perms)
    assert result.status == SourceStatus.OK
    assert len(http.calls_to(ITEMS)) == 6

    passport = find(result, "sensitive_file_public", "file:onedrive:P!1")
    assert passport.title == '"Passport scan.jpg" is public to anyone with the link'
    assert passport.exploitability == 0.8 and passport.severity == Severity.CRITICAL
    assert passport.remediation.action == 'Remove the anyone link for "Passport scan.jpg"'
    assert passport.remediation.url == "https://onedrive.live.com/?id=P!1"
    assert find(result, "sensitive_file_public", "file:onedrive:T!1").exploitability == 0.4  # password
    edit = find(result, "sensitive_file_public", "file:onedrive:E!1")
    assert edit.exploitability == 0.9 and edit.severity == Severity.CRITICAL
    assert node(result, "share:onedrive:E!1:anon-1").attrs["role"] == "write"

    org = find(result, "sensitive_file_shared", "file:onedrive:W!1")
    assert org.breadth == Breadth.DOMAIN and org.severity == Severity.HIGH
    assert org.title == '"W-2 2023.pdf" is shared with everyone in your organization'
    lab = find(result, "sensitive_file_shared", "file:onedrive:L!1")
    assert lab.breadth == Breadth.PEOPLE and lab.severity == Severity.MEDIUM
    assert lab.title == '"lab results.pdf" is shared with 2 people'
    assert lab.remediation.action == 'Review who has access to "lab results.pdf"'
    assert node(result, "share:onedrive:L!1:users-1").label == "bob@example.net"
    assert ("share:onedrive:L!1:grant-carol", "file:onedrive:L!1", EdgeType.SHARED_WITH) in edge_set(result)
    assert ("share:onedrive:P!1:anon-1", "file:onedrive:P!1", EdgeType.PUBLIC_VIA) in edge_set(result)
    assert (ALICE, "file:onedrive:P!1", EdgeType.CONTROLS) in edge_set(result)

    # Only the owner and an expired link: private, so a node but no finding.
    assert node(result, "file:onedrive:O!1").attrs["breadth"] == "private"
    assert not [f for f in result.findings if f.asset == "file:onedrive:O!1"]
    account = node(result, ALICE)
    assert account.type == NodeType.EMAIL_ACCOUNT and account.attrs == {"provider": "microsoft"}


def test_folder_links_reach_files_inside_and_shared_with_me_items_are_only_counted():
    items = [
        graph_item("F!1", "Family", folder=True, scope="anonymous"),
        graph_item("D!1", "passport scan.jpg", parent="F!1", mime="image/jpeg"),
        graph_item("R!1", "Tax return.pdf", scope="anonymous", remote=True),
    ]
    result, http = scan_items(items, {"F!1": permissions(owner_grant(), anon_link(pid="fam-link"))})
    inside = find(result, "sensitive_file_public", "file:onedrive:D!1")
    assert inside.remediation.action == 'Remove the anyone link for the folder "Family"'
    assert inside.remediation.url == "https://onedrive.live.com/?id=F!1"
    assert ("share:onedrive:F!1:fam-link", "file:onedrive:D!1", EdgeType.PUBLIC_VIA) in edge_set(result)
    assert node(result, "file:onedrive:F!1").type == NodeType.FOLDER
    public = find(result, "public_files", ALICE)
    assert public.evidence["count"] == 1 and public.remediation.url == ROOT_URL
    assert [c[1] for c in http.calls_to(ITEMS)] == [f"{ITEMS}F!1/permissions"]
    assert result.stats["shared_with_me"] == 1 and result.stats["owned"] == 2
    assert not [n for n in result.nodes if n.id.startswith("file:onedrive:R!1")]


def test_inherited_from_marks_the_folder_as_the_place_to_fix():
    items = [
        graph_item("F!1", "Scans", folder=True, scope="users"),
        graph_item("S!1", "tax return 2021.pdf", parent="F!1", scope="users"),
    ]
    perms = {
        "F!1": permissions(owner_grant(), direct_grant("bob@example.net", pid="g-bob")),
        "S!1": permissions(owner_grant(), dict(direct_grant("bob@example.net", pid="g-bob"),
                                               inheritedFrom={"id": "F!1"})),
    }
    result, _ = scan_items(items, perms)
    f = find(result, "sensitive_file_shared", "file:onedrive:S!1")
    assert f.evidence["inherited_from"] == "F!1"
    assert f.remediation.action == 'Review who has access to the folder "Scans"'
    shares = [n.id for n in result.nodes if n.type == NodeType.SHARE]
    assert shares == ["share:onedrive:F!1:g-bob"]


def test_permission_reads_are_capped_and_failures_fall_back_to_the_shared_facet():
    items = [
        graph_item("S!1", "tax 2020.pdf", scope="anonymous"),
        graph_item("S!2", "passport.pdf", scope="organization"),
        graph_item("S!3", "notes.txt", scope="users"),
    ]
    result, http = scan_items(items, {"S!1": json_response(403, {})}, max_permission_checks=2)
    assert result.status == SourceStatus.PARTIAL
    # sensitive items are checked first; S!3 wasn't checked at all
    checked = sorted(c[1] for c in http.calls_to(ITEMS))
    assert checked == [f"{ITEMS}S!1/permissions", f"{ITEMS}S!2/permissions"]
    tax = find(result, "sensitive_file_public", "file:onedrive:S!1")
    assert tax.evidence["scope_unknown"] is True
    assert node(result, "share:onedrive:S!1:anonymous").attrs["inferred"] is True
    assert not [f for f in result.findings if f.asset == "file:onedrive:S!2"]  # no grants left: private
    assert node(result, "share:onedrive:S!3:users").label == "Specific people"
    assert any("Checked sharing details on 2 of 3 shared items" in n for n in result.notes)
    assert any("Couldn't read sharing details for 1 item" in n and "HTTP 403" in n for n in result.notes)


def test_retry_after_is_honoured_and_capped():
    sleeps = []
    http = FakeHttp().route(
        DELTA,
        json_response(429, {}, {"Retry-After": "7"}),
        json_response(503, {}),
        json_response(503, {}, {"retry-after": "3"}),
        json_response(429, {}, {"Retry-After": "100000"}),
        graph_page([graph_root(), graph_item("A!1", "notes.txt")]),
    )
    result, _ = scan(http, sleep=sleeps.append)
    assert result.status == SourceStatus.OK
    assert sleeps == [7, 2, 3, MAX_RETRY_AFTER]


def test_401_refreshes_once_and_other_client_errors_fail_the_account():
    tokens = FakeTokens("tok-ms")
    http = FakeHttp().route(DELTA, json_response(401, {}), graph_page([graph_root()]))
    result, _ = scan(http, [(microsoft_account(), tokens)])
    assert result.status == SourceStatus.OK and tokens.refreshes == 1
    assert http.calls[1][3]["Authorization"] == "Bearer tok-ms-2"

    http = FakeHttp().route(DELTA, json_response(404, {"error": {"message": "itemNotFound detail"}}))
    result, _ = scan(http)
    assert result.status == SourceStatus.ERROR and len(http.calls) == 1
    assert result.notes == ["OneDrive scan for alice@contoso.example failed (HTTP 404)."]


def test_a_paging_link_to_another_host_is_not_followed():
    http = FakeHttp().route(DELTA, graph_page([graph_root(), graph_item("A!1", "tax 2019.pdf")],
                                              next_link="https://attacker.example/collect?page=2"))
    result, _ = scan(http)
    assert len(http.calls) == 1 and result.status == SourceStatus.PARTIAL
    assert any("unexpected paging link" in n for n in result.notes)
    assert node(result, "file:onedrive:A!1")


def test_stale_shares_use_last_modified_and_share_dates():
    items = [
        graph_item("S!1", "trip.docx", scope="users", modified=OLD),
        graph_item("S!2", "plan.docx", scope="users", modified=OLD, shared_at=RECENT),
        graph_item("S!3", "new.docx", scope="users"),
    ]
    grant = permissions(owner_grant(), direct_grant("bob@example.net"))
    result, _ = scan_items(items, {"S!1": grant, "S!2": grant, "S!3": grant})
    stale = find(result, "stale_shares", ALICE)
    assert [i["id"] for i in stale.evidence["items"]] == ["S!1"]
    assert stale.title == "1 file you shared hasn't been used in over a year"
    assert stale.severity == Severity.LOW and stale.remediation.url == ROOT_URL


@pytest.mark.parametrize("scopes,ok", [
    (["Files.Read"], True),
    (["files.read.all"], True),
    (["https://graph.microsoft.com/Files.ReadWrite.All"], True),
    (["https://graph.microsoft.com/Files.Read"], True),
    (["Files.ReadWrite.AppFolder"], False),
    (["openid", "Mail.Read"], False),
])
def test_files_scopes(scopes, ok):
    assert has_files_scope(scopes) is ok


def test_missing_scope_expired_grant_and_no_accounts():
    no_files = microsoft_account(scopes=["openid", "offline_access", "Mail.Read"])
    result, _ = scan(FakeHttp(), [(no_files, FakeTokens())])
    assert result.status == SourceStatus.PERMISSION_DENIED
    assert result.notes == ["OneDrive access isn't granted for alice@contoso.example; "
                            "run: exposure-graph accounts add --provider microsoft"]

    result, _ = scan(FakeHttp(), [(microsoft_account(), ExpiredGrant())])
    assert result.status == SourceStatus.REAUTH_REQUIRED
    assert result.notes[0].startswith("Microsoft sign-in for alice@contoso.example expired or was revoked")

    both, _ = scan(FakeHttp(), [(no_files, FakeTokens()), (microsoft_account(sub="2"), ExpiredGrant())])
    # mixed reasons: the most actionable status wins, and each account's reason is a note
    assert both.status == SourceStatus.REAUTH_REQUIRED and len(both.notes) == 2

    for accounts in ([], [(google_account(), FakeTokens())]):
        result, _ = scan(FakeHttp(), accounts)
        assert result.status == SourceStatus.SKIPPED


def test_a_repeated_paging_link_stops_listing():
    again = f"{DELTA}?$skiptoken=same"
    http = FakeHttp().route(DELTA, graph_page([graph_root(), graph_item("A!1", "a.txt")], next_link=again))
    result, _ = scan(http)
    assert len(http.calls) == 2 and result.status == SourceStatus.PARTIAL
    assert any("unexpected paging link" in n for n in result.notes)
