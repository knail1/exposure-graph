import json

import pytest

from exposure_graph.collectors.gdrive import (
    CONNECTIONS_URL, LIST_FIELDS, MY_DRIVE_URL, THIRD_PARTY_NOTE, GoogleDriveCollector, has_drive_scope,
)
from exposure_graph.graph.model import EdgeType, NodeType
from exposure_graph.model import Breadth, Effort, ScanContext, Severity, SourceStatus
from fixtures.fake_drive import (
    DAY, DRIVE_API, NOW, OLD, RECENT, ExpiredGrant, FakeTokens, anyone, assert_requests_clean,
    assert_well_formed, domain, drive_file, drive_folder, drive_page, edge_set, find, google_account, iso,
    json_response, microsoft_account, node, user,
)
from fixtures.fake_google import FakeHttp, query

FILES = f"{DRIVE_API}/files?"
ALICE = "email:google:100000000000000000001"


def scan(http, accounts, **kw):
    events = []
    kw.setdefault("sleep", lambda s: None)
    ctx = ScanContext(http=http, clock=lambda: NOW, progress=events.append)
    result = GoogleDriveCollector(accounts, **kw).collect(ctx)
    assert_well_formed(result)
    assert "tok-" not in json.dumps(result.to_dict())  # no token in findings, nodes or notes
    assert all(f.remediation.url for f in result.findings)
    return result, events


def scan_files(*files, **kw):
    http = FakeHttp().route(FILES, drive_page(files))
    return scan(http, [(google_account(), FakeTokens("tok-alice"))], **kw)[0]


def test_lists_every_page_with_a_metadata_field_mask():
    http = FakeHttp().route(
        FILES,
        drive_page([drive_file("f1", "notes.txt")], next_token="p2"),
        drive_page([drive_file("f2", "beach.jpg", mime="image/jpeg")]),
    )
    result, events = scan(http, [(google_account(), FakeTokens("tok-alice"))])
    assert result.status == SourceStatus.OK
    first, second = (query(c[1]) for c in http.calls_to(FILES))
    assert first == {"pageSize": "1000", "q": "trashed = false", "spaces": "drive", "corpora": "user",
                     "fields": LIST_FIELDS}
    assert second["pageToken"] == "p2"
    assert [e.counts for e in events if e.stage == "listing"] == [{"files": 1}, {"files": 2}]
    assert result.stats["files"] == 2 and result.stats["owned"] == 2 and result.stats["shared"] == 0
    assert result.findings == []
    assert THIRD_PARTY_NOTE in result.notes and CONNECTIONS_URL in THIRD_PARTY_NOTE
    assert_requests_clean(http, "tok-alice")


def test_sensitive_public_files_rank_by_discoverability_and_link_to_the_fix():
    result = scan_files(
        drive_file("tax", "2023 Tax Return.pdf", anyone()),
        drive_file("pp", "Passport scan.jpg", anyone(discoverable=True), mime="image/jpeg"),
    )
    tax = find(result, "sensitive_file_public", "file:gdrive:tax")
    assert tax.title == '"2023 Tax Return.pdf" is public to anyone with the link'
    assert (tax.sensitivity, tax.breadth, tax.exploitability) == (0.8, Breadth.PUBLIC, 0.8)
    assert tax.severity == Severity.HIGH
    assert tax.remediation.action == 'Turn off link sharing for "2023 Tax Return.pdf"'
    assert tax.remediation.url == "https://drive.google.com/file/d/tax/view"
    assert tax.remediation.effort == Effort.LOW
    assert tax.evidence["labels"] == ["financial"] and tax.evidence["account"] == "alice@example.com"

    passport = find(result, "sensitive_file_public", "file:gdrive:pp")
    assert passport.title == '"Passport scan.jpg" is public and can be found by searching'
    assert passport.exploitability == 1.0 and passport.severity == Severity.CRITICAL

    edges = edge_set(result)
    assert (ALICE, "file:gdrive:tax", EdgeType.CONTROLS) in edges
    assert ("share:gdrive:tax:anyoneWithLink", "file:gdrive:tax", EdgeType.PUBLIC_VIA) in edges
    share = node(result, "share:gdrive:tax:anyoneWithLink")
    assert share.type == NodeType.SHARE and share.label == "Anyone with the link"
    assert share.attrs == {"breadth": "public", "role": "reader", "discoverable": False, "expires": None}
    f = node(result, "file:gdrive:tax")
    assert f.type == NodeType.FILE and f.label == "2023 Tax Return.pdf"
    assert f.attrs["breadth"] == "public" and f.attrs["sensitivity"] == 0.8 and f.attrs["size"] == 2048
    assert f.attrs["mime"] == "application/pdf" and f.attrs["modified"] == pytest.approx(NOW - 10 * DAY)
    account = node(result, ALICE)
    assert account.type == NodeType.EMAIL_ACCOUNT and account.label == "alice@example.com"
    assert account.attrs == {"provider": "google"}
    assert result.stats["public"] == 2 and result.stats["sensitive"] == 2


def test_domain_and_people_shares_and_private_sensitive_files():
    result = scan_files(
        drive_file("w2", "W-2 2023.pdf", domain("example.org")),
        drive_file("lab", "lab_results_june.pdf", user("bob@example.net"),
                   user("carol@example.net", "writer")),
        drive_file("key", "id_rsa", mime="application/octet-stream"),
        drive_file("doc", "meeting notes.docx", user("bob@example.net")),
    )
    w2 = find(result, "sensitive_file_shared", "file:gdrive:w2")
    assert w2.title == '"W-2 2023.pdf" is shared with everyone at example.org'
    assert w2.breadth == Breadth.DOMAIN and w2.severity == Severity.HIGH
    lab = find(result, "sensitive_file_shared", "file:gdrive:lab")
    assert lab.title == '"lab_results_june.pdf" is shared with 2 people'
    assert lab.breadth == Breadth.PEOPLE and lab.severity == Severity.MEDIUM
    assert lab.remediation.action == 'Review who has access to "lab_results_june.pdf"'

    # A sensitive file nobody else can open is in the graph, without a finding.
    assert node(result, "file:gdrive:key").attrs["breadth"] == "private"
    assert (ALICE, "file:gdrive:key", EdgeType.CONTROLS) in edge_set(result)
    assert not [f for f in result.findings if f.asset == "file:gdrive:key"]
    # An ordinary file shared with a person is in the graph, without a finding.
    assert ("share:gdrive:doc:perm-bob", "file:gdrive:doc", EdgeType.SHARED_WITH) in edge_set(result)
    assert node(result, "share:gdrive:doc:perm-bob").label == "bob@example.net"
    assert len(result.findings) == 2


def test_folder_sharing_reaches_files_inside_and_the_fix_points_at_the_folder():
    result = scan_files(
        drive_folder("fam", "Family", anyone()),
        # Drive copies the folder's link permission onto the file, with the same id.
        drive_file("pp", "Passport scan.jpg", anyone(), mime="image/jpeg", parents=("fam",)),
        drive_folder("old", "Old", parents=("fam",)),
        drive_file("bc", "birth certificate.pdf", parents=("old",)),
        drive_file("ph", "beach.jpg", mime="image/jpeg", parents=("fam",)),
    )
    for fid in ("pp", "bc"):
        f = find(result, "sensitive_file_public", f"file:gdrive:{fid}")
        assert f.breadth == Breadth.PUBLIC
        assert f.remediation.action == 'Turn off link sharing for the folder "Family"'
        assert f.remediation.url == "https://drive.google.com/drive/folders/fam"
        assert f.evidence["inherited_from"] == "fam" and f.evidence["inherited_from_name"] == "Family"
        link = ("share:gdrive:fam:anyoneWithLink", f"file:gdrive:{fid}", EdgeType.PUBLIC_VIA)
        assert link in edge_set(result)
    ids = {n.id for n in result.nodes}
    assert "share:gdrive:pp:anyoneWithLink" not in ids  # one share node for the folder's link
    assert node(result, "file:gdrive:fam").type == NodeType.FOLDER
    assert "file:gdrive:ph" not in ids and "file:gdrive:old" not in ids  # ordinary, not shared directly

    public = find(result, "public_files", ALICE)
    assert public.title == "3 files and folders are public to anyone with the link"
    assert public.evidence["count"] == 3 and public.evidence["folders"] == 2 and public.evidence["links"] == 1
    assert public.evidence["items"][0]["id"] == "fam"  # directly shared first
    assert public.severity == Severity.LOW and public.remediation.url == MY_DRIVE_URL
    assert result.stats["public"] == 5 and result.stats["folders"] == 2


def test_files_shared_with_me_are_only_counted():
    result = scan_files(drive_file("x", "Tax return 2022.pdf", anyone(), owned=False))
    assert result.findings == [] and [n.id for n in result.nodes] == [ALICE]
    assert result.stats["shared_with_me"] == 1 and result.stats["owned"] == 0


def test_shared_file_without_a_permission_list_counts_as_people_with_unknown_scope():
    result = scan_files(drive_file("m", "medical records.pdf", permissions=False, shared=True))
    f = find(result, "sensitive_file_shared", "file:gdrive:m")
    assert f.breadth == Breadth.PEOPLE and f.evidence["scope_unknown"] is True
    assert f.title == '"medical records.pdf" is shared with other people'
    assert node(result, "share:gdrive:m:unknown").attrs["inferred"] is True


def test_expired_deleted_and_self_permissions_are_ignored():
    gone = dict(user("bob@example.net"), deleted=True)
    result = scan_files(drive_file("p", "passport.pdf", anyone(expires=iso(NOW - DAY)), gone,
                                   user("alice@example.com", "writer")))
    assert result.findings == []
    assert node(result, "file:gdrive:p").attrs["breadth"] == "private"


def test_stale_shares_roll_up_per_account():
    result = scan_files(
        drive_file("t", "trip plan.docx", user("bob@example.net"), modified=OLD, viewed=OLD),
        drive_folder("pf", "Party photos", anyone(), modified=OLD, viewed=None),
        drive_file("b", "budget draft.docx", user("bob@example.net"), modified=OLD, viewed=RECENT),
        drive_file("n", "old notes.txt", modified=OLD, viewed=OLD),
    )
    stale = find(result, "stale_shares", ALICE)
    assert {i["id"] for i in stale.evidence["items"]} == {"t", "pf"} and stale.evidence["count"] == 2
    assert stale.title == "2 files and folders you shared haven't been used in over a year"
    assert stale.breadth == Breadth.PUBLIC and stale.severity == Severity.LOW

    sensitive = scan_files(drive_file("x", "Taxes 2019.pdf", anyone(), modified=OLD, viewed=OLD))
    assert find(sensitive, "stale_shares", ALICE).severity == Severity.MEDIUM


def test_per_file_findings_stop_at_50_and_the_rest_roll_up():
    result = scan_files(*[drive_file(f"t{i:02d}", f"tax return {i:02d}.pdf", anyone()) for i in range(53)])
    assert len([f for f in result.findings if f.exposure_type == "sensitive_file_public"]) == 50
    more = find(result, "more_sensitive_files_shared", ALICE)
    assert more.title == "3 more sensitive files are shared beyond your account"
    assert more.evidence["count"] == 3 and more.remediation.url == MY_DRIVE_URL
    assert len([n for n in result.nodes if n.type == NodeType.FILE]) == 53


def test_401_refreshes_the_token_once_then_retries():
    tokens = FakeTokens("tok-alice")
    http = FakeHttp().route(FILES, json_response(401, {}), drive_page([drive_file("f", "a.txt")]))
    result, _ = scan(http, [(google_account(), tokens)])
    assert result.status == SourceStatus.OK and tokens.refreshes == 1
    assert http.calls[1][3]["Authorization"] == "Bearer tok-alice-2"


def test_rate_limits_and_server_errors_back_off_then_succeed():
    sleeps = []
    rate = json_response(403, {"error": {"errors": [{"reason": "rateLimitExceeded"}]}})
    http = FakeHttp().route(FILES, json_response(429, {}), json_response(503, {}), rate,
                            drive_page([drive_file("f", "a.txt")]))
    result, _ = scan(http, [(google_account(), FakeTokens())], sleep=sleeps.append)
    assert result.status == SourceStatus.OK and sleeps == [1, 2, 4]


def test_persistent_errors_fail_the_account_with_the_status_code_only():
    sleeps = []
    http = FakeHttp().route(FILES, json_response(500, {"error": {"message": "internal detail xyz"}}))
    result, _ = scan(http, [(google_account(), FakeTokens())], sleep=sleeps.append)
    assert sleeps == [1, 2, 4, 8, 16] and len(http.calls) == 6
    assert result.status == SourceStatus.ERROR
    assert result.notes == ["Google Drive scan for alice@example.com failed (HTTP 500)."]


def test_permission_errors_are_not_retried():
    denied = json_response(403, {"error": {"errors": [{"reason": "insufficientPermissions"}]}})
    http = FakeHttp().route(FILES, denied)
    result, _ = scan(http, [(google_account(), FakeTokens())])
    assert result.status == SourceStatus.PERMISSION_DENIED and len(http.calls) == 1
    assert "HTTP 403" in result.notes[0]
    assert "exposure-graph accounts grant alice@example.com drive" in result.notes[0]


def test_network_errors_degrade_instead_of_raising():
    def unreachable(method, url, form, headers):
        raise OSError("connection refused")

    result, _ = scan(FakeHttp().route(FILES, unreachable), [(google_account(), FakeTokens())])
    assert result.status == SourceStatus.ERROR and "couldn't be reached" in result.notes[0]


def test_a_failure_on_a_later_page_keeps_what_was_listed():
    http = FakeHttp().route(FILES, drive_page([drive_file("t", "tax 2020.pdf", anyone())], next_token="p2"),
                            json_response(404, {}))
    result, _ = scan(http, [(google_account(), FakeTokens())])
    assert result.status == SourceStatus.PARTIAL
    assert find(result, "sensitive_file_public", "file:gdrive:t")
    assert any("HTTP 404" in n and "Results cover only" in n for n in result.notes)


def test_max_files_stops_listing_and_says_so():
    page = drive_page([drive_file(f"f{i}", f"n{i}.txt") for i in range(3)], next_token="p2")
    http = FakeHttp().route(FILES, page)
    result, _ = scan(http, [(google_account(), FakeTokens())], max_files=2)
    assert result.status == SourceStatus.PARTIAL and len(http.calls) == 1
    assert result.stats["files"] == 2
    stopped = "Stopped after 2 items in alice@example.com's Google Drive"
    assert any(n.startswith(stopped) for n in result.notes)


def test_account_without_drive_scope_is_skipped_with_the_grant_command():
    http = FakeHttp()
    account = google_account(scopes=["openid", "email", "https://www.googleapis.com/auth/gmail.readonly"])
    result, _ = scan(http, [(account, FakeTokens())])
    assert result.status == SourceStatus.PERMISSION_DENIED and http.calls == []
    assert result.notes == ["Drive access isn't granted for alice@example.com; "
                            "run: exposure-graph accounts grant alice@example.com drive"]


@pytest.mark.parametrize("scope,ok", [
    ("https://www.googleapis.com/auth/drive.metadata.readonly", True),
    ("https://www.googleapis.com/auth/drive.readonly", True),
    ("https://www.googleapis.com/auth/drive", True),
    ("drive.metadata.readonly", True),
    ("https://www.googleapis.com/auth/drive.file", False),
    ("https://www.googleapis.com/auth/gmail.readonly", False),
])
def test_drive_scopes(scope, ok):
    assert has_drive_scope(["openid", scope]) is ok


def test_an_expired_grant_marks_that_account_and_the_others_still_run():
    bob = google_account("bob@example.com", sub="2")
    http = FakeHttp().route(FILES, drive_page([drive_file("t", "taxes 2021.pdf", anyone())]))
    result, _ = scan(http, [(google_account(), ExpiredGrant()), (bob, FakeTokens("tok-bob"))])
    assert result.status == SourceStatus.PARTIAL
    expired = "Google sign-in for alice@example.com expired or was revoked"
    assert any(n.startswith(expired) for n in result.notes)
    assert not any("refresh token" in n for n in result.notes)
    assert find(result, "sensitive_file_public", "file:gdrive:t").evidence["account"] == "bob@example.com"
    assert node(result, "email:google:2").label == "bob@example.com"
    assert_requests_clean(http, "tok-bob")

    alone, _ = scan(FakeHttp(), [(google_account(), ExpiredGrant())])
    assert alone.status == SourceStatus.REAUTH_REQUIRED and THIRD_PARTY_NOTE not in alone.notes


def test_several_accounts_use_their_own_tokens_and_sum_their_counts():
    pages = {
        "Bearer tok-alice-1": drive_page([drive_file("a1", "passport.pdf", anyone())]),
        "Bearer tok-bob-1": drive_page([drive_file("b1", "notes.txt"), drive_file("b2", "w9.pdf", anyone())]),
    }
    http = FakeHttp().route(FILES, lambda m, url, f, headers: pages[headers["Authorization"]])
    bob = google_account("bob@example.com", sub="2")
    result, events = scan(http, [(google_account(), FakeTokens("tok-alice")), (bob, FakeTokens("tok-bob"))])
    assert result.status == SourceStatus.OK and result.stats["files"] == 3
    assert {f.asset for f in result.findings} == {"file:gdrive:a1", "file:gdrive:b2"}
    assert [e.counts["files"] for e in events] == [1, 3]
    assert result.notes == [THIRD_PARTY_NOTE]


def test_no_google_accounts_means_skipped():
    for accounts in ([], [(microsoft_account(), FakeTokens())]):
        result, _ = scan(FakeHttp(), accounts)
        assert result.status == SourceStatus.SKIPPED and result.findings == [] and result.nodes == []


def test_a_repeated_page_token_stops_listing():
    http = FakeHttp().route(FILES, drive_page([drive_file("f", "a.txt")], next_token="p2"))
    result, _ = scan(http, [(google_account(), FakeTokens())])
    assert len(http.calls) == 2 and result.status == SourceStatus.PARTIAL
    assert any("repeated a page" in n for n in result.notes)


def test_roll_ups_are_summaries_not_attack_path_entries():
    result = scan_files(
        *[drive_file(f"t{i:02d}", f"tax return {i:02d}.pdf", anyone()) for i in range(52)],
        drive_file("pic", "beach.jpg", anyone()),
        drive_file("old", "trip plan.docx", user("bob@example.net"), modified=OLD, viewed=OLD),
    )
    for exposure_type in ("more_sensitive_files_shared", "public_files", "stale_shares"):
        assert find(result, exposure_type, ALICE).entry_points == (), exposure_type
    per_file = [f for f in result.findings if f.exposure_type == "sensitive_file_public"]
    assert per_file and all(f.entry_points is None for f in per_file)  # the file, reached via its link


def test_mixed_account_failures_settle_on_the_most_actionable_status():
    from exposure_graph.collectors.gdrive import settle
    from exposure_graph.model import CollectorResult

    def settled(*outcomes):
        result = CollectorResult("gdrive")
        settle(result, list(outcomes))
        return result.status

    S = SourceStatus
    assert settled(S.ERROR, S.REAUTH_REQUIRED, S.PERMISSION_DENIED) == S.REAUTH_REQUIRED
    assert settled(S.ERROR, S.PERMISSION_DENIED) == S.PERMISSION_DENIED
    assert settled(S.ERROR, S.ERROR) == S.ERROR
    assert settled(S.OK, S.REAUTH_REQUIRED) == S.OK  # one account worked; notes carry the other
