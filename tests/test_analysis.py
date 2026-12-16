"""Graph builder, scoring, attack paths, profile, diff and the scan orchestrator,
on a synthetic scenario that mirrors README "How it works": a leaked password that
is reused for the Google account, which controls a mailbox and a Drive holding a
publicly linked tax return."""

import pytest

from exposure_graph.auth.accounts import MemoryBackend
from exposure_graph.graph.builder import PERSON_ID, build_graph
from exposure_graph.graph.model import Edge, EdgeType, Node, NodeType
from exposure_graph.graph.paths import find_attack_paths, foothold_likelihood
from exposure_graph.graph.scoring import exposure_score, node_values
from exposure_graph.model import (
    Breadth, CollectorResult, Effort, Finding, Remediation, ScanContext, SourceStatus,
)
from exposure_graph.report.diff import diff_profiles
from exposure_graph.report.profile import PROFILE_SCHEMA, build_profile, top_fixes
from exposure_graph.scan import scan
from exposure_graph.store import ProfileStore

EMAIL = "email:google:1"
CRED_SPOTIFY = "credential:chrome:Default:spotify.com"
CRED_GOOGLE = "credential:chrome:Default:google.com"
TAX = "file:gdrive:f1"
SHARE = "share:gdrive:f1:p1"
DEVICE = "device:test"


def gmail_result():
    nodes = [Node(EMAIL, NodeType.EMAIL_ACCOUNT, "alice@example.com")]
    edges = []
    for d in ("spotify.com", "chase.com", "google.com", "netflix.com"):
        nodes.append(Node(f"service:{d}", NodeType.SERVICE_ACCOUNT, d))
        edges.append(Edge(EMAIL, f"service:{d}", EdgeType.RECOVERS))
    sensitive_mail = Finding(
        "gmail", "sensitive_mail", "About 12 emails look like bank documents", EMAIL, 0.8,
        Breadth.PRIVATE, 0.7, Remediation("Delete these emails", "https://mail.google.com/", Effort.MEDIUM),
        key="financial")
    return CollectorResult("gmail", findings=[sensitive_mail], nodes=nodes, edges=edges,
                           stats={"messages_scanned": 40})


def chrome_result():
    profile = "browser_profile:chrome:Default"
    nodes = [
        Node(DEVICE, NodeType.DEVICE, "This Mac"),
        Node(profile, NodeType.BROWSER_PROFILE, "Person 1"),
        Node(CRED_SPOTIFY, NodeType.CREDENTIAL, "spotify.com", {"leaked": True, "reused": True}),
        Node(CRED_GOOGLE, NodeType.CREDENTIAL, "google.com", {"reused": True}),
        Node("service:spotify.com", NodeType.SERVICE_ACCOUNT, "spotify.com"),
        Node("service:google.com", NodeType.SERVICE_ACCOUNT, "google.com"),
    ]
    edges = [
        Edge(DEVICE, profile, EdgeType.CONTROLS),
        Edge(profile, CRED_SPOTIFY, EdgeType.STORES),
        Edge(profile, CRED_GOOGLE, EdgeType.STORES),
        Edge(CRED_SPOTIFY, "service:spotify.com", EdgeType.AUTHENTICATES),
        Edge(CRED_GOOGLE, "service:google.com", EdgeType.AUTHENTICATES),
        Edge(CRED_SPOTIFY, CRED_GOOGLE, EdgeType.REUSED_ACROSS),
        Edge(CRED_GOOGLE, CRED_SPOTIFY, EdgeType.REUSED_ACROSS),
    ]
    leaked = Finding(
        "chrome", "leaked_password", "Your saved password for spotify.com was found in a data breach",
        CRED_SPOTIFY, 0.8, Breadth.PUBLIC, 1.0,
        Remediation("Change your password for spotify.com", "chrome://password-manager/checkup"))
    reused = Finding(
        "chrome", "reused_passwords", "2 saved passwords are reused", profile, 0.7, Breadth.DOMAIN, 0.6,
        Remediation("Make each reused password unique", "chrome://password-manager/checkup", Effort.MEDIUM),
        key="Default", entry_points=(CRED_SPOTIFY, CRED_GOOGLE))
    return CollectorResult("chrome", findings=[leaked, reused], nodes=nodes, edges=edges)


def drive_result():
    nodes = [
        Node(EMAIL, NodeType.EMAIL_ACCOUNT, "alice@example.com"),
        Node(TAX, NodeType.FILE, "2023 Tax Return.pdf", {"sensitivity": 0.8}),
        Node(SHARE, NodeType.SHARE, "Anyone with the link", {"breadth": "public"}),
    ]
    edges = [Edge(EMAIL, TAX, EdgeType.CONTROLS), Edge(SHARE, TAX, EdgeType.PUBLIC_VIA)]
    public = Finding(
        "gdrive", "sensitive_file_public", '"2023 Tax Return.pdf" is public to anyone with the link',
        TAX, 0.8, Breadth.PUBLIC, 0.8, Remediation("Turn off link sharing for 2023 Tax Return.pdf",
                                                   "https://drive.google.com/file/d/f1/view"))
    return CollectorResult("gdrive", findings=[public], nodes=nodes, edges=edges)


def macos_result(filevault_off=True):
    findings = []
    if filevault_off:
        findings.append(Finding(
            "macos", "filevault_off", "Disk encryption (FileVault) is off", DEVICE, 0.9, Breadth.LOCAL, 0.9,
            Remediation("Turn on FileVault", "x-apple.systempreferences:com.apple.settings."
                        "PrivacySecurity.extension", Effort.MEDIUM), key="filevault"))
    return CollectorResult("macos", findings=findings, nodes=[Node(DEVICE, NodeType.DEVICE, "This Mac")])


def all_results(**kw):
    return [gmail_result(), chrome_result(), drive_result(), macos_result(**kw)]


def test_builder_links_identity_provider_and_person():
    g, warnings = build_graph(all_results())
    assert warnings == []
    assert any(e.dst == EMAIL and e.type == EdgeType.CONTROLS for e in g.out_edges("service:google.com"))
    assert {e.dst for e in g.out_edges(PERSON_ID)} == {EMAIL, DEVICE}


def test_builder_reports_bad_edges_and_unknown_assets():
    bad = CollectorResult("x", edges=[Edge("nope:1", "nope:2", EdgeType.CONTROLS)], findings=[Finding(
        "x", "t", "Title", "ghost:1", 0.5, Breadth.LOCAL, 0.5, Remediation("Do it"))])
    g, warnings = build_graph([bad])
    assert "ghost:1" in g and len(warnings) == 2


def test_mailbox_value_compounds_and_cycles_terminate():
    g, _ = build_graph(all_results())
    v = node_values(g)
    assert v[EMAIL] > 0.6 + 0.2  # its own value plus four resettable accounts and a sensitive file
    assert 0 < v[CRED_SPOTIFY] <= 1 and 0 < v[CRED_GOOGLE] <= 1  # reuse cycle handled


def test_footholds():
    leaked, reused = chrome_result().findings
    assert foothold_likelihood(leaked) == 1.0
    assert foothold_likelihood(gmail_result().findings[0]) == 0.0  # private mail is impact, not a way in
    assert foothold_likelihood(macos_result().findings[0]) == pytest.approx(0.54)


def test_attack_path_from_leaked_password_reaches_the_mailbox():
    results = all_results()
    g, _ = build_graph(results)
    findings = [f for r in results for f in r.findings]
    paths = find_attack_paths(g, findings)
    to_mail = [p for p in paths if EMAIL in p.nodes and p.nodes[0] == CRED_SPOTIFY]
    assert to_mail, [p.nodes for p in paths]
    d = to_mail[0].to_dict(g)
    assert d["steps"][0]["node"] == CRED_SPOTIFY and d["steps"][1]["via"] == "reused_across"
    assert "is the same as" in d["summary"] and len(d["steps"]) <= 7
    # never ends on a stepping stone, and never just restates its finding
    assert all(g.nodes[p.nodes[-1]].type != NodeType.CREDENTIAL for p in paths)
    assert not [p for p in paths if p.nodes == [SHARE, TAX]]  # the public-file finding already says this
    assert not [p for p in paths if p.nodes == [CRED_SPOTIFY, "service:spotify.com"]]  # nor the leak


def test_one_step_that_joins_two_exposures_is_a_path():
    """An unencrypted Mac holding a passport scan: the disk finding plus a file it didn't know about."""
    results = all_results()
    passport = "file:icloud:p1"
    results.append(CollectorResult("icloud", nodes=[
        Node(DEVICE, NodeType.DEVICE, "This Mac"),
        Node(passport, NodeType.FILE, "Passport scan.pdf", {"sensitivity": 0.9}),
    ], edges=[Edge(DEVICE, passport, EdgeType.CONTROLS)]))
    g, _ = build_graph(results)
    filevault = macos_result().findings
    paths = find_attack_paths(g, filevault)
    one_step = [p for p in paths if p.nodes == [DEVICE, passport]]
    chrome_paths = find_attack_paths(g, chrome_result().findings)
    via_google = [p for p in chrome_paths if "service:google.com" in p.nodes]
    assert via_google and "your Google account, which controls alice@example.com" in (
        via_google[0].to_dict(g)["summary"])
    assert one_step and one_step[0].to_dict(g)["summary"] == 'This Mac controls "Passport scan.pdf".'


def test_paths_start_where_the_outsider_stands():
    """A finding on a file starts at the public link (share → file → ...), not at the file."""
    results = all_results()
    g, _ = build_graph(results)
    g.add_node(Node("service:irs.gov", NodeType.SERVICE_ACCOUNT, "irs.gov"))
    g.add_edge(Edge(TAX, "service:irs.gov", EdgeType.HAS_ACCESS_TO))  # say the file held a login
    public = [f for f in drive_result().findings]
    paths = find_attack_paths(g, public)
    assert [p.nodes for p in paths] == [[SHARE, TAX, "service:irs.gov"]]
    assert paths[0].to_dict(g)["summary"] == (
        'Anyone with the link opens "2023 Tax Return.pdf", which can read your irs.gov account.')


def test_entry_points_decide_where_paths_start():
    g, _ = build_graph(all_results())
    profile = "browser_profile:chrome:Default"
    camera = Finding("chrome", "sites_with_camera_access", "3 sites can use your camera", profile, 0.5,
                     Breadth.PEOPLE, 0.9, Remediation("Remove camera access"), entry_points=())
    reuse = Finding("chrome", "reused_passwords", "You reuse a password", profile, 1.0, Breadth.PUBLIC, 0.6,
                    Remediation("Make each reused password unique"), entry_points=[CRED_GOOGLE])
    assert find_attack_paths(g, [camera]) == []  # a setting on the profile isn't a way into it
    paths = find_attack_paths(g, [reuse])
    assert paths and {p.nodes[0] for p in paths} == {CRED_GOOGLE}
    assert any(p.nodes[-1] == EMAIL for p in paths)
    assert Finding.from_dict(reuse.to_dict()).entry_points == (CRED_GOOGLE,)
    assert Finding.from_dict(camera.to_dict()).entry_points == ()
    plain = Finding.from_dict({k: v for k, v in reuse.to_dict().items() if k != "entry_points"})
    assert plain.entry_points is None  # profiles saved before this field still load


def test_breach_at_a_site_starts_at_your_saved_password_for_it():
    """A breach notice for spotify.com leaks the password saved for it, which is reused for Google."""
    g, _ = build_graph(all_results())
    breach = Finding("gmail", "breach_notice", "spotify.com reported a data breach", "service:spotify.com",
                     0.7, Breadth.PUBLIC, 0.6, Remediation("Change your spotify.com password"))
    paths = find_attack_paths(g, [breach])
    assert paths and {p.nodes[0] for p in paths} == {CRED_SPOTIFY}
    to_mail = [p for p in paths if p.nodes[-1] == EMAIL]
    assert to_mail and to_mail[0].edges[0] == EdgeType.REUSED_ACROSS
    assert not [p for p in paths if p.nodes == [CRED_SPOTIFY, "service:spotify.com"]]  # restates it


def test_profile_shape_score_and_top_fixes():
    profile = build_profile(all_results(), scan_id="s1", created_at=1000.0)
    assert profile["schema"] == PROFILE_SCHEMA
    assert 0 < profile["score"]["overall"] <= 100
    assert set(profile["score"]["by_source"]) == {"gmail", "chrome", "gdrive", "macos"}
    assert profile["summary"].startswith("Your biggest risk: ")
    fixes = profile["top_fixes"]
    assert 1 <= len(fixes) <= 5 and all(f["impact"] > 0 and 0 < f["share"] <= 100 for f in fixes)
    assert any(f["action"] == "Change your password for spotify.com" for f in fixes)
    assert profile["findings"][0]["risk"] >= profile["findings"][-1]["risk"]
    assert profile["attack_paths"] and profile["key_assets"][0]["node"] in (EMAIL, "service:google.com")
    assert profile["sources"]["gmail"]["stats"] == {"messages_scanned": 40}


def test_fix_shares_add_up_and_survive_saturation():
    results = all_results()
    g, _ = build_graph(results)
    findings = [f for r in results for f in r.findings]
    # Pile on 30 leaked passwords: the score saturates near 100, but shares still rank and sum.
    for i in range(30):
        findings.append(Finding("chrome", "leaked_password", f"Password {i} leaked", CRED_SPOTIFY, 0.8,
                                Breadth.PUBLIC, 1.0, Remediation(f"Change password {i}"), key=str(i)))
    paths = find_attack_paths(g, findings)
    every = top_fixes(findings, paths, n=1000)
    assert exposure_score([f.risk for f in findings], [p.risk for p in paths]) > 99
    # each share is rounded to 0.1, so the total may drift by up to 0.05 per fix
    assert sum(f["share"] for f in every) == pytest.approx(100, abs=0.05 * len(every))
    assert len(every) == len({(f.remediation.action, f.remediation.url) for f in findings})


def test_fixing_things_lowers_the_score():
    worse = build_profile(all_results(), scan_id="a", created_at=1.0)
    better = build_profile(all_results(filevault_off=False), scan_id="b", created_at=2.0, previous=worse)
    assert better["score"]["overall"] < worse["score"]["overall"]
    d = diff_profiles(worse, better)
    assert [f["exposure_type"] for f in d["resolved"]] == ["filevault_off"]
    assert d["new"] == [] and d["score"]["change"] < 0
    kept = {f["id"]: f for f in better["findings"]}
    assert all(f["first_seen"] == 1.0 and f["last_seen"] == 2.0 for f in kept.values())


def test_empty_profile():
    profile = build_profile([CollectorResult("macos")], scan_id="e", created_at=1.0)
    assert profile["score"]["overall"] == 0.0 and profile["top_fixes"] == []
    assert profile["summary"] == "We didn't find anything that needs fixing."
    assert exposure_score([]) == 0.0


class Boom:
    name = "chrome"

    def collect(self, ctx):
        raise RuntimeError("/Users/alice/Library/secret path")


class Fixed:
    def __init__(self, result):
        self.result, self.name = result, result.source

    def collect(self, ctx):
        return self.result


def test_scan_isolates_failures_and_saves_encrypted(tmp_path):
    store = ProfileStore(MemoryBackend(), home=tmp_path)
    events = []
    ctx = ScanContext(home=tmp_path, clock=lambda: 5000.0, progress=events.append)
    profile = scan([Boom(), Fixed(macos_result())], ctx, store)
    assert profile["sources"]["chrome"]["status"] == SourceStatus.ERROR.value
    note = profile["sources"]["chrome"]["notes"][0]
    assert "RuntimeError" in note and "/Users" not in note
    assert profile["sources"]["macos"]["findings"] == 1
    saved_id, saved = store.latest()
    assert saved_id == profile["scan_id"] and saved["profile"]["score"] == profile["score"]
    assert [e.stage for e in events] == ["starting", "done", "starting", "done"]
