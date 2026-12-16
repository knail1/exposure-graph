"""The synthetic demo data (exposure_graph.demo): realistic, linked across sources, and inert.

Demo mode must show every part of the UI something real-looking without reading this Mac,
the network or the Keychain, so these tests build everything with all of those refused.
"""

import builtins
import dataclasses
import io
import json
import os
import re
import socket
import subprocess
import sys
import time
import types
import urllib.request
import webbrowser
from itertools import combinations
from pathlib import Path

import pytest

from exposure_graph import cli, demo
from exposure_graph.auth import connect, google
from exposure_graph.auth.accounts import KeyringBackend
from exposure_graph.graph.builder import build_graph
from exposure_graph.model import CollectorResult, ScanContext, SourceStatus
from exposure_graph.report.diff import diff_profiles
from exposure_graph.report.profile import build_profile
from exposure_graph.scan import new_scan_id, run_collectors
from fixtures.fake_drive import assert_well_formed

NOW = 1_797_000_000.0  # 2026-12-11 14:40 UTC
DAY = 86_400
SCAN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{6}")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
LINK_SCHEMES = ("https://", "chrome://", "x-apple.systempreferences:")  # what the UI may open


def profile(after_fixes=False, now=NOW, scan_id="demo"):
    return build_profile(demo.demo_results(now, after_fixes=after_fixes), scan_id=scan_id, created_at=now)


def node_sources(results):
    """node id → the sources whose results contain that node."""
    owners: dict[str, set[str]] = {}
    for r in results:
        for n in r.nodes:
            owners.setdefault(n.id, set()).add(r.source)
    return owners


def path_sources(path, owners):
    return set().union(*(owners[step["node"]] for step in path["steps"]))


def without_scan_ids(history):
    return [{k: v for k, v in p.items() if k != "scan_id"} for p in history]


# --- shape -----------------------------------------------------------------------------------


@pytest.mark.parametrize("after_fixes", [False, True])
def test_one_well_formed_result_per_source_in_the_standard_order(after_fixes):
    results = demo.demo_results(NOW, after_fixes=after_fixes)
    assert demo.SOURCES == cli.ALL_SOURCES
    assert [r.source for r in results] == list(cli.ALL_SOURCES)
    for r in results:
        assert_well_formed(r)  # unique ids, edge ends present, every finding has a fix and a known asset
        assert r.findings and r.nodes and r.stats


@pytest.mark.parametrize("after_fixes", [False, True])
def test_both_variants_build_a_clean_profile(after_fixes):
    p = profile(after_fixes)
    assert p["warnings"] == []
    assert p["graph"]["nodes"] and p["graph"]["edges"]
    statuses = {s: v["status"] for s, v in p["sources"].items()}
    # macOS lacks Full Disk Access and OneDrive couldn't read one item's sharing: both partial, with notes.
    assert statuses == {"macos": "partial", "chrome": "ok", "icloud": "ok", "gmail": "ok", "gdrive": "ok",
                        "onedrive": "partial"}
    for source, v in p["sources"].items():
        assert v["findings"] > 0 and v["stats"]
        assert v["notes"] or v["status"] == "ok", source
    assert p["sources"]["macos"]["stats"]["needs_full_disk_access"] == 1
    assert cli.setup_hints(p) == [cli.FULL_DISK_ACCESS_HINT]


def test_device_and_account_nodes_use_the_shared_ids():
    results = {r.source: r for r in demo.demo_results(NOW)}
    google_account, microsoft_account = demo.demo_accounts()
    google_id = f"email:google:{google_account.sub}"
    microsoft_id = f"email:microsoft:{microsoft_account.sub}"
    for source in ("macos", "chrome", "icloud"):
        assert demo.DEMO_DEVICE_ID in {n.id for n in results[source].nodes}
    for source in ("gmail", "gdrive"):
        assert google_id in {n.id for n in results[source].nodes}
    assert microsoft_id in {n.id for n in results["onedrive"].nodes}
    mac = next(n for n in results["macos"].nodes if n.id == demo.DEMO_DEVICE_ID)
    assert mac.label == "This Mac" and mac.attrs["filevault"] == "off"


# --- volume, severities, paths, fixes ------------------------------------------------------


def test_findings_cover_every_severity_a_real_scan_can_produce():
    for after_fixes in (False, True):
        p = profile(after_fixes)
        assert 25 <= len(p["findings"]) <= 40
        assert sum(p["counts"].values()) == len(p["findings"])
        assert {f["source"] for f in p["findings"]} == set(demo.SOURCES)
    counts = profile()["counts"]
    assert all(counts[s] >= 1 for s in ("critical", "high", "medium", "low")), counts
    # No collector scores a finding below 0.05 (the lowest is 0.06), so info never appears.
    assert counts["info"] == 0


def test_attack_paths_are_mixed_and_cross_sources():
    results = demo.demo_results(NOW)
    p = build_profile(results, scan_id="demo", created_at=NOW)
    paths = p["attack_paths"]
    assert 6 <= len(paths) <= 10
    assert len({a["severity"] for a in paths}) >= 2
    # The scans before and after the fixes cover three severities between them, so the page's severity
    # chips all show up in a demo.
    later = profile(after_fixes=True)["attack_paths"]
    assert len({a["severity"] for a in paths + later}) >= 3
    owners = node_sources(results)
    spans = [path_sources(a, owners) for a in paths]
    assert max(len(s) for s in spans) >= 3
    assert set().union(*spans) == set(demo.SOURCES)

    def nodes(a):
        return [s["node"] for s in a["steps"]]

    # The breached quickprint.example password is the Google password, which controls the mailbox.
    breached = [a for a in paths if nodes(a)[0] == "credential:chrome:Default:quickprint.example"]
    assert breached and all("credential:chrome:Default:google.com" in nodes(a) for a in breached)
    assert any(demo.GOOGLE_ACCOUNT_ID in nodes(a) for a in breached)
    # The mailbox resets the Microsoft account, which owns the OneDrive. Only the riskiest path to each
    # target is kept, so which foothold shows this (the breached password or the forwarded mail) is
    # the path finder's call.
    resets = {demo.GOOGLE_ACCOUNT_ID, "service:microsoft.com", demo.MICROSOFT_ACCOUNT_ID}
    assert any(resets <= set(nodes(a)) for a in paths)
    # An unencrypted Mac hands over what iCloud Drive keeps on it.
    assert any(nodes(a)[0] == demo.DEMO_DEVICE_ID and nodes(a)[-1].startswith("file:icloud:") for a in paths)
    # Forwarded mail starts at the external mailbox. It gives the mail and the password resets in it,
    # not the Google account, so it never reaches what the account keeps in Drive.
    forwarded = [a for a in paths if a["steps"][0]["type"] == "external_mailbox"]
    assert forwarded and not any(n.startswith("file:gdrive:") for a in forwarded for n in nodes(a))


def test_fixed_variant_still_has_paths_including_the_extension():
    paths = profile(after_fixes=True)["attack_paths"]
    assert paths
    assert any(a["steps"][0]["type"] == "extension" for a in paths)
    assert not any(a["steps"][0]["type"] in ("external_mailbox", "device") for a in paths)


def test_top_fixes_vary_in_effort_and_key_assets_span_sources():
    p = profile()
    assert len(p["top_fixes"]) == 5
    assert {fx["effort"] for fx in p["top_fixes"]} == {"low", "medium", "high"}
    assets = {k["node"]: k for k in p["key_assets"]}
    assert len(assets) >= 6
    assert {demo.GOOGLE_ACCOUNT_ID, demo.MICROSOFT_ACCOUNT_ID, demo.DEMO_DEVICE_ID} <= set(assets)
    assert {k["type"] for k in p["key_assets"]} >= {"email_account", "device", "file", "browser_profile"}


def test_every_link_the_ui_may_open_uses_an_allowed_scheme():
    for after_fixes in (False, True):
        p = profile(after_fixes)
        urls = [f["remediation"]["url"] for f in p["findings"]] + [fx["url"] for fx in p["top_fixes"]]
        for url in urls:
            assert url is None or url.startswith(LINK_SCHEMES), url


# --- history -----------------------------------------------------------------------------


def test_history_is_two_scans_a_week_apart_and_the_rescan_is_better():
    before, after = demo.demo_history(NOW)
    assert (before["created_at"], after["created_at"]) == (NOW - 7 * DAY, NOW)
    for p in (before, after):
        assert SCAN_ID.fullmatch(p["scan_id"])
        assert p["scan_id"][:16] == new_scan_id(p["created_at"])[:16]
        assert p["warnings"] == []

    d = diff_profiles(before, after)
    assert d["new"] and d["resolved"] and d["severity_changed"]
    assert d["score"]["to"] < d["score"]["from"] and d["score"]["change"] < 0
    assert {f["exposure_type"] for f in d["resolved"]} == {
        "leaked_password", "sensitive_file_public", "filevault_off", "auto_forwarding_on"}
    assert [f["exposure_type"] for f in d["new"]] == ["screen_sharing_on"]
    assert [(f["exposure_type"], f["from"], f["to"], f["direction"]) for f in d["severity_changed"]] == [
        ("os_updates_pending", "high", "medium", "better")]


def test_rescan_carries_first_seen_forward():
    before, after = demo.demo_history(NOW)
    earlier = {f["id"] for f in before["findings"]}
    for f in after["findings"]:
        assert f["last_seen"] == NOW
        assert f["first_seen"] == (before["created_at"] if f["id"] in earlier else NOW)


# --- determinism ---------------------------------------------------------------------------


def test_same_clock_same_data():
    first = [r.to_dict() for r in demo.demo_results(NOW)]
    for r in demo.demo_results(NOW):  # callers may change what they get back
        r.findings.clear()
        r.nodes.clear()
    assert [r.to_dict() for r in demo.demo_results(NOW)] == first
    assert json.dumps(first) == json.dumps([r.to_dict() for r in demo.demo_results(NOW)])
    assert profile(after_fixes=True) == profile(after_fixes=True)
    # Scan ids end in a random suffix (scan.new_scan_id); everything else repeats.
    assert without_scan_ids(demo.demo_history(NOW)) == without_scan_ids(demo.demo_history(NOW))


def test_finding_ids_hold_across_scan_times():
    def ids(now, after_fixes=False):
        return {f.id for r in demo.demo_results(now, after_fixes=after_fixes) for f in r.findings}

    assert ids(NOW) == ids(NOW - 7 * DAY) == ids(NOW + 12_345.6)
    assert len(ids(NOW) & ids(NOW, after_fixes=True)) == len(ids(NOW)) - 4  # four were fixed


def test_timestamps_follow_the_clock():
    later = NOW + 30 * DAY
    a = {r.source: r for r in demo.demo_results(NOW)}
    b = {r.source: r for r in demo.demo_results(later)}
    mailbox_a = {e.dst: e.attrs for e in a["gmail"].edges if e.type.value == "recovers"}
    mailbox_b = {e.dst: e.attrs for e in b["gmail"].edges if e.type.value == "recovers"}
    for dst, attrs in mailbox_a.items():
        assert attrs["last_seen"] < NOW
        assert mailbox_b[dst]["last_seen"] - attrs["last_seen"] == 30 * DAY


# --- demo collectors -----------------------------------------------------------------------


def _refused(*args, **kwargs):
    raise AssertionError("a demo scan used a command or the network")


def demo_context(events, home):
    return ScanContext(home=home, device_id=demo.DEMO_DEVICE_ID, runner=_refused, http=_refused,
                       clock=lambda: NOW, progress=events.append)


def test_collectors_report_progress_and_return_the_demo_results(tmp_path):
    events = []
    collectors = demo.demo_collectors(now=NOW)
    assert [c.name for c in collectors] == list(demo.SOURCES)
    assert all(c.delay == 0.0 for c in collectors)
    results = run_collectors(collectors, demo_context(events, tmp_path / "nowhere"))
    assert [r.to_dict() for r in results] == [r.to_dict() for r in demo.demo_results(NOW)]

    assert [e.source for e in events if e.stage == "starting"] == list(demo.SOURCES)
    for result in results:
        mine = [e for e in events if e.source == result.source]
        assert mine[0].stage == "starting" and mine[-1].stage == "done"
        assert mine[-1].counts == {"findings": len(result.findings)}  # from scan.run_collectors
        stages = mine[1:-1]
        assert 2 <= len(stages) <= 8, result.source
        for e in stages:
            assert e.stage != "starting"
            assert all(isinstance(v, int) and v >= 0 for v in e.counts.values())
    mac_stages = [e for e in events if e.source == "macos"][1:-1]
    found = [e.counts["findings"] for e in mac_stages]
    assert found == sorted(found) and found[-1] == len(results[0].findings)


@pytest.mark.parametrize("after_fixes", [False, True])
def test_progress_has_the_real_collectors_stages_in_their_order(tmp_path, after_fixes):
    """The stages collectors/macos.py, chrome.py and gmail_findings.py report, with the collector's own
    "done" before scan.run_collectors' (the page's event log shows both)."""
    events = []
    results = run_collectors(demo.demo_collectors(now=NOW, after_fixes=after_fixes),
                             demo_context(events, tmp_path / "nowhere"))
    by_source = {r.source: r for r in results}

    def stages(source):
        return [(e.stage, e.counts) for e in events if e.source == source]

    mac = by_source["macos"]
    assert [stage for stage, _ in stages("macos")] == [
        "starting", "settings", "updates", "privacy", "startup_items", "profiles", "apps", "done", "done"]
    assert [c["checks_run"] for _, c in stages("macos")[1:7]] == [10, 12, 13, 14, 15, 16]
    assert stages("macos")[6][1]["checks_run"] == mac.stats["checks_run"]
    assert [c["findings"] for _, c in stages("macos")[1:]] == [5, 7, 8, 9, 9, 9, 9, 9] == sorted(
        [c["findings"] for _, c in stages("macos")[1:]])
    assert len(mac.findings) == 9

    chrome = by_source["chrome"]
    profiles = chrome.stats["profiles"]
    assert stages("chrome") == [
        ("starting", {}), ("profiles", {"profiles": profiles}),
        *[("profile", {"scanned": i, "profiles": profiles}) for i in range(1, profiles + 1)],
        ("version", {}), ("done", {"profiles": profiles, "findings": len(chrome.findings)}),
        ("done", {"findings": len(chrome.findings)})]

    gmail = by_source["gmail"]
    found = {"messages": gmail.stats["messages_scanned"], "accounts_found": gmail.stats["services_found"]}
    assert [stage for stage, _ in stages("gmail")] == [
        "starting", "listing", "classifying", "classifying", "done", "done"]
    assert stages("gmail")[-2:] == [("done", found), ("done", {"findings": len(gmail.findings)})]
    for source in ("icloud", "gdrive", "onedrive"):  # these report no "done" of their own
        assert [stage for stage, _ in stages(source)].count("done") == 1, source


def test_collectors_take_a_subset_in_the_standard_order():
    chosen = demo.demo_collectors(now=NOW, sources=["onedrive", "macos", "gmail"], after_fixes=True)
    assert [c.name for c in chosen] == ["macos", "gmail", "onedrive"]
    fixed = {r.source: r.to_dict() for r in demo.demo_results(NOW, after_fixes=True)}
    ctx = demo_context([], Path("/nonexistent"))
    assert [c.collect(ctx).to_dict() for c in chosen] == [fixed[c.name] for c in chosen]
    assert demo.demo_collectors(now=NOW, sources=[]) == []
    with pytest.raises(ValueError, match="unknown demo source"):
        demo.demo_collectors(now=NOW, sources=["macos", "dropbox"])


def test_any_subset_of_sources_builds_without_warnings():
    for after_fixes in (False, True):
        results = demo.demo_results(NOW, after_fixes=after_fixes)
        for k in range(1, len(results) + 1):
            for subset in combinations(results, k):
                _, warnings = build_graph(subset)
                assert warnings == [], [r.source for r in subset]


def test_collector_sleeps_between_stages_and_returns_a_fresh_copy():
    template = demo.demo_results(NOW)[0]
    slept = []
    collector = demo.DemoCollector(template, [("one", {"n": 1}), ("two", {"n": 2})], delay=0.25,
                                   sleep=slept.append)
    events = []
    first = collector.collect(demo_context(events, Path("/nonexistent")))
    assert slept == [0.25, 0.25, 0.25]  # before each stage and before returning
    assert [(e.source, e.stage, e.counts) for e in events] == [("macos", "one", {"n": 1}),
                                                              ("macos", "two", {"n": 2})]
    assert first is not template and first.to_dict() == template.to_dict()
    first.findings.clear()
    assert collector.collect(demo_context([], Path("/nonexistent"))).findings == template.findings

    def no_sleep(seconds):
        raise AssertionError("slept with no delay")

    quick = demo.DemoCollector(template, [("one", {})], sleep=no_sleep)
    assert isinstance(quick.collect(demo_context([], Path("/nonexistent"))), CollectorResult)
    assert {c.delay for c in demo.demo_collectors(now=NOW, delay=0.3)} == {0.3}


# --- accounts and addresses ----------------------------------------------------------------


def test_demo_accounts():
    accounts = demo.demo_accounts()
    assert [a.provider for a in accounts] == ["google", "microsoft"]
    google_account, microsoft_account = accounts
    assert connect.account_grants(google_account) == {"gmail", "drive"}
    assert {google.GMAIL_READONLY, google.DRIVE_METADATA_READONLY} <= set(google_account.scopes)
    assert connect.account_grants(microsoft_account) == {"onedrive"}
    assert "Files.Read" in microsoft_account.scopes
    for a in accounts:
        assert a.email.endswith("@example.com") and a.sub
        assert isinstance(a.added_at, float) and 0 < a.added_at < NOW
    assert demo.demo_accounts() == accounts  # fixed, no clock


def test_every_address_is_synthetic():
    blobs = [json.dumps([r.to_dict() for r in demo.demo_results(NOW, after_fixes=f)]) for f in (False, True)]
    blobs.append(json.dumps(demo.demo_history(NOW)))
    blobs.append(json.dumps([dataclasses.asdict(a) for a in demo.demo_accounts()]))
    found = {m.group(0) for blob in blobs for m in EMAIL.finditer(blob)}
    assert {demo.GOOGLE_EMAIL, demo.MICROSOFT_EMAIL, demo.FORWARD_TO} <= found
    for address in found:
        domain = address.rsplit("@", 1)[1].lower()
        assert domain == "example.com" or domain.endswith(".example"), address


# --- nothing real is touched ---------------------------------------------------------------


class _RefusingModule(types.ModuleType):
    def __getattr__(self, name):
        raise AssertionError(f"the demo used keyring.{name}")


def test_builds_everything_without_touching_the_system(monkeypatch, tmp_path):
    touched = []

    def refuse(what):
        def refused(*args, **kwargs):
            touched.append(what)
            raise AssertionError(f"the demo used {what}")
        return refused

    events = []
    ctx = ScanContext(home=tmp_path / "nowhere", device_id=demo.DEMO_DEVICE_ID, runner=refuse("a command"),
                      http=refuse("the network"), clock=lambda: NOW, progress=events.append)
    with monkeypatch.context() as m:
        for module, name in ((subprocess, "run"), (subprocess, "Popen"), (os, "system"),
                             (urllib.request, "urlopen"), (socket, "socket"), (socket, "create_connection"),
                             (builtins, "open"), (io, "open"), (os, "open"), (os, "scandir"),
                             (os, "listdir"), (webbrowser, "open"), (time, "time"), (time, "sleep")):
            m.setattr(module, name, refuse(f"{module.__name__}.{name}"))
        m.setitem(sys.modules, "keyring", _RefusingModule("keyring"))
        m.setattr(KeyringBackend, "__init__", refuse("the Keychain"))
        results = demo.demo_results(NOW)
        fixed = demo.demo_results(NOW, after_fixes=True)
        history = demo.demo_history(NOW)
        accounts = demo.demo_accounts()
        replayed = run_collectors(demo.demo_collectors(now=NOW), ctx)
        subset = run_collectors(demo.demo_collectors(now=NOW, sources=["gmail"], after_fixes=True), ctx)
    assert touched == []
    assert [r.status for r in replayed] == [r.status for r in results]
    assert SourceStatus.ERROR not in {r.status for r in replayed + subset}
    assert [r.to_dict() for r in replayed] == [r.to_dict() for r in results]
    assert subset[0].to_dict() == next(r for r in fixed if r.source == "gmail").to_dict()
    assert len(history) == 2 and len(accounts) == 2
    assert not (tmp_path / "nowhere").exists()
    assert {e.source for e in events} == set(demo.SOURCES)
    assert history[0]["counts"]["critical"] == 1 and history[1]["counts"]["critical"] == 0
