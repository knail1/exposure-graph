"""CLI commands over in-memory secret stores: no Keychain, browser, or network."""

import json
import os
import stat

import pytest

from exposure_graph import cli
from exposure_graph.auth.accounts import Account, AccountStore, MemoryBackend
from exposure_graph.model import Breadth, CollectorResult, Finding, Remediation, SourceStatus
from exposure_graph.report.profile import build_profile
from exposure_graph.store import ProfileStore


def _finding(key: str, risk_breadth=Breadth.PUBLIC) -> Finding:
    return Finding("macos", "firewall_off", "The firewall is off", "device:test", 0.6, risk_breadth, 0.7,
                   Remediation("Turn on the firewall"), key=key)


@pytest.fixture
def profiles(tmp_path, monkeypatch):
    store = ProfileStore(MemoryBackend(), home=tmp_path)
    monkeypatch.setattr(cli, "_profiles", lambda: store)
    return store


@pytest.fixture
def accounts(tmp_path, monkeypatch):
    store = AccountStore(MemoryBackend(), home=tmp_path)
    monkeypatch.setattr(cli, "_store", lambda: store)
    return store


def _save(store, scan_id, created_at, findings):
    profile = build_profile([CollectorResult("macos", findings=findings)], scan_id=scan_id,
                            created_at=created_at)
    store.save(scan_id, created_at, {"profile": profile})
    return profile


def test_profile_show_list_and_diff(profiles, capsys):
    _save(profiles, "old", 100.0, [_finding("a"), _finding("b")])
    _save(profiles, "new", 200.0, [_finding("a")])

    assert cli.main(["profile", "show"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["scan_id"] == "new"
    assert {"score", "summary", "counts", "top_fixes", "sources"} <= summary.keys()
    assert "graph" not in summary and "findings" not in summary  # summary stays small

    assert cli.main(["profile", "show", "old", "--section", "findings"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 2

    assert cli.main(["profile", "show", "--section", "top_fixes"]) == 0  # as in the README
    assert json.loads(capsys.readouterr().out) == summary["top_fixes"]

    assert cli.main(["profile", "list"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert [line.split("\t")[0] for line in lines] == ["new", "old"]

    assert cli.main(["profile", "diff"]) == 0
    diff = json.loads(capsys.readouterr().out)
    assert diff["from"] == "old" and diff["to"] == "new"
    assert len(diff["resolved"]) == 1 and diff["score"]["change"] < 0


def test_profile_export_is_private(profiles, tmp_path, capsys):
    _save(profiles, "s1", 1.0, [_finding("a")])
    out = tmp_path / "profile.json"
    assert cli.main(["profile", "show", "--section", "all", "--out", str(out)]) == 0
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert json.loads(out.read_text())["schema"] == "exposure-graph.profile.v1"
    assert capsys.readouterr().out == ""  # nothing personal on stdout when writing a file


def test_profile_missing_scan_and_empty_store(profiles):
    with pytest.raises(SystemExit, match="No saved scans"):
        cli.main(["profile", "show"])
    _save(profiles, "s1", 1.0, [])
    with pytest.raises(SystemExit, match="No saved scan nope"):
        cli.main(["profile", "show", "nope"])
    with pytest.raises(SystemExit, match="Need two saved scans"):
        cli.main(["profile", "diff"])


def test_profile_delete(profiles, capsys):
    _save(profiles, "s1", 1.0, [])
    _save(profiles, "s2", 2.0, [])
    assert cli.main(["profile", "delete", "s1"]) == 0
    assert [s for s, _ in profiles.list()] == ["s2"]
    with pytest.raises(SystemExit, match="No saved scan s1"):
        cli.main(["profile", "delete", "s1"])
    assert cli.main(["profile", "delete", "--all"]) == 0
    assert profiles.list() == [] and profiles.latest() is None
    assert "Connected accounts are unchanged" in capsys.readouterr().out


def test_accounts_list_json_shows_grants_not_tokens(accounts, capsys):
    google_scopes = ["openid", "email", "https://www.googleapis.com/auth/gmail.readonly",
                     "https://www.googleapis.com/auth/drive.metadata.readonly"]
    accounts.add(Account("google", "alice@example.com", "g-1", google_scopes, 1.0), "refresh-secret-1")
    accounts.add(Account("microsoft", "carol@example.com", "m-1", ["openid", "Files.Read"], 2.0),
                 "refresh-secret-2")
    assert cli.main(["accounts", "list", "--json"]) == 0
    out = capsys.readouterr().out
    assert "refresh-secret" not in out
    listed = {a["email"]: a["grants"] for a in json.loads(out)}
    assert listed == {"alice@example.com": ["drive", "gmail"], "carol@example.com": ["onedrive"]}


def test_accounts_grant_requires_a_connected_account(accounts, monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client-id")
    with pytest.raises(SystemExit, match="is not connected"):
        cli.main(["accounts", "grant", "nobody@example.com", "drive"])


def test_microsoft_remove_explains_revocation(accounts, capsys):
    accounts.add(Account("microsoft", "carol@example.com", "m-1", ["Files.Read"], 1.0), "rt")
    assert cli.main(["accounts", "remove", "carol@example.com", "--provider", "microsoft"]) == 0
    out = capsys.readouterr().out
    assert "account.live.com/consent/Manage" in out and "myapps.microsoft.com" in out
    assert accounts.list() == []


def test_missing_client_ids_exit_with_setup_hint(monkeypatch):
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("MICROSOFT_CLIENT_ID", raising=False)
    with pytest.raises(SystemExit, match="GOOGLE_CLIENT_ID is not set"):
        cli._google_client()
    with pytest.raises(SystemExit, match="MICROSOFT_CLIENT_ID is not set"):
        cli._microsoft_client()
    assert cli._google_client(required=False) is None and cli._microsoft_client(required=False) is None


def test_setup_hints_ask_for_full_disk_access_only_when_needed():
    needs = {"sources": {"macos": {"stats": {"needs_full_disk_access": 1}}, "chrome": {"stats": {}}}}
    fine = {"sources": {"macos": {"stats": {"needs_full_disk_access": 0}}}}
    assert cli.setup_hints(needs) == [cli.FULL_DISK_ACCESS_HINT]
    assert cli.setup_hints(fine) == []


class _Stub:
    def __init__(self, name, result=None, boom=False):
        self.name, self._result, self._boom = name, result, boom

    def collect(self, ctx):
        if self._boom:
            raise RuntimeError("secret detail that must not be printed")
        return self._result or CollectorResult(self.name)


def test_profile_run_saves_prints_summary_and_reports_failures(profiles, accounts, monkeypatch, capsys):
    from exposure_graph.collectors import macos

    monkeypatch.setattr(macos, "local_device_id", lambda runner: "device:test")
    stubs = [_Stub("macos", CollectorResult("macos", findings=[_finding("a")])), _Stub("chrome", boom=True)]
    monkeypatch.setattr(cli, "build_collectors", lambda *args, **kw: stubs)

    assert cli.main(["profile", "run", "--source", "macos", "--source", "chrome"]) == 1  # chrome failed
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["sources"]["macos"]["findings"] == 1
    assert summary["sources"]["chrome"]["status"] == "error"
    assert "secret detail" not in captured.out + captured.err
    assert "Scanning macos, chrome" in captured.err
    assert [s for s, _ in profiles.list()] == [summary["scan_id"]]  # saved encrypted

    stubs[1] = _Stub("chrome")
    assert cli.main(["profile", "run", "--no-save"]) == 0
    assert len(profiles.list()) == 1  # --no-save left the history alone


def test_build_collectors_wires_every_source_and_explains_skips(accounts, monkeypatch):
    import argparse

    from exposure_graph.auth import google
    from exposure_graph.collectors.chrome import ChromeCollector
    from exposure_graph.collectors.gdrive import GoogleDriveCollector
    from exposure_graph.collectors.gmail_findings import GmailCollector
    from exposure_graph.collectors.icloud import ICloudDriveCollector
    from exposure_graph.collectors.macos import MacOSCollector
    from exposure_graph.collectors.onedrive import OneDriveCollector

    args = argparse.Namespace(offline=True, max_messages=100)
    gmail_only = Account("google", "alice@example.com", "g-1", list(google.scopes_for(["gmail"])), 1.0)
    client = google.ClientConfig("cid")
    built = cli.build_collectors(cli.ALL_SOURCES, [gmail_only], accounts, client, None, args)
    by_name = {c.name: c for c in built}
    assert list(by_name) == list(cli.ALL_SOURCES)
    assert isinstance(by_name["macos"], MacOSCollector)
    assert isinstance(by_name["icloud"], ICloudDriveCollector)
    assert isinstance(by_name["chrome"], ChromeCollector) and by_name["chrome"].check_latest_version is False
    assert isinstance(by_name["gmail"], GmailCollector) and by_name["gmail"].max_messages == 100

    # No Drive grant and no Microsoft account: the source says why and how to fix it.
    drive = by_name["gdrive"].collect(None)
    assert drive.status == SourceStatus.SKIPPED and "accounts grant <email> drive" in drive.notes[0]
    onedrive = by_name["onedrive"].collect(None)
    assert onedrive.status == SourceStatus.SKIPPED and "--provider microsoft" in onedrive.notes[0]

    both = Account("google", "alice@example.com", "g-1", list(google.scopes_for(["gmail", "drive"])), 1.0)
    ms = Account("microsoft", "carol@example.com", "m-1", ["openid", "Files.Read"], 1.0)
    from exposure_graph.auth import microsoft
    built = cli.build_collectors(["gdrive", "onedrive"], [both, ms], accounts, google.ClientConfig("cid"),
                                 microsoft.ClientConfig("mid"), args)
    assert isinstance(built[0], GoogleDriveCollector) and isinstance(built[1], OneDriveCollector)
    assert [a.email for a, _ in built[1].accounts] == ["carol@example.com"]
