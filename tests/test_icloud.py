import builtins
import io
import os
from types import SimpleNamespace

import pytest

from exposure_graph.collectors import icloud
from exposure_graph.collectors.icloud import (
    DENIED_NOTE, ICLOUD_DRIVE, NOT_FOUND_NOTE, REMEDIATION_ACTION, SF_DATALESS, SHARING_NOTE,
    ICloudDriveCollector, file_node_id, is_dataless, real_name,
)
from exposure_graph.graph.model import EdgeType, NodeType
from exposure_graph.model import Breadth, Effort, ScanContext, Severity, SourceStatus
from fixtures.fake_drive import assert_well_formed, edge_set, find, node

DEVICE = "device:test-mac"

TREE = [
    "Documents/Taxes/2023 Tax Return.pdf",
    "Documents/Taxes/.W-2 2022.pdf.icloud",  # offloaded, older macOS placeholder
    "Documents/notes.txt",
    "Desktop/id_rsa",
    "Desktop/Passport scan.jpg",
    "Desktop/.DS_Store",
    "Health/lab results.pdf",
    "Deep/a/b/c/d/vault.kdbx",
    ".Trash/passwords.csv",  # skipped folder
    "Old.photoslibrary/database/backup.sqlite",  # inside a package: not walked
]


def make_tree(root, paths=TREE):
    for rel in paths:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"synthetic")
    return root


def scan(tmp_path, root=None, **kw):
    events = []
    ctx = ScanContext(home=tmp_path, device_id=DEVICE, progress=events.append)
    result = ICloudDriveCollector(root, **kw).collect(ctx)
    assert_well_formed(result)
    return result, events


def test_walks_the_icloud_folder_and_reports_sensitive_files(tmp_path):
    root = make_tree(tmp_path / ICLOUD_DRIVE)
    (root / "Deep" / "loop").symlink_to(root / "Deep")  # a symlink loop is never followed
    (root / "Desktop" / "key-link").symlink_to(root / "Desktop" / "id_rsa")

    result, _ = scan(tmp_path)
    assert result.status == SourceStatus.OK and result.notes == [SHARING_NOTE]
    assert result.stats == {"files": 8, "sensitive": 6, "offloaded": 1, "skipped_dirs": 1}

    labels = {n.label for n in result.nodes if n.type == NodeType.FILE}
    assert labels == {
        "Documents/Taxes/2023 Tax Return.pdf", "Documents/Taxes/W-2 2022.pdf", "Desktop/id_rsa",
        "Desktop/Passport scan.jpg", "Health/lab results.pdf", "Deep/a/b/c/d/vault.kdbx",
    }
    placeholder = node(result, file_node_id("Documents/Taxes/W-2 2022.pdf"))
    assert placeholder.attrs["offloaded"] is True and "size" not in placeholder.attrs
    key = node(result, file_node_id("Desktop/id_rsa"))
    assert key.attrs["offloaded"] is False and key.attrs["size"] == 9 and key.attrs["breadth"] == "private"
    assert node(result, DEVICE).type == NodeType.DEVICE
    for n in result.nodes:
        if n.type == NodeType.FILE:
            assert (DEVICE, n.id, EdgeType.CONTROLS) in edge_set(result)

    secrets = find(result, "secrets_in_icloud", DEVICE)
    assert secrets.key == "secret"
    assert secrets.title == "2 files with passwords or keys are stored in iCloud Drive"
    assert (secrets.sensitivity, secrets.breadth, secrets.exploitability) == (1.0, Breadth.PRIVATE, 0.7)
    assert secrets.severity == Severity.MEDIUM
    assert secrets.evidence["paths"] == ["Deep/a/b/c/d/vault.kdbx", "Desktop/id_rsa"]
    assert secrets.remediation.action == REMEDIATION_ACTION
    assert secrets.remediation.url is None and secrets.remediation.effort == Effort.MEDIUM
    assert "Advanced Data Protection" in secrets.remediation.detail

    docs = {f.key: f for f in result.findings if f.exposure_type == "sensitive_documents_in_icloud"}
    assert set(docs) == {"identity", "financial", "medical"}
    assert docs["identity"].severity == Severity.MEDIUM and docs["identity"].evidence["count"] == 1
    assert docs["financial"].severity == Severity.LOW and docs["financial"].evidence["offloaded"] == 1
    assert docs["financial"].title == "2 tax or financial documents are stored in iCloud Drive"
    assert docs["medical"].title == "1 medical document is stored in iCloud Drive"
    assert all(f.asset == DEVICE for f in result.findings)


def test_never_opens_a_file(tmp_path, monkeypatch):
    make_tree(tmp_path / ICLOUD_DRIVE)

    def refuse(*args, **kwargs):
        raise AssertionError("the iCloud collector must not open files")

    for target, name in ((builtins, "open"), (io, "open"), (os, "open")):
        monkeypatch.setattr(target, name, refuse)
    result = ICloudDriveCollector().collect(ScanContext(home=tmp_path, device_id=DEVICE))
    assert result.stats["sensitive"] == 6


def test_root_override_and_missing_folder(tmp_path):
    make_tree(tmp_path / "elsewhere", ["passport.png"])
    result, _ = scan(tmp_path, root=tmp_path / "elsewhere")
    assert result.stats["sensitive"] == 1

    result, _ = scan(tmp_path)  # nothing at ~/Library/Mobile Documents/com~apple~CloudDocs
    assert result.status == SourceStatus.SKIPPED and result.notes == [NOT_FOUND_NOTE]
    assert result.nodes == [] and result.findings == []


def test_macos_refusing_access_is_permission_denied(tmp_path, monkeypatch):
    make_tree(tmp_path / ICLOUD_DRIVE)

    def blocked(path):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(icloud, "_scandir", blocked)
    result, _ = scan(tmp_path)
    assert result.status == SourceStatus.PERMISSION_DENIED and result.notes == [DENIED_NOTE]


def test_an_unreadable_subfolder_is_skipped_and_noted(tmp_path, monkeypatch):
    root = make_tree(tmp_path / ICLOUD_DRIVE)
    real = os.scandir

    def partly_blocked(path):
        if os.fspath(path) == str(root / "Health"):
            raise PermissionError(1, "Operation not permitted")
        return real(path)

    monkeypatch.setattr(icloud, "_scandir", partly_blocked)
    result, _ = scan(tmp_path)
    assert result.status == SourceStatus.PARTIAL
    assert "1 iCloud Drive folder couldn't be read and was skipped." in result.notes
    assert not [f for f in result.findings if f.key == "medical"]


def test_cap_and_progress(tmp_path):
    root = tmp_path / ICLOUD_DRIVE
    make_tree(root, [f"Photos/IMG_{i:04d}.jpg" for i in range(2100)])

    result, events = scan(tmp_path)
    assert result.status == SourceStatus.OK and result.stats["files"] == 2100
    assert [e.counts for e in events if e.stage == "walking"] == [{"files": 1000}, {"files": 2000}]

    capped, events = scan(tmp_path, max_files=1500)
    assert capped.status == SourceStatus.PARTIAL and capped.stats["files"] == 1500
    assert "Stopped after 1,500 files in iCloud Drive; files past that weren't checked." in capped.notes
    assert [e.counts["files"] for e in events] == [1000]


class FakeEntry:
    """A directory entry with chosen stat flags, as newer macOS reports offloaded files."""

    def __init__(self, name, *, is_dir=False, flags=0, size=4096):
        self.name, self._dir = name, is_dir
        self._stat = SimpleNamespace(st_flags=flags, st_size=size, st_mtime=1_700_000_000.0)

    def is_symlink(self):
        return False

    def is_dir(self, follow_symlinks=True):
        return self._dir

    def is_file(self, follow_symlinks=True):
        return not self._dir

    def stat(self, follow_symlinks=True):
        return self._stat


def test_dataless_files_count_as_offloaded(tmp_path, monkeypatch):
    listing = {
        str(tmp_path): [FakeEntry("bank statement.pdf", flags=SF_DATALESS), FakeEntry("Photos", is_dir=True)],
        str(tmp_path / "Photos"): [FakeEntry("cat.jpg", flags=SF_DATALESS)],
    }
    monkeypatch.setattr(icloud, "_scandir", lambda path: listing[os.fspath(path)])
    result, _ = scan(tmp_path, root=tmp_path)
    assert result.stats == {"files": 2, "sensitive": 1, "offloaded": 2, "skipped_dirs": 0}
    statement = node(result, file_node_id("bank statement.pdf"))
    assert statement.attrs["offloaded"] is True and statement.attrs["size"] == 4096


@pytest.mark.parametrize("name,expected", [
    (".2023 Tax Return.pdf.icloud", ("2023 Tax Return.pdf", True)),
    ("..env.icloud", (".env", True)),
    (".icloud", (".icloud", False)),
    ("notes.icloud", ("notes.icloud", False)),
    ("id_rsa", ("id_rsa", False)),
])
def test_placeholder_names(name, expected):
    assert real_name(name) == expected


def test_dataless_flag():
    assert is_dataless(SimpleNamespace(st_flags=SF_DATALESS | 0x20))
    assert not is_dataless(SimpleNamespace(st_flags=0)) and not is_dataless(SimpleNamespace())
