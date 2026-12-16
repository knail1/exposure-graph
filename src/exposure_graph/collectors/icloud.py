"""iCloud Drive collector: sensitive files in the synced folder on this Mac, judged by name only.

Apple has no public API for iCloud Drive, so this walks the local folder
`~/Library/Mobile Documents/com~apple~CloudDocs` with `os.scandir`, reading
names and `stat` results only. Files are never opened, so files offloaded
from this Mac are judged exactly like downloaded ones: by name.

Offloaded files show up in two ways:
- older macOS leaves a placeholder named `.<name>.icloud` where the file was;
- newer macOS keeps the file entry with the SF_DATALESS flag set.

iCloud doesn't record sharing in the local folder, so shared files can't be
told apart, and every finding has breadth PRIVATE (it takes the Apple Account
or a device signed in to it).
"""

from __future__ import annotations

import hashlib
import os
import stat as stat_mod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..classify.files import FileSensitivity, classify_file
from ..graph.model import Edge, EdgeType, Node, NodeType
from ..model import Breadth, CollectorResult, Effort, Finding, Remediation, ScanContext, SourceStatus

ICLOUD_DRIVE = Path("Library/Mobile Documents/com~apple~CloudDocs")
SKIP_DIRS = frozenset({".Trash", ".DocumentRevisions-V100", ".TemporaryItems", ".Spotlight-V100"})
IGNORED_FILES = frozenset({".DS_Store", ".localized"})
# Bundles that Finder shows as one document. Walking inside would count their parts as files.
PACKAGE_SUFFIXES = frozenset({
    "app", "bundle", "framework", "pages", "numbers", "key", "rtfd", "photoslibrary", "sparsebundle",
    "xcodeproj", "xcworkspace", "logicx", "band", "imovielibrary",
})
PLACEHOLDER_SUFFIX = ".icloud"
SF_DATALESS = 0x40000000  # st_flags bit for a file whose contents aren't on this Mac
DEFAULT_MAX_FILES = 50_000
PROGRESS_EVERY = 1000
EVIDENCE_PATHS = 50
STAT_KEYS = ("files", "sensitive", "offloaded", "skipped_dirs")

SHARING_NOTE = "iCloud doesn't expose sharing status locally, so shared iCloud files can't be detected."
NOT_FOUND_NOTE = "iCloud Drive folder wasn't found"
DENIED_NOTE = (
    "macOS blocked access to iCloud Drive; allow the terminal Full Disk Access or Files and Folders access"
)
REMEDIATION_ACTION = (
    "Move these into an encrypted vault (such as your password manager) or delete them, "
    "and turn on Advanced Data Protection for iCloud"
)
REMEDIATION_DETAIL = (
    "Move each file listed in this finding into your password manager or an encrypted disk image, then "
    "delete it from iCloud Drive and from Recently Deleted. To protect what stays in iCloud, open System "
    "Settings on your Mac, click your name, then iCloud, and turn on Advanced Data Protection. It asks "
    "you to set up a recovery contact or a recovery key first."
)

_scandir = os.scandir  # module-level so tests can stand in for macOS refusing access


@dataclass(frozen=True)
class _Group:
    exposure_type: str
    exploitability: float
    noun: tuple[str, str]  # singular, plural
    why: str


# Checked in this order; a file goes into the first group whose label it has.
_GROUPS: dict[str, _Group] = {
    "secret": _Group(
        "secrets_in_icloud", 0.7, ("file with passwords or keys", "files with passwords or keys"),
        "Anyone who gets into your Apple Account, or any device signed in to it, can copy these and use "
        "them to get into your other accounts.",
    ),
    "identity": _Group(
        "sensitive_documents_in_icloud", 0.75, ("identity document", "identity documents"),
        "ID and passport scans are what identity thieves need, and these are only as safe as your Apple "
        "Account.",
    ),
    "financial": _Group(
        "sensitive_documents_in_icloud", 0.7, ("tax or financial document", "tax or financial documents"),
        "Tax and bank records give away account numbers and income, and these are only as safe as your "
        "Apple Account.",
    ),
    "medical": _Group(
        "sensitive_documents_in_icloud", 0.7, ("medical document", "medical documents"),
        "Medical records are private and can't be taken back once out, and these are only as safe as "
        "your Apple Account.",
    ),
}


@dataclass
class _LocalFile:
    rel: str  # path relative to the iCloud Drive root, with the real name for placeholders
    sensitivity: FileSensitivity
    offloaded: bool
    size: int | None = None
    modified: float | None = None


def real_name(name: str) -> tuple[str, bool]:
    """(name of the actual file, whether `name` is an offloaded-file placeholder)."""
    if name.startswith(".") and name.endswith(PLACEHOLDER_SUFFIX) and len(name) > len(PLACEHOLDER_SUFFIX) + 1:
        return name[1: -len(PLACEHOLDER_SUFFIX)], True
    return name, False


def is_dataless(st: Any) -> bool:
    return bool(getattr(st, "st_flags", 0) & SF_DATALESS)


def file_node_id(rel: str) -> str:
    return "file:icloud:" + hashlib.sha256(rel.encode()).hexdigest()[:16]


def _join(rel_dir: str, name: str) -> str:
    return f"{rel_dir}/{name}" if rel_dir else name


def _is_package(name: str) -> bool:
    return "." in name.lstrip(".") and name.rsplit(".", 1)[1].lower() in PACKAGE_SUFFIXES


@dataclass
class _Walk:
    """Depth-first walk that never follows symlinks and never opens a file."""

    ctx: ScanContext
    root: str
    max_files: int
    files: int = 0
    offloaded: int = 0
    skipped_dirs: int = 0
    unreadable: int = 0
    truncated: bool = False
    sensitive: dict[str, _LocalFile] = field(default_factory=dict)

    def run(self) -> None:
        stack = [""]
        while stack:
            rel_dir = stack.pop()
            entries = self._list(rel_dir)
            subdirs = []
            for entry in entries:
                kind = _kind(entry)
                if kind == "dir":
                    if entry.name in SKIP_DIRS:
                        self.skipped_dirs += 1
                    else:
                        subdirs.append(_join(rel_dir, entry.name))
                    continue
                if kind is None or entry.name in IGNORED_FILES:
                    continue
                if self.files >= self.max_files:
                    self.truncated = True
                    return
                self._file(rel_dir, entry, package=kind == "package")
            stack.extend(reversed(subdirs))

    def _list(self, rel_dir: str) -> list:
        """Entries of one folder, sorted by name. Errors below the root skip that folder."""
        path = os.path.join(self.root, rel_dir) if rel_dir else self.root
        try:
            it = _scandir(path)
            try:
                entries = list(it)
            finally:
                close = getattr(it, "close", None)
                if close is not None:
                    close()
        except OSError:
            if not rel_dir:
                raise
            self.unreadable += 1
            return []
        return sorted(entries, key=lambda e: e.name)

    def _file(self, rel_dir: str, entry: Any, package: bool) -> None:
        name, placeholder = real_name(entry.name)
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            st = None
        offloaded = placeholder or (st is not None and is_dataless(st))
        self.files += 1
        self.offloaded += int(offloaded)
        if self.files % PROGRESS_EVERY == 0:
            self.ctx.report("icloud", "walking", files=self.files)
        sensitivity = classify_file(name)
        rel = _join(rel_dir, name)
        if not sensitivity.sensitive or rel in self.sensitive:
            return
        found = _LocalFile(rel, sensitivity, offloaded)
        if st is not None and not placeholder:  # a placeholder's size and time are its own, not the file's
            found.size = None if package else int(st.st_size)
            found.modified = float(st.st_mtime)
        self.sensitive[rel] = found


def _kind(entry: Any) -> str | None:
    """The entry's kind: "dir", "package", "file", or None for symlinks and anything else."""
    try:
        if entry.is_symlink():
            return None
        if entry.is_dir(follow_symlinks=False):
            return "package" if _is_package(entry.name) else "dir"
        if entry.is_file(follow_symlinks=False):
            return "file"
    except OSError:
        return None
    return None


def _group(labels: tuple[str, ...]) -> str | None:
    return next((g for g in _GROUPS if g in labels), None)


def _findings(device_id: str, files: list[_LocalFile]) -> list[Finding]:
    groups: dict[str, list[_LocalFile]] = {}
    for f in files:
        g = _group(f.sensitivity.labels)
        if g is not None:
            groups.setdefault(g, []).append(f)
    out = []
    for key, spec in _GROUPS.items():
        members = groups.get(key)
        if not members:
            continue
        n = len(members)
        paths = sorted(f.rel for f in members)
        out.append(Finding(
            source="icloud",
            exposure_type=spec.exposure_type,
            title=f"{n} {spec.noun[0] if n == 1 else spec.noun[1]} {'is' if n == 1 else 'are'} "
                  "stored in iCloud Drive",
            asset=device_id,
            sensitivity=1.0 if key == "secret" else max(f.sensitivity.score for f in members),
            breadth=Breadth.PRIVATE,
            exploitability=spec.exploitability,
            remediation=Remediation(REMEDIATION_ACTION, None, Effort.MEDIUM, REMEDIATION_DETAIL),
            why=spec.why,
            evidence={
                "count": n,
                "paths": paths[:EVIDENCE_PATHS],
                "more": max(0, n - EVIDENCE_PATHS),
                "labels": sorted({label for f in members for label in f.sensitivity.labels}),
                "offloaded": sum(1 for f in members if f.offloaded),
            },
            key=key,
        ))
    return out


class ICloudDriveCollector:
    """Sensitive files in iCloud Drive, from the local synced folder. Names and stat only."""

    name = "icloud"

    def __init__(self, root: str | os.PathLike[str] | None = None, *, max_files: int = DEFAULT_MAX_FILES):
        self.root = Path(root) if root is not None else None
        self.max_files = max_files

    def collect(self, ctx: ScanContext) -> CollectorResult:
        result = CollectorResult(self.name, stats=dict.fromkeys(STAT_KEYS, 0))
        root = self.root if self.root is not None else Path(ctx.home) / ICLOUD_DRIVE
        try:
            is_dir = stat_mod.S_ISDIR(os.stat(root).st_mode)
        except PermissionError:
            return _stop(result, SourceStatus.PERMISSION_DENIED, DENIED_NOTE)
        except OSError:
            is_dir = False
        if not is_dir:
            return _stop(result, SourceStatus.SKIPPED, NOT_FOUND_NOTE)

        walk = _Walk(ctx, str(root), self.max_files)
        try:
            walk.run()
        except PermissionError:
            return _stop(result, SourceStatus.PERMISSION_DENIED, DENIED_NOTE)
        except OSError:
            return _stop(result, SourceStatus.ERROR, "The iCloud Drive folder couldn't be read.")

        files = sorted(walk.sensitive.values(), key=lambda f: f.rel)
        result.stats.update(files=walk.files, sensitive=len(files), offloaded=walk.offloaded,
                            skipped_dirs=walk.skipped_dirs)
        if walk.truncated:
            result.degrade(f"Stopped after {self.max_files:,} files in iCloud Drive; "
                           "files past that weren't checked.")
        if walk.unreadable:
            n = walk.unreadable
            result.degrade(f"{n} iCloud Drive folder{'s' if n != 1 else ''} couldn't be read and "
                           f"{'were' if n != 1 else 'was'} skipped.")
        result.notes.append(SHARING_NOTE)
        if files:
            result.nodes.append(Node(ctx.device_id, NodeType.DEVICE))
            for f in files:
                attrs: dict[str, Any] = {
                    "sensitivity": f.sensitivity.score,
                    "labels": list(f.sensitivity.labels),
                    "breadth": Breadth.PRIVATE.value,
                    "offloaded": f.offloaded,
                }
                if f.size is not None:
                    attrs["size"] = f.size
                if f.modified is not None:
                    attrs["modified"] = f.modified
                nid = file_node_id(f.rel)
                result.nodes.append(Node(nid, NodeType.FILE, f.rel, attrs))
                result.edges.append(Edge(ctx.device_id, nid, EdgeType.CONTROLS))
        result.findings.extend(_findings(ctx.device_id, files))
        return result


def _stop(result: CollectorResult, status: SourceStatus, note: str) -> CollectorResult:
    result.status = status
    result.notes.append(note)
    return result
