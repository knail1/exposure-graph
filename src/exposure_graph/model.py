"""Common schema shared by collectors, the graph, scoring, and the report.

A collector returns a `CollectorResult`: the findings it made plus the graph
nodes and edges it observed. Findings carry metadata only (counts, flags,
identifiers). Message bodies, file contents, cookie values, and passwords are
never put in a finding, a node, or an edge.

Risk model (todo.md §6, "Scoring v1"): a finding's risk is

    risk = sensitivity × breadth weight × exploitability      (each 0..1)

- sensitivity: how bad it is if the asset falls into the wrong hands
  (1.0 secrets that unlock other things; 0.8-0.9 identity, financial, medical;
  0.5 moderate; 0.1 trivial)
- breadth: who can reach it (local device, private account, specific people,
  a whole domain, or the public)
- exploitability: how easily and likely an attacker can actually use it
  (1.0 trivial or already happening, such as a leaked password; 0.5 needs a
  second step; 0.2 unlikely)

Severity follows from risk: critical ≥ 0.7, high ≥ 0.4, medium ≥ 0.2,
low ≥ 0.05, else info.

Rule from the product spec (todo.md §3): every finding has a next step. A
finding without a remediation is rejected at construction.
"""

from __future__ import annotations

import enum
import hashlib
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from .graph.model import Edge, Node
from .http import Transport, urllib_transport
from .system import CommandRunner, subprocess_runner


class Breadth(str, enum.Enum):
    """How far an exposure reaches, from narrowest to widest."""

    LOCAL = "local"  # only on this device: needs physical, malware, or browser access
    PRIVATE = "private"  # in a cloud account, not shared: needs that account
    PEOPLE = "people"  # shared with specific people or groups
    DOMAIN = "domain"  # shared with a whole domain or organization
    PUBLIC = "public"  # anyone with the link, or already public (such as a leaked password)


BREADTH_WEIGHT: dict[Breadth, float] = {
    Breadth.LOCAL: 0.6,
    Breadth.PRIVATE: 0.3,
    Breadth.PEOPLE: 0.5,
    Breadth.DOMAIN: 0.7,
    Breadth.PUBLIC: 1.0,
}


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_risk(cls, risk: float) -> Severity:
        if risk >= 0.7:
            return cls.CRITICAL
        if risk >= 0.4:
            return cls.HIGH
        if risk >= 0.2:
            return cls.MEDIUM
        if risk >= 0.05:
            return cls.LOW
        return cls.INFO

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Effort(str, enum.Enum):
    LOW = "low"  # a toggle or one click
    MEDIUM = "medium"  # a few minutes: review a list, change a password
    HIGH = "high"  # an hour or more, or needs admin rights or another person


@dataclass
class Remediation:
    action: str  # imperative and plain: "Turn on FileVault"
    url: str | None = None  # deep link to where the fix happens
    effort: Effort = Effort.LOW
    detail: str = ""  # optional steps, plain language

    def __post_init__(self):
        self.effort = Effort(self.effort)

    def to_dict(self) -> dict:
        return {"action": self.action, "url": self.url, "effort": self.effort.value, "detail": self.detail}

    @classmethod
    def from_dict(cls, d: dict) -> Remediation:
        return cls(d["action"], d.get("url"), Effort(d.get("effort", "low")), d.get("detail", ""))


@dataclass
class Finding:
    source: str  # collector name: macos | chrome | icloud | gmail | gdrive | onedrive
    exposure_type: str  # stable machine name, such as "filevault_off"
    title: str  # plain language, no jargon in the headline
    asset: str  # id of the graph node this finding attaches to
    sensitivity: float
    breadth: Breadth
    exploitability: float
    remediation: Remediation
    why: str = ""  # one line: why it matters
    evidence: dict[str, Any] = field(default_factory=dict)  # metadata only: counts, flags, ids
    key: str = ""  # disambiguates several findings of one type on one asset
    # Where an outsider starts an attack path because of this finding (see graph/paths.py).
    # None: the asset itself. (): not a way in, such as a hygiene setting stored on the asset.
    # Ids: other nodes, such as the reused credentials behind a per-profile reuse finding.
    entry_points: tuple[str, ...] | None = None

    def __post_init__(self):
        self.breadth = Breadth(self.breadth)
        if self.entry_points is not None:
            self.entry_points = tuple(self.entry_points)
        for name in ("sensitivity", "exploitability"):
            v = getattr(self, name)
            if not 0.0 <= float(v) <= 1.0:
                raise ValueError(f"{name} must be within 0..1, got {v!r}")
        if not isinstance(self.remediation, Remediation) or not self.remediation.action:
            raise ValueError(f"finding {self.exposure_type!r} has no remediation; every finding needs a fix")
        if not self.title:
            raise ValueError(f"finding {self.exposure_type!r} has no title")

    @property
    def id(self) -> str:
        """Stable across scans, so a rescan can tell new findings from resolved ones."""
        raw = "|".join((self.source, self.exposure_type, self.asset, self.key))
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @property
    def risk(self) -> float:
        r = self.sensitivity * BREADTH_WEIGHT[self.breadth] * self.exploitability
        return round(min(1.0, max(0.0, r)), 4)

    @property
    def severity(self) -> Severity:
        return Severity.from_risk(self.risk)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "source": self.source,
            "exposure_type": self.exposure_type,
            "title": self.title,
            "why": self.why,
            "asset": self.asset,
            "key": self.key,
            "sensitivity": self.sensitivity,
            "breadth": self.breadth.value,
            "exploitability": self.exploitability,
            "risk": self.risk,
            "severity": self.severity.value,
            "evidence": self.evidence,
            "remediation": self.remediation.to_dict(),
            "entry_points": None if self.entry_points is None else list(self.entry_points),
        }

    @classmethod
    def from_dict(cls, d: dict) -> Finding:
        return cls(
            source=d["source"],
            exposure_type=d["exposure_type"],
            title=d["title"],
            asset=d["asset"],
            sensitivity=d["sensitivity"],
            breadth=Breadth(d["breadth"]),
            exploitability=d["exploitability"],
            remediation=Remediation.from_dict(d["remediation"]),
            why=d.get("why", ""),
            evidence=dict(d.get("evidence", {})),
            key=d.get("key", ""),
            entry_points=d.get("entry_points"),
        )


class SourceStatus(str, enum.Enum):
    OK = "ok"  # every check ran
    PARTIAL = "partial"  # some checks were skipped or degraded; see notes
    SKIPPED = "skipped"  # source not present (Chrome not installed, no accounts connected)
    PERMISSION_DENIED = "permission_denied"  # the user or the OS refused access
    REAUTH_REQUIRED = "reauth_required"  # an OAuth grant expired or was revoked
    ERROR = "error"  # the collector failed; other sources still ran


@dataclass
class CollectorResult:
    source: str
    status: SourceStatus = SourceStatus.OK
    findings: list[Finding] = field(default_factory=list)
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)  # counts for progress and the report
    notes: list[str] = field(default_factory=list)  # plain-language notes on skipped or degraded checks

    def __post_init__(self):
        self.status = SourceStatus(self.status)

    def degrade(self, note: str) -> None:
        """Record a check that couldn't run; an OK result becomes PARTIAL."""
        self.notes.append(note)
        if self.status == SourceStatus.OK:
            self.status = SourceStatus.PARTIAL

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "status": self.status.value,
            "findings": [f.to_dict() for f in self.findings],
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "stats": self.stats,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, d: dict) -> CollectorResult:
        return cls(
            source=d["source"],
            status=SourceStatus(d["status"]),
            findings=[Finding.from_dict(f) for f in d.get("findings", [])],
            nodes=[Node.from_dict(n) for n in d.get("nodes", [])],
            edges=[Edge.from_dict(e) for e in d.get("edges", [])],
            stats=dict(d.get("stats", {})),
            notes=list(d.get("notes", [])),
        )


@dataclass
class ProgressEvent:
    """Live scan progress, for a future UI ("1,204 emails classified, 37 accounts found")."""

    source: str
    stage: str  # short machine name, such as "listing", "classifying", "done"
    counts: dict[str, int] = field(default_factory=dict)


@dataclass
class ScanContext:
    """Everything a collector needs from the outside world, injectable for tests."""

    home: Path = field(default_factory=Path.home)  # the user's home directory
    device_id: str = "device:local"  # graph node id of this Mac
    runner: CommandRunner = subprocess_runner  # local commands
    http: Transport = urllib_transport  # HTTPS to provider APIs
    clock: Callable[[], float] = time.time
    progress: Callable[[ProgressEvent], None] = lambda event: None
    options: dict[str, Any] = field(default_factory=dict)  # per-scan options, such as max_messages

    def report(self, source: str, stage: str, **counts: int) -> None:
        self.progress(ProgressEvent(source, stage, counts))


class Collector(Protocol):
    name: str  # matches Finding.source

    def collect(self, ctx: ScanContext) -> CollectorResult: ...
