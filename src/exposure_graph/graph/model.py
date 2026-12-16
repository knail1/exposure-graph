"""Exposure graph: typed nodes and directed edges.

Edges point the way an attacker moves. If the source is compromised, the
attacker gains some or all of the target. For example, `email → service`
(RECOVERS) means whoever controls that mailbox can reset the service's password,
and `public link → file` (PUBLIC_VIA) means anyone holding the link can open
the file.

Node ids are deterministic so that collectors which never talk to each other
still meet on the same node. `service:spotify.com` is created by the Gmail
collector (from a welcome email) and by the Chrome collector (from a saved
password), and the two observations merge into one node.

Node labels and attributes can hold personal data (file names, addresses).
They are kept only in the encrypted local store and in exports the user asks
for; they never go into logs or analytics.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Iterable


class NodeType(str, enum.Enum):
    PERSON = "person"
    EMAIL_ACCOUNT = "email_account"  # a connected Google or Microsoft account (mailbox and drive)
    SERVICE_ACCOUNT = "service_account"  # an account at a third-party service, keyed by domain
    EXTERNAL_MAILBOX = "external_mailbox"  # an address outside the user's accounts that receives their mail
    FILE = "file"
    FOLDER = "folder"
    SHARE = "share"  # a sharing link or grant on a file
    DEVICE = "device"
    BROWSER = "browser"
    BROWSER_PROFILE = "browser_profile"
    EXTENSION = "extension"
    CREDENTIAL = "credential"  # a saved password, as flags only; never the secret
    APP = "app"
    SETTING = "setting"


class EdgeType(str, enum.Enum):
    RECOVERS = "recovers"  # email account → service account whose password it can reset
    CONTROLS = "controls"  # owner → what it fully controls (account → its files, device → browser profiles)
    AUTHENTICATES = "authenticates"  # credential → account it signs in to
    REUSED_ACROSS = "reused_across"  # credential → another credential sharing the same password
    STORES = "stores"  # browser profile → saved credential
    HAS_SESSION = "has_session"  # browser profile → account with a long-lived session cookie
    HAS_ACCESS_TO = "has_access_to"  # extension or app → data it can read
    PUBLIC_VIA = "public_via"  # public share link → the file it exposes
    SHARED_WITH = "shared_with"  # grant to a person, group or domain → the file it exposes
    RECEIVES_MAIL_OF = "receives_mail_of"  # mailbox (external or connected) → account forwarding to it
    GRANTED = "granted"  # app → device capability it holds (camera, Full Disk Access)
    RUNS_ON = "runs_on"  # browser → device. Informational, not an attack step.


# How much of the target an attacker gets by controlling the source (0..1).
# Used by scoring (risk compounds along edges) and by the attack-path finder.
EDGE_WEIGHT: dict[EdgeType, float] = {
    EdgeType.RECOVERS: 0.8,
    EdgeType.CONTROLS: 0.9,
    EdgeType.AUTHENTICATES: 0.9,
    EdgeType.REUSED_ACROSS: 0.6,
    EdgeType.STORES: 0.8,
    EdgeType.HAS_SESSION: 0.6,
    EdgeType.HAS_ACCESS_TO: 0.7,
    EdgeType.PUBLIC_VIA: 1.0,
    EdgeType.SHARED_WITH: 0.4,
    EdgeType.RECEIVES_MAIL_OF: 0.9,
    EdgeType.GRANTED: 0.6,
    EdgeType.RUNS_ON: 0.0,
}


def traversable(edge_type: EdgeType) -> bool:
    """Whether an attacker can move along this edge type."""
    return EDGE_WEIGHT[edge_type] > 0


@dataclass
class Node:
    id: str
    type: NodeType
    label: str = ""
    attrs: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        self.type = NodeType(self.type)

    def to_dict(self) -> dict:
        return {"id": self.id, "type": self.type.value, "label": self.label, "attrs": self.attrs}

    @classmethod
    def from_dict(cls, d: dict) -> Node:
        return cls(d["id"], NodeType(d["type"]), d.get("label", ""), dict(d.get("attrs", {})))


@dataclass
class Edge:
    src: str
    dst: str
    type: EdgeType
    attrs: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        self.type = EdgeType(self.type)

    @property
    def key(self) -> tuple[str, str, EdgeType]:
        return (self.src, self.dst, self.type)

    @property
    def weight(self) -> float:
        return EDGE_WEIGHT[self.type]

    def to_dict(self) -> dict:
        return {"src": self.src, "dst": self.dst, "type": self.type.value, "attrs": self.attrs}

    @classmethod
    def from_dict(cls, d: dict) -> Edge:
        return cls(d["src"], d["dst"], EdgeType(d["type"]), dict(d.get("attrs", {})))


class Graph:
    """A small in-memory multigraph. One user's graph is at most a few thousand nodes."""

    def __init__(self):
        self.nodes: dict[str, Node] = {}
        self._edges: dict[tuple[str, str, EdgeType], Edge] = {}
        self._out: dict[str, list[Edge]] = {}
        self._in: dict[str, list[Edge]] = {}

    # --- building ---

    def add_node(self, node: Node) -> Node:
        """Add a node, or merge it into the existing node with the same id."""
        existing = self.nodes.get(node.id)
        if existing is None:
            self.nodes[node.id] = Node(node.id, node.type, node.label, dict(node.attrs))
            return self.nodes[node.id]
        if existing.type != node.type:
            raise ValueError(f"node {node.id} seen as both {existing.type.value} and {node.type.value}")
        if node.label and not existing.label:
            existing.label = node.label
        _merge_attrs(existing.attrs, node.attrs)
        return existing

    def add_edge(self, edge: Edge) -> Edge:
        for end in (edge.src, edge.dst):
            if end not in self.nodes:
                raise KeyError(f"edge {edge.type.value} refers to unknown node {end}")
        if edge.src == edge.dst:
            raise ValueError(f"self-loop on {edge.src}")
        existing = self._edges.get(edge.key)
        if existing is not None:
            _merge_attrs(existing.attrs, edge.attrs)
            return existing
        e = Edge(edge.src, edge.dst, edge.type, dict(edge.attrs))
        self._edges[e.key] = e
        self._out.setdefault(e.src, []).append(e)
        self._in.setdefault(e.dst, []).append(e)
        return e

    def merge(self, nodes: Iterable[Node], edges: Iterable[Edge]) -> None:
        """Add all nodes first, then edges, so edges may point at nodes from the same batch."""
        for n in nodes:
            self.add_node(n)
        for e in edges:
            self.add_edge(e)

    # --- reading ---

    @property
    def edges(self) -> list[Edge]:
        return list(self._edges.values())

    def out_edges(self, node_id: str) -> list[Edge]:
        return list(self._out.get(node_id, []))

    def in_edges(self, node_id: str) -> list[Edge]:
        return list(self._in.get(node_id, []))

    def nodes_of(self, node_type: NodeType) -> list[Node]:
        return [n for n in self.nodes.values() if n.type == node_type]

    def __contains__(self, node_id: str) -> bool:
        return node_id in self.nodes

    def __len__(self) -> int:
        return len(self.nodes)

    # --- serialization ---

    def to_dict(self) -> dict:
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self._edges.values()],
        }

    @classmethod
    def from_dict(cls, d: dict) -> Graph:
        g = cls()
        g.merge(
            (Node.from_dict(n) for n in d.get("nodes", [])),
            (Edge.from_dict(e) for e in d.get("edges", [])),
        )
        return g


def _merge_attrs(into: dict[str, Any], new: dict[str, Any]) -> None:
    """Merge attributes from a second observation of the same node or edge.

    Flags are OR-ed (a flag seen once stays set), `first_*` numbers keep the
    minimum, other numbers keep the maximum, lists are unioned, and anything
    else is overwritten by the newer value.
    """
    for k, v in new.items():
        old = into.get(k)
        if old is None:
            into[k] = v
        elif isinstance(old, bool) or isinstance(v, bool):
            into[k] = bool(old) or bool(v)
        elif isinstance(old, (int, float)) and isinstance(v, (int, float)):
            into[k] = min(old, v) if k.startswith("first_") else max(old, v)
        elif isinstance(old, list) and isinstance(v, list):
            into[k] = old + [x for x in v if x not in old]
        else:
            into[k] = v
