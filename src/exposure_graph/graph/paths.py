"""Attack-path finder: how exposures chain into something worse (todo.md §1 Phase 4).

An attack path starts at a foothold an outsider can use (a leaked password,
a public link, mail forwarded to someone else's mailbox, a stolen unencrypted
Mac) and follows attack edges to an asset worth having.

    path risk = foothold likelihood × Π edge weights × V(target)

- Foothold likelihood comes from the finding that makes the node reachable:
  breadth weight × exploitability. Private findings (sensitive mail sitting
  in your own mailbox) are impact, not footholds. Local findings count only
  when they're easy to exploit (exploitability ≥ 0.6, such as an
  unencrypted disk).
- V(target) is the compounded asset value from scoring.node_values, so a
  path that reaches the mailbox carries everything the mailbox can reset.

- Paths end at real targets only: a mailbox, a third-party account, a file,
  or a device. Stepping stones (a saved password, a browser profile, an
  identity-provider account that just leads to the mailbox) are never the
  end of a path, otherwise the shortest hop onto a high-value stepping stone
  would always win and hide where the chain actually goes.
- Paths start where the outsider stands. A finding on a publicly linked file
  starts its path at the link (share → file); a finding about forwarded mail
  starts at the external mailbox that receives it; a breach notice for a site
  starts at your saved password for that site, which the breach may leak. A finding can also name
  its entry points: a per-profile password-reuse finding starts at the reused
  credentials, and a hygiene setting stored on a node (sites allowed to use
  the camera) names none, so it never starts a path.

- Forwarded mail gives its reader the mail, not the account. Whoever
  receives your forwarded mail can use the password resets that arrive in
  it, but can't open your Drive or change your settings, so after a
  "receives the mail of" step the only way on is "can reset the password
  of". The search tracks that as part of its state.

- Paths go beyond what their finding says. A leaked password signing in to
  its own site, or a link opening its own file, is the finding itself, and
  counting it again would double the same risk. One step that joins two
  exposures still counts: an unencrypted Mac holding a passport scan.

Search: from each start, a best-first search maximizing the product of edge
weights (all ≤ 1, so it's Dijkstra on −log w), at most MAX_NODES nodes per
path, matching the design rule of 5–7 nodes per path view. Results are
diversified: at most two paths per foothold and one per target.
"""

from __future__ import annotations

import heapq
import math
from dataclasses import dataclass
from typing import Sequence

from ..model import BREADTH_WEIGHT, Breadth, Finding, Severity
from .model import EdgeType, Graph, Node, NodeType, traversable
from .scoring import mail_value, node_values

MAX_NODES = 7
LOCAL_FOOTHOLD_MIN_EXPLOITABILITY = 0.6
MIN_PATH_RISK = 0.02

TARGET_TYPES = {NodeType.EMAIL_ACCOUNT, NodeType.SERVICE_ACCOUNT, NodeType.FILE, NodeType.FOLDER,
                NodeType.DEVICE}
# Edges whose source is what an outsider holds when the target has the finding: the link to a
# shared file, the mailbox that mail is forwarded to, or the saved password for a site that was
# breached (or long forgotten) and may leak it.
OUTSIDER_EDGES = {EdgeType.PUBLIC_VIA, EdgeType.SHARED_WITH, EdgeType.RECEIVES_MAIL_OF,
                  EdgeType.AUTHENTICATES}
# Steps a finding already describes: a leaked password signs in to its own site, a link opens its
# own file. A path made only of these restates its finding and would count the same risk twice.
DEFINING_EDGES = {EdgeType.AUTHENTICATES, EdgeType.PUBLIC_VIA, EdgeType.SHARED_WITH,
                  EdgeType.RECEIVES_MAIL_OF}
# What reading someone's mail lets you do next: use the password resets that arrive in it. Not
# whatever the account itself controls (its Drive files, the accounts signed in with it).
AFTER_MAIL_ONLY = {EdgeType.RECOVERS}


def is_target(node: Node) -> bool:
    if node.type not in TARGET_TYPES:
        return False
    return not (node.type == NodeType.SERVICE_ACCOUNT and node.attrs.get("identity_provider"))

VERB: dict[EdgeType, str] = {
    EdgeType.RECOVERS: "can reset the password of",
    EdgeType.CONTROLS: "controls",
    EdgeType.AUTHENTICATES: "signs in to",
    EdgeType.REUSED_ACROSS: "is the same as",
    EdgeType.STORES: "stores",
    EdgeType.HAS_SESSION: "is signed in to",
    EdgeType.HAS_ACCESS_TO: "can read",
    EdgeType.PUBLIC_VIA: "opens",
    EdgeType.SHARED_WITH: "opens",
    EdgeType.RECEIVES_MAIL_OF: "receives the mail of",
    EdgeType.GRANTED: "has access on",
}


def entry_nodes(f: Finding) -> tuple[str, ...]:
    return (f.asset,) if f.entry_points is None else f.entry_points


def foothold_likelihood(f: Finding) -> float:
    """How likely an outsider can use this finding as a way in (0 if it isn't one)."""
    if f.breadth == Breadth.PRIVATE:
        return 0.0
    if f.breadth == Breadth.LOCAL and f.exploitability < LOCAL_FOOTHOLD_MIN_EXPLOITABILITY:
        return 0.0
    return round(BREADTH_WEIGHT[f.breadth] * f.exploitability, 4)


@dataclass
class AttackPath:
    entry_finding: Finding
    nodes: list[str]
    edges: list[EdgeType]
    risk: float

    def to_dict(self, graph: Graph) -> dict:
        steps = []
        for i, node_id in enumerate(self.nodes):
            node = graph.nodes[node_id]
            steps.append({
                "node": node_id,
                "type": node.type.value,
                "label": describe(node),
                "via": None if i == 0 else self.edges[i - 1].value,
            })
        return {
            "risk": self.risk,
            "severity": Severity.from_risk(self.risk).value,
            "entry": {"finding_id": self.entry_finding.id, "title": self.entry_finding.title},
            "steps": steps,
            "summary": summarize(graph, self.nodes, self.edges),
        }


def describe(node: Node) -> str:
    label = node.label or node.id
    match node.type:
        case NodeType.SERVICE_ACCOUNT:
            provider = node.attrs.get("identity_provider")
            return f"your {provider.capitalize() if provider else label} account"
        case NodeType.CREDENTIAL:
            return f"your saved password for {label}"
        case NodeType.BROWSER_PROFILE:
            return f"Chrome profile \"{label}\""
        case NodeType.EXTENSION:
            return f"the \"{label}\" extension"
        case NodeType.FILE | NodeType.FOLDER:
            return f"\"{label}\""
        case NodeType.DEVICE:
            return "this Mac" if label in ("This Mac", node.id) else label
        case _:
            return label


def summarize(graph: Graph, nodes: Sequence[str], edges: Sequence[EdgeType]) -> str:
    """One readable chain: "Anyone with the link opens "2023 Tax Return.pdf"."""
    parts = [describe(graph.nodes[nodes[0]])]
    for edge_type, node_id in zip(edges, nodes[1:], strict=True):
        parts.append(f"{VERB.get(edge_type, '→')} {describe(graph.nodes[node_id])}")
    text = ", which ".join([parts[0] + " " + parts[1]] + parts[2:]) if len(parts) > 1 else parts[0]
    first = graph.nodes[nodes[0]]
    if parts[0] != (first.label or first.id):
        # Our own wording ("your saved password for…", "this Mac") starts a sentence. A bare label,
        # such as an address, is shown as it is written.
        text = text[0].upper() + text[1:]
    return text + "."


def find_attack_paths(
    graph: Graph,
    findings: Sequence[Finding],
    values: dict[str, float] | None = None,
    limit: int = 10,
) -> list[AttackPath]:
    values = node_values(graph) if values is None else values

    # Best foothold finding per entry node.
    footholds: dict[str, tuple[float, Finding]] = {}
    for f in findings:
        likelihood = foothold_likelihood(f)
        if likelihood <= 0:
            continue
        for node in entry_nodes(f):
            if node in graph and (node not in footholds or likelihood > footholds[node][0]):
                footholds[node] = (likelihood, f)

    candidates: list[AttackPath] = []
    for entry, (likelihood, finding) in sorted(footholds.items()):
        # Start where the outsider stands: at the link to a file, or the mailbox that mail is
        # forwarded to. Only an entry no outsider edge leads into is its own start.
        starts = sorted(e.src for e in graph.in_edges(entry) if e.type in OUTSIDER_EDGES) or [entry]
        for start in starts:
            for target, (product, nodes, edges) in _best_paths_from(graph, start).items():
                if target == start or not is_target(graph.nodes[target]):
                    continue
                if all(e in DEFINING_EDGES for e in edges):
                    continue
                # A path that ends by reading the target's mail gets the mail, not the account.
                value = (mail_value(graph, target, values) if edges[-1] == EdgeType.RECEIVES_MAIL_OF
                         else values.get(target, 0.0))
                risk = round(likelihood * product * value, 4)
                if risk >= MIN_PATH_RISK:
                    candidates.append(AttackPath(finding, nodes, edges, risk))

    candidates.sort(key=lambda p: (-p.risk, len(p.nodes), p.nodes))
    chosen: list[AttackPath] = []
    per_entry: dict[str, int] = {}
    targets: set[str] = set()
    for p in candidates:
        if len(chosen) >= limit:
            break
        entry = p.entry_finding.id
        if p.nodes[-1] in targets or per_entry.get(entry, 0) >= 2:
            continue
        chosen.append(p)
        targets.add(p.nodes[-1])
        per_entry[entry] = per_entry.get(entry, 0) + 1
    return chosen


def _best_paths_from(graph: Graph, start: str) -> dict[str, tuple[float, list[str], list[EdgeType]]]:
    """Max-product path to every reachable node, within MAX_NODES nodes.

    A node reached through forwarded mail is held only partly ("mail only": the next step must be in
    AFTER_MAIL_ONLY), so the search state is (node, mail only). A node can be reached cheaply through
    its mail and, at a higher cost, in full, and the full arrival still goes on to everything the
    node controls. Each node reports its single best path either way.
    """
    best: dict[str, tuple[float, list[str], list[EdgeType]]] = {}
    expanded: set[tuple[str, bool]] = set()
    heap: list[tuple[float, int, str, bool, list[str], list[EdgeType]]] = [
        (0.0, 0, start, False, [start], [])]
    counter = 0
    while heap:
        cost, _, node_id, mail_only, nodes, edges = heapq.heappop(heap)
        if (node_id, False) in expanded or (node_id, mail_only) in expanded:
            continue  # already held in full, or already held this way more cheaply
        expanded.add((node_id, mail_only))
        best.setdefault(node_id, (math.exp(-cost), nodes, edges))
        if len(nodes) >= MAX_NODES:
            continue
        for e in graph.out_edges(node_id):
            if not traversable(e.type) or e.dst in nodes:
                continue
            if mail_only and e.type not in AFTER_MAIL_ONLY:
                continue
            next_mail_only = e.type == EdgeType.RECEIVES_MAIL_OF
            if (e.dst, False) in expanded or (e.dst, next_mail_only) in expanded:
                continue
            counter += 1
            heapq.heappush(heap, (cost - math.log(e.weight), counter, e.dst, next_mail_only,
                                  nodes + [e.dst], edges + [e.type]))
    return best
