"""Scoring v1 (todo.md §6): finding risk, asset value, and the 0–100 exposure score.

Three quantities, all 0..1 until the final score:

1. Finding risk = sensitivity × breadth weight × exploitability (model.Finding.risk).

2. Asset value V(n): how much an attacker gains by controlling node n,
   including everything n leads to. It compounds along attack edges:

       V(n) = 1 − (1 − own(n)) × Π over edges n→m of (1 − weight(edge) × V(m))

   `own(n)` comes from the node type (a mailbox 0.6, a third-party account
   0.3, a file its sensitivity score). A mailbox that can reset 37 accounts
   ends up near 1.0, which is the README's point: exposure compounds, and
   email is usually the root. Cycles (reused passwords, an identity provider
   that is also a mailbox) are cut where they close. Forwarded mail
   (RECEIVES_MAIL_OF) passes on only the mail and what it can reset, not the
   account: through that edge, m counts as own(m) plus its RECOVERS edges.

3. Exposure score, 0–100, higher means more exposed:

       score = 100 × (1 − Π_findings (1 − α·risk) × Π_paths (1 − β·path risk))

   with α = FINDING_WEIGHT and β = PATH_WEIGHT. Attack paths add risk on top
   of the findings they start from, so a leaked password that reaches the
   mailbox counts for more than the same leaked password on a dead end. The
   same formula over one source's findings gives the per-source score.

These weights are a first calibration to be tuned against labeled synthetic
profiles (todo.md §5, finding precision); docs/adr/0004-scoring-model.md
records the reasoning.
"""

from __future__ import annotations

from typing import Iterable

from ..model import Finding
from .model import Edge, EdgeType, Graph, Node, NodeType, traversable

FINDING_WEIGHT = 0.35  # α
PATH_WEIGHT = 0.25  # β

OWN_VALUE: dict[NodeType, float] = {
    NodeType.EMAIL_ACCOUNT: 0.6,
    NodeType.SERVICE_ACCOUNT: 0.3,
    NodeType.DEVICE: 0.5,
    NodeType.BROWSER_PROFILE: 0.3,
    NodeType.CREDENTIAL: 0.2,
}
DEFAULT_FILE_VALUE = 0.1


def own_value(node: Node) -> float:
    if node.type in (NodeType.FILE, NodeType.FOLDER):
        try:
            return max(0.0, min(1.0, float(node.attrs.get("sensitivity", DEFAULT_FILE_VALUE))))
        except (TypeError, ValueError):
            return DEFAULT_FILE_VALUE
    return OWN_VALUE.get(node.type, 0.0)


def node_values(graph: Graph) -> dict[str, float]:
    """Compounded value V(n) for every node (iterative DFS; cycles cut where they close)."""
    values: dict[str, float] = {}
    for root in sorted(graph.nodes):
        if root in values:
            continue
        # Stack of (node, iterator over its children); on_stack marks the current path.
        on_stack = {root}
        stack = [(root, iter(_children(graph, root)))]
        while stack:
            node_id, children = stack[-1]
            advanced = False
            for e in children:
                if e.dst in values or e.dst in on_stack:
                    continue
                on_stack.add(e.dst)
                stack.append((e.dst, iter(_children(graph, e.dst))))
                advanced = True
                break
            if advanced:
                continue
            stack.pop()
            on_stack.discard(node_id)
            remaining = 1.0 - own_value(graph.nodes[node_id])
            for e in _children(graph, node_id):
                if e.dst not in values:
                    continue  # still on the stack: it closes a cycle and contributes nothing here
                mail_only = e.type == EdgeType.RECEIVES_MAIL_OF
                value = mail_value(graph, e.dst, values) if mail_only else values[e.dst]
                remaining *= 1.0 - e.weight * value
            values[node_id] = round(1.0 - remaining, 4)
    return values


def mail_value(graph: Graph, node_id: str, values: dict[str, float]) -> float:
    """What receiving an account's mail is worth: the mail and the resets it carries, not the account."""
    remaining = 1.0 - own_value(graph.nodes[node_id])
    for e in graph.out_edges(node_id):
        if e.type == EdgeType.RECOVERS:
            remaining *= 1.0 - e.weight * values.get(e.dst, 0.0)
    return round(1.0 - remaining, 4)


def _children(graph: Graph, node_id: str) -> list[Edge]:
    return [e for e in graph.out_edges(node_id) if traversable(e.type)]


def combine(risks: Iterable[float], weight: float) -> float:
    """1 − Π(1 − weight·r): independent chances that at least one exposure is used."""
    remaining = 1.0
    for r in risks:
        remaining *= 1.0 - weight * max(0.0, min(1.0, r))
    return 1.0 - remaining


def exposure_score(finding_risks: Iterable[float], path_risks: Iterable[float] = ()) -> float:
    """Overall exposure, 0 (nothing found) to 100 (severe), one decimal."""
    remaining = (1.0 - combine(finding_risks, FINDING_WEIGHT)) * (1.0 - combine(path_risks, PATH_WEIGHT))
    return round(100.0 * (1.0 - remaining), 1)


def source_scores(findings: Iterable[Finding]) -> dict[str, float]:
    by_source: dict[str, list[float]] = {}
    for f in findings:
        by_source.setdefault(f.source, []).append(f.risk)
    return {s: exposure_score(risks) for s, risks in sorted(by_source.items())}
