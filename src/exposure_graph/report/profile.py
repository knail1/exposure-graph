"""The exposure profile: the machine-readable result of one scan.

This is the backend's main output and the contract for any front end
(todo.md §3 "Exposure profile"): an overall score with a one-sentence
summary, the top fixes with impact, effort and a deep link, per-source
status and scores, every finding, attack paths, the assets that matter most,
and the graph itself. It holds personal data (file names, account addresses),
so it lives in the encrypted store and is only exported on request.

Schema: PROFILE_SCHEMA. Additive changes keep the version; renames or
removals bump it.
"""

from __future__ import annotations

import math
from typing import Iterable, Sequence

from ..graph.builder import build_graph
from ..graph.model import EdgeType, Graph, NodeType
from ..graph.paths import AttackPath, describe, find_attack_paths
from ..graph.scoring import FINDING_WEIGHT, PATH_WEIGHT, exposure_score, node_values, source_scores
from ..model import CollectorResult, Effort, Finding, Severity

PROFILE_SCHEMA = "exposure-graph.profile.v1"
SCORE_SCALE = "0 = nothing found, 100 = severe exposure"
EFFORT_COST = {Effort.LOW: 1.0, Effort.MEDIUM: 1.5, Effort.HIGH: 2.5}


def build_profile(
    results: Sequence[CollectorResult],
    *,
    scan_id: str,
    created_at: float,
    previous: dict | None = None,
    top_n: int = 5,
) -> dict:
    graph, warnings = build_graph(results)
    findings = dedupe(f for r in results for f in r.findings)
    values = node_values(graph)
    paths = find_attack_paths(graph, findings, values)
    overall = exposure_score([f.risk for f in findings], [p.risk for p in paths])
    per_source = source_scores(findings)

    finding_dicts = [f.to_dict() for f in sorted(findings, key=lambda f: (-f.risk, f.id))]
    annotate_history(finding_dicts, previous, created_at)

    return {
        "schema": PROFILE_SCHEMA,
        "scan_id": scan_id,
        "created_at": created_at,
        "score": {"overall": overall, "by_source": per_source, "scale": SCORE_SCALE},
        "summary": summary_sentence(findings),
        "counts": severity_counts(findings),
        "top_fixes": top_fixes(findings, paths, top_n),
        "sources": {
            r.source: {
                "status": r.status.value,
                "score": per_source.get(r.source, 0.0),
                "findings": sum(1 for f in findings if f.source == r.source),
                "stats": r.stats,
                "notes": r.notes,
            }
            for r in results
        },
        "findings": finding_dicts,
        "attack_paths": [p.to_dict(graph) for p in paths],
        "key_assets": key_assets(graph, values, findings),
        "warnings": warnings,
        "graph": graph.to_dict(),
    }


def dedupe(findings: Iterable[Finding]) -> list[Finding]:
    """One finding per id; if two collectors report the same one, keep the riskier."""
    best: dict[str, Finding] = {}
    for f in findings:
        if f.id not in best or f.risk > best[f.id].risk:
            best[f.id] = f
    return list(best.values())


def severity_counts(findings: Sequence[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in reversed(Severity)}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def summary_sentence(findings: Sequence[Finding]) -> str:
    """One plain sentence for the top of the profile."""
    if not findings:
        return "We didn't find anything that needs fixing."
    top = max(findings, key=lambda f: (f.risk, f.id))
    more = sum(1 for f in findings if f.exposure_type == top.exposure_type) - 1
    tail = f", plus {more} more like it" if more > 0 else ""
    return f"Your biggest risk: {top.title.rstrip('.')}{tail}."


def _log_exposure(finding_risks: Iterable[float], path_risks: Iterable[float]) -> float:
    """−ln of the chance that no exposure is used: additive across findings, unlike the score."""
    total = 0.0
    for r in finding_risks:
        total -= math.log1p(-FINDING_WEIGHT * r)
    for r in path_risks:
        total -= math.log1p(-PATH_WEIGHT * r)
    return total


def top_fixes(findings: Sequence[Finding], paths: Sequence[AttackPath], n: int = 5) -> list[dict]:
    """Group findings by their fix and rank by the share of exposure removed per unit of effort.

    - share: percent of total exposure the fix removes, including the attack
      paths its findings open. Shares of all fixes add up to 100, and they
      stay meaningful when the score is near 100, where any single fix moves
      the score by only a point or two.
    - impact: how many points the overall score drops if the fix is done.
    """
    base = exposure_score([f.risk for f in findings], [p.risk for p in paths])
    total = _log_exposure([f.risk for f in findings], [p.risk for p in paths])
    groups: dict[tuple[str, str | None], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.remediation.action, f.remediation.url), []).append(f)

    fixes = []
    for (action, url), group in groups.items():
        ids = {f.id for f in group}
        without = exposure_score(
            [f.risk for f in findings if f.id not in ids],
            [p.risk for p in paths if p.entry_finding.id not in ids],
        )
        top = max(group, key=lambda f: (f.risk, f.id))
        effort = max((f.remediation.effort for f in group), key=lambda e: EFFORT_COST[e])
        impact = round(base - without, 1)
        removed = _log_exposure([f.risk for f in group], [p.risk for p in paths if p.entry_finding.id in ids])
        share = 100.0 * removed / total if total > 0 else 0.0
        fixes.append({
            "action": action,
            "url": url,
            "effort": effort.value,
            "detail": top.remediation.detail,
            "impact": impact,
            "share": round(share, 1),
            "severity": max((f.severity for f in group), key=lambda s: s.rank).value,
            "title": top.title if len(group) == 1 else f"{top.title} (+{len(group) - 1} related)",
            "why": top.why,
            "sources": sorted({f.source for f in group}),
            "finding_ids": sorted(ids),
            "_rank": (share / EFFORT_COST[effort], top.risk),
        })
    fixes.sort(key=lambda x: (-x["_rank"][0], -x["_rank"][1], x["action"]))
    ranked = [fx for fx in fixes if fx["_rank"][0] > 0][:n]
    for fx in ranked:
        del fx["_rank"]
    return ranked


def annotate_history(finding_dicts: list[dict], previous: dict | None, now: float) -> None:
    """Carry `first_seen` forward from the previous profile so rescans show what's new."""
    before = {f["id"]: f for f in (previous or {}).get("findings", [])}
    for f in finding_dicts:
        prior = before.get(f["id"])
        f["first_seen"] = prior.get("first_seen", prior.get("last_seen", now)) if prior else now
        f["last_seen"] = now


def key_assets(
    graph: Graph, values: dict[str, float], findings: Sequence[Finding], n: int = 10
) -> list[dict]:
    """The accounts, devices and files whose compromise would hurt most."""
    on_node: dict[str, int] = {}
    for f in findings:
        on_node[f.asset] = on_node.get(f.asset, 0) + 1
    interesting = {
        NodeType.EMAIL_ACCOUNT, NodeType.DEVICE, NodeType.SERVICE_ACCOUNT, NodeType.FILE,
        NodeType.FOLDER, NodeType.BROWSER_PROFILE,
    }
    ranked = sorted(
        (n for n in graph.nodes.values() if n.type in interesting and values.get(n.id, 0) > 0),
        key=lambda n: (-values[n.id], n.id),
    )[:n]
    out = []
    for node in ranked:
        reach = {t.value: 0 for t in (EdgeType.RECOVERS, EdgeType.CONTROLS, EdgeType.STORES,
                                       EdgeType.HAS_SESSION)}
        for e in graph.out_edges(node.id):
            if e.type.value in reach:
                reach[e.type.value] += 1
        out.append({
            "node": node.id,
            "type": node.type.value,
            "label": describe(node),
            "value": values[node.id],
            "findings": on_node.get(node.id, 0),
            "reach": {k: v for k, v in reach.items() if v},
        })
    return out
