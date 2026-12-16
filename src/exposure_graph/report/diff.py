"""Rescan diff: what improved and what's new since an earlier profile (todo.md §1 Phase 4)."""

from __future__ import annotations

from ..model import Severity


def _brief(f: dict) -> dict:
    return {k: f.get(k) for k in ("id", "source", "exposure_type", "title", "severity", "risk")}


def diff_profiles(old: dict, new: dict) -> dict:
    before = {f["id"]: f for f in old.get("findings", [])}
    after = {f["id"]: f for f in new.get("findings", [])}
    rank = {s.value: s.rank for s in Severity}

    new_ids = sorted(after.keys() - before.keys(), key=lambda i: -after[i]["risk"])
    resolved_ids = sorted(before.keys() - after.keys(), key=lambda i: -before[i]["risk"])
    changed = []
    for i in sorted(before.keys() & after.keys()):
        a, b = before[i]["severity"], after[i]["severity"]
        if a != b:
            changed.append({**_brief(after[i]), "from": a, "to": b,
                            "direction": "worse" if rank[b] > rank[a] else "better"})

    old_score = old.get("score", {}).get("overall", 0.0)
    new_score = new.get("score", {}).get("overall", 0.0)
    return {
        "from": old.get("scan_id"),
        "to": new.get("scan_id"),
        "score": {"from": old_score, "to": new_score, "change": round(new_score - old_score, 1)},
        "new": [_brief(after[i]) for i in new_ids],
        "resolved": [_brief(before[i]) for i in resolved_ids],
        "severity_changed": changed,
        "unchanged": len(before.keys() & after.keys()) - len(changed),
    }
