"""Scan orchestrator: run the chosen collectors, build the profile, save it encrypted.

One collector failing never stops the others (README: degrade gracefully).
An unexpected exception becomes an ERROR result whose note names only the
exception type, because exception messages can carry data we must not store
or print (paths, addresses, response snippets).
"""

from __future__ import annotations

import secrets
import time
from typing import Sequence

from .model import Collector, CollectorResult, ScanContext, SourceStatus
from .report.profile import build_profile
from .store import ProfileStore


def new_scan_id(now: float) -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now)) + "-" + secrets.token_hex(3)


def run_collectors(collectors: Sequence[Collector], ctx: ScanContext) -> list[CollectorResult]:
    results = []
    for c in collectors:
        ctx.report(c.name, "starting")
        try:
            result = c.collect(ctx)
        except Exception as e:  # noqa: BLE001 - isolate collectors from each other
            result = CollectorResult(
                c.name, SourceStatus.ERROR,
                notes=[f"The {c.name} scan failed unexpectedly ({type(e).__name__}); "
                       "other sources still ran."],
            )
        ctx.report(c.name, "done", findings=len(result.findings))
        results.append(result)
    return results


def scan(
    collectors: Sequence[Collector],
    ctx: ScanContext,
    store: ProfileStore | None = None,
) -> dict:
    """Run a full scan and return the exposure profile. Saved to `store` when given."""
    previous = None
    if store is not None:
        # Read the store before scanning, so a broken store fails fast instead of after a long scan.
        latest = store.latest()
        previous = latest[1].get("profile") if latest else None
    results = run_collectors(collectors, ctx)
    created_at = ctx.clock()
    scan_id = new_scan_id(created_at)
    profile = build_profile(results, scan_id=scan_id, created_at=created_at, previous=previous)
    if store is not None:
        store.save(scan_id, created_at, {"profile": profile})
    return profile
