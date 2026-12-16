"""The test UI's service layer: scans, history, accounts and jobs behind the HTTP API.

`server.py` calls one interface with two implementations:

- RealService wires the real backend the way the CLI does: AccountStore and
  ProfileStore over the Keychain, `cli.build_collectors`, `scan.scan`,
  `cli.setup_hints`, and the consent flows through `auth.connect`.
- DemoService serves synthetic data from `exposure_graph.demo` with in-memory
  stores. It never reads this Mac, the Keychain, ~/.exposure-graph or the
  network, and it refuses account changes.

Scans and account connections run as jobs in background threads, one at a
time. One lock guards the shared state (jobs, unsaved scans, cached scores).
A job that raises ends in state "error" with a message naming only the
exception type, because exception text can carry tokens, paths or addresses
(the policy of `scan.run_collectors`). Deleting scans and removing an account
happen in the request, but never while a job they would race with is running.

Every outside dependency (stores, collector factory, clock, OAuth clients and
flows, token revocation, URL opener, device id) can be injected, so tests run
the real-mode logic with fakes.

Failures the HTTP layer reports are `ApiError`s: a status code and a plain
sentence that is safe to show.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterator, Sequence

from .. import cli
from .. import scan as scan_mod
from ..auth import connect, google
from ..auth.accounts import Account
from ..model import ScanContext, SourceStatus
from ..report.diff import diff_profiles
from ..store import StoreError
from ..system import CommandResult, subprocess_runner

MAX_JOBS = 20  # jobs kept for polling (the newest)
MAX_EVENTS = 1000  # progress events kept per job (the newest)
MAX_UNSAVED_SCANS = 20  # results of save=false scans kept in memory (the newest)
MAX_MESSAGES = 20000
DEFAULT_MAX_MESSAGES = 2000

# A System Settings deep link: the scheme, a pane id, and an optional anchor or query. Nothing else
# is ever handed to `open`.
SETTINGS_URL = re.compile(r"x-apple\.systempreferences:[A-Za-z0-9._-]+(\?[A-Za-z0-9._=&-]*)?")
# The address pattern browsers use for <input type=email>, with a dot required in the domain.
EMAIL = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)
DEMO_REFUSAL = "Not available in demo mode."
NO_CLIENT = {
    "google": "GOOGLE_CLIENT_ID is not set. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in the "
              "environment and start exposure-graph ui again (docs/specs/backend.md, section 4).",
    "microsoft": "MICROSOFT_CLIENT_ID is not set. Set it in the environment and start exposure-graph ui "
                 "again (docs/specs/backend.md, section 4).",
}
RUNNING = {"scan": "the running scan", "account": "the account connection in progress"}
# Demo scans get a home folder that doesn't exist, a runner that runs nothing and a transport that
# sends nothing, so a demo collector can't read this Mac or reach the network even by mistake.
DEMO_HOME = Path("/nonexistent/exposure-graph-demo")


# --- errors -----------------------------------------------------------------------


class ApiError(Exception):
    """A failure the HTTP layer reports as is: a status code and a plain sentence that is safe to show."""

    status = 500

    def __init__(self, message: str, status: int | None = None, headers: dict[str, str] | None = None):
        super().__init__(message)
        self.message = message
        if status is not None:
            self.status = status
        self.headers = dict(headers or {})


class BadRequest(ApiError):
    status = 400


class Forbidden(ApiError):
    status = 403


class NotFound(ApiError):
    status = 404


class Conflict(ApiError):
    status = 409


class JobFailed(Exception):
    """A job outcome whose message we wrote ourselves, so it's safe to show."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def failure_message(kind: str, e: BaseException) -> str:
    """A plain sentence about an exception: its type name and our own words, never its text."""
    name = type(e).__name__
    if isinstance(e, StoreError):
        return (f"The encrypted scan store can't be used ({name}). Its key may be missing from the "
                "Keychain, or a saved scan is damaged.")
    if isinstance(e, google.OAuthError):  # also microsoft's errors and ReauthRequired
        return (f"The sign-in didn't finish ({name}). It may have timed out, been declined in the "
                "browser, or used a different account than the one entered. Try again.")
    if kind == "scan":
        return f"The scan failed unexpectedly ({name})."
    if kind == "account":
        return f"Connecting the account failed unexpectedly ({name})."
    return f"The request failed unexpectedly ({name})."


# --- jobs -------------------------------------------------------------------------


@dataclass
class Job:
    id: str
    kind: str  # "scan" | "account"
    started_at: float
    state: str = "running"  # "running" | "done" | "error"
    finished_at: float | None = None
    events: list[dict] = field(default_factory=list)  # never mutated once appended
    message: str | None = None
    scan_id: str | None = None
    saved: bool | None = None
    hints: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "state": self.state,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "events": list(self.events),
            "message": self.message,
            "scan_id": self.scan_id,
            "saved": self.saved,
            "hints": list(self.hints),
        }


# --- request validation -------------------------------------------------------------


@dataclass(frozen=True)
class ScanRequest:
    sources: tuple[str, ...]
    offline: bool
    max_messages: int
    save: bool


def parse_scan_request(body: dict) -> ScanRequest:
    sources = body.get("sources")
    if sources is None:
        chosen = tuple(cli.ALL_SOURCES)
    else:
        if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
            raise BadRequest("sources must be a list of source names.")
        if any(s not in cli.ALL_SOURCES for s in sources):
            raise BadRequest(f"Unknown source. Choose from {', '.join(cli.ALL_SOURCES)}.")
        chosen = tuple(s for s in cli.ALL_SOURCES if s in sources)  # the standard order
        if not chosen:
            raise BadRequest("Choose at least one source.")
    max_messages = body.get("max_messages")
    if max_messages is None:
        max_messages = DEFAULT_MAX_MESSAGES
    if isinstance(max_messages, bool) or not isinstance(max_messages, int) \
            or not 1 <= max_messages <= MAX_MESSAGES:
        raise BadRequest(f"max_messages must be a whole number from 1 to {MAX_MESSAGES}.")
    return ScanRequest(chosen, _flag(body, "offline", False), max_messages, _flag(body, "save", True))


def _flag(body: dict, key: str, default: bool) -> bool:
    value = body.get(key)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise BadRequest(f"{key} must be true or false.")
    return value


def parse_provider(value: Any) -> str:
    if not isinstance(value, str) or value not in connect.PROVIDERS:
        raise BadRequest("provider must be google or microsoft.")
    return value


def parse_email(value: Any) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if len(text) > 254 or not EMAIL.fullmatch(text):
        raise BadRequest("Enter the account's full email address.")
    return text


def parse_grants(value: Any) -> list[str]:
    """Google grants to request: a list of gmail and drive (default: gmail, as in the CLI)."""
    if value is None:
        return ["gmail"]
    if not isinstance(value, list) or not all(isinstance(g, str) and g in google.GRANTS for g in value):
        raise BadRequest("grants must be a list of gmail and drive.")
    chosen = [g for g in google.GRANTS if g in value]
    if not chosen:
        raise BadRequest("Choose at least one of gmail and drive.")
    return chosen


def account_summary(a: Account) -> dict:
    """What the UI shows of an account. Its tokens stay in the Keychain and never reach the UI."""
    return {"provider": a.provider, "email": a.email, "grants": sorted(connect.account_grants(a)),
            "added_at": a.added_at}


# --- outside world ------------------------------------------------------------------


def open_system_settings(url: str) -> bool:
    """Open a System Settings deep link with macOS `open`, without a shell. Anything else is refused."""
    if not isinstance(url, str) or not SETTINGS_URL.fullmatch(url):
        return False
    return subprocess_runner(["open", url], timeout=10).ok


def client_ids_set() -> dict[str, bool]:
    """Whether each provider's OAuth client id is set (GOOGLE_CLIENT_ID, MICROSOFT_CLIENT_ID)."""
    return {"google": bool(os.environ.get("GOOGLE_CLIENT_ID")),
            "microsoft": bool(os.environ.get("MICROSOFT_CLIENT_ID"))}


def _local_device_id() -> str:
    from ..collectors.macos import local_device_id

    return local_device_id(subprocess_runner)


def _no_commands(argv: Sequence[str], *, timeout: float = 30.0) -> CommandResult:
    return CommandResult(126, "", "demo mode runs no commands")


def _no_network(method: str, url: str, *, form=None, headers=None):
    raise ConnectionRefusedError("demo mode makes no network requests")


class MemoryProfileStore:
    """ProfileStore's interface over a dict, for demo mode: nothing on disk or in the Keychain.

    Payloads are kept as JSON text, so callers get copies, as they do from the real store.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._rows: dict[str, tuple[float, str]] = {}

    def save(self, scan_id: str, created_at: float, payload: dict) -> None:
        text = json.dumps(payload, separators=(",", ":"))
        with self._lock:
            self._rows[scan_id] = (created_at, text)

    def load(self, scan_id: str) -> dict:
        with self._lock:
            row = self._rows.get(scan_id)
        if row is None:
            raise KeyError(scan_id)
        return json.loads(row[1])

    def list(self) -> list[tuple[str, float]]:
        """(scan id, created_at) pairs, newest first."""
        with self._lock:
            rows = [(scan_id, created_at) for scan_id, (created_at, _) in self._rows.items()]
        return sorted(rows, key=lambda r: -r[1])

    def latest(self) -> tuple[str, dict] | None:
        scans = self.list()
        return (scans[0][0], self.load(scans[0][0])) if scans else None

    def delete(self, scan_id: str) -> bool:
        with self._lock:
            return self._rows.pop(scan_id, None) is not None

    def delete_all(self) -> None:
        with self._lock:
            self._rows.clear()


# --- the service --------------------------------------------------------------------


class _Service:
    """Scans, history and jobs; subclasses add accounts and how a scan is set up."""

    mode = "real"

    def __init__(self, *, profiles, clock: Callable[[], float], opener: Callable[[str], object] | None):
        self._profiles = profiles
        self._clock = clock
        self._opener = opener or open_system_settings
        self._lock = threading.Lock()
        self._jobs: dict[str, Job] = {}  # insertion order: oldest first
        self._running: Job | None = None
        self._latest: Job | None = None
        self._busy = False  # a synchronous change (deleting scans, removing an account) is under way
        self._unsaved: dict[str, dict] = {}  # scan id -> profile, oldest first
        self._scores: dict[str, float] = {}  # scan id -> overall score, so listing doesn't decrypt again

    # --- provided by subclasses ---

    def accounts(self) -> list[dict]:
        raise NotImplementedError

    def clients(self) -> dict[str, bool]:
        raise NotImplementedError

    def _prepare_scan(self, job: Job, request: ScanRequest) -> tuple[list, ScanContext]:
        raise NotImplementedError

    def add_account(self, body: dict) -> dict:
        raise NotImplementedError

    def grant_account(self, body: dict) -> dict:
        raise NotImplementedError

    def remove_account(self, body: dict) -> dict:
        raise NotImplementedError

    # --- state and scans ---

    def state(self) -> dict:
        with self._lock:
            job = self._latest.to_dict() if self._latest else None
        return {
            "mode": self.mode,
            "sources": list(cli.ALL_SOURCES),
            "local_sources": list(cli.LOCAL_SOURCES),
            "account_sources": list(cli.ACCOUNT_SOURCES),
            "clients": self.clients(),
            "accounts": self.accounts(),
            "scans": self.scans(),
            "job": job,
        }

    def scans(self) -> list[dict]:
        """Saved and unsaved scans, newest first."""
        return [{"scan_id": scan_id, "created_at": created_at, "saved": saved,
                 "score": self._score(scan_id, saved)}
                for scan_id, created_at, saved in self._scan_rows()]

    def _scan_rows(self) -> list[tuple[str, float, bool]]:
        rows = [(scan_id, created_at, True) for scan_id, created_at in self._profiles.list()]
        with self._lock:
            rows += [(scan_id, p["created_at"], False) for scan_id, p in self._unsaved.items()]
        rows.sort(key=lambda r: -r[1])
        return rows

    def _score(self, scan_id: str, saved: bool) -> float | None:
        with self._lock:
            if scan_id in self._scores:
                return self._scores[scan_id]
            profile = None if saved else self._unsaved.get(scan_id)
        try:
            if profile is None:
                profile = self._profiles.load(scan_id)["profile"]
            score = float(profile["score"]["overall"])
        except Exception:  # noqa: BLE001 - a scan that can't be read is listed without a score
            return None
        with self._lock:
            self._scores[scan_id] = score
        return score

    def _load(self, scan_id: str) -> tuple[dict, bool]:
        """A scan's profile and whether it's saved. Unsaved results are checked first."""
        with self._lock:
            profile = self._unsaved.get(scan_id)
        if profile is not None:
            return profile, False
        try:
            return self._profiles.load(scan_id)["profile"], True
        except KeyError:
            raise NotFound("There is no scan with that id.") from None
        except StoreError as e:
            raise ApiError(failure_message("store", e), 500) from None

    def get_scan(self, scan_id: str) -> dict:
        profile, saved = self._load(scan_id)
        return {"profile": profile, "saved": saved, "hints": cli.setup_hints(profile)}

    def delete_scan(self, scan_id: str) -> dict:
        with self._exclusive(blocked_by=("scan",)):
            with self._lock:
                found = self._unsaved.pop(scan_id, None) is not None
            if not found and not self._profiles.delete(scan_id):
                raise NotFound("There is no scan with that id.")
            with self._lock:
                self._scores.pop(scan_id, None)
        return {"deleted": [scan_id]}

    def delete_all(self) -> dict:
        """Every saved scan and the store's key, as `profile delete --all` does, plus unsaved results."""
        with self._exclusive(blocked_by=("scan",)):
            self._profiles.delete_all()
            with self._lock:
                self._unsaved.clear()
                self._scores.clear()
        return {"deleted": "all"}

    def diff(self, from_id: str | None, to_id: str | None) -> dict:
        """Compare two scans; by default the latest two, the older one as `from` (as the CLI does)."""
        ids = [scan_id for scan_id, _, _ in self._scan_rows()]
        to_id = to_id or (ids[0] if ids else None)
        from_id = from_id or (ids[1] if len(ids) > 1 else None)
        if not from_id or not to_id:
            raise BadRequest("Comparing needs two scans. Run another scan first.")
        old, _ = self._load(from_id)
        new, _ = self._load(to_id)
        return diff_profiles(old, new)

    def open_url(self, body: dict) -> dict:
        url = body.get("url")
        if not isinstance(url, str) or len(url) > 512 or not SETTINGS_URL.fullmatch(url):
            raise BadRequest("Only System Settings links (x-apple.systempreferences:) can be opened.")
        if self._opener(url) is False:
            raise ApiError("System Settings didn't open.", 500)
        return {"opened": True}

    # --- jobs ---

    def get_job(self, job_id: str) -> dict:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise NotFound("There is no job with that id.")
            return {"job": job.to_dict()}

    def start_scan(self, body: dict) -> dict:
        request = parse_scan_request(body)
        return {"job": self._start_job("scan", lambda job: self._run_scan(job, request))}

    def _run_scan(self, job: Job, request: ScanRequest) -> str:
        collectors, ctx = self._prepare_scan(job, request)
        profile = scan_mod.scan(collectors, ctx, self._profiles if request.save else None)
        scan_id = profile["scan_id"]
        hints = cli.setup_hints(profile)
        with self._lock:
            if not request.save:
                self._unsaved[scan_id] = profile
                while len(self._unsaved) > MAX_UNSAVED_SCANS:
                    dropped = next(iter(self._unsaved))
                    del self._unsaved[dropped]
                    self._scores.pop(dropped, None)
            self._scores[scan_id] = float(profile["score"]["overall"])
            job.scan_id, job.saved, job.hints = scan_id, request.save, hints
        return _scan_message(profile, request.save)

    def _progress(self, job: Job) -> Callable:
        return lambda event: self._add_event(job, event.source, event.stage, event.counts)

    def _add_event(self, job: Job, source: str, stage: str, counts: dict | None = None) -> None:
        clean = {str(k): v for k, v in (counts or {}).items()
                 if isinstance(v, (int, float)) and math.isfinite(v)}
        event = {"source": str(source), "stage": str(stage), "counts": clean, "t": self._clock()}
        with self._lock:
            job.events.append(event)
            if len(job.events) > MAX_EVENTS:
                del job.events[0]

    def _start_job(self, kind: str, work: Callable[[Job], str | None]) -> dict:
        with self._lock:
            if self._running is not None:
                raise Conflict(f"Wait for {RUNNING[self._running.kind]} to finish, then try again.")
            if self._busy:
                raise Conflict("Another change is in progress. Try again in a moment.")
            job = Job(secrets.token_hex(8), kind, self._clock())
            self._jobs[job.id] = job
            self._running = self._latest = job
            while len(self._jobs) > MAX_JOBS:
                del self._jobs[next(iter(self._jobs))]
            snapshot = job.to_dict()
        thread = threading.Thread(target=self._run_job, args=(job, work), daemon=True,
                                  name=f"exposure-graph-ui-{kind}")
        try:
            thread.start()
        except RuntimeError as e:  # the interpreter can't start another thread
            self._finish(job, "error", failure_message(kind, e))
            raise
        return snapshot

    def _run_job(self, job: Job, work: Callable[[Job], str | None]) -> None:
        try:
            message = work(job)
        except JobFailed as e:
            self._finish(job, "error", e.message)
        except Exception as e:  # noqa: BLE001 - a job reports its failure; the server keeps going
            self._finish(job, "error", failure_message(job.kind, e))
        else:
            self._finish(job, "done", message)

    def _finish(self, job: Job, state: str, message: str | None) -> None:
        with self._lock:
            job.state, job.message, job.finished_at = state, message, self._clock()
            if self._running is job:
                self._running = None

    @contextmanager
    def _exclusive(self, blocked_by: Sequence[str]) -> Iterator[None]:
        """A synchronous change that mustn't overlap a running job of these kinds, or another change."""
        with self._lock:
            if self._running is not None and self._running.kind in blocked_by:
                raise Conflict(f"Wait for {RUNNING[self._running.kind]} to finish, then try again.")
            if self._busy:
                raise Conflict("Another change is in progress. Try again in a moment.")
            self._busy = True
        try:
            yield
        finally:
            with self._lock:
                self._busy = False


def _scan_message(profile: dict, saved: bool) -> str:
    findings = len(profile["findings"])
    text = (f"Scan finished: score {profile['score']['overall']:g}, "
            f"{findings} finding{'' if findings == 1 else 's'}.")
    failed = [s for s, v in profile["sources"].items() if v["status"] == SourceStatus.ERROR.value]
    if failed:
        text += f" Failed: {', '.join(failed)}; the other sources still ran."
    if not saved:
        text += " Not saved: the result stays in this server's memory until it stops."
    return text


class RealService(_Service):
    """The real backend: this Mac, connected accounts, the Keychain and the encrypted scan store."""

    mode = "real"

    def __init__(
        self,
        *,
        accounts=None,
        profiles=None,
        collector_factory: Callable | None = None,
        clock: Callable[[], float] = time.time,
        google_client: Callable[[], google.ClientConfig | None] | None = None,
        microsoft_client: Callable[[], Any] | None = None,
        google_flow: Callable | None = None,
        microsoft_flow: Callable | None = None,
        revoke: Callable[[str], bool] | None = None,
        opener: Callable[[str], object] | None = None,
        device_id: Callable[[], str] | None = None,
    ):
        super().__init__(profiles=cli._profiles() if profiles is None else profiles, clock=clock,
                         opener=opener)
        self._accounts = cli._store() if accounts is None else accounts
        self._collector_factory = collector_factory or cli.build_collectors
        self._google_client = google_client or (lambda: cli._google_client(required=False))
        self._microsoft_client = microsoft_client or (lambda: cli._microsoft_client(required=False))
        self._google_flow = google_flow  # None: the real browser flow (auth.connect looks it up)
        self._microsoft_flow = microsoft_flow
        self._revoke = revoke or google.revoke
        self._device_id = device_id or _local_device_id

    def accounts(self) -> list[dict]:
        return [account_summary(a) for a in self._accounts.list()]

    def clients(self) -> dict[str, bool]:
        return {"google": self._google_client() is not None,
                "microsoft": self._microsoft_client() is not None}

    def _prepare_scan(self, job: Job, request: ScanRequest) -> tuple[list, ScanContext]:
        args = SimpleNamespace(offline=request.offline, max_messages=request.max_messages)
        collectors = self._collector_factory(
            list(request.sources), self._accounts.list(), self._accounts, self._google_client(),
            self._microsoft_client(), args,
        )
        ctx = ScanContext(
            device_id=self._device_id(),
            clock=self._clock,
            progress=self._progress(job),
            options={"max_messages": request.max_messages, "offline": request.offline},
        )
        return collectors, ctx

    def _client(self, provider: str):
        client = self._google_client() if provider == "google" else self._microsoft_client()
        if client is None:
            raise BadRequest(NO_CLIENT[provider])
        return client

    def add_account(self, body: dict) -> dict:
        provider = parse_provider(body.get("provider", "google"))
        email = parse_email(body.get("email"))
        grants = parse_grants(body.get("grants")) if provider == "google" else []
        client = self._client(provider)

        def work(job: Job) -> str:
            self._add_event(job, provider, "waiting_for_consent")
            account = connect.add_account(
                self._accounts, provider, email, grants,
                google_client=client if provider == "google" else None,
                microsoft_client=client if provider == "microsoft" else None,
                google_flow=self._google_flow, microsoft_flow=self._microsoft_flow, clock=self._clock,
            )
            self._add_event(job, provider, "connected")
            granted = sorted(connect.account_grants(account))
            text = f"Connected {account.email}"
            text += f" with {' and '.join(granted)} access." if granted else "."
            missing = [g for g in grants if g not in granted]
            if missing:
                text += (f" {' and '.join(missing).capitalize()} access was not granted (it may have been "
                         "unticked on the consent screen).")
            return text

        return {"job": self._start_job("account", work)}

    def grant_account(self, body: dict) -> dict:
        email = parse_email(body.get("email"))
        grant = body.get("grant")
        if not isinstance(grant, str) or grant not in google.GRANTS:
            raise BadRequest("grant must be gmail or drive.")
        client = self._client("google")
        account = self._accounts.get(email, "google")
        if account is None:
            raise NotFound("That Google account isn't connected. Add it first.")

        def work(job: Job) -> str:
            self._add_event(job, "google", "waiting_for_consent")
            updated, granted = connect.add_grant(self._accounts, account, grant, google_client=client,
                                                 flow=self._google_flow)
            if not granted:
                raise JobFailed(f"{grant.capitalize()} access was not granted (it may have been unticked on "
                                "the consent screen); the account keeps its other access.")
            self._add_event(job, "google", "granted")
            return f"Added {grant} access for {updated.email}."

        return {"job": self._start_job("account", work)}

    def remove_account(self, body: dict) -> dict:
        provider = parse_provider(body.get("provider"))
        email = parse_email(body.get("email"))
        # A scan reads the accounts' tokens and an account job writes them, so wait for either.
        with self._exclusive(blocked_by=("scan", "account")):
            account = self._accounts.get(email, provider)
            if account is None:
                raise NotFound("That account isn't connected.")
            message = connect.remove_account(self._accounts, account, revoke=self._safe_revoke)
        return {"removed": True, "message": message}

    def _safe_revoke(self, token: str) -> bool:
        try:
            return bool(self._revoke(token))
        except Exception:  # noqa: BLE001 - offline or refused: the message says where to check by hand
            return False


class DemoService(_Service):
    """Synthetic data from exposure_graph.demo, in memory. Reads nothing real and changes no accounts."""

    mode = "demo"

    def __init__(
        self,
        *,
        profiles=None,
        clock: Callable[[], float] = time.time,
        delay: float = 0.3,
        collector_factory: Callable[[list[str], float], list] | None = None,
        opener: Callable[[str], object] | None = None,
        seed: bool = True,
    ):
        from .. import demo

        super().__init__(profiles=MemoryProfileStore() if profiles is None else profiles, clock=clock,
                         opener=opener)
        self._device = demo.DEMO_DEVICE_ID
        # A scan shows the synthetic person as they are now: after the fixes the seeded history
        # tells of, so a rescan matches the latest seeded scan instead of undoing those fixes.
        self._collector_factory = collector_factory or (
            lambda sources, now: demo.demo_collectors(now=now, after_fixes=True, delay=delay,
                                                      sources=sources))
        self._demo_accounts = list(demo.demo_accounts())
        if seed:
            for profile in demo.demo_history(clock()):
                self._profiles.save(profile["scan_id"], profile["created_at"], {"profile": profile})

    def accounts(self) -> list[dict]:
        return [account_summary(a) for a in self._demo_accounts]

    def clients(self) -> dict[str, bool]:
        # As in real mode: whether the client id variables are set. Demo scans don't need them.
        return client_ids_set()

    def _prepare_scan(self, job: Job, request: ScanRequest) -> tuple[list, ScanContext]:
        collectors = self._collector_factory(list(request.sources), self._clock())
        ctx = ScanContext(
            home=DEMO_HOME,
            device_id=self._device,
            runner=_no_commands,
            http=_no_network,
            clock=self._clock,
            progress=self._progress(job),
            options={"max_messages": request.max_messages, "offline": request.offline},
        )
        return collectors, ctx

    def add_account(self, body: dict) -> dict:
        raise Forbidden(DEMO_REFUSAL)

    def grant_account(self, body: dict) -> dict:
        raise Forbidden(DEMO_REFUSAL)

    def remove_account(self, body: dict) -> dict:
        raise Forbidden(DEMO_REFUSAL)
