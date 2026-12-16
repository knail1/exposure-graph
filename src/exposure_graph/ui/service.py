"""The test UI's service layer: scans, history, accounts and jobs behind the HTTP API.

`server.py` calls one interface with two implementations:

- RealService wires the real backend the way the CLI does: AccountStore and
  ProfileStore over the Keychain, `cli.build_collectors`, `scan.scan`,
  `cli.setup_hints` (reworded for a running server), and the consent flows
  through `auth.connect` (their failures explained by `sign_in_failure`).
- DemoService serves synthetic data from `exposure_graph.demo` with in-memory
  stores. It never reads this Mac, the Keychain, ~/.exposure-graph or the
  network, and it refuses account changes.

Scans and account connections run as jobs in background threads, one at a
time. One lock guards the shared state (jobs, unsaved scans, cached scores).
A job that raises ends in state "error" with a message naming only the
exception type, because exception text can carry tokens, paths or addresses
(the policy of `scan.run_collectors`). Deleting scans and removing an account
happen in the request, but never while a job they would race with is running.
When the server stops, `stop_jobs` has a running scan unwind at its next
progress report, so it removes its temporary files (see JobCancelled).
`cancel_job` does the same for one job on request, and also ends an account
connection's wait for the browser; the job then ends in state "cancelled".

History is per source: a scan carries first_seen forward from the last scan
in which each source ran (ScanHistory), and comparisons leave out sources
that didn't run in both scans (compare_scans).

Every outside dependency (stores, collector factory, clock, OAuth clients and
flows, token revocation, URL opener, device id) can be injected, so tests run
the real-mode logic with fakes.

Failures the HTTP layer reports are `ApiError`s: a status code and a plain
sentence that is safe to show.
"""

from __future__ import annotations

import json
import functools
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
from ..auth import connect, google, microsoft
from ..auth.accounts import Account
from ..auth.oauth import ConsentCancelled
from ..model import ScanContext, SourceStatus
from ..report.diff import diff_profiles
from ..store import StoreError
from ..system import CommandResult, subprocess_runner

MAX_JOBS = 20  # jobs kept for polling (the newest)
MAX_EVENTS = 1000  # progress events kept per job (the newest)
MAX_UNSAVED_SCANS = 20  # results of save=false scans kept in memory (the newest)
MAX_HISTORY_SCANS = 20  # saved scans a new scan reads, newest first, for each source's last run
RAN = frozenset({SourceStatus.OK.value, SourceStatus.PARTIAL.value})  # a source with these statuses ran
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
# Google refuses the code exchange without the "Desktop app" client's secret, even though it isn't
# confidential (docs/specs/email-oauth-connector.md, section 5.2), so a consent would only fail at the end.
NO_SECRET = ("GOOGLE_CLIENT_SECRET is not set. Google needs the \"Desktop app\" client's secret as well as "
             "its id: set GOOGLE_CLIENT_SECRET in the environment and start exposure-graph ui again "
             "(docs/specs/backend.md, section 4).")
RUNNING = {"scan": "the running scan", "account": "the account connection in progress"}
STOPPING = "exposure-graph ui is stopping. Start it again to run another job."
CANCELLED = {
    "scan": "Cancelled before the scan finished, so nothing was saved.",
    "account": "Cancelled while waiting for the browser, so nothing was stored. If the consent page is still "
               "open, close it.",
}
# cli.FULL_DISK_ACCESS_HINT ends "then run the scan again", which isn't enough here: macOS gives the
# permission only to programs started after the terminal app is reopened, so this server must be started
# again from the new terminal window (with a new link, and the OAuth client variables set again).
UI_FULL_DISK_ACCESS_HINT = (
    "Some checks need Full Disk Access. Grant it to your terminal app in System Settings > Privacy & "
    "Security > Full Disk Access and choose Quit & Reopen when macOS asks (or quit the terminal app and "
    "open it again): only programs started after that get the access. Then, in the new terminal window, "
    "export GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET (and MICROSOFT_CLIENT_ID) again if you set them by "
    "hand, start exposure-graph ui again, and open the new link it prints. This page's link stops working "
    "when the old server stops."
)
PROVIDER_NAMES = {"google": "Google", "microsoft": "Microsoft"}
# OAuth error codes a failed sign-in may name (RFC 6749 sections 4.1.2.1 and 5.2, OpenID Connect, and
# the providers' own). Only these are shown: the redirect's `error` value can come from any local page
# that finds the loopback port, and anything else is reported as unrecognised.
OAUTH_CODES = frozenset({
    "access_denied", "admin_policy_enforced", "consent_required", "interaction_required", "invalid_client",
    "invalid_grant", "invalid_request", "invalid_scope", "login_required", "org_internal", "server_error",
    "temporarily_unavailable", "unauthorized_client", "unsupported_grant_type", "unsupported_response_type",
})
CLIENT_CODES = frozenset({"invalid_client", "invalid_request", "unauthorized_client"})  # a setup problem
CLIENT_CHECK = {
    "google": "Check that GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are the id and secret of the same "
              "\"Desktop app\" OAuth client",
    "microsoft": "Check MICROSOFT_CLIENT_ID (and MICROSOFT_TENANT, if you set it) against the app "
                 "registration",
}
# The fixed shapes of the OAuthError messages auth/oauth.py, google.py and microsoft.py raise.
TOKEN_FAILED = re.compile(r"(?:code exchange|Microsoft token request) failed: HTTP ([0-9]{3}) ?(.*)", re.S)
NOT_GRANTED = re.compile(r"consent was not granted: (.*)", re.S)
WRONG_ACCOUNT = re.compile(r"signed in as a different account than requested \((.*?)\); ", re.S)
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


class JobCancelled(BaseException):
    """Raised in a scan's thread, at its next progress report, once the server is stopping or the job
    was cancelled.

    The scan then unwinds through its `finally` blocks, which remove the temporary copies it made
    (Chrome's Cookies and Login Data, TCC.db), instead of being frozen mid-way in its daemon thread
    when the interpreter exits. A BaseException, so the collectors' `except Exception` handlers and
    scan.run_collectors don't catch it.
    """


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


def setup_hints(profile: dict) -> list[str]:
    """cli.setup_hints, worded for this page: see UI_FULL_DISK_ACCESS_HINT."""
    return [UI_FULL_DISK_ACCESS_HINT if hint == cli.FULL_DISK_ACCESS_HINT else hint
            for hint in cli.setup_hints(profile)]


def sign_in_failure(provider: str, e: google.OAuthError, expected: str) -> str:
    """Why a consent flow failed and what to do next, in our own words, as the CLI would show it.

    The auth modules raise OAuthError with fixed sentences. This recognises those shapes and passes on
    only what is safe to show: an OAuth error code from OAUTH_CODES, an HTTP status, and the address the
    person signed in with (from the provider's ID token, checked against EMAIL). Nothing else of the
    exception's text reaches the page.
    """
    name = PROVIDER_NAMES.get(provider, "The provider")
    text = str(e)
    if text.startswith("timed out waiting for the browser consent"):
        example = (" (for example \"Access blocked\", when the account isn't a test user of the OAuth "
                   "app)" if provider == "google" else "")
        return (f"The sign-in didn't finish: no answer came back from the browser within 5 minutes, so "
                f"nothing was stored. If {name} showed an error page instead of the consent screen{example}, "
                "fix what it says, then try again.")
    match = NOT_GRANTED.fullmatch(text)
    if match:
        code = match.group(1).strip()
        if code == "access_denied":
            return ("The sign-in was declined in the browser (access_denied), so nothing was stored. Try "
                    "again and allow access.")
        if code in OAUTH_CODES:
            return f"{name} refused the sign-in ({code}), so nothing was stored. Try again."
        return "The sign-in ended with an error this app doesn't recognise, so nothing was stored. Try again."
    match = TOKEN_FAILED.fullmatch(text)
    if match:
        code = match.group(2).strip()
        what = f"HTTP {match.group(1)} {code}" if code in OAUTH_CODES else f"HTTP {match.group(1)}"
        if code in CLIENT_CODES:
            return (f"{name} refused this app's OAuth client while finishing the sign-in ({what}), so "
                    f"nothing was stored. {CLIENT_CHECK.get(provider, 'Check the OAuth client')}, then start "
                    "exposure-graph ui again.")
        if code == "invalid_grant":
            return (f"{name} refused the sign-in code ({what}); it may have expired. Nothing was stored. "
                    "Try again.")
        return f"{name} couldn't finish the sign-in ({what}), so nothing was stored. Try again."
    if text.startswith("code exchange failed; "):  # Microsoft: the code was refused
        return f"{name} refused the sign-in code; it may have expired. Nothing was stored. Try again."
    match = WRONG_ACCOUNT.match(text)
    if match:
        used = match.group(1).strip().lower()
        if len(used) <= 254 and EMAIL.fullmatch(used):
            who = f"You signed in as {used}"
            if expected and expected.strip().lower() != used:
                who += f", not {expected.strip()}"
            elif expected:  # Google also checks the account id: same address, another account
                who += ", but not as the account connected before (its account id differs)"
        elif expected:
            who = f"You signed in with a different account than {expected.strip()}"
        else:
            who = "You signed in with a different account"
        if provider == "google":
            return (f"{who}, so that sign-in was revoked and nothing was stored. Try again with the right "
                    "account. Gmail ignores dots in addresses and a Workspace alias signs in as its primary "
                    "address, so enter the address Google shows for the account.")
        return (f"{who}, so nothing was stored. {name} has no revoke API: remove the app's access at "
                f"{microsoft.REVOKE_HELP_URL['personal']} (personal) or "
                f"{microsoft.REVOKE_HELP_URL['work_or_school']} (work or school), then try again with the "
                "right account.")
    if text.startswith("no refresh token returned"):
        if provider == "google":
            return ("Google didn't return a refresh token, so nothing was stored. Remove this app's access "
                    "at https://myaccount.google.com/permissions, then connect again.")
        return (f"{name} didn't return a refresh token, so nothing was stored. Check that the app "
                "registration allows offline_access, then connect again.")
    if text.startswith("state mismatch"):
        return ("The answer that reached exposure-graph didn't belong to this sign-in (state mismatch), so "
                "it was refused and nothing was stored. Try again.")
    hint = " (the account may be of a kind MICROSOFT_TENANT doesn't allow)" if provider == "microsoft" else ""
    return (f"The sign-in didn't finish ({type(e).__name__}): {name}'s answer didn't pass this app's "
            f"checks{hint}, so nothing was stored. Try again.")


# --- jobs -------------------------------------------------------------------------


@dataclass
class Job:
    id: str
    kind: str  # "scan" | "account"
    started_at: float
    state: str = "running"  # "running" | "done" | "error" | "cancelled"
    finished_at: float | None = None
    events: list[dict] = field(default_factory=list)  # the newest MAX_EVENTS, never mutated once appended
    event_count: int = 0  # events ever added; each event's `seq` is its 0-based position among them
    message: str | None = None
    scan_id: str | None = None
    saved: bool | None = None
    hints: list[str] = field(default_factory=list)
    finished: threading.Event = field(default_factory=threading.Event, repr=False, compare=False)
    cancel: threading.Event = field(default_factory=threading.Event, repr=False, compare=False)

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
            "cancel_requested": self.cancel.is_set(),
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
    """Whether each provider's OAuth client is set in the environment: GOOGLE_CLIENT_ID and
    GOOGLE_CLIENT_SECRET (Google needs both), MICROSOFT_CLIENT_ID (a public client, no secret)."""
    return {"google": bool(os.environ.get("GOOGLE_CLIENT_ID") and os.environ.get("GOOGLE_CLIENT_SECRET")),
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


# --- history: which sources each scan ran -------------------------------------------


def source_statuses(profile: dict) -> dict[str, str]:
    """Each source's status in a profile (ok, partial, skipped, permission_denied, reauth_required, error)."""
    sources = profile.get("sources")
    if not isinstance(sources, dict):
        return {}
    return {str(name): str(v.get("status")) for name, v in sources.items() if isinstance(v, dict)}


def _ran(profile: dict) -> set[str]:
    return {name for name, status in source_statuses(profile).items() if status in RAN}


def _findings_of(profile: dict, sources: set[str]) -> list[dict]:
    return [f for f in profile.get("findings", []) if isinstance(f, dict) and f.get("source") in sources]


def _in_order(names) -> list[str]:
    """Source names in the standard order, then any others alphabetically."""
    known = [s for s in cli.ALL_SOURCES if s in names]
    return known + sorted(set(names) - set(known))


def compare_scans(old: dict, new: dict) -> dict:
    """report/diff.py's diff over the sources that ran in both scans, plus `not_compared` for the rest.

    A source that didn't run in one of the scans (left out, skipped, failed or refused) says nothing
    about its findings, so they are neither new nor resolved. Comparing whole profiles instead would
    list every finding of a source the newer scan left out as resolved. `not_compared` maps each such
    source to its status in the older and newer scan ("absent" when the scan didn't include it). The
    overall scores are each scan's own, so they only compare like for like when it is empty.
    """
    before, after = source_statuses(old), source_statuses(new)
    names = _in_order(set(before) | set(after))
    compared = _ran(old) & _ran(new)

    def compared_only(profile: dict) -> dict:
        return {**profile, "findings": _findings_of(profile, compared)}

    out = diff_profiles(compared_only(old), compared_only(new))
    out["not_compared"] = {s: {"from": before.get(s, "absent"), "to": after.get(s, "absent")}
                           for s in names if s not in compared}
    return out


class ScanHistory:
    """The store `scan.scan` is handed: it reads history per source, and saves only when asked.

    scan.scan carries each finding's first_seen forward from store.latest() alone. A scan of fewer
    sources, or one where a source was skipped or failed, would then make every finding of the other
    sources look new on the next scan, for good; and an unsaved scan would get no history at all. So
    latest() returns the newest saved profile with its findings replaced, source by source, by those of
    the newest saved scan (of the last MAX_HISTORY_SCANS) in which that source ran (ok or partial).

    As in scan.scan, an unreadable newest scan stops a scan that would be saved before it starts. An
    unreadable older scan only means less history.
    """

    def __init__(self, profiles, *, sources: Sequence[str], save: bool,
                 known: Callable[[str], dict[str, str] | None] = lambda scan_id: None):
        self._profiles, self._sources, self._save = profiles, set(sources), save
        self._known = known  # a scan's source statuses when already known, to skip loading it

    def latest(self) -> tuple[str, dict] | None:
        try:
            rows = self._profiles.list()
            if not rows:
                return None
            newest = self._profiles.load(rows[0][0])["profile"]
        except Exception:  # noqa: BLE001 - re-raised when the scan would be saved
            if self._save:
                raise
            return None  # nothing will be saved, so a broken store only costs the history
        findings: list[dict] = []
        wanted = set(self._sources)
        for i, (scan_id, _) in enumerate(rows[:MAX_HISTORY_SCANS]):
            profile = newest
            if i:
                known = self._known(scan_id)
                if known is not None and not {s for s, status in known.items() if status in RAN} & wanted:
                    continue  # it ran none of the sources still wanted
                try:
                    profile = self._profiles.load(scan_id)["profile"]
                except Exception:  # noqa: BLE001 - an unreadable older scan only means less history
                    continue
            found = _ran(profile) & wanted
            findings += _findings_of(profile, found)
            wanted -= found
            if not wanted:
                break
        return rows[0][0], {"profile": {**newest, "findings": findings}}

    def save(self, scan_id: str, created_at: float, payload: dict) -> None:
        if self._save:
            self._profiles.save(scan_id, created_at, payload)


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
        self._stopping = False  # the server is shutting down: no new jobs, and a running scan stops
        self._unsaved: dict[str, dict] = {}  # scan id -> profile, oldest first
        # scan id -> (overall score, each source's status), so listing doesn't decrypt again
        self._summaries: dict[str, tuple[float, dict[str, str]]] = {}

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
        """Saved and unsaved scans, newest first, with each one's score and its sources' statuses."""
        out = []
        for scan_id, created_at, saved in self._scan_rows():
            score, sources = self._summary(scan_id, saved)
            out.append({"scan_id": scan_id, "created_at": created_at, "saved": saved, "score": score,
                        "sources": sources})
        return out

    def _scan_rows(self) -> list[tuple[str, float, bool]]:
        rows = [(scan_id, created_at, True) for scan_id, created_at in self._profiles.list()]
        with self._lock:
            rows += [(scan_id, p["created_at"], False) for scan_id, p in self._unsaved.items()]
        rows.sort(key=lambda r: -r[1])
        return rows

    def _summary(self, scan_id: str, saved: bool) -> tuple[float | None, dict[str, str]]:
        with self._lock:
            if scan_id in self._summaries:
                score, sources = self._summaries[scan_id]
                return score, dict(sources)
            profile = None if saved else self._unsaved.get(scan_id)
        try:
            if profile is None:
                profile = self._profiles.load(scan_id)["profile"]
            score, sources = float(profile["score"]["overall"]), source_statuses(profile)
        except Exception:  # noqa: BLE001 - a scan that can't be read is listed without a score
            return None, {}
        with self._lock:
            self._summaries[scan_id] = (score, sources)
        return score, dict(sources)

    def _known_sources(self, scan_id: str) -> dict[str, str] | None:
        with self._lock:
            summary = self._summaries.get(scan_id)
        return dict(summary[1]) if summary else None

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
        return {"profile": profile, "saved": saved, "hints": setup_hints(profile)}

    def delete_scan(self, scan_id: str) -> dict:
        with self._exclusive(blocked_by=("scan",)):
            with self._lock:
                found = self._unsaved.pop(scan_id, None) is not None
            if not found and not self._profiles.delete(scan_id):
                raise NotFound("There is no scan with that id.")
            with self._lock:
                self._summaries.pop(scan_id, None)
        return {"deleted": [scan_id]}

    def delete_all(self) -> dict:
        """Every saved scan and the store's key, as `profile delete --all` does, plus unsaved results."""
        with self._exclusive(blocked_by=("scan",)):
            self._profiles.delete_all()
            with self._lock:
                self._unsaved.clear()
                self._summaries.clear()
        return {"deleted": "all"}

    def diff(self, from_id: str | None, to_id: str | None) -> dict:
        """Compare two scans; by default the latest two, the older one as `from` (as the CLI does).

        Only sources that ran in both are compared (see compare_scans).
        """
        ids = [scan_id for scan_id, _, _ in self._scan_rows()]
        to_id = to_id or (ids[0] if ids else None)
        from_id = from_id or (ids[1] if len(ids) > 1 else None)
        if not from_id or not to_id:
            raise BadRequest("Comparing needs two scans. Run another scan first.")
        old, _ = self._load(from_id)
        new, _ = self._load(to_id)
        return compare_scans(old, new)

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

    def cancel_job(self, job_id: str) -> dict:
        """Ask a running job to stop; it ends in state "cancelled" once it has.

        A scan stops at its next progress report, unwinding like a stopping server's (JobCancelled), and
        isn't saved. An account connection stops waiting for the browser within a second; a consent that
        has already come back still finishes. Returns the job, still running, with cancel_requested set.
        """
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise NotFound("There is no job with that id.")
            if job.state != "running":
                raise Conflict("That job has already finished.")
            job.cancel.set()
            return {"job": job.to_dict()}

    def start_scan(self, body: dict) -> dict:
        request = parse_scan_request(body)
        return {"job": self._start_job("scan", lambda job: self._run_scan(job, request))}

    def _run_scan(self, job: Job, request: ScanRequest) -> str:
        collectors, ctx = self._prepare_scan(job, request)
        store = ScanHistory(self._profiles, sources=request.sources, save=request.save,
                            known=self._known_sources)
        profile = scan_mod.scan(collectors, ctx, store)
        scan_id = profile["scan_id"]
        hints = setup_hints(profile)
        with self._lock:
            if not request.save:
                self._unsaved[scan_id] = profile
                while len(self._unsaved) > MAX_UNSAVED_SCANS:
                    dropped = next(iter(self._unsaved))
                    del self._unsaved[dropped]
                    self._summaries.pop(dropped, None)
            self._summaries[scan_id] = (float(profile["score"]["overall"]), source_statuses(profile))
            job.scan_id, job.saved, job.hints = scan_id, request.save, hints
        return _scan_message(profile, request.save)

    def _progress(self, job: Job) -> Callable:
        def report(event) -> None:
            if self._stopping or job.cancel.is_set():
                raise JobCancelled
            self._add_event(job, event.source, event.stage, event.counts)

        return report

    def _add_event(self, job: Job, source: str, stage: str, counts: dict | None = None) -> None:
        clean = {str(k): v for k, v in (counts or {}).items()
                 if isinstance(v, (int, float)) and math.isfinite(v)}
        event = {"source": str(source), "stage": str(stage), "counts": clean, "t": self._clock()}
        with self._lock:
            # seq lets the page tell new events from old once the oldest are dropped and the list's
            # length stops growing.
            event["seq"] = job.event_count
            job.event_count += 1
            job.events.append(event)
            if len(job.events) > MAX_EVENTS:
                del job.events[0]

    def _start_job(self, kind: str, work: Callable[[Job], str | None]) -> dict:
        with self._lock:
            if self._stopping:
                raise Conflict(STOPPING)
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
        except JobCancelled:
            if job.cancel.is_set():
                self._finish(job, "cancelled", CANCELLED[job.kind])
            else:
                self._finish(job, "error", "Stopped: the server was shut down before the scan finished.")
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
        job.finished.set()

    def stop_jobs(self) -> str | None:
        """For shutting down: refuse new jobs, and have a running scan stop at its next progress report
        (see JobCancelled). Returns the running job's kind, if one is running.

        A running account connection is left alone: it holds no files, and is only waiting for the browser.
        """
        with self._lock:
            self._stopping = True
            return self._running.kind if self._running is not None else None

    def wait_idle(self, timeout: float) -> bool:
        """Wait up to `timeout` seconds for the running job, if any, to finish. True if none is running."""
        with self._lock:
            job = self._running
        return job is None or job.finished.wait(timeout)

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
        """Whether each provider's OAuth client can run a sign-in (Google needs the secret too)."""
        google_client = self._google_client()
        return {"google": google_client is not None and bool(google_client.client_secret),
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
        """The provider's OAuth client for a sign-in, or a 400 saying which variable to set."""
        client = self._google_client() if provider == "google" else self._microsoft_client()
        if client is None:
            raise BadRequest(NO_CLIENT[provider])
        if provider == "google" and not client.client_secret:
            raise BadRequest(NO_SECRET)
        return client

    def _flows(self, job: Job) -> tuple[Callable, Callable]:
        """The Google and Microsoft consent flows for a job: they stop waiting for the browser once the
        job is cancelled (cancel_job)."""
        cancelled = job.cancel.is_set
        return (functools.partial(self._google_flow or google.run_loopback_flow, cancelled=cancelled),
                functools.partial(self._microsoft_flow or microsoft.run_loopback_flow, cancelled=cancelled))

    def add_account(self, body: dict) -> dict:
        provider = parse_provider(body.get("provider", "google"))
        email = parse_email(body.get("email"))
        grants = parse_grants(body.get("grants")) if provider == "google" else []
        client = self._client(provider)

        def work(job: Job) -> str:
            self._add_event(job, provider, "waiting_for_consent")
            google_flow, microsoft_flow = self._flows(job)
            try:
                account = connect.add_account(
                    self._accounts, provider, email, grants,
                    google_client=client if provider == "google" else None,
                    microsoft_client=client if provider == "microsoft" else None,
                    google_flow=google_flow, microsoft_flow=microsoft_flow, clock=self._clock,
                )
            except ConsentCancelled:
                raise JobCancelled from None
            except google.OAuthError as e:  # also Microsoft's: one class in auth/oauth.py
                raise JobFailed(sign_in_failure(provider, e, email)) from None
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
            google_flow, _ = self._flows(job)
            try:
                updated, granted = connect.add_grant(self._accounts, account, grant, google_client=client,
                                                     flow=google_flow)
            except ConsentCancelled:
                raise JobCancelled from None
            except google.OAuthError as e:
                raise JobFailed(sign_in_failure("google", e, account.email)) from None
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
