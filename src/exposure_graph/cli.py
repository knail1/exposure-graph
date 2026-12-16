"""Command line: connect accounts, run scans, and read exposure profiles.

    exposure-graph accounts add [--provider google|microsoft] [--email ADDRESS] [--grant gmail|drive ...]
    exposure-graph accounts grant you@example.com drive
    exposure-graph accounts list [--json]
    exposure-graph accounts remove you@example.com [--provider google|microsoft]
    exposure-graph scan gmail (--account you@example.com | --all) [--max N] [--query Q] [--out FILE]
    exposure-graph profile run [--source macos|chrome|icloud|gmail|gdrive|onedrive ...] [--out FILE]
    exposure-graph profile show [SCAN_ID] [--section NAME] [--out FILE]
    exposure-graph profile list
    exposure-graph profile diff [--from SCAN_ID] [--to SCAN_ID]
    exposure-graph profile delete (SCAN_ID | --all)
    exposure-graph ui [--demo] [--port N] [--no-browser]

This is the developer interface to the backend: everything it prints is JSON
or tab-separated text meant for scripts and a future app, not a designed user
experience. Full profiles hold personal data (file names, addresses); they're
stored encrypted and written to files only with mode 0600.

`ui` serves a local test page on 127.0.0.1 for running scans and reading the
results by hand (src/exposure_graph/ui/). It prints a link with a one-time
token; `--demo` serves synthetic data only and reads nothing on this Mac.

OAuth clients come from the environment: GOOGLE_CLIENT_ID and
GOOGLE_CLIENT_SECRET ("Desktop app" client), MICROSOFT_CLIENT_ID (public
client), optionally MICROSOFT_TENANT (default "common") and
MICROSOFT_REDIRECT_HOST (default "localhost"). See
docs/specs/email-oauth-connector.md and docs/specs/backend.md.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any

from .auth import connect, google, microsoft
from .auth.accounts import Account, AccountStore, GoogleCredentials, KeyringBackend, credentials_for
from .collectors.gmail import ACCOUNT_SIGNAL_QUERY, GmailClient
from .model import CollectorResult, ScanContext, SourceStatus
from .store import ProfileStore, StoreError

LOCAL_SOURCES = ("macos", "chrome", "icloud")
ACCOUNT_SOURCES = ("gmail", "gdrive", "onedrive")
ALL_SOURCES = LOCAL_SOURCES + ACCOUNT_SOURCES
PROFILE_SECTIONS = (
    "summary", "top_fixes", "findings", "attack_paths", "key_assets", "sources", "graph", "all",
)


# --- configuration --------------------------------------------------------


def _google_client(required: bool = True) -> google.ClientConfig | None:
    cid = os.environ.get("GOOGLE_CLIENT_ID", "")
    if not cid:
        if required:
            sys.exit("GOOGLE_CLIENT_ID is not set. See docs/specs/email-oauth-connector.md.")
        return None
    return google.ClientConfig(cid, os.environ.get("GOOGLE_CLIENT_SECRET", ""))


def _client() -> google.ClientConfig:  # kept for callers of the original name
    return _google_client(required=True)


def _microsoft_client(required: bool = True) -> microsoft.ClientConfig | None:
    cid = os.environ.get("MICROSOFT_CLIENT_ID", "")
    if not cid:
        if required:
            sys.exit("MICROSOFT_CLIENT_ID is not set. See docs/specs/backend.md (OneDrive setup).")
        return None
    return microsoft.ClientConfig(
        cid,
        tenant=os.environ.get("MICROSOFT_TENANT", "common"),
        redirect_host=os.environ.get("MICROSOFT_REDIRECT_HOST", "localhost"),
    )


def _store() -> AccountStore:
    return AccountStore(KeyringBackend())


def _profiles() -> ProfileStore:
    return ProfileStore(KeyringBackend())


def _write_private(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def _emit(obj: Any, out: str | None = None) -> None:
    text = json.dumps(obj, indent=2, sort_keys=False)
    if out:
        _write_private(out, text + "\n")
        print(f"Wrote {out} (mode 0600)", file=sys.stderr)
    else:
        print(text)


# --- accounts -------------------------------------------------------------


def cmd_accounts_add(args) -> int:
    print("Opening your browser for consent...", file=sys.stderr)
    if args.provider == "microsoft":
        clients = {"microsoft_client": _microsoft_client()}
    else:
        clients = {"google_client": _google_client()}
    account = connect.add_account(_store(), args.provider, args.email, args.grant, **clients)
    print(f"Connected {account.email} (scopes: {' '.join(account.scopes)})")
    return 0


def cmd_accounts_grant(args) -> int:
    store = _store()
    account = store.get(args.email, "google")
    if not account:
        sys.exit(f"{args.email} is not connected. Run: exposure-graph accounts add --email {args.email}")
    print("Opening your browser to add access...", file=sys.stderr)
    updated, granted = connect.add_grant(store, account, args.grant, google_client=_google_client())
    if not granted:
        print(f"warning: {args.grant} access was not granted (it may have been unticked on the consent "
              "screen); the account keeps its other access", file=sys.stderr)
        return 1
    print(f"Added {args.grant} access for {updated.email}")
    return 0


def cmd_accounts_list(args) -> int:
    accounts = _store().list()
    if args.json:
        _emit([{
            "provider": a.provider, "email": a.email, "added_at": a.added_at,
            "grants": sorted(_grants(a)), "scopes": a.scopes,
        } for a in accounts])
        return 0
    if not accounts:
        print("No accounts connected. Run: exposure-graph accounts add")
    for a in accounts:
        added = time.strftime("%Y-%m-%d", time.localtime(a.added_at))
        print(f"{a.provider}\t{a.email}\t{','.join(sorted(_grants(a))) or '-'}\tadded {added}")
    return 0


def _grants(a: Account) -> set[str]:
    return connect.account_grants(a)


def cmd_accounts_remove(args) -> int:
    store = _store()
    account = store.get(args.email, args.provider)
    if not account:
        sys.exit(f"{args.email} is not connected")
    print(connect.remove_account(store, account))
    return 0


# --- raw Gmail metadata (unchanged behaviour) -------------------------------


def cmd_scan_gmail(args) -> int:
    client, store = _google_client(), _store()
    if args.all:
        accounts = [a for a in store.list() if a.provider == "google"]
    else:
        a = store.get(args.account)
        if not a:
            sys.exit(f"{args.account} is not connected. "
                     f"Run: exposure-graph accounts add --email {args.account}")
        accounts = [a]
    if not accounts:
        sys.exit("No Google accounts connected.")

    if args.out:
        out = os.fdopen(os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w")
    else:
        out = sys.stdout
    failures = 0
    try:
        for account in accounts:
            creds = GoogleCredentials(client, account, store)
            gmail = GmailClient(account.email, creds)
            n = 0
            try:
                for md in gmail.scan(query=args.query or None, max_messages=args.max):
                    out.write(json.dumps(md.to_dict()) + "\n")
                    n += 1
            except google.ReauthRequired as e:
                failures += 1
                print(f"[{account.email}] {e}", file=sys.stderr)
                continue
            print(f"[{account.email}] {n} messages", file=sys.stderr)
    finally:
        if args.out:
            out.close()
    return 1 if failures else 0


# --- profiles ---------------------------------------------------------------


class _Unavailable:
    """Stands in for a source that can't run, so the profile says why instead of omitting it."""

    def __init__(self, name: str, status: SourceStatus, note: str):
        self.name, self._status, self._note = name, status, note

    def collect(self, ctx: ScanContext) -> CollectorResult:
        return CollectorResult(self.name, self._status, notes=[self._note])


def build_collectors(sources, accounts, store, google_client, microsoft_client, args) -> list:
    """Instantiate the collectors for the chosen sources and connected accounts."""
    from .collectors.chrome import ChromeCollector
    from .collectors.gdrive import GoogleDriveCollector
    from .collectors.gmail_findings import GmailCollector
    from .collectors.icloud import ICloudDriveCollector
    from .collectors.macos import MacOSCollector
    from .collectors.onedrive import OneDriveCollector

    def creds(account):
        return credentials_for(account, store, google_client, microsoft_client)

    google_accounts = [a for a in accounts if a.provider == "google"]
    ms_accounts = [a for a in accounts if a.provider == "microsoft"]
    collectors: list = []
    for source in sources:
        if source == "macos":
            collectors.append(MacOSCollector())
        elif source == "chrome":
            collectors.append(ChromeCollector(check_latest_version=not args.offline))
        elif source == "icloud":
            collectors.append(ICloudDriveCollector())
        elif source in ("gmail", "gdrive"):
            grant = "gmail" if source == "gmail" else "drive"
            eligible = [a for a in google_accounts if grant in google.grants_in(a.scopes)]
            if not eligible:
                collectors.append(_Unavailable(source, SourceStatus.SKIPPED, (
                    "No connected Google account has Gmail access. Run: exposure-graph accounts add"
                    if grant == "gmail" else
                    "No connected Google account has Drive access. "
                    "Run: exposure-graph accounts grant <email> drive")))
            elif google_client is None:
                note = "GOOGLE_CLIENT_ID is not set, so Google accounts weren't scanned."
                collectors.append(_Unavailable(source, SourceStatus.SKIPPED, note))
            elif source == "gmail":
                collectors.append(GmailCollector([(a, creds(a)) for a in eligible],
                                                 max_messages=args.max_messages))
            else:
                collectors.append(GoogleDriveCollector([(a, creds(a)) for a in eligible]))
        elif source == "onedrive":
            if not ms_accounts:
                collectors.append(_Unavailable(source, SourceStatus.SKIPPED,
                                               "No Microsoft account connected. "
                                               "Run: exposure-graph accounts add --provider microsoft"))
            elif microsoft_client is None:
                collectors.append(_Unavailable(source, SourceStatus.SKIPPED,
                                               "MICROSOFT_CLIENT_ID is not set, so OneDrive wasn't scanned."))
            else:
                collectors.append(OneDriveCollector([(a, creds(a)) for a in ms_accounts]))
    return collectors


def _progress_printer(event) -> None:
    print(json.dumps({"source": event.source, "stage": event.stage, **event.counts}), file=sys.stderr)


def cmd_profile_run(args) -> int:
    from .collectors.macos import local_device_id
    from .scan import scan
    from .system import subprocess_runner

    sources = args.source or list(ALL_SOURCES)
    store = _store()
    collectors = build_collectors(
        sources, store.list(), store, _google_client(required=False), _microsoft_client(required=False), args
    )
    ctx = ScanContext(
        device_id=local_device_id(subprocess_runner),
        progress=_progress_printer if args.progress else (lambda event: None),
        options={"max_messages": args.max_messages, "offline": args.offline},
    )
    print(f"Scanning {', '.join(sources)}. Checking app signatures can take a couple of minutes.",
          file=sys.stderr)
    profile = scan(collectors, ctx, None if args.no_save else _profiles())
    if args.out:
        _emit(profile, args.out)
    _emit(_section(profile, "summary"))
    for hint in setup_hints(profile):
        print(f"hint: {hint}", file=sys.stderr)
    failed = [s for s, v in profile["sources"].items() if v["status"] == SourceStatus.ERROR.value]
    return 1 if failed else 0


FULL_DISK_ACCESS_HINT = (
    "Some checks need Full Disk Access. Grant it to your terminal app in System Settings > "
    "Privacy & Security > Full Disk Access, then run the scan again."
)


def setup_hints(profile: dict) -> list[str]:
    """Plain next steps for sources that ran with less access than they need."""
    if any(v.get("stats", {}).get("needs_full_disk_access") for v in profile["sources"].values()):
        return [FULL_DISK_ACCESS_HINT]
    return []


def _section(profile: dict, name: str) -> Any:
    if name == "all":
        return profile
    if name == "summary":
        keys = ("scan_id", "created_at", "score", "summary", "counts", "top_fixes")
        return {k: profile[k] for k in keys} | {
            "sources": {s: {"status": v["status"], "findings": v["findings"], "notes": v["notes"]}
                        for s, v in profile["sources"].items()}
        }
    return profile[name]


def _load_scan(profiles: ProfileStore, scan_id: str) -> dict:
    try:
        return profiles.load(scan_id)["profile"]
    except KeyError:
        sys.exit(f"No saved scan {scan_id}. See: exposure-graph profile list")


def _load(scan_id: str | None) -> dict:
    profiles = _profiles()
    if scan_id:
        return _load_scan(profiles, scan_id)
    latest = profiles.latest()
    if not latest:
        sys.exit("No saved scans. Run: exposure-graph profile run")
    return latest[1]["profile"]


def cmd_profile_show(args) -> int:
    _emit(_section(_load(args.scan_id), args.section), args.out)
    return 0


def cmd_profile_list(args) -> int:
    profiles = _profiles()
    for scan_id, created_at in profiles.list():
        score = profiles.load(scan_id)["profile"]["score"]["overall"]
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(created_at))
        print(f"{scan_id}\t{when}\tscore {score}")
    return 0


def cmd_profile_diff(args) -> int:
    from .report.diff import diff_profiles

    profiles = _profiles()
    scans = [s for s, _ in profiles.list()]
    to_id = args.to_id or (scans[0] if scans else None)
    from_id = args.from_id or (scans[1] if len(scans) > 1 else None)
    if not to_id or not from_id:
        sys.exit("Need two saved scans to compare. Run: exposure-graph profile run")
    _emit(diff_profiles(_load_scan(profiles, from_id), _load_scan(profiles, to_id)))
    return 0


def cmd_profile_delete(args) -> int:
    profiles = _profiles()
    if args.all:
        profiles.delete_all()
        print("Deleted every saved scan and the store's encryption key. Connected accounts are unchanged; "
              "use `exposure-graph accounts remove` to disconnect them.")
        return 0
    if not args.scan_id:
        sys.exit("Give a scan id, or --all")
    if not profiles.delete(args.scan_id):
        sys.exit(f"No saved scan {args.scan_id}")
    print(f"Deleted scan {args.scan_id}")
    return 0


# --- test UI ------------------------------------------------------------------


def cmd_ui(args) -> int:
    from .ui import serve
    from .ui.service import DemoService, RealService

    # Demo mode builds nothing that reaches the Keychain, ~/.exposure-graph or this Mac.
    service = DemoService() if args.demo else RealService()
    try:
        serve(service, port=args.port, open_browser=not args.no_browser)
    except OSError as e:  # the port is taken, or 127.0.0.1 can't be bound
        print(f"error: couldn't start the test UI on port {args.port} ({e.strerror or type(e).__name__})",
              file=sys.stderr)
        return 2
    return 0


def _port(text: str) -> int:
    try:
        port = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number from 0 to 65535") from None
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be a number from 0 to 65535")
    return port


# --- parser -------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="exposure-graph")
    sub = p.add_subparsers(dest="cmd", required=True)

    acc = sub.add_parser("accounts", help="connect and manage accounts")
    acc_sub = acc.add_subparsers(dest="action", required=True)
    add = acc_sub.add_parser("add", help="connect a Google or Microsoft account via OAuth")
    add.add_argument("--provider", choices=("google", "microsoft"), default="google")
    add.add_argument("--email", help="the account you intend to connect; anything else is rejected")
    add.add_argument("--grant", action="append", choices=sorted(google.GRANTS),
                     help="Google access to request (repeatable; default: gmail)")
    add.set_defaults(func=cmd_accounts_add)
    grant = acc_sub.add_parser("grant", help="add access (such as drive) to a connected Google account")
    grant.add_argument("email")
    grant.add_argument("grant", choices=sorted(google.GRANTS))
    grant.set_defaults(func=cmd_accounts_grant)
    ls = acc_sub.add_parser("list")
    ls.add_argument("--json", action="store_true")
    ls.set_defaults(func=cmd_accounts_list)
    rm = acc_sub.add_parser("remove", help="forget an account and revoke its token")
    rm.add_argument("email")
    rm.add_argument("--provider", choices=("google", "microsoft"), default="google")
    rm.set_defaults(func=cmd_accounts_remove)

    scan = sub.add_parser("scan", help="dump raw source data")
    scan_sub = scan.add_subparsers(dest="source", required=True)
    g = scan_sub.add_parser("gmail", help="collect message metadata (headers only)")
    who = g.add_mutually_exclusive_group(required=True)
    who.add_argument("--account")
    who.add_argument("--all", action="store_true")
    g.add_argument("--max", type=int, default=None, help="max messages per account")
    g.add_argument("--query", default=ACCOUNT_SIGNAL_QUERY,
                   help="Gmail search query; pass '' for all mail")
    g.add_argument("--out", help="write JSON lines here (mode 0600) instead of stdout")
    g.set_defaults(func=cmd_scan_gmail)

    prof = sub.add_parser("profile", help="build and read exposure profiles")
    prof_sub = prof.add_subparsers(dest="action", required=True)
    run = prof_sub.add_parser("run", help="scan the chosen sources and build an exposure profile")
    run.add_argument("--source", action="append", choices=ALL_SOURCES,
                     help="source to scan (repeatable; default: all)")
    run.add_argument("--max-messages", type=int, default=2000, help="max Gmail messages per account")
    run.add_argument("--offline", action="store_true",
                     help="skip optional network lookups (such as Chrome's latest version)")
    run.add_argument("--no-save", action="store_true", help="don't save the profile in the encrypted store")
    run.add_argument("--progress", action="store_true", help="print progress events as JSON lines on stderr")
    run.add_argument("--out", help="also write the full profile here (mode 0600)")
    run.set_defaults(func=cmd_profile_run)
    show = prof_sub.add_parser("show", help="print a saved profile (latest by default)")
    show.add_argument("scan_id", nargs="?")
    show.add_argument("--section", choices=PROFILE_SECTIONS, default="summary")
    show.add_argument("--out", help="write to this file (mode 0600) instead of stdout")
    show.set_defaults(func=cmd_profile_show)
    prof_sub.add_parser("list", help="list saved scans").set_defaults(func=cmd_profile_list)
    diff = prof_sub.add_parser("diff", help="compare two saved scans (default: the latest two)")
    diff.add_argument("--from", dest="from_id")
    diff.add_argument("--to", dest="to_id")
    diff.set_defaults(func=cmd_profile_diff)
    delete = prof_sub.add_parser("delete", help="delete a saved scan, or everything with --all")
    delete.add_argument("scan_id", nargs="?")
    delete.add_argument("--all", action="store_true")
    delete.set_defaults(func=cmd_profile_delete)

    ui = sub.add_parser("ui", help="serve the local test UI on 127.0.0.1 (a developer harness)")
    ui.add_argument("--demo", action="store_true",
                    help="serve synthetic data only; nothing on this Mac or in your accounts is read")
    ui.add_argument("--port", type=_port, default=0, help="port on 127.0.0.1 (default: any free port)")
    ui.add_argument("--no-browser", action="store_true", help="print the link without opening a browser")
    ui.set_defaults(func=cmd_ui)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except google.OAuthError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except StoreError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
