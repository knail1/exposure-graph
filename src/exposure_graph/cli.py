"""Command line: connect mail accounts and scan them.

    exposure-graph accounts add [--email you@example.com]
    exposure-graph accounts list
    exposure-graph accounts remove you@example.com
    exposure-graph scan gmail (--account you@example.com | --all) [--max N] [--query Q] [--out FILE]

Needs GOOGLE_CLIENT_ID (and GOOGLE_CLIENT_SECRET) for a "Desktop app" OAuth
client. See docs/specs/email-oauth-connector.md.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .auth import google
from .auth.accounts import Account, AccountStore, GoogleCredentials, KeyringBackend
from .collectors.gmail import ACCOUNT_SIGNAL_QUERY, GmailClient


def _client() -> google.ClientConfig:
    cid = os.environ.get("GOOGLE_CLIENT_ID", "")
    if not cid:
        sys.exit("GOOGLE_CLIENT_ID is not set. See docs/specs/email-oauth-connector.md.")
    return google.ClientConfig(cid, os.environ.get("GOOGLE_CLIENT_SECRET", ""))


def _store() -> AccountStore:
    return AccountStore(KeyringBackend())


def cmd_accounts_add(args) -> int:
    client = _client()
    print("Opening your browser for Google consent...", file=sys.stderr)
    identity, tokens = google.run_loopback_flow(
        client, login_hint=args.email, expected_email=args.email
    )
    _store().add(
        Account("google", identity.email, identity.sub, tokens.scopes, time.time()),
        tokens.refresh_token or "",
    )
    print(f"Connected {identity.email} (scopes: {' '.join(tokens.scopes)})")
    return 0


def cmd_accounts_list(args) -> int:
    accounts = _store().list()
    if not accounts:
        print("No accounts connected. Run: exposure-graph accounts add")
    for a in accounts:
        added = time.strftime("%Y-%m-%d", time.localtime(a.added_at))
        print(f"{a.provider}\t{a.email}\tadded {added}")
    return 0


def cmd_accounts_remove(args) -> int:
    store = _store()
    account = store.get(args.email)
    if not account:
        sys.exit(f"{args.email} is not connected")
    token = store.remove(account)
    revoked = google.revoke(token) if token else False
    print(f"Removed {account.email}" + (" and revoked access" if revoked else
          " (revoke failed or no token; check https://myaccount.google.com/permissions)"))
    return 0


def cmd_scan_gmail(args) -> int:
    client, store = _client(), _store()
    if args.all:
        accounts = [a for a in store.list() if a.provider == "google"]
    else:
        a = store.get(args.account)
        if not a:
            sys.exit(f"{args.account} is not connected. Run: exposure-graph accounts add --email {args.account}")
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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="exposure-graph")
    sub = p.add_subparsers(dest="cmd", required=True)

    acc = sub.add_parser("accounts", help="connect and manage mail accounts")
    acc_sub = acc.add_subparsers(dest="action", required=True)
    add = acc_sub.add_parser("add", help="connect a Google account via OAuth")
    add.add_argument("--email", help="the account you intend to connect; anything else is rejected")
    add.set_defaults(func=cmd_accounts_add)
    acc_sub.add_parser("list").set_defaults(func=cmd_accounts_list)
    rm = acc_sub.add_parser("remove", help="forget an account and revoke its token")
    rm.add_argument("email")
    rm.set_defaults(func=cmd_accounts_remove)

    scan = sub.add_parser("scan", help="scan connected sources")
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

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except google.OAuthError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
