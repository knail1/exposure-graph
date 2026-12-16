"""Connect, extend and disconnect accounts: shared by the command line and the test UI.

Connecting runs the provider's consent flow (`google.run_loopback_flow` or
`microsoft.run_loopback_flow`), which opens the system browser and waits for
the loopback redirect, so these calls block until the person finishes or the
flow times out. The flow enforces the address the person typed: a sign-in to
any other account is refused (and, for Google, revoked).

Nothing here prints or exits. Callers report the outcome their own way: the
CLI on the terminal, the test UI as a job.
"""

from __future__ import annotations

import time
from typing import Callable, Sequence

from . import google, microsoft
from .accounts import Account, AccountStore

PROVIDERS = ("google", "microsoft")


def account_grants(account: Account) -> set[str]:
    """The sources an account's scopes cover: gmail and drive (Google), onedrive (Microsoft)."""
    if account.provider == "google":
        return google.grants_in(account.scopes)
    if account.provider == "microsoft":
        files = any(s.split("/")[-1].lower().startswith("files.") for s in account.scopes)
        return {"onedrive"} if files else set()
    return set()


def add_account(
    store: AccountStore,
    provider: str,
    email: str | None,
    grants: Sequence[str] | None = None,
    *,
    google_client: google.ClientConfig | None = None,
    microsoft_client: microsoft.ClientConfig | None = None,
    google_flow: Callable | None = None,
    microsoft_flow: Callable | None = None,
    clock: Callable[[], float] = time.time,
) -> Account:
    """Run the consent flow for `email` and store the account with its refresh token.

    Google asks for the named grants (default: gmail); Microsoft asks for Files.Read.
    The flows default to the real browser flows, looked up when called.
    """
    if provider == "microsoft":
        if microsoft_client is None:
            raise ValueError("no Microsoft OAuth client configured")
        flow = microsoft_flow or microsoft.run_loopback_flow
        identity, tokens = flow(microsoft_client, login_hint=email, expected_email=email)
    elif provider == "google":
        if google_client is None:
            raise ValueError("no Google OAuth client configured")
        flow = google_flow or google.run_loopback_flow
        identity, tokens = flow(
            google_client, scopes=google.scopes_for(grants or ["gmail"]),
            login_hint=email, expected_email=email,
        )
    else:
        raise ValueError(f"unknown provider {provider!r}")
    account = Account(provider, identity.email, identity.sub, tokens.scopes, clock())
    store.add(account, tokens.refresh_token or "")
    return account


def add_grant(
    store: AccountStore,
    account: Account,
    grant: str,
    *,
    google_client: google.ClientConfig,
    flow: Callable | None = None,
) -> tuple[Account, bool]:
    """Add a Google grant (such as drive) to a connected account with incremental consent.

    Returns the updated account and whether the grant was given: the person can untick it on
    the consent screen, and the account then keeps its other access.
    """
    flow = flow or google.run_loopback_flow
    identity, tokens = flow(
        google_client, scopes=google.scopes_for([grant]), login_hint=account.email,
        expected_email=account.email, include_granted_scopes=True, expected_sub=account.sub,
    )
    updated = Account("google", identity.email, identity.sub, tokens.scopes, account.added_at)
    store.add(updated, tokens.refresh_token or "")
    return updated, grant in google.grants_in(tokens.scopes)


def remove_account(
    store: AccountStore,
    account: Account,
    *,
    revoke: Callable[[str], bool] | None = None,
) -> str:
    """Forget an account and revoke its token where the provider allows it. Returns a plain message."""
    token = store.remove(account)
    if account.provider == "microsoft":
        return (f"Removed {account.email}. Microsoft has no revoke API; remove the app's access at "
                f"{microsoft.REVOKE_HELP_URL['personal']} (personal) or "
                f"{microsoft.REVOKE_HELP_URL['work_or_school']} (work or school).")
    revoke = revoke or google.revoke
    revoked = revoke(token) if token else False
    return f"Removed {account.email}" + (" and revoked access" if revoked else
                                         " (revoke failed or no token; check "
                                         "https://myaccount.google.com/permissions)")
