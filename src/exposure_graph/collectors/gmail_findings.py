"""Gmail findings: what a mailbox's headers and settings say about exposure.

For each connected Google account:

1. Account inventory: services the person has accounts with, from signup,
   receipt, password-reset and security mail. Dormant ones become a finding.
2. Breach and security notices from those services.
3. Sensitive mail (financial, identity, medical, credentials), counted by
   Gmail search on the server. Only counts and message ids come back.
4. Phishing exposure: brand impersonation and look-alike sender domains.
5. Risky attachments, counted by search. Attachment data is never fetched.
6. Auto-forwarding and filters that send mail elsewhere or hide security mail.

Privacy (spec R3, R4): every request is a GET; messages are read with
`format=metadata` (headers only), never `full` or `raw`. Subjects are
classified in memory and dropped. Results hold labels, counts, message ids,
sender domains and settings, never a subject or a body.

A mailbox that can't be read, or a check that fails, becomes a note on the
result (`degrade`); the other checks and accounts still run.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from email.utils import parseaddr, parsedate_to_datetime
from typing import Callable, Iterator, TypeVar

from ..auth.accounts import Account
from ..auth.google import OAuthError, ReauthRequired
from ..classify import mail
from ..classify.domains import identity_provider, registrable_domain
from ..graph.model import Edge, EdgeType, Node, NodeType
from ..model import Breadth, CollectorResult, Effort, Finding, Remediation, ScanContext, SourceStatus
from .gmail import (
    ACCOUNT_SIGNAL_QUERY, GMAIL_API, EmailMetadata, GmailClient, GmailError, SearchResult, TokenSource,
)

SOURCE = "gmail"

GMAIL_WEB = "https://mail.google.com/mail/u/"
GOOGLE_NOTIFICATIONS_URL = "https://myaccount.google.com/notifications"
GOOGLE_SECURITY_URL = "https://myaccount.google.com/security"
MICROSOFT_ACTIVITY_URL = "https://account.live.com/Activity"
MICROSOFT_SECURITY_URL = "https://account.microsoft.com/security"

DAY = 86400
DORMANT_AFTER = 730 * DAY  # no account mail for two years
ALERT_WINDOW = 90 * DAY
RECENT_BREACH = 365 * DAY
ESTABLISHED_SPAN = 30 * DAY  # a sender seen over a month or more is not a fresh look-alike
EVIDENCE_IDS = 50  # message ids, domains and the like kept per finding
PHISHING_MIN = 3  # suspicious messages before phishing exposure is worth a finding
PROGRESS_EVERY = 100

# --- Gmail searches (server-side; the subject lines stay at Google) ---------------

SECURITY_QUERY = (
    'subject:("new sign-in" OR "new login" OR "new device" OR "security alert" OR "unusual activity" '
    'OR "unusual sign-in" OR suspicious OR "verify it\'s you" OR "sign-in attempt" OR "login attempt" '
    'OR "password was changed" OR "password has been changed" OR "password changed")'
)
BREACH_QUERY = (
    'subject:("data breach" OR "security incident" OR "unauthorized access" OR "notice of data" '
    'OR "may have been" OR compromised OR "data security")'
)
PASSWORD_QUERY = (
    'subject:("reset your password" OR "password reset" OR "forgot your password" OR "reset password" '
    'OR "account recovery")'
)
RECEIPT_QUERY = (
    'subject:(receipt OR invoice OR "order confirmation" OR "your order" OR "payment received" '
    'OR "thanks for your order" OR "thank you for your order" OR "your purchase" OR "booking confirmation")'
)
# Read in this order. Each but the last gets an equal share of the message budget, so a
# huge receipt history can't crowd out security mail; the account-signal query gets the rest.
INVENTORY_QUERIES = (SECURITY_QUERY, BREACH_QUERY, PASSWORD_QUERY, RECEIPT_QUERY, ACCOUNT_SIGNAL_QUERY)

_NOT_PROMO = " -category:promotions -category:social"

SENSITIVE_MAIL_QUERIES: dict[str, str] = {
    "financial": (
        'subject:("bank statement" OR "account statement" OR "card statement" OR "statement is ready" '
        'OR "statement is available" OR "tax return" OR "tax document" OR "tax documents" OR "tax form" '
        'OR 1099 OR "W-2" OR payslip OR "pay slip" OR paystub OR "pay stub")' + _NOT_PROMO
    ),
    "identity": (
        'subject:(passport OR "driver\'s license" OR "drivers license" OR "driving licence" '
        'OR "social security" OR SSN OR "identity document" OR "birth certificate")' + _NOT_PROMO
    ),
    "medical": (
        'subject:("lab results" OR "test results" OR "lab report" OR prescription OR "medical record" '
        'OR "medical records" OR "explanation of benefits")' + _NOT_PROMO
    ),
    # One-time sign-in codes expire in minutes; they are left out.
    "credentials": (
        'subject:("your password" OR "login details" OR "login credentials" OR "temporary password" '
        'OR "recovery code" OR "recovery codes" OR "backup codes") '
        '-subject:(reset OR forgot OR changed OR change OR updated OR expire OR expires OR expiring '
        'OR "verification code" OR "one-time" OR "security code" OR "sign-in code" OR "login code" OR OTP)'
        + _NOT_PROMO
    ),
}
# category → (sensitivity, what the emails look like they contain)
_SENSITIVE_TEXT: dict[str, tuple[float, str]] = {
    "financial": (0.8, "bank statements, tax forms or payslips"),
    "identity": (0.9, "passports, driver's licenses or Social Security numbers"),
    "medical": (0.8, "lab results, test results or prescriptions"),
    "credentials": (1.0, "passwords, login details or recovery codes"),
}

EXECUTABLE_ATTACHMENTS_QUERY = (
    "has:attachment filename:(exe OR scr OR js OR vbs OR bat OR cmd OR jar OR msi OR iso OR apk OR ps1 "
    "OR lnk OR hta)"
)
# No "key": Apple Keynote decks end in .key as well as private keys.
SECRET_ATTACHMENTS_QUERY = "has:attachment filename:(kdbx OR 1pux OR pem OR p12 OR pfx OR ovpn OR env)"
DOCUMENT_ATTACHMENTS_QUERY = (
    'has:attachment subject:(passport OR "driver\'s license" OR "drivers license" OR "tax return" '
    'OR "W-2" OR 1099 OR "bank statement" OR "account statement")'
)
ATTACHMENT_QUERIES: dict[str, str] = {
    "executable_attachments": EXECUTABLE_ATTACHMENTS_QUERY,
    "secret_attachments": SECRET_ATTACHMENTS_QUERY,
    "sensitive_document_attachments": DOCUMENT_ATTACHMENTS_QUERY,
}
SPAM_QUERY = "in:spam newer_than:1y"


# --- ids and links ----------------------------------------------------------------


def mailbox_node_id(account: Account) -> str:
    return f"email:{account.provider}:{account.sub}"


def external_mailbox_id(address: str) -> str:
    return "mailbox:" + hashlib.sha256(address.strip().lower().encode()).hexdigest()[:16]


def _authuser(email: str) -> str:
    return urllib.parse.quote(email, safe="@")


def gmail_search_url(email: str, query: str) -> str:
    return f"{GMAIL_WEB}?authuser={_authuser(email)}#search/{urllib.parse.quote_plus(query)}"


def gmail_settings_url(email: str, section: str) -> str:
    """section: "fwdandpop" (forwarding) or "filters"."""
    return f"{GMAIL_WEB}?authuser={_authuser(email)}#settings/{section}"


def _mailbox_key(address: str) -> str:
    """Compare addresses as Gmail delivers them: case, +tags and Gmail dots don't matter."""
    addr = (parseaddr(address)[1] or address or "").strip().lower()
    local, at, domain = addr.rpartition("@")
    if not at:
        return addr
    local = local.split("+", 1)[0]
    if domain in ("gmail.com", "googlemail.com"):
        local, domain = local.replace(".", ""), "gmail.com"
    return f"{local}@{domain}"


# --- filters ----------------------------------------------------------------------

_SECURITY_WORDS = re.compile(
    r"(?<![a-z0-9])(?:security|password|passwords|passcode|sign[- ]?in|signin|log[- ]?in|login|verify|"
    r"verification|alert|alerts|suspicious|unusual|2-step|two-step|two-factor|2fa|mfa|recovery)(?![a-z0-9])"
)
_SECURITY_SENDER_HOSTS = (
    "accounts.google.com", "accountprotection.microsoft.com", "account.microsoft.com", "account.live.com",
    "id.apple.com", "appleid.apple.com",
)
# All mail from these domains includes the account's own security alerts.
_IDP_MAIL_DOMAINS = frozenset({"google.com", "microsoft.com", "live.com", "apple.com"})


def _terms(expr: str) -> list[str]:
    """Terms of a Gmail search expression, without OR/AND and without negated (-) terms."""
    terms = re.findall(r'-?"[^"]*"|[^\s(){}|,]+', expr or "")
    return [t for t in terms if not t.startswith("-") and t.upper() not in ("OR", "AND")]


def _security_sender(term: str) -> bool:
    t = term.strip("\"'<>").lower()
    if "security" in t:
        return True
    local, at, host = t.rpartition("@")
    if not at:
        local, host = "", t
    host = host.lstrip("*.")
    if any(host == h or host.endswith("." + h) for h in _SECURITY_SENDER_HOSTS):
        return True
    return registrable_domain(host) in _IDP_MAIL_DOMAINS and local.strip("*") == ""


def security_filter(criteria: dict) -> bool:
    """Whether a Gmail filter's criteria pick out security mail: sign-in alerts, password
    emails, or everything from an identity provider such as google.com."""
    subject, query = str(criteria.get("subject") or ""), str(criteria.get("query") or "")
    if any(_SECURITY_WORDS.search(t.lower()) for t in _terms(subject) + _terms(query)):
        return True
    senders = _terms(str(criteria.get("from") or ""))
    for term in _terms(query):  # from:x@y.com, or a bare host inside from:(...)
        term = term[5:] if term.lower().startswith("from:") else term
        if "@" in term or "." in term:
            senders.append(term)
    return any(_security_sender(s) for s in senders)


def filter_hides_mail(action: dict) -> bool:
    """Whether a filter deletes mail, or archives it where it won't be noticed.

    Archiving into a label of the user's own while leaving the mail unread is
    ordinary organizing and doesn't count.
    """
    add = set(action.get("addLabelIds") or [])
    remove = set(action.get("removeLabelIds") or [])
    if add & {"TRASH", "SPAM"}:
        return True
    if "INBOX" in remove:
        return "UNREAD" in remove or not any(label.startswith("Label_") for label in add)
    return False


# --- per-mailbox data ---------------------------------------------------------------


@dataclass(frozen=True)
class _Msg:
    """What is kept of one message once its subject has been classified: no subject, no name."""

    id: str
    domain: str  # registrable domain of the From address
    address: str  # the From address, lowercased
    ts: int  # epoch seconds; 0 when unknown
    categories: frozenset[str]
    aligned: bool  # DKIM-signed by the From domain
    brand: str | None  # brand the display name impersonates, if any


@dataclass
class _Sender:
    domain: str
    msgs: list[_Msg] = field(default_factory=list)

    @property
    def categories(self) -> set[str]:
        return {c for m in self.msgs for c in m.categories}

    @property
    def is_account(self) -> bool:
        return mail.is_account_evidence(self.categories)

    @property
    def first_seen(self) -> int:
        return min((m.ts for m in self.msgs if m.ts), default=0)

    @property
    def last_seen(self) -> int:
        return max((m.ts for m in self.msgs if m.ts), default=0)

    @property
    def established(self) -> bool:
        return bool(self.first_seen) and self.last_seen - self.first_seen >= ESTABLISHED_SPAN

    def corroborated(self, notices: list[_Msg]) -> bool:
        """A notice is trusted when it is DKIM-signed by the sender or the sender is otherwise known."""
        ids = {m.id for m in notices}
        return any(m.aligned for m in notices) or any(
            m.id not in ids and mail.is_account_evidence(m.categories) for m in self.msgs
        )


@dataclass
class _Mailbox:
    account: Account
    messages: list[_Msg] = field(default_factory=list)
    scanned: int = 0
    search_denied: bool = False  # Gmail refused search: the remaining searches are skipped
    unreachable: bool = False  # no token or no network: the remaining checks are skipped
    sensitive: dict[str, SearchResult] = field(default_factory=dict)
    attachments: dict[str, SearchResult] = field(default_factory=dict)
    spam: int | None = None
    forwarding: dict | None = None
    forwarding_status: dict[str, str] = field(default_factory=dict)  # address → verificationStatus
    filters: list[dict] | None = None

    @property
    def email(self) -> str:
        return self.account.email

    @property
    def node_id(self) -> str:
        return mailbox_node_id(self.account)


def _timestamp(md: EmailMetadata) -> int:
    if md.internal_date_ms:
        return int(md.internal_date_ms) // 1000
    try:
        return int(parsedate_to_datetime(md.date).timestamp())
    except (TypeError, ValueError, IndexError, OverflowError):
        return 0


def _to_msg(md: EmailMetadata, skip_addresses: set[str], own_org: str) -> _Msg | None:
    """Classify one message's headers and keep labels only. None for mail from the user."""
    name, address = parseaddr(md.from_address)
    domain = registrable_domain(md.from_domain)
    if not domain or _mailbox_key(address) in skip_addresses or (own_org and domain == own_org):
        return None
    signed_by = registrable_domain(md.dkim_domain)
    return _Msg(
        id=md.message_id,
        domain=domain,
        address=address.lower(),
        ts=_timestamp(md),
        categories=frozenset(mail.subject_categories(md.subject, bulk=bool(md.list_unsubscribe))),
        aligned=bool(signed_by) and signed_by == domain,
        brand=mail.impersonated_brand(name, domain, signed_by),
    )


def _inventory(client: GmailClient, budget: int) -> Iterator[EmailMetadata]:
    """Headers of account-signal mail, at most `budget` messages, each read once."""
    seen: set[str] = set()
    remaining = budget
    share = max(1, budget // len(INVENTORY_QUERIES))
    for i, query in enumerate(INVENTORY_QUERIES):
        cap = remaining if i == len(INVENTORY_QUERIES) - 1 else min(share, remaining)
        if cap <= 0:
            return
        taken = 0
        for mid in client.iter_message_ids(query):
            if mid in seen:
                continue
            seen.add(mid)
            yield client.get_metadata(mid)
            taken += 1
            remaining -= 1
            if taken >= cap:
                break


# --- errors -----------------------------------------------------------------------

# A check that hits one of these is skipped with a note. ReauthRequired (an OAuthError)
# is handled first and stops the whole account. Anything else is a bug and propagates.
_UNAVAILABLE = (GmailError, OAuthError, OSError, http.client.HTTPException, json.JSONDecodeError)

T = TypeVar("T")


def _reason(exc: BaseException) -> str:
    """Plain words for why a check failed. Never the exception text, which could carry details."""
    if isinstance(exc, GmailError):
        if exc.status in (401, 403):
            return "Gmail refused access"
        return f"Gmail returned HTTP {exc.status}" if exc.status else "Gmail kept failing"
    if isinstance(exc, OAuthError):
        return "the access token couldn't be refreshed"
    if isinstance(exc, json.JSONDecodeError):
        return "Gmail sent an unreadable answer"
    return "a network error"


def _denied(exc: BaseException) -> bool:
    return isinstance(exc, GmailError) and exc.status == 403


# --- output -----------------------------------------------------------------------


class _Out:
    """Nodes, edges and findings, deduplicated across mailboxes."""

    def __init__(self, now: float):
        self.now = now
        self.nodes: dict[str, Node] = {}
        self.edges: dict[tuple[str, str, EdgeType], Edge] = {}
        self.findings: list[Finding] = []
        self.services: dict[str, list[_Sender]] = {}
        self.stats: dict[str, int] = dict.fromkeys((
            "accounts_scanned", "messages_scanned", "services_found", "dormant", "breach_notices",
            "security_alerts", "sensitive_mail", "spam_last_year", "suspicious_messages", "forwarding_rules",
        ), 0)

    def count(self, key: str, n: int = 1) -> None:
        self.stats[key] = self.stats.get(key, 0) + n

    def node(self, node_id: str, node_type: NodeType, label: str, attrs: dict | None = None) -> str:
        if node_id not in self.nodes:
            self.nodes[node_id] = Node(node_id, node_type, label, dict(attrs or {}))
        return node_id

    def mailbox(self, account: Account) -> str:
        return self.node(mailbox_node_id(account), NodeType.EMAIL_ACCOUNT, account.email,
                         {"provider": account.provider})

    def edge(self, src: str, dst: str, edge_type: EdgeType, attrs: dict) -> None:
        key = (src, dst, edge_type)
        old = self.edges.get(key)
        if old is None:
            self.edges[key] = Edge(src, dst, edge_type, dict(attrs))
            return
        for k, v in attrs.items():
            if isinstance(v, list):
                old.attrs[k] = sorted(set(old.attrs.get(k, [])) | set(v))
            else:
                old.attrs.setdefault(k, v)

    def service(self, mailbox_id: str, sender: _Sender) -> str:
        """Service node (merged across mailboxes) plus the mailbox's RECOVERS edge to it."""
        node_id = f"service:{sender.domain}"
        self.services.setdefault(sender.domain, []).append(sender)
        attrs = {"categories": sorted(sender.categories), "messages": len(sender.msgs)}
        if sender.first_seen:
            attrs |= {"first_seen": sender.first_seen, "last_seen": sender.last_seen}
        self.edge(mailbox_id, node_id, EdgeType.RECOVERS, attrs)
        return node_id

    def finish_services(self) -> None:
        for domain, seen in self.services.items():
            first = min((s.first_seen for s in seen if s.first_seen), default=0)
            last = max((s.last_seen for s in seen), default=0)
            attrs: dict = {
                "messages": sum(len(s.msgs) for s in seen),
                "categories": sorted({c for s in seen for c in s.categories}),
                "dormant": bool(last) and self.now - last > DORMANT_AFTER,
            }
            if first:
                attrs |= {"first_seen": first, "last_seen": last}
            node_id = f"service:{domain}"
            self.nodes[node_id] = Node(node_id, NodeType.SERVICE_ACCOUNT, domain, attrs)

    def result(self, result: CollectorResult) -> CollectorResult:
        self.finish_services()
        result.nodes = list(self.nodes.values())
        result.edges = list(self.edges.values())
        result.findings = self.findings
        result.stats = {**result.stats, **self.stats, "services_found": len(self.services)}
        return result


class _Progress:
    def __init__(self, ctx: ScanContext):
        self.ctx = ctx
        self.messages = 0
        self.accounts: set[str] = set()

    def tick(self, msg: _Msg | None) -> None:
        self.messages += 1
        if msg and msg.brand is None and mail.is_account_evidence(msg.categories) \
                and not mail.is_personal_mail_domain(msg.domain):
            self.accounts.add(msg.domain)
        if self.messages % PROGRESS_EVERY == 0:
            self.report()

    def report(self, stage: str = "classifying") -> None:
        self.ctx.report(SOURCE, stage, messages=self.messages, accounts_found=len(self.accounts))


# --- the collector ------------------------------------------------------------------


class GmailCollector:
    """Exposure findings for every connected Google mailbox. Headers and settings only."""

    name = SOURCE

    def __init__(
        self,
        accounts: list[tuple[Account, TokenSource]],
        max_messages: int = 2000,
        sleep: Callable[[float], None] = time.sleep,
        base_url: str = GMAIL_API,
        max_retries: int = 5,
    ):
        self.accounts = list(accounts)
        self.max_messages = max_messages
        self.sleep = sleep
        self.base_url = base_url
        self.max_retries = max_retries

    def collect(self, ctx: ScanContext) -> CollectorResult:
        result = CollectorResult(self.name)
        google_accounts = [(a, t) for a, t in self.accounts if a.provider == "google"]
        for a, _ in self.accounts:
            if a.provider != "google":
                result.notes.append(f"{a.email}: not a Google account, so the Gmail scan skipped it.")
        if not google_accounts:
            result.status = SourceStatus.SKIPPED
            result.notes.append("No Google accounts are connected, so Gmail wasn't scanned.")
            return result

        out = _Out(ctx.clock())
        progress = _Progress(ctx)
        budget = int(ctx.options.get("max_messages") or self.max_messages)
        own = {_mailbox_key(a.email): a for a, _ in google_accounts}
        reauth = 0
        for account, tokens in google_accounts:
            client = GmailClient(account.email, tokens, http=ctx.http, base_url=self.base_url,
                                 max_retries=self.max_retries, sleep=self.sleep)
            try:
                box = self._read_mailbox(client, account, budget, set(own), result, progress)
            except ReauthRequired:
                reauth += 1
                result.degrade(
                    f"{account.email}: Google access expired or was revoked, so this mailbox wasn't "
                    f"scanned. Reconnect it with: exposure-graph accounts add --email {account.email}"
                )
                continue
            out.count("accounts_scanned")
            out.count("messages_scanned", box.scanned)
            _analyse(box, own, out)
            progress.report()

        if reauth == len(google_accounts):
            result.status = SourceStatus.REAUTH_REQUIRED
        out.result(result)
        progress.report("done")
        return result

    def _read_mailbox(
        self,
        client: GmailClient,
        account: Account,
        budget: int,
        skip_addresses: set[str],
        result: CollectorResult,
        progress: _Progress,
    ) -> _Mailbox:
        """Everything the checks need from one mailbox. Raises ReauthRequired; degrades on the rest."""
        box = _Mailbox(account)
        email = account.email
        own_domain = registrable_domain(email)
        own_org = "" if mail.is_personal_mail_domain(own_domain) else own_domain
        progress.report("listing")

        def attempt(what: str, fn: Callable[[], T], searches: bool = False) -> T | None:
            if box.unreachable or (searches and box.search_denied):
                return None
            try:
                return fn()
            except ReauthRequired:
                raise
            except _UNAVAILABLE as e:
                if not isinstance(e, GmailError):
                    box.unreachable = True
                    result.degrade(f"{email}: {what} didn't complete ({_reason(e)}); the remaining checks "
                                   "for this mailbox were skipped.")
                elif searches and _denied(e):
                    box.search_denied = True
                    result.degrade(f"{email}: Gmail search isn't allowed with this grant, so {what} and "
                                   "the searches after it were skipped.")
                else:
                    result.degrade(f"{email}: {what} didn't complete ({_reason(e)}).")
                return None

        def read_headers() -> None:
            for md in _inventory(client, budget):
                box.scanned += 1
                msg = _to_msg(md, skip_addresses, own_org)
                if msg is not None:
                    box.messages.append(msg)
                progress.tick(msg)

        attempt("reading the headers of account and security mail", read_headers, searches=True)
        for category, query in SENSITIVE_MAIL_QUERIES.items():
            found = attempt(f"the search for {category} mail",
                            lambda q=query: client.search(q, EVIDENCE_IDS), searches=True)
            if found is not None:
                box.sensitive[category] = found
        for exposure_type, query in ATTACHMENT_QUERIES.items():
            found = attempt(f"the {exposure_type.replace('_', ' ')} search",
                            lambda q=query: client.search(q, EVIDENCE_IDS), searches=True)
            if found is not None:
                box.attachments[exposure_type] = found
        box.spam = attempt("counting spam", lambda: client.count(SPAM_QUERY, include_spam_trash=True),
                           searches=True)

        box.forwarding = attempt("the auto-forwarding check", client.auto_forwarding)
        box.filters = attempt("the mail filter checks", client.filters)
        if not box.unreachable and (box.forwarding is not None or box.filters is not None):
            try:  # only labels evidence ("accepted", "pending"); nothing is lost without it
                box.forwarding_status = {
                    str(a.get("forwardingEmail", "")).lower(): str(a.get("verificationStatus", ""))
                    for a in client.forwarding_addresses()
                }
            except ReauthRequired:
                raise
            except _UNAVAILABLE:
                pass
        return box


# --- analysis -----------------------------------------------------------------------


def _analyse(box: _Mailbox, own: dict[str, Account], out: _Out) -> None:
    mailbox_id = out.mailbox(box.account)
    suspects = _suspects(box)
    senders: dict[str, _Sender] = {}
    for m in box.messages:
        if m.id not in suspects and not mail.is_personal_mail_domain(m.domain):
            senders.setdefault(m.domain, _Sender(m.domain)).msgs.append(m)

    dormant: list[_Sender] = []
    for sender in senders.values():
        self_provider = identity_provider(sender.domain) == box.account.provider
        if sender.is_account and not self_provider:
            out.service(mailbox_id, sender)
            if sender.last_seen and out.now - sender.last_seen > DORMANT_AFTER:
                dormant.append(sender)
        asset = mailbox_id if self_provider else f"service:{sender.domain}"
        if self_provider or sender.is_account:
            _breach_notice(box, sender, asset, out)
            _security_alerts(box, sender, asset, out)

    _dormant_accounts(box, dormant, out)
    _sensitive_mail(box, out)
    _phishing(box, suspects, out)
    _attachments(box, out)
    _forwarding(box, own, out)


def _suspects(box: _Mailbox) -> dict[str, tuple[str, str]]:
    """message id → (reason, brand or imitated domain) for mail that looks like phishing."""
    suspects = {m.id: ("impersonation", m.brand) for m in box.messages if m.brand}
    candidates: dict[str, _Sender] = {}
    for m in box.messages:
        if m.id not in suspects and not mail.is_personal_mail_domain(m.domain):
            candidates.setdefault(m.domain, _Sender(m.domain)).msgs.append(m)
    # Real services the user deals with, by when they first wrote: a look-alike shows up later.
    known = {d: s.first_seen for d, s in candidates.items() if s.is_account and s.first_seen}
    for domain, sender in candidates.items():
        if sender.established or mail.is_any_brand_domain(domain):
            continue
        first = sender.first_seen
        targets = set(mail.LOOKALIKE_TARGETS) | {d for d, f in known.items() if first and f < first}
        imitated = mail.lookalike_of(domain, targets)
        if imitated:
            suspects.update({m.id: ("lookalike", imitated) for m in sender.msgs})
    return suspects


def _breach_notice(box: _Mailbox, sender: _Sender, asset: str, out: _Out) -> None:
    notices = [m for m in sender.msgs if mail.BREACH_NOTICE in m.categories]
    if not notices or not sender.corroborated(notices):
        return
    latest = max(m.ts for m in notices)
    recent = bool(latest) and out.now - latest <= RECENT_BREACH
    n, domain = len(notices), sender.domain
    out.count("breach_notices", n)
    provider = identity_provider(domain)
    url = {"google": GOOGLE_SECURITY_URL, "microsoft": MICROSOFT_SECURITY_URL}.get(provider or "")
    out.findings.append(Finding(
        source=SOURCE, exposure_type="breach_notice", asset=asset,
        key=box.node_id if asset != box.node_id else domain,
        title=(f"{domain} sent you a data breach notice" if n == 1
               else f"{domain} sent you {n} data breach notices"),
        why="Data from a breach is used to break into that account and anywhere the password was reused.",
        sensitivity=0.7, breadth=Breadth.PUBLIC, exploitability=0.6 if recent else 0.35,
        evidence={"service": domain, "notices": n, "latest": latest,
                  "message_ids": [m.id for m in notices][:EVIDENCE_IDS]},
        remediation=Remediation(
            f"Change your {domain} password and turn on two-step verification",
            url or gmail_search_url(box.email, f"from:{domain} " + BREACH_QUERY), Effort.MEDIUM,
            "Read the notice to see what was exposed. Go to the site by typing its address rather than "
            "following links in email, and change the password anywhere else you used it.",
        ),
    ))


def _security_alerts(box: _Mailbox, sender: _Sender, asset: str, out: _Out) -> None:
    alerts = [m for m in sender.msgs
              if mail.SECURITY_NOTICE in m.categories and m.ts and out.now - m.ts <= ALERT_WINDOW]
    if not alerts or not sender.corroborated(alerts):
        return
    n, domain = len(alerts), sender.domain
    warning = any(mail.SUSPICIOUS_ACTIVITY in m.categories for m in alerts)
    out.count("security_alerts", n)
    url = {"google": GOOGLE_NOTIFICATIONS_URL, "microsoft": MICROSOFT_ACTIVITY_URL}.get(
        identity_provider(domain) or "", gmail_search_url(box.email, f"from:{domain} newer_than:90d"))
    out.findings.append(Finding(
        source=SOURCE, exposure_type="recent_security_alerts", asset=asset,
        key=box.node_id if asset != box.node_id else domain,
        title=f"{n} security alert{'s' if n != 1 else ''} from {domain} in the last 90 days",
        why="Sign-ins and password changes you don't recognize are often the first sign someone else is in.",
        sensitivity=0.8, breadth=Breadth.PRIVATE, exploitability=0.9 if warning or n >= 3 else 0.4,
        evidence={"service": domain, "alerts": n, "warnings": warning, "latest": max(m.ts for m in alerts),
                  "message_ids": [m.id for m in alerts][:EVIDENCE_IDS]},
        remediation=Remediation(
            "Check that these sign-ins and changes were you", url, Effort.LOW,
            "If any weren't, change the password now and sign out of other sessions.",
        ),
    ))


def _dormant_accounts(box: _Mailbox, dormant: list[_Sender], out: _Out) -> None:
    if not dormant:
        return
    n = len(dormant)
    dormant.sort(key=lambda s: s.last_seen)
    out.count("dormant", n)
    out.findings.append(Finding(
        source=SOURCE, exposure_type="dormant_accounts", asset=box.node_id,
        title=f"{n} account{'s' if n != 1 else ''} you haven't used in over 2 years",
        why="Old accounts still hold your data and often a reused password; their breaches go unnoticed.",
        sensitivity=0.4, breadth=Breadth.PUBLIC, exploitability=min(0.5, 0.15 + 0.015 * n),
        # The way in is at the forgotten services (a breach there leaks the password you saved
        # for them), not at this mailbox.
        entry_points=tuple(f"service:{s.domain}" for s in dormant),
        evidence={"count": n, "domains": [s.domain for s in dormant][:EVIDENCE_IDS],
                  "oldest_last_seen": dormant[0].last_seen},
        remediation=Remediation(
            "Close accounts you no longer use", None, Effort.HIGH,
            "Sign in to each service and delete the account, or at least change its password and remove "
            "saved cards.",
        ),
    ))


def _sensitive_mail(box: _Mailbox, out: _Out) -> None:
    for category, found in box.sensitive.items():
        if not found.estimate:
            continue
        n = found.estimate
        sensitivity, what = _SENSITIVE_TEXT[category]
        out.count("sensitive_mail", n)
        out.findings.append(Finding(
            source=SOURCE, exposure_type="sensitive_mail", asset=box.node_id, key=category,
            title=(f"1 email looks like it contains {what}" if n == 1
                   else f"About {n} emails look like they contain {what}"),
            why="Anyone who gets into this mailbox can find these with one search.",
            sensitivity=sensitivity, breadth=Breadth.PRIVATE, exploitability=0.7 if n >= 10 else 0.5,
            evidence={"category": category, "estimated_count": n, "message_ids": found.ids[:EVIDENCE_IDS]},
            remediation=Remediation(
                "Delete these emails or move what you need to encrypted storage",
                gmail_search_url(box.email, SENSITIVE_MAIL_QUERIES[category]), Effort.MEDIUM,
            ),
        ))


def _phishing(box: _Mailbox, suspects: dict[str, tuple[str, str]], out: _Out) -> None:
    if box.spam is not None:
        out.count("spam_last_year", box.spam)
    out.count("suspicious_messages", len(suspects))
    if len(suspects) < PHISHING_MIN:
        return
    msgs = [m for m in box.messages if m.id in suspects]
    senders = sorted({m.address if mail.is_personal_mail_domain(m.domain) else m.domain for m in msgs})
    reasons = [suspects[m.id] for m in msgs]
    n = len(msgs)
    evidence = {
        "suspicious_messages": n,
        "impersonation": sum(1 for r, _ in reasons if r == "impersonation"),
        "lookalike": sum(1 for r, _ in reasons if r == "lookalike"),
        "brands": sorted({b for r, b in reasons if r == "impersonation"}),
        "imitated_domains": sorted({d for r, d in reasons if r == "lookalike"}),
        "senders": senders[:EVIDENCE_IDS],
        "message_ids": [m.id for m in msgs][:EVIDENCE_IDS],
    }
    if box.spam is not None:
        evidence["spam_last_year"] = box.spam
    out.findings.append(Finding(
        source=SOURCE, exposure_type="phishing_exposure", asset=box.node_id,
        title=f"{n} emails in your mailbox look like phishing",
        why="They pose as companies you know; one click on a fake sign-in page gives that account away.",
        sensitivity=0.7, breadth=Breadth.PRIVATE, exploitability=1.0 if n >= 10 else 0.5,
        evidence=evidence,
        remediation=Remediation(
            "Report these as phishing and delete them",
            gmail_search_url(box.email, "from:(" + " OR ".join(senders[:20]) + ")"), Effort.LOW,
            "Open each one and choose More, then Report phishing. Don't click links or open attachments "
            "in them.",
        ),
    ))


_ATTACHMENT_TEXT: dict[str, tuple[str, str, str]] = {  # exposure type → (one, many, why)
    "executable_attachments": (
        "1 email has a program or script attached", "emails have programs or scripts attached",
        "Opening an attached program or script is one of the most common ways malware gets in.",
    ),
    "secret_attachments": (
        "1 email has a key, certificate or password-vault file attached",
        "emails have keys, certificates or password-vault files attached",
        "These files unlock other systems for anyone in the thread or anyone who gets into this mailbox.",
    ),
    "sensitive_document_attachments": (
        "1 email has an identity or financial document attached",
        "emails have identity or financial documents attached",
        "Copies of passports, licenses, tax returns and statements are what identity thieves look for.",
    ),
}


def _attachments(box: _Mailbox, out: _Out) -> None:
    for exposure_type, found in box.attachments.items():
        n = found.estimate
        if not n:
            continue
        one, many, why = _ATTACHMENT_TEXT[exposure_type]
        if exposure_type == "executable_attachments":
            score = (0.8, Breadth.PRIVATE, 0.9)
            fix = Remediation("Delete emails with program or script attachments you don't need",
                              gmail_search_url(box.email, EXECUTABLE_ATTACHMENTS_QUERY), Effort.LOW)
        elif exposure_type == "secret_attachments":
            # A mailed attachment sits in every mailbox on the thread, not just this one.
            score = (1.0, Breadth.PEOPLE, 0.9 if n >= 3 else 0.7)
            fix = Remediation("Delete these attachments and replace the keys or passwords in them",
                              gmail_search_url(box.email, SECRET_ATTACHMENTS_QUERY), Effort.MEDIUM,
                              "Rotate any key, certificate or VPN profile that was emailed, then delete the "
                              "emails, including from Sent.")
        else:
            score = (0.8, Breadth.PEOPLE, 0.6 if n >= 10 else 0.4)
            fix = Remediation("Delete these emails or move the documents to encrypted storage",
                              gmail_search_url(box.email, DOCUMENT_ATTACHMENTS_QUERY), Effort.MEDIUM)
        out.findings.append(Finding(
            source=SOURCE, exposure_type=exposure_type, asset=box.node_id,
            title=one if n == 1 else f"About {n} {many}", why=why,
            sensitivity=score[0], breadth=score[1], exploitability=score[2],
            # What's exposed is the attachment in other people's mailboxes, not a way into this one.
            entry_points=(),
            evidence={"estimated_count": n, "message_ids": found.ids[:EVIDENCE_IDS]},
            remediation=fix,
        ))


def _forwarding(box: _Mailbox, own: dict[str, Account], out: _Out) -> None:
    """Auto-forwarding and filters that send mail out, and filters that hide security mail."""
    filters = box.filters or []
    hiding = [f for f in filters
              if filter_hides_mail(f.get("action") or {}) and security_filter(f.get("criteria") or {})]

    def target(address: str, via: str) -> str | None:
        """The node that receives the mail; None when it is another connected account."""
        mine = own.get(_mailbox_key(address))
        if mine is not None:
            if mine.sub != box.account.sub:
                out.edge(out.mailbox(mine), box.node_id, EdgeType.RECEIVES_MAIL_OF, {"via": [via]})
            return None
        node_id = out.node(external_mailbox_id(address), NodeType.EXTERNAL_MAILBOX, address.strip())
        out.edge(node_id, box.node_id, EdgeType.RECEIVES_MAIL_OF, {"via": [via]})
        out.count("forwarding_rules")
        return node_id

    fwd = box.forwarding or {}
    address = fwd.get("emailAddress", "")
    if fwd.get("enabled") and address and (ext := target(address, "auto_forwarding")):
        disposition = fwd.get("disposition", "")
        takeover = bool(hiding)  # forwarding plus hidden security mail: someone may already be in
        out.findings.append(Finding(
            source=SOURCE, exposure_type="auto_forwarding_on", asset=box.node_id, key=ext,
            entry_points=(ext,),  # whoever reads that mailbox
            title=f"All your mail is automatically forwarded to {address}",
            why="Every email, password resets included, also goes there; whoever reads it can take over.",
            sensitivity=1.0, breadth=Breadth.PUBLIC if takeover else Breadth.PEOPLE, exploitability=0.9,
            evidence={"forward_to": address, "disposition": disposition,
                      "originals_hidden": disposition in ("archive", "trash", "markRead"),
                      "verification_status": box.forwarding_status.get(address.lower(), ""),
                      "with_hiding_filter": takeover},
            remediation=Remediation(
                "Turn off automatic forwarding unless you set it up and still need it",
                gmail_settings_url(box.email, "fwdandpop"), Effort.LOW,
                "In Gmail settings, open Forwarding and POP/IMAP, choose Disable forwarding, and remove "
                "addresses you don't recognize. If you didn't set it up, change your Google password too.",
            ),
        ))

    by_target: dict[str, list[dict]] = {}
    for f in filters:
        forward_to = str((f.get("action") or {}).get("forward") or "").strip()
        if forward_to:
            by_target.setdefault(forward_to, []).append(f)
    for address, group in by_target.items():
        ext = target(address, "filter")
        if ext is None:
            continue
        security = any(security_filter(f.get("criteria") or {}) for f in group)
        k = len(group)
        out.findings.append(Finding(
            source=SOURCE, exposure_type="filter_forwards_mail", asset=box.node_id, key=ext,
            entry_points=(ext,),
            title=(f"A filter forwards some of your mail to {address}" if k == 1
                   else f"{k} filters forward some of your mail to {address}"),
            why="Matching mail, password resets included, quietly goes to a mailbox you may not control.",
            sensitivity=0.9, breadth=Breadth.PUBLIC if security else Breadth.PEOPLE, exploitability=0.9,
            evidence={"forward_to": address, "filters": k,
                      "filter_ids": [str(f.get("id", "")) for f in group],
                      "criteria": [f.get("criteria") or {} for f in group],
                      "forwards_security_mail": security,
                      "verification_status": box.forwarding_status.get(address.lower(), "")},
            remediation=Remediation(
                "Delete the filter unless you created it and still need it",
                gmail_settings_url(box.email, "filters"), Effort.LOW,
            ),
        ))

    if hiding:
        k = len(hiding)
        out.findings.append(Finding(
            source=SOURCE, exposure_type="filter_hides_security_mail", asset=box.node_id,
            title=("A filter hides security emails from you" if k == 1
                   else f"{k} filters hide security emails from you"),
            why="Archiving or deleting sign-in alerts is a common trick to keep a break-in unnoticed.",
            sensitivity=0.9, breadth=Breadth.PEOPLE, exploitability=0.9,
            evidence={"filters": k, "filter_ids": [str(f.get("id", "")) for f in hiding],
                      "criteria": [f.get("criteria") or {} for f in hiding],
                      "actions": [f.get("action") or {} for f in hiding]},
            remediation=Remediation(
                "Delete filters that archive or delete security emails, unless you made them",
                gmail_settings_url(box.email, "filters"), Effort.LOW,
                f"If you didn't create one, change your Google password and review {GOOGLE_SECURITY_URL}.",
            ),
        ))
