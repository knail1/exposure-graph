import hashlib
import json
import urllib.parse

import pytest

from exposure_graph.collectors.gmail import ACCOUNT_SIGNAL_QUERY, GMAIL_API, GmailClient, GmailError
from exposure_graph.collectors.gmail_findings import (
    BREACH_QUERY, EXECUTABLE_ATTACHMENTS_QUERY, GOOGLE_NOTIFICATIONS_URL, PASSWORD_QUERY, RECEIPT_QUERY,
    SECRET_ATTACHMENTS_QUERY, SECURITY_QUERY, SENSITIVE_MAIL_QUERIES, SPAM_QUERY, GmailCollector,
    external_mailbox_id, filter_hides_mail, gmail_search_url, mailbox_node_id, security_filter,
)
from exposure_graph.graph.model import EdgeType, Graph, NodeType
from exposure_graph.model import CollectorResult, Effort, ScanContext, Severity, SourceStatus
from fixtures.fake_gmail import (
    DAY, NOW, FakeGmail, FakeMailbox, RevokedToken, StaticToken, account,
)
from fixtures.fake_google import FakeHttp, json_response, query

ALICE = account("alice@example.com", "100000000000000000001")
BOB = account("bob.smith@gmail.com", "100000000000000000002")


def alice_mailbox() -> FakeMailbox:
    """Synthetic mailbox. Every subject carries a 'zq' marker so tests can prove none leaks."""
    box = FakeMailbox(ALICE.email)
    # services with account mail; two of them dormant
    box.message("m01", "Spotify <no-reply@spotify.com>", "Welcome to Spotify zq01", days_ago=1100,
                dkim="spotify.com", queries=[ACCOUNT_SIGNAL_QUERY])
    box.message("m02", "Old Forum <noreply@mail.oldforum.org>", "Reset your password zq02", days_ago=1500,
                queries=[PASSWORD_QUERY])
    box.message("m03", "Example Store <orders@shop.example-store.com>", "Your receipt zq03", days_ago=10,
                dkim="example-store.com", queries=[RECEIPT_QUERY])
    box.message("m04", "PayPal <service@paypal.com>", "Receipt for your payment zq04", days_ago=20,
                dkim="paypal.com", queries=[RECEIPT_QUERY])
    box.message("m05", "GitHub <noreply@github.com>", "New sign-in to your account zq05", days_ago=100,
                dkim="github.com", queries=[SECURITY_QUERY])
    # a breach notice from a service the user has an account with
    box.message("m06", "Acme Bank <welcome@acmebank.com>", "Welcome to Acme Bank zq06", days_ago=400,
                dkim="acmebank.com", queries=[ACCOUNT_SIGNAL_QUERY])
    box.message("m07", "Acme Bank <privacy@acmebank.com>", "Notice of Data Security Incident zq07",
                days_ago=30, dkim="acmebank.com", queries=[BREACH_QUERY])
    # Google's alerts about this very account: two in the last 90 days, one older
    for mid, subject, days in (("m08", "Security alert zq08", 5), ("m09", "Critical security alert zq09", 10),
                               ("m10", "Security alert zq10", 200)):
        box.message(mid, "Google <no-reply@accounts.google.com>", subject, days_ago=days,
                    dkim="accounts.google.com", queries=[SECURITY_QUERY])
    # a newsletter (with a breach headline) and a person are not accounts
    for mid, subject, days in (("m11", "The weekly digest zq11", 3),
                               ("m12", "Data breach at MegaCorp exposes millions zq12", 4)):
        box.message(mid, "Example News <digest@news.example-news.com>", subject, days_ago=days,
                    dkim="example-news.com", unsubscribe="<mailto:u@example-news.com>",
                    queries=[BREACH_QUERY])
    box.message("m13", "Bob <bob@gmail.com>", "Welcome to the team zq13", days_ago=2,
                queries=[ACCOUNT_SIGNAL_QUERY])
    # phishing: two brand impersonations and two look-alike domains
    box.message("m14", "PayPal Service <secure@paypa1-support.com>", "Your account has been limited zq14",
                days_ago=6, queries=[ACCOUNT_SIGNAL_QUERY])
    box.message("m15", "Apple Support <apple.id.verify@gmail.com>", "Verify your account zq15", days_ago=7,
                queries=[ACCOUNT_SIGNAL_QUERY])
    box.message("m16", "Billing <billing@arnazon.com>", "Your order #44817 has shipped zq16", days_ago=8,
                queries=[RECEIPT_QUERY])
    box.message("m17", "Acme Bank <alerts@acmebamk.com>", "Unusual sign-in activity zq17", days_ago=2,
                queries=[SECURITY_QUERY])
    # server-side counts: ids only, never fetched
    box.search(SENSITIVE_MAIL_QUERIES["financial"], ids=[f"f{i}" for i in range(60)], estimate=74)
    box.search(SENSITIVE_MAIL_QUERIES["medical"], ids=["md1"], estimate=1)
    box.search(SENSITIVE_MAIL_QUERIES["credentials"], ids=["c1", "c2"], estimate=2)
    box.search(EXECUTABLE_ATTACHMENTS_QUERY, ids=["x1", "x2"], estimate=2)
    box.search(SECRET_ATTACHMENTS_QUERY, ids=["k1", "k2", "k3"], estimate=3)
    box.search(SPAM_QUERY, estimate=420, spam=True)
    return box


def run(gmail: FakeGmail, accounts, options=None, **kw):
    events = []
    ctx = ScanContext(http=gmail.http, clock=lambda: NOW, progress=events.append, options=options or {})
    return GmailCollector(accounts, sleep=lambda s: None, **kw).collect(ctx), events


def scan(box: FakeMailbox, **kw):
    gmail = FakeGmail()
    gmail.add("tok-alice", box)
    result, events = run(gmail, [(ALICE, StaticToken("tok-alice"))], **kw)
    return result, gmail, events


def by_type(result, exposure_type):
    return [f for f in result.findings if f.exposure_type == exposure_type]


def one(result, exposure_type):
    found = by_type(result, exposure_type)
    assert len(found) == 1, (exposure_type, [f.title for f in result.findings])
    return found[0]


def assert_consistent(result: CollectorResult):
    ids = [n.id for n in result.nodes]
    assert len(ids) == len(set(ids))
    for e in result.edges:
        assert e.src in ids and e.dst in ids, e
    assert len({f.id for f in result.findings}) == len(result.findings)
    for f in result.findings:
        assert f.asset in ids, f.exposure_type
        assert f.title and f.why and f.remediation.action
        assert f.remediation.url is None or f.remediation.url.startswith("https://")
    Graph().merge(result.nodes, result.edges)
    back = CollectorResult.from_dict(json.loads(json.dumps(result.to_dict())))
    assert [f.to_dict() for f in back.findings] == [f.to_dict() for f in result.findings]


# --- the main mailbox ---------------------------------------------------------------


def test_inventory_services_recovers_edges_and_dormant():
    result, _, _ = scan(alice_mailbox())
    assert result.status == SourceStatus.OK, result.notes
    assert_consistent(result)
    nodes = {n.id: n for n in result.nodes}
    me = mailbox_node_id(ALICE)
    assert me == "email:google:100000000000000000001"
    assert nodes[me].type == NodeType.EMAIL_ACCOUNT and nodes[me].label == ALICE.email
    assert nodes[me].attrs == {"provider": "google"}

    services = {n.id for n in result.nodes if n.type == NodeType.SERVICE_ACCOUNT}
    assert services == {"service:spotify.com", "service:oldforum.org", "service:example-store.com",
                        "service:paypal.com", "service:github.com", "service:acmebank.com"}
    recovers = {e.dst: e for e in result.edges if e.type == EdgeType.RECOVERS}
    assert set(recovers) == services and all(e.src == me for e in recovers.values())
    assert recovers["service:spotify.com"].attrs["categories"] == ["signup"]

    spotify = nodes["service:spotify.com"]
    assert spotify.label == "spotify.com"
    assert spotify.attrs["first_seen"] == spotify.attrs["last_seen"] == int(NOW - 1100 * DAY)
    assert spotify.attrs["messages"] == 1 and spotify.attrs["categories"] == ["signup"]
    assert spotify.attrs["dormant"] is True and nodes["service:acmebank.com"].attrs["dormant"] is False

    dormant = one(result, "dormant_accounts")
    assert dormant.asset == me
    assert dormant.title == "2 accounts you haven't used in over 2 years"
    assert dormant.evidence["count"] == 2
    assert dormant.evidence["domains"] == ["oldforum.org", "spotify.com"]  # least recently seen first
    assert dormant.severity == Severity.LOW
    assert dormant.remediation.action == "Close accounts you no longer use"
    assert dormant.remediation.url is None and dormant.remediation.effort == Effort.HIGH
    # the way in is at the forgotten services, not this mailbox (graph/paths.py)
    assert set(dormant.entry_points) == {"service:oldforum.org", "service:spotify.com"}
    assert result.stats["services_found"] == 6 and result.stats["dormant"] == 2
    assert result.stats["messages_scanned"] == 17 and result.stats["accounts_scanned"] == 1


def test_breach_notice_from_a_known_service_only():
    result, _, _ = scan(alice_mailbox())
    f = one(result, "breach_notice")
    assert f.asset == "service:acmebank.com"
    assert f.title == "acmebank.com sent you a data breach notice"
    assert f.severity == Severity.HIGH
    assert f.evidence["message_ids"] == ["m07"] and f.evidence["notices"] == 1
    assert f.remediation.action == "Change your acmebank.com password and turn on two-step verification"
    assert f.remediation.url.startswith("https://mail.google.com/mail/u/?authuser=alice@example.com#search/")
    assert result.stats["breach_notices"] == 1  # the newsletter's breach headline doesn't count


def test_security_alerts_in_the_last_90_days():
    result, _, _ = scan(alice_mailbox())
    f = one(result, "recent_security_alerts")
    # Google's alerts are about this very account, so they attach to the mailbox
    assert f.asset == mailbox_node_id(ALICE) and f.key == "google.com"
    assert f.title == "2 security alerts from google.com in the last 90 days"
    assert f.evidence["message_ids"] == ["m08", "m09"] and f.evidence["warnings"] is True
    assert f.severity == Severity.MEDIUM
    assert f.remediation.url == GOOGLE_NOTIFICATIONS_URL
    # github.com's sign-in mail is 100 days old; the look-alike's "alert" is phishing
    assert result.stats["security_alerts"] == 2


def test_sensitive_mail_is_counted_by_search_and_stores_no_subjects():
    result, gmail, _ = scan(alice_mailbox())
    found = {f.key: f for f in by_type(result, "sensitive_mail")}
    assert set(found) == {"financial", "medical", "credentials"}  # identity: zero matches, no finding
    fin = found["financial"]
    assert fin.title == "About 74 emails look like they contain bank statements, tax forms or payslips"
    assert fin.evidence["estimated_count"] == 74 and len(fin.evidence["message_ids"]) == 50
    medical = found["medical"]
    assert medical.title == "1 email looks like it contains lab results, test results or prescriptions"
    assert all(f.severity in (Severity.LOW, Severity.MEDIUM) for f in found.values())
    assert fin.remediation.url == gmail_search_url(ALICE.email, SENSITIVE_MAIL_QUERIES["financial"])
    assert fin.remediation.effort == Effort.MEDIUM
    assert result.stats["sensitive_mail"] == 77
    # credentials search leaves one-time codes out
    assert '-subject:(reset' in SENSITIVE_MAIL_QUERIES["credentials"]
    assert '"verification code"' in SENSITIVE_MAIL_QUERIES["credentials"].split("-subject:")[1]

    dumped = json.dumps(result.to_dict())
    assert "zq" not in dumped
    for msg in alice_mailbox().messages.values():
        subject = next(h["value"] for h in msg["payload"]["headers"] if h["name"] == "Subject")
        assert subject not in dumped
    # the ids behind sensitive-mail counts are never opened
    opened = [c[1] for c in gmail.http.calls if "/messages/" in c[1]]
    assert opened and not any("/messages/f" in u or "/messages/c" in u or "/messages/md" in u for u in opened)


def test_risky_attachment_searches():
    result, gmail, _ = scan(alice_mailbox())
    exe = one(result, "executable_attachments")
    assert exe.title == "About 2 emails have programs or scripts attached" and exe.severity == Severity.MEDIUM
    secrets = one(result, "secret_attachments")
    assert secrets.title == "About 3 emails have keys, certificates or password-vault files attached"
    assert secrets.severity == Severity.HIGH and secrets.evidence["message_ids"] == ["k1", "k2", "k3"]
    assert not by_type(result, "sensitive_document_attachments")  # nothing matched
    searched = {query(c[1]).get("q") for c in gmail.http.calls}
    assert EXECUTABLE_ATTACHMENTS_QUERY in searched and SECRET_ATTACHMENTS_QUERY in searched
    assert " key " not in SECRET_ATTACHMENTS_QUERY  # Keynote decks are .key files
    assert exe.entry_points == () and secrets.entry_points == ()  # exposed elsewhere, not a way in


def test_phishing_exposure():
    result, gmail, _ = scan(alice_mailbox())
    f = one(result, "phishing_exposure")
    assert f.title == "4 emails in your mailbox look like phishing"
    ev = f.evidence
    assert ev["impersonation"] == 2 and ev["lookalike"] == 2
    assert ev["brands"] == ["apple", "paypal"]
    assert ev["imitated_domains"] == ["acmebank.com", "amazon.com"]
    assert ev["senders"] == ["acmebamk.com", "apple.id.verify@gmail.com", "arnazon.com", "paypa1-support.com"]
    assert ev["spam_last_year"] == 420 and f.severity == Severity.LOW
    assert f.remediation.action == "Report these as phishing and delete them"
    assert "arnazon.com" in urllib.parse.unquote_plus(f.remediation.url)
    spam_call = next(c[1] for c in gmail.http.calls if query(c[1]).get("q") == SPAM_QUERY)
    assert query(spam_call)["includeSpamTrash"] == "true" and query(spam_call)["maxResults"] == "1"
    assert result.stats["spam_last_year"] == 420 and result.stats["suspicious_messages"] == 4
    # phishing senders are not accounts, and the real PayPal is
    services = {n.label for n in result.nodes if n.type == NodeType.SERVICE_ACCOUNT}
    assert {"paypa1-support.com", "arnazon.com", "acmebamk.com"}.isdisjoint(services)
    assert "paypal.com" in services


def test_few_suspicious_messages_are_not_a_finding():
    box = FakeMailbox(ALICE.email)
    box.message("p1", "PayPal Service <x@paypa1-support.com>", "Your account has been limited", days_ago=3,
                queries=[ACCOUNT_SIGNAL_QUERY])
    result, _, _ = scan(box)
    assert not by_type(result, "phishing_exposure") and result.stats["suspicious_messages"] == 1


def test_requests_are_read_only_and_headers_only():
    result, gmail, _ = scan(alice_mailbox())
    assert gmail.http.calls
    for method, url, form, _ in gmail.http.calls:
        assert method == "GET" and form is None
        params = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        assert not {"full", "raw", "minimal"} & set(params.get("format", []))
        if "/users/me/messages/" in url:
            assert params["format"] == ["metadata"]


def test_progress_reports_counts():
    result, _, events = scan(alice_mailbox())
    assert events[0].stage == "listing" and events[-1].stage == "done"
    assert all(e.source == "gmail" for e in events)
    assert any(e.stage == "classifying" for e in events)
    assert events[-1].counts["messages"] == result.stats["messages_scanned"]
    assert events[-1].counts["accounts_found"] >= 6


def test_message_budget_is_shared_between_queries_and_ids_are_read_once():
    box = FakeMailbox(ALICE.email)
    for i in range(30):
        box.message(f"r{i}", "Shop <o@shop.example-store.com>", "Your receipt", days_ago=i + 1,
                    queries=[RECEIPT_QUERY, ACCOUNT_SIGNAL_QUERY])
    box.message("s1", "GitHub <noreply@github.com>", "New sign-in", days_ago=1,
                queries=[SECURITY_QUERY, ACCOUNT_SIGNAL_QUERY])
    result, gmail, _ = scan(box, max_messages=10)
    opened = [u.split("/messages/")[1].split("?")[0] for _, u, _, _ in gmail.http.calls if "/messages/" in u]
    assert len(opened) == len(set(opened)) == 10 == result.stats["messages_scanned"]
    assert opened[0] == "s1"  # security mail is read first and can't be crowded out

    result, _, _ = scan(box, options={"max_messages": 4})  # a per-scan option wins
    assert result.stats["messages_scanned"] == 4


# --- forwarding and filters -----------------------------------------------------------


def test_auto_forwarding_to_external_vs_own_account():
    gmail = FakeGmail()
    gmail.add("tok-alice", FakeMailbox(ALICE.email).forwarding("Collector@Outside.example", "trash")
              .forwarding_address("collector@outside.example"))
    # Bob forwards to Alice, another connected account (a +tag and capitals don't matter)
    gmail.add("tok-bob", FakeMailbox(BOB.email).forwarding("Alice+fwd@Example.com"))
    result, _ = run(gmail, [(ALICE, StaticToken("tok-alice")), (BOB, StaticToken("tok-bob"))])
    assert result.status == SourceStatus.OK
    assert_consistent(result)

    f = one(result, "auto_forwarding_on")
    me, ext = mailbox_node_id(ALICE), external_mailbox_id("collector@outside.example")
    assert f.asset == me and f.key == ext and f.entry_points == (ext,)  # whoever reads that mailbox
    assert f.title == "All your mail is automatically forwarded to Collector@Outside.example"
    assert f.severity == Severity.HIGH
    assert f.evidence["originals_hidden"] is True and f.evidence["verification_status"] == "accepted"
    assert f.remediation.url == "https://mail.google.com/mail/u/?authuser=alice@example.com#settings/fwdandpop"
    assert ext == "mailbox:" + hashlib.sha256(b"collector@outside.example").hexdigest()[:16]

    nodes = {n.id: n for n in result.nodes}
    assert nodes[ext].type == NodeType.EXTERNAL_MAILBOX and nodes[ext].label == "Collector@Outside.example"
    edges = {(e.src, e.dst, e.type) for e in result.edges}
    assert (ext, me, EdgeType.RECEIVES_MAIL_OF) in edges
    # Bob forwards to Alice: no finding, but whoever holds Alice's mailbox also reads Bob's mail
    assert (me, mailbox_node_id(BOB), EdgeType.RECEIVES_MAIL_OF) in edges
    assert result.stats["forwarding_rules"] == 1


def test_filters_that_forward_mail_or_hide_security_mail():
    box = (FakeMailbox(ALICE.email)
           .forwarding("collector@outside.example")
           .filter("f1", {"from": "boss@work.example"}, {"forward": "drop@outside.example"})
           .filter("f2", {"from": "no-reply@accounts.google.com"}, {"removeLabelIds": ["INBOX", "UNREAD"]})
           .filter("f3", {"subject": "password reset"},
                   {"forward": "drop@outside.example", "addLabelIds": ["TRASH"]})
           .filter("f4", {"from": "alerts@bank.example"},
                   {"removeLabelIds": ["INBOX"], "addLabelIds": ["Label_7"]})
           .filter("f5", {"query": "from:calendar-notification@google.com"}, {"removeLabelIds": ["INBOX"]})
           .filter("f6", {"to": "family@example.org"}, {"forward": "bobsmith@googlemail.com"}))
    gmail = FakeGmail()
    gmail.add("tok-alice", box)
    gmail.add("tok-bob", FakeMailbox(BOB.email))
    result, _ = run(gmail, [(ALICE, StaticToken("tok-alice")), (BOB, StaticToken("tok-bob"))])
    assert_consistent(result)
    me = mailbox_node_id(ALICE)

    fwd = one(result, "filter_forwards_mail")
    assert fwd.key == external_mailbox_id("drop@outside.example")
    assert fwd.title == "2 filters forward some of your mail to drop@outside.example"
    assert fwd.evidence["filter_ids"] == ["f1", "f3"] and fwd.evidence["forwards_security_mail"] is True
    assert fwd.severity == Severity.CRITICAL  # it forwards password resets out

    hide = one(result, "filter_hides_security_mail")
    assert hide.evidence["filter_ids"] == ["f2", "f3"]  # not the label-organizing f4, not calendar f5
    assert hide.title == "2 filters hide security emails from you" and hide.severity == Severity.HIGH
    assert hide.remediation.url == "https://mail.google.com/mail/u/?authuser=alice@example.com#settings/filters"

    auto = one(result, "auto_forwarding_on")
    assert auto.severity == Severity.CRITICAL and auto.evidence["with_hiding_filter"] is True

    edges = {(e.src, e.dst, e.type) for e in result.edges}
    assert (external_mailbox_id("drop@outside.example"), me, EdgeType.RECEIVES_MAIL_OF) in edges
    assert (mailbox_node_id(BOB), me, EdgeType.RECEIVES_MAIL_OF) in edges  # f6 forwards to Bob's own account
    assert result.stats["forwarding_rules"] == 2


@pytest.mark.parametrize("criteria,expected", [
    ({"from": "no-reply@accounts.google.com"}, True),
    ({"from": "google.com"}, True),
    ({"from": "*@google.com"}, True),
    ({"from": "security@paypal.example"}, True),
    ({"subject": "Security alert"}, True),
    ({"subject": "sign-in"}, True),
    ({"query": "subject:(verify OR password)"}, True),
    ({"query": "from:accounts.google.com"}, True),
    ({"query": "from:(accounts.google.com OR news@example.org)"}, True),
    ({"from": "Google <no-reply@accounts.google.com>"}, True),
    ({"query": "to:me@google.com"}, False),
    ({"from": "calendar-notification@google.com"}, False),
    ({"from": "news@example.org"}, False),
    ({"from": "bob@gmail.com"}, False),
    ({"query": "-security -password"}, False),
    ({"subject": "lunch", "negatedQuery": "password"}, False),
    ({}, False),
])
def test_security_filter(criteria, expected):
    assert security_filter(criteria) is expected


@pytest.mark.parametrize("action,hides", [
    ({"addLabelIds": ["TRASH"]}, True),
    ({"removeLabelIds": ["INBOX"]}, True),
    ({"removeLabelIds": ["INBOX", "UNREAD"], "addLabelIds": ["Label_3"]}, True),
    # organized into a label of the user's and left unread
    ({"removeLabelIds": ["INBOX"], "addLabelIds": ["Label_3"]}, False),
    ({"addLabelIds": ["STARRED"]}, False),
    ({"forward": "x@example.org"}, False),
    ({}, False),
])
def test_filter_hides_mail(action, hides):
    assert filter_hides_mail(action) is hides


# --- degraded access ----------------------------------------------------------------


def test_settings_403_degrades_and_other_checks_still_run():
    result, _, _ = scan(alice_mailbox().deny_settings())
    assert result.status == SourceStatus.PARTIAL
    assert any("auto-forwarding" in n and "refused access" in n for n in result.notes)
    assert any("filter" in n for n in result.notes)
    assert not by_type(result, "auto_forwarding_on") and not by_type(result, "filter_hides_security_mail")
    assert by_type(result, "breach_notice") and by_type(result, "sensitive_mail")
    assert_consistent(result)


def test_search_refused_skips_the_searches_with_one_note():
    box = alice_mailbox()
    box.search_status = 403
    result, gmail, _ = scan(box)
    assert result.status == SourceStatus.PARTIAL
    assert len([n for n in result.notes if "search isn't allowed" in n]) == 1
    assert len([c for c in gmail.http.calls if "/users/me/messages?" in c[1]]) == 1
    assert any("/settings/filters" in c[1] for c in gmail.http.calls)  # settings are still checked


def test_reauth_on_one_of_two_accounts():
    gmail = FakeGmail()
    gmail.add("tok-alice", alice_mailbox())
    bob = account("bob@example.org", "100000000000000000003")
    result, _ = run(gmail, [(ALICE, StaticToken("tok-alice")), (bob, RevokedToken())])
    assert result.status == SourceStatus.PARTIAL
    assert any("bob@example.org" in n and "accounts add --email bob@example.org" in n for n in result.notes)
    assert by_type(result, "breach_notice") and result.stats["accounts_scanned"] == 1
    assert mailbox_node_id(bob) not in {n.id for n in result.nodes}
    assert not any("refresh token" in n for n in result.notes)  # no exception text in notes
    assert_consistent(result)


def test_every_account_needing_reauth():
    result, _ = run(FakeGmail(), [(ALICE, RevokedToken()), (BOB, RevokedToken())])
    assert result.status == SourceStatus.REAUTH_REQUIRED
    assert not result.findings and len(result.notes) == 2


def test_no_accounts_is_skipped():
    result, _ = run(FakeGmail(), [])
    assert result.status == SourceStatus.SKIPPED and result.notes and not result.findings


# --- GmailClient additions --------------------------------------------------------------


def client(http):
    return GmailClient("alice@example.com", StaticToken("t"), http=http, sleep=lambda s: None)


def test_count_and_search_use_one_list_page():
    http = FakeHttp().route(f"{GMAIL_API}/users/me/messages?",
                            json_response(200, {"resultSizeEstimate": 37, "messages": [{"id": "a"}]}))
    c = client(http)
    assert c.count("in:spam newer_than:1y", include_spam_trash=True) == 37
    q = query(http.calls[0][1])
    assert q == {"maxResults": "1", "q": "in:spam newer_than:1y", "includeSpamTrash": "true"}
    found = c.search("has:attachment", limit=50)
    assert found.estimate == 37 and found.ids == ["a"]
    assert query(http.calls[1][1]) == {"maxResults": "50", "q": "has:attachment"}


def test_count_of_nothing_is_zero():
    http = FakeHttp().route(f"{GMAIL_API}/users/me/messages?", json_response(200, {"resultSizeEstimate": 0}))
    assert client(http).count("x") == 0 and client(http).search("x").ids == []


def test_settings_reads():
    http = (FakeHttp()
            .route(f"{GMAIL_API}/users/me/settings/autoForwarding",
                   json_response(200, {"enabled": True, "emailAddress": "x@example.org",
                                       "disposition": "archive"}))
            .route(f"{GMAIL_API}/users/me/settings/forwardingAddresses",
                   json_response(200, {"forwardingAddresses": [
                       {"forwardingEmail": "x@example.org", "verificationStatus": "accepted"}]}))
            .route(f"{GMAIL_API}/users/me/settings/filters", json_response(200, {})))
    c = client(http)
    assert c.auto_forwarding() == {"enabled": True, "emailAddress": "x@example.org",
                                   "disposition": "archive"}
    assert c.forwarding_addresses() == [
        {"forwardingEmail": "x@example.org", "verificationStatus": "accepted"}]
    assert c.filters() == []  # Gmail omits the list when there are no filters
    assert all(m == "GET" for m, *_ in http.calls)


def test_settings_permission_error_is_a_gmail_error():
    denied = json_response(403, {"error": {"errors": [{"reason": "insufficientPermissions"}]}})
    http = FakeHttp().route(f"{GMAIL_API}/users/me/settings/", denied)
    with pytest.raises(GmailError, match="403") as err:
        client(http).filters()
    assert err.value.status == 403 and len(http.calls) == 1
