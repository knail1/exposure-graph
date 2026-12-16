import json

import pytest

from exposure_graph.collectors.gmail import (
    GMAIL_API, GmailClient, GmailError, extract_dkim_domain, extract_domain, parse_message,
)
from fixtures.fake_google import FakeHttp, json_response, query


class StaticTokens:
    def __init__(self):
        self.token, self.refreshes = "at-1", 0

    def access_token(self, force_refresh=False):
        if force_refresh:
            self.refreshes += 1
            self.token = f"at-{self.refreshes + 1}"
        return self.token


def msg(mid, frm="Spotify <no-reply@spotify.com>", subject="Welcome to Spotify"):
    return {
        "id": mid, "threadId": "t" + mid, "internalDate": "1700000000000", "labelIds": ["INBOX"],
        "payload": {"headers": [
            {"name": "From", "value": frm},
            {"name": "Subject", "value": subject},
            {"name": "Date", "value": "Tue, 14 Nov 2023 22:13:20 +0000"},
            {"name": "DKIM-Signature", "value": "v=1; a=rsa-sha256; d=Spotify.com; s=s1"},
        ]},
    }


@pytest.mark.parametrize("header,domain", [
    ("Name <user@Example.COM>", "example.com"),
    ("user@example.com", "example.com"),
    ('"Last, First" <a@b.co.uk>', "b.co.uk"),
    ("garbage", ""),
])
def test_extract_domain(header, domain):
    assert extract_domain(header) == domain


def test_extract_dkim_domain():
    assert extract_dkim_domain("v=1; a=rsa-sha256; d=Mail.Example.com; s=x") == "mail.example.com"
    assert extract_dkim_domain("") == ""


def test_parse_message():
    md = parse_message("alice@example.com", msg("m1"))
    assert md.from_domain == "spotify.com" and md.dkim_domain == "spotify.com"
    assert md.subject == "Welcome to Spotify" and md.internal_date_ms == 1700000000000


def test_scan_paginates_and_requests_metadata_only():
    list_url = f"{GMAIL_API}/users/me/messages?"
    http = (FakeHttp()
        .route(list_url,
               json_response(200, {"messages": [{"id": "m1"}, {"id": "m2"}], "nextPageToken": "p2"}),
               json_response(200, {"messages": [{"id": "m3"}]}))
        .route(f"{GMAIL_API}/users/me/messages/",
               lambda m, url, f, h: json_response(200, msg(url.split("/messages/")[1].split("?")[0]))))
    client = GmailClient("alice@example.com", StaticTokens(), http=http, sleep=lambda s: None)
    out = list(client.scan(query="welcome"))
    assert [m.message_id for m in out] == ["m1", "m2", "m3"]
    lists = http.calls_to(list_url)
    assert query(lists[1][1])["pageToken"] == "p2"
    get_url = http.calls_to(f"{GMAIL_API}/users/me/messages/")[0][1]
    assert "format=metadata" in get_url and "metadataHeaders=From" in get_url


def test_max_messages_limits():
    http = FakeHttp().route(f"{GMAIL_API}/users/me/messages?",
        json_response(200, {"messages": [{"id": str(i)} for i in range(10)], "nextPageToken": "x"}))
    client = GmailClient("a", StaticTokens(), http=http)
    assert list(client.iter_message_ids(max_messages=3)) == ["0", "1", "2"]


def test_401_refreshes_once_then_succeeds_on_any_page():
    tokens = StaticTokens()
    http = FakeHttp().route(f"{GMAIL_API}/users/me/profile",
        json_response(401, {}), json_response(200, {"emailAddress": "a"}))
    client = GmailClient("a", tokens, http=http)
    assert client.profile() == {"emailAddress": "a"}
    assert tokens.refreshes == 1
    assert http.calls[1][3]["Authorization"] == "Bearer at-2"


def test_rate_limit_backs_off_then_succeeds():
    sleeps = []
    rate = json_response(403, {"error": {"errors": [{"reason": "userRateLimitExceeded"}]}})
    http = FakeHttp().route(f"{GMAIL_API}/users/me/profile",
        json_response(429, {}), rate, json_response(200, {"ok": True}))
    client = GmailClient("a", StaticTokens(), http=http, sleep=sleeps.append)
    assert client.profile() == {"ok": True}
    assert sleeps == [1, 2]


def test_permission_denied_is_not_retried():
    http = FakeHttp().route(f"{GMAIL_API}/users/me/profile",
        json_response(403, {"error": {"errors": [{"reason": "insufficientPermissions"}]}}))
    client = GmailClient("a", StaticTokens(), http=http, sleep=lambda s: None)
    with pytest.raises(GmailError, match="403"):
        client.profile()
    assert len(http.calls) == 1
