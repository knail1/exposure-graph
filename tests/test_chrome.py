"""Chrome collector tests. Everything runs against synthetic user-data dirs under tmp_path."""

import json
import os
import re
import sqlite3
import urllib.error
from contextlib import contextmanager

import pytest

from exposure_graph.collectors import chrome
from exposure_graph.collectors.chrome import (
    BROWSER_NODE_ID, VERSION_URL, ChromeCollector, chrome_time_to_unix, classify_cookie, is_broad_host,
    parse_version, realm_domain, reuse_pairs, safe_browsing_level,
)
from exposure_graph.graph.model import EdgeType, Graph, NodeType
from exposure_graph.http import Response
from exposure_graph.model import CollectorResult, ScanContext, Severity, SourceStatus
from fixtures.chrome_profile import (
    COOKIE_CIPHERTEXT, COOKIE_VALUE, LEAKED, PHISHED, REUSED, SENTINEL, WEAK, WEBSTORE_UPDATE_URL,
    chrome_time, cookie, extension, install_extension_files, login, make_cookies_db, make_login_db,
    make_profile, make_user_data_dir, permission, preferences, secure_preferences, site_exceptions,
    write_json,
)
from fixtures.fake_google import FakeHttp, json_response

NOW = 1_800_000_000.0
DAY = 86_400
DEVICE = "device:test-mac"
DEF = "browser_profile:chrome:Default"
P1 = "browser_profile:chrome:Profile 1"
P2 = "browser_profile:chrome:Profile 2"

(PAGE_HELPER, COOKIE_SYNC, DEV_TOOL, FREE_VPN, COUPONS, OLD_MALWARE, PDF_VIEWER, PAUSED, TAB_NOTES,
 LOCALIZED, ON_DISK) = (letter * 32 for letter in "abcdefghijk")


def ext(ext_id):
    return f"extension:chrome:{ext_id}"


def cred(profile, domain):
    return f"credential:chrome:{profile}:{domain}"


def stable(*versions):
    """Google's version API answering with these stable versions (in the order given)."""
    body = {"versions": [{"name": f"chrome/platforms/mac/channels/stable/versions/{v}", "version": v}
                         for v in versions]}
    return FakeHttp().route(VERSION_URL, json_response(200, body))


def scan(root, *, http=None, check=True, progress=None):
    ctx = ScanContext(home=root.parent, device_id=DEVICE, clock=lambda: NOW,
                      http=http if http is not None else stable("131.0.6778.86"),
                      progress=progress or (lambda event: None))
    return ChromeCollector(root, check_latest_version=check).collect(ctx)


def minimal(tmp_path, last_version="131.0.6778.86"):
    root = make_user_data_dir(tmp_path / "Chrome", {"Default": "Me"}, last_version)
    make_profile(root, "Default", preferences=preferences(safe_browsing="enhanced"))
    return root


def finding(result, exposure_type, asset):
    matches = [f for f in result.findings if f.exposure_type == exposure_type and f.asset == asset]
    assert len(matches) == 1, [f.to_dict() for f in result.findings if f.exposure_type == exposure_type]
    return matches[0]


def build_chrome(root):
    """Two scanned profiles with something wrong in every check, plus a clean one and decoys."""
    make_user_data_dir(root, {"Default": "Personal", "Profile 1": "Work", "Profile 9": "Deleted",
                              "../escape": "Not a profile"}, last_version="129.0.6668.100")
    make_profile(root.parent, "escape", preferences=preferences(safe_browsing="off"))

    # Default: Safe Browsing off, cookies at the legacy path and schema, legacy password-check table.
    make_profile(root, "Default", preferences=preferences(
        safe_browsing="off",
        exceptions=site_exceptions(allowed={"notifications": [f"https://alerts{i}.example.com:443"
                                                              for i in range(3)]}),
    ), secure_preferences=secure_preferences({
        TAB_NOTES: extension("Tab Notes", hosts=["https://notes.example.com/*"]),
    }))
    make_cookies_db(root / "Default" / "Cookies", [
        cookie(".github.com", "user_session", expires=NOW + 200 * DAY, last_access=NOW - DAY),
        cookie(".google.com", "__Secure-1PSID", expires=NOW + 390 * DAY, last_access=NOW - DAY),
        cookie(".google.com", "SID", expires=NOW + 390 * DAY, last_access=NOW - DAY),
        cookie(".oldforum.net", "remember_web_59ba36", expires=NOW + 300 * DAY, last_access=NOW - 200 * DAY),
        cookie("www.shop.example.com", "PHPSESSID", expires=None),  # session cookie
        cookie(".news.example.org", "remember_token", expires=NOW + 10 * DAY),  # too short-lived
        cookie(".expired.example.com", "sessionid", expires=NOW - 5 * DAY),
        cookie("localhost", "session", expires=NOW + 100 * DAY),  # a local dev server
        cookie(".doubleclick.net", "IDE", expires=NOW + 390 * DAY),
        cookie(".shop.example.com", "_ga", expires=NOW + 390 * DAY),
        cookie(".shop.example.com", "_gcl_au", expires=NOW + 90 * DAY),
        cookie(".github.com", "logged_in", expires=NOW + 365 * DAY),
        cookie(".github.com", "XSRF-TOKEN", expires=NOW + 365 * DAY),
    ], schema="legacy")
    make_login_db(root / "Default" / "Login Data", [
        login("https://accounts.google.com/"),
        login("https://login.mybank.com/"),
        login("https://forum.oldsite.net/", LEAKED),
        login("https://ads.annoying.com/", never_save=True),
    ], legacy_realm_column="url")

    # Profile 1: standard protection, current cookie path, every password flag, risky extensions.
    exceptions = site_exceptions(
        allowed={
            "media_stream_camera": ["https://meet.example.com:443"],
            "media_stream_mic": ["https://meet.example.com:443"],
            "geolocation": ["https://maps.example.com:443"],
            "notifications": [f"https://news{i:02}.example.com:443" for i in range(25)],
        },
        blocked={"media_stream_camera": ["https://spy.example.com:443"]},
    )
    exceptions["media_stream_camera"]["https://once.example.com:443,*"] = permission(1, expires=NOW - DAY)
    p1 = make_profile(root, "Profile 1", preferences=preferences(
        safe_browsing="standard", exceptions=exceptions,
        extensions={
            PAGE_HELPER: {"commands": {}},  # partial entry; the rest is in Secure Preferences
            TAB_NOTES: extension("Tab Notes", hosts=["https://notes.example.com/*"]),
        },
    ))
    localized = install_extension_files(
        p1, LOCALIZED, "2.0", {"name": "__MSG_extName__", "version": "2.0", "default_locale": "en"},
        {"en": {"extName": "Translated Helper"}})
    on_disk = install_extension_files(p1, ON_DISK, "3.1", {
        "name": "Disk Reader", "version": "3.1", "manifest_version": 3, "update_url": WEBSTORE_UPDATE_URL,
        "content_scripts": [{"matches": ["<all_urls>"], "js": ["content.js"]}],
    })
    write_json(p1 / "Secure Preferences", secure_preferences({
        PAGE_HELPER: extension("Page Helper", hosts=["<all_urls>"], api=["storage", "tabs"]),
        COOKIE_SYNC: extension("Cookie Sync", hosts=["*://*/*"], api=["cookies", "storage"]),
        DEV_TOOL: extension("Dev Tool", location=4, from_webstore=False, update_url=None,
                            hosts=["https://dev.example.com/*"], path="/opt/dev-tool"),
        FREE_VPN: extension("Free VPN", location=2, from_webstore=False,
                            update_url="https://updates.freevpn.example/crx", hosts=["<all_urls>"],
                            api=["proxy"]),
        COUPONS: extension("Coupon Finder", hosts=["https://*.shop.example.com/*"], blacklist_state=1),
        OLD_MALWARE: extension("Old Malware", hosts=["<all_urls>"], malware=True, state=0,
                               disable_reasons=1024),
        PDF_VIEWER: extension("Chrome PDF Viewer", location=5, hosts=["<all_urls>"]),
        PAUSED: extension("Paused Helper", hosts=["<all_urls>"], state=None, disable_reasons=[1]),
        LOCALIZED: extension("__MSG_extName__", version="2.0", manifest={"default_locale": "en"},
                             hosts=["https://docs.example.com/*"], path=localized),
        ON_DISK: extension("ignored", include_manifest=False, active=False, path=on_disk),
    }))
    make_cookies_db(p1 / "Network" / "Cookies", [
        cookie(".atlassian.net", "tenant.session.token", expires=NOW + 60 * DAY, last_access=NOW - DAY),
        cookie("app.example.com", "__Host-session", expires=NOW + 45 * DAY, last_access=NOW - DAY),
        cookie(".linkedin.com", "li_at", expires=NOW + 300 * DAY, last_access=NOW - 2 * DAY),
        cookie(".facebook.com", "c_user", expires=NOW + 365 * DAY, last_access=NOW - DAY),
        cookie(".facebook.com", "fr", expires=NOW + 90 * DAY),
        cookie(".example.com", "_fbp", expires=NOW + 90 * DAY),
        cookie(".example.com", "_hjSessionUser_123", expires=NOW + 365 * DAY),
        cookie(".example.com", "AMP_TOKEN", expires=NOW + 300 * DAY),
        cookie("192.168.1.1", "sessionid", expires=NOW + 100 * DAY),  # a router
    ])
    make_login_db(p1 / "Login Data", [
        login("https://accounts.google.com/", LEAKED),
        login("https://www.shop.example.com/", PHISHED),
        login("https://news.site.org/", WEAK),
        login("https://a.reuse1.com/", REUSED),
        login("https://reuse2.com/", REUSED, WEAK),
        login("https://reuse3.com/", REUSED),
        login("https://muted.example.net/", LEAKED, muted=[LEAKED]),
        login("android://AbCdEf123==@com.spotify.music/"),
        login("https://nosave.example.org/", never_save=True),
    ])
    make_login_db(p1 / "Login Data For Account", [
        login("https://accounts.google.com/", REUSED),
        login("https://github.com/", LEAKED),
    ])

    # Profile 2 isn't in Local State and is clean; the others must never be scanned.
    make_profile(root, "Profile 2", preferences=preferences(safe_browsing="enhanced"))
    for folder in ("System Profile", "Guest Profile"):
        make_profile(root, folder, preferences=preferences(safe_browsing="off"))
    (root / "Crashpad").mkdir()
    return root


@pytest.fixture
def chrome_dir(tmp_path):
    return build_chrome(tmp_path / "Chrome")


@pytest.fixture
def result(chrome_dir):
    return scan(chrome_dir)


# --- the full scan ---

def test_scan_status_and_stats(result):
    assert ChromeCollector.name == "chrome" and result.source == "chrome"
    assert result.status == SourceStatus.OK and result.notes == []
    assert result.stats == {
        "profiles": 3, "cookies": 22, "auth_cookies": 13, "long_lived_session_domains": 7,
        "tracking_cookies": 7, "saved_passwords": 13, "insecure_credentials": 11, "muted": 1,
        "extensions": 11, "risky_extensions": 6, "site_permissions": 31,
    }


def test_findings_and_severities(result):
    got = sorted((f.exposure_type, f.asset, f.key, f.severity.value) for f in result.findings)
    assert got == sorted([
        ("safe_browsing_off", DEF, "", "high"),
        ("long_lived_sessions", DEF, "", "medium"),
        ("leaked_password", cred("Default", "oldsite.net"), "", "critical"),
        ("safe_browsing_standard", P1, "", "low"),
        ("risky_extension", ext(PAGE_HELPER), "Profile 1", "medium"),
        ("risky_extension", ext(COOKIE_SYNC), "Profile 1", "high"),
        ("risky_extension", ext(DEV_TOOL), "Profile 1", "medium"),
        ("risky_extension", ext(FREE_VPN), "Profile 1", "high"),
        ("risky_extension", ext(ON_DISK), "Profile 1", "medium"),
        ("malicious_extension", ext(COUPONS), "Profile 1", "critical"),
        ("sites_with_camera_access", P1, "", "low"),
        ("sites_with_microphone_access", P1, "", "low"),
        ("sites_with_location_access", P1, "", "low"),
        ("sites_with_notifications", P1, "", "low"),
        ("long_lived_sessions", P1, "", "low"),
        ("leaked_password", cred("Profile 1", "google.com"), "", "critical"),
        ("leaked_password", cred("Profile 1", "github.com"), "", "critical"),
        ("phished_password", cred("Profile 1", "example.com"), "", "critical"),
        ("reused_passwords", P1, "", "high"),
        ("weak_passwords", P1, "", "medium"),
        ("chrome_outdated", BROWSER_NODE_ID, "", "high"),
    ])


def test_every_finding_is_actionable_and_attached(result):
    node_ids = {n.id for n in result.nodes}
    for f in result.findings:
        assert f.source == "chrome" and f.title and f.why
        assert f.remediation.action and f.remediation.url.startswith("chrome://"), f.exposure_type
        assert f.asset in node_ids
    assert len({f.id for f in result.findings}) == len(result.findings)
    sb = finding(result, "safe_browsing_off", DEF)
    assert sb.title == 'Chrome won\'t warn you about dangerous sites or downloads (Chrome profile "Personal")'
    assert sb.remediation.url == "chrome://settings/security"
    assert finding(result, "safe_browsing_standard", P1).remediation.action == "Turn on Enhanced protection"


def test_graph_shape(result):
    nodes = {n.id: n for n in result.nodes}
    assert len(nodes) == len(result.nodes)
    for e in result.edges:
        assert e.src in nodes and e.dst in nodes, e
    Graph().merge(result.nodes, result.edges)  # consistent node types, no dangling edges

    profiles = {i: n for i, n in nodes.items() if n.type == NodeType.BROWSER_PROFILE}
    assert {i: n.label for i, n in profiles.items()} == {DEF: "Personal", P1: "Work", P2: "Profile 2"}
    assert [profiles[p].attrs["safe_browsing"] for p in (DEF, P1, P2)] == ["off", "standard", "enhanced"]
    assert nodes[DEVICE].type == NodeType.DEVICE
    browser = nodes[BROWSER_NODE_ID]
    assert (browser.type, browser.label) == (NodeType.BROWSER, "Google Chrome")
    assert browser.attrs == {"version": "129.0.6668.100", "latest_version": "131.0.6778.86"}
    edges = {(e.src, e.dst, e.type) for e in result.edges}
    assert (BROWSER_NODE_ID, DEVICE, EdgeType.RUNS_ON) in edges
    assert {(DEVICE, p, EdgeType.CONTROLS) for p in profiles} <= edges
    services = {i: n.label for i, n in nodes.items() if n.type == NodeType.SERVICE_ACCOUNT}
    assert services["service:google.com"] == "google.com"
    assert all(i == f"service:{label}" for i, label in services.items())


def test_long_lived_sessions(result):
    sessions = sorted((e.src, e.dst) for e in result.edges if e.type == EdgeType.HAS_SESSION)
    assert sessions == sorted([
        (DEF, "service:github.com"), (DEF, "service:google.com"), (DEF, "service:oldforum.net"),
        (P1, "service:atlassian.net"), (P1, "service:example.com"), (P1, "service:facebook.com"),
        (P1, "service:linkedin.com"),
    ])
    google = next(e for e in result.edges if e.type == EdgeType.HAS_SESSION and e.dst == "service:google.com")
    assert google.attrs == {"cookies": 2, "expires_in_days": 390, "unused": False}
    personal = finding(result, "long_lived_sessions", DEF)
    assert personal.evidence == {
        "profile": "Default", "count": 3, "domains": ["github.com", "google.com", "oldforum.net"],
        "unused_count": 1, "unused_domains": ["oldforum.net"], "identity_providers": ["google"],
    }
    assert personal.title == '3 sites keep you signed in for more than a month (Chrome profile "Personal")'
    assert personal.remediation.url == "chrome://settings/content/all"
    assert finding(result, "long_lived_sessions", P1).sensitivity == 0.6  # no identity provider
    node_ids = {n.id for n in result.nodes}
    assert "service:localhost" not in node_ids and "service:192.168.1.1" not in node_ids


def test_passwords_flags_and_reuse(result):
    creds = {n.id: n for n in result.nodes if n.type == NodeType.CREDENTIAL}
    assert set(creds) == {cred("Default", d) for d in ("google.com", "mybank.com", "oldsite.net")} | {
        cred("Profile 1", d) for d in ("google.com", "example.com", "site.org", "reuse1.com", "reuse2.com",
                                       "reuse3.com", "example.net", "spotify.com", "github.com")}
    assert creds[cred("Profile 1", "google.com")].attrs == {
        "leaked": True, "phished": False, "weak": False, "reused": True, "saved": 2}  # both stores, OR-ed
    assert creds[cred("Profile 1", "example.net")].attrs == {
        "leaked": False, "phished": False, "weak": False, "reused": False, "saved": 1}  # muted: no flag
    assert creds[cred("Profile 1", "github.com")].label == "github.com"

    edges = {(e.src, e.dst, e.type) for e in result.edges}
    github = cred("Profile 1", "github.com")
    assert (P1, github, EdgeType.STORES) in edges
    assert (github, "service:github.com", EdgeType.AUTHENTICATES) in edges
    reused = [cred("Profile 1", d) for d in ("google.com", "reuse1.com", "reuse2.com", "reuse3.com")]
    assert {(e.src, e.dst) for e in result.edges if e.type == EdgeType.REUSED_ACROSS} == {
        (a, b) for a in reused for b in reused if a != b}

    google = finding(result, "leaked_password", cred("Profile 1", "google.com"))
    assert google.sensitivity == 1.0 and google.evidence["identity_provider"] == "google"
    assert google.remediation.action == "Change your password for google.com"
    assert google.remediation.url == "chrome://password-manager/checkup"
    assert finding(result, "leaked_password", cred("Profile 1", "github.com")).sensitivity == 0.8
    assert finding(result, "reused_passwords", P1).evidence == {
        "profile": "Profile 1", "count": 4,
        "domains": ["google.com", "reuse1.com", "reuse2.com", "reuse3.com"]}
    assert finding(result, "weak_passwords", P1).evidence["domains"] == ["reuse2.com", "site.org"]
    assert not [f for f in result.findings if f.asset == cred("Profile 1", "example.net")]


def test_attack_path_entry_points(result):
    """Reuse and weak findings start attack paths at their credentials; settings kept on a profile
    (Safe Browsing, sites allowed to use the camera) never start one."""
    reused = {cred("Profile 1", d) for d in ("google.com", "reuse1.com", "reuse2.com", "reuse3.com")}
    assert set(finding(result, "reused_passwords", P1).entry_points) == reused
    weak = {cred("Profile 1", d) for d in ("reuse2.com", "site.org")}
    assert set(finding(result, "weak_passwords", P1).entry_points) == weak
    for f in result.findings:
        if f.exposure_type.startswith(("sites_with_", "safe_browsing_")):
            assert f.entry_points == (), f.exposure_type
    assert finding(result, "leaked_password", cred("Profile 1", "google.com")).entry_points is None


def test_extensions(result):
    nodes = {n.id: n for n in result.nodes if n.type == NodeType.EXTENSION}
    # enabled, non-component only; the same extension in two profiles is one node
    assert set(nodes) == {ext(x) for x in (PAGE_HELPER, COOKIE_SYNC, DEV_TOOL, FREE_VPN, COUPONS, TAB_NOTES,
                                           LOCALIZED, ON_DISK)}
    assert nodes[ext(LOCALIZED)].label == "Translated Helper"
    assert nodes[ext(ON_DISK)].label == "Disk Reader"
    assert nodes[ext(COUPONS)].attrs["flag_reason"] == "malware"
    assert {e.src for e in result.edges if e.type == EdgeType.HAS_ACCESS_TO and e.dst == P1} == {
        ext(PAGE_HELPER), ext(COOKIE_SYNC), ext(FREE_VPN), ext(ON_DISK)}

    sync = finding(result, "risky_extension", ext(COOKIE_SYNC))
    assert sync.evidence["sensitive_apis"] == ["cookies"] and sync.evidence["broad_hosts"] == ["*://*/*"]
    assert sync.remediation.url == f"chrome://extensions/?id={COOKIE_SYNC}"
    assert sync.remediation.action == 'Remove the "Cookie Sync" extension if you don\'t use it'
    dev = finding(result, "risky_extension", ext(DEV_TOOL))
    assert dev.evidence["from_web_store"] is False
    assert dev.title.startswith('The "Dev Tool" extension wasn\'t installed from the Chrome Web Store')
    malware = finding(result, "malicious_extension", ext(COUPONS))
    assert malware.risk == 1.0 and malware.evidence["reason"] == "malware"
    assert malware.remediation.action == 'Remove the "Coupon Finder" extension'


def test_site_permissions(result):
    camera = finding(result, "sites_with_camera_access", P1)
    # blocked and expired grants don't count
    assert camera.evidence == {"profile": "Profile 1", "count": 1, "sites": ["https://meet.example.com"]}
    assert camera.title == '1 site can use your camera (Chrome profile "Work")'
    for exposure_type, page in (("sites_with_camera_access", "camera"),
                                ("sites_with_microphone_access", "microphone"),
                                ("sites_with_location_access", "location"),
                                ("sites_with_notifications", "notifications")):
        assert finding(result, exposure_type, P1).remediation.url == f"chrome://settings/content/{page}"
    notifications = finding(result, "sites_with_notifications", P1)
    assert notifications.evidence["count"] == 25 and len(notifications.evidence["sites"]) == 20
    # three sites sending notifications isn't worth a finding
    assert not [f for f in result.findings
                if f.exposure_type == "sites_with_notifications" and f.asset == DEF]


def test_round_trips_through_json(result):
    back = CollectorResult.from_dict(json.loads(json.dumps(result.to_dict())))
    assert back.to_dict() == result.to_dict()


def test_progress_is_reported(chrome_dir):
    events = []
    scan(chrome_dir, progress=events.append)
    stages = [e.stage for e in events]
    assert stages[0] == "profiles" and stages[-1] == "done" and stages.count("profile") == 3
    assert "version" in stages and all(e.source == "chrome" for e in events)
    assert events[-1].counts == {"profiles": 3, "findings": 21}


# --- privacy ---

def test_secret_columns_are_never_selected_or_exported(chrome_dir, monkeypatch):
    statements = []
    real_open = chrome.open_sqlite_copy

    @contextmanager
    def traced(path):
        with real_open(path) as conn:
            conn.set_trace_callback(statements.append)
            yield conn

    monkeypatch.setattr(chrome, "open_sqlite_copy", traced)
    result = scan(chrome_dir)
    assert result.stats["saved_passwords"] == 13 and result.stats["cookies"] == 22  # really read
    selects = [s for s in statements if s.lstrip().upper().startswith("SELECT")]
    assert any("FROM cookies" in s for s in selects) and any("insecure_credentials" in s for s in selects)
    assert any("compromised_credentials" in s for s in selects)
    forbidden = re.compile(r"\b(value|encrypted_value|password_value|username_value|username|display_name|"
                           r"form_data|possible_username_pairs)\b|\*", re.IGNORECASE)
    for sql in selects:
        assert not forbidden.search(sql), sql
    assert SENTINEL not in json.dumps(result.to_dict())


def test_secret_columns_read_as_null_even_when_asked_for(tmp_path):
    cookies = make_cookies_db(tmp_path / "Cookies", [cookie(".example.com", "sid", expires=NOW + DAY)])
    with chrome.open_chrome_db(cookies) as conn:
        row = conn.execute("SELECT value, encrypted_value, name FROM cookies").fetchone()
        assert row == (None, None, "sid")
        row = conn.execute("SELECT * FROM cookies").fetchone()
    assert COOKIE_VALUE not in row and COOKIE_CIPHERTEXT not in row
    logins = make_login_db(tmp_path / "Login Data", [login("https://example.com/", LEAKED)])
    with chrome.open_chrome_db(logins) as conn:
        assert conn.execute("SELECT username_value, password_value, signon_realm FROM logins").fetchone() == (
            None, None, "https://example.com/")
        assert conn.execute("SELECT value FROM password_notes").fetchone() == (None,)


# --- degraded and edge cases ---

def test_missing_chrome_is_skipped(tmp_path):
    result = ChromeCollector(tmp_path / "nope").collect(ScanContext(home=tmp_path, http=FakeHttp()))
    assert result.status == SourceStatus.SKIPPED and result.notes == ["Google Chrome wasn't found"]
    assert not result.findings and not result.nodes and not result.edges


def test_default_location_is_under_home_and_version_check_can_be_off(tmp_path):
    chrome_home = tmp_path / "Library" / "Application Support" / "Google" / "Chrome"
    root = make_user_data_dir(chrome_home, {"Default": "Me"})
    make_profile(root, "Default", preferences=preferences(safe_browsing="enhanced"))
    http = FakeHttp()  # no routes: any request would fail the test
    result = ChromeCollector(check_latest_version=False).collect(
        ScanContext(home=tmp_path, http=http, clock=lambda: NOW))
    assert result.status == SourceStatus.OK and result.stats["profiles"] == 1 and result.findings == []
    assert http.calls == [] and any("up to date" in n for n in result.notes)


def test_damaged_files_degrade_and_the_rest_still_scans(chrome_dir):
    (chrome_dir / "Profile 1" / "Network" / "Cookies").write_bytes(b"this is not a database" * 100)
    (chrome_dir / "Profile 1" / "Login Data For Account").write_bytes(b"\x00garbage" * 64)
    (chrome_dir / "Default" / "Preferences").write_text("{not json")
    result = scan(chrome_dir)
    assert result.status == SourceStatus.PARTIAL
    notes = " | ".join(result.notes)
    assert "cookies of Chrome profile 'Profile 1'" in notes
    assert "saved passwords (Login Data For Account) of Chrome profile 'Profile 1'" in notes
    assert "settings of Chrome profile 'Default'" in notes
    assert str(chrome_dir) not in notes and "Traceback" not in notes
    found = {(f.exposure_type, f.asset) for f in result.findings}
    assert ("long_lived_sessions", DEF) in found  # Default's cookies still read
    assert ("leaked_password", cred("Profile 1", "google.com")) in found  # on-device logins still read
    assert ("safe_browsing_off", DEF) not in found  # its settings couldn't be read
    assert ("chrome_outdated", BROWSER_NODE_ID) in found


def test_unrecognized_database_is_a_note(tmp_path):
    root = minimal(tmp_path)
    conn = sqlite3.connect(root / "Default" / "Login Data")
    conn.execute("CREATE TABLE something_else (x INTEGER)")
    conn.commit()
    conn.close()
    result = scan(root, check=False)
    assert result.status == SourceStatus.PARTIAL
    assert any("unrecognized format" in n for n in result.notes)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")
def test_unreadable_chrome_folder_is_permission_denied(tmp_path):
    root = minimal(tmp_path)
    root.chmod(0)
    try:
        result = scan(root, http=FakeHttp())
    finally:
        root.chmod(0o755)
    assert result.status == SourceStatus.PERMISSION_DENIED and not result.findings


def test_no_profiles_is_a_note(tmp_path):
    root = make_user_data_dir(tmp_path / "Chrome", {})
    result = scan(root, check=False)
    assert result.status == SourceStatus.PARTIAL and result.stats["profiles"] == 0
    assert any("no profiles" in n for n in result.notes)


def test_old_cookie_schema_is_read(tmp_path):
    root = minimal(tmp_path)
    make_cookies_db(root / "Default" / "Cookies", [
        cookie(".github.com", "user_session", expires=NOW + 100 * DAY, last_access=NOW),
        cookie(".github.com", "_gh_sess", expires=None),
    ], schema="ancient")
    result = scan(root, check=False)
    assert result.status == SourceStatus.OK
    assert result.stats["auth_cookies"] == 2 and result.stats["long_lived_session_domains"] == 1


@pytest.mark.parametrize("column", ["url", "signon_realm"])
def test_legacy_password_check_table(tmp_path, column):
    root = minimal(tmp_path)
    make_login_db(root / "Default" / "Login Data", [
        login("https://forum.oldsite.net/", LEAKED),
        login("https://shop.example.com/", PHISHED, muted=[PHISHED]),
        login("https://bank.example.org/"),
    ], legacy_realm_column=column)
    result = scan(root, check=False)
    assert [(f.exposure_type, f.asset) for f in result.findings] == [
        ("leaked_password", cred("Default", "oldsite.net"))]
    stats = result.stats
    assert (stats["saved_passwords"], stats["insecure_credentials"], stats["muted"]) == (3, 2, 1)


def test_many_leaks_are_capped_then_grouped(tmp_path):
    root = minimal(tmp_path)
    make_login_db(root / "Default" / "Login Data",
                  [login(f"https://site{i:02}.com/", LEAKED) for i in range(30)]
                  + [login("https://login.live.com/", LEAKED)])
    result = scan(root, check=False)
    leaked = [f for f in result.findings if f.exposure_type == "leaked_password"]
    individual = [f for f in leaked if f.asset.startswith("credential:")]
    grouped = [f for f in leaked if f.asset == DEF]
    assert len(individual) == 25 and len(grouped) == 1
    assert individual[0].asset == cred("Default", "live.com")  # identity providers first
    assert individual[0].title == "Your password for live.com was found in a data breach"  # one profile
    assert grouped[0].severity == Severity.CRITICAL and grouped[0].evidence["count"] == 6
    assert grouped[0].evidence["domains"] == [f"site{i:02}.com" for i in range(24, 30)]


def test_same_extension_in_two_profiles_is_one_node_and_two_findings(tmp_path):
    root = make_user_data_dir(tmp_path / "Chrome", {"Default": "Home", "Profile 1": "Work"})
    for folder in ("Default", "Profile 1"):
        make_profile(root, folder, preferences=preferences(safe_browsing="enhanced"),
                     secure_preferences=secure_preferences({
                         PAGE_HELPER: extension("Page Helper", hosts=["<all_urls>"])}))
    result = scan(root, check=False)
    assert [n.id for n in result.nodes if n.type == NodeType.EXTENSION] == [ext(PAGE_HELPER)]
    found = sorted((f for f in result.findings if f.exposure_type == "risky_extension"), key=lambda f: f.key)
    assert [f.key for f in found] == ["Default", "Profile 1"] and found[0].id != found[1].id
    assert found[0].title.endswith('(Chrome profile "Home")')


def test_names_from_chrome_files_are_cleaned(tmp_path):
    root = make_user_data_dir(tmp_path / "Chrome", {"Default": "Me\x1b[2J\nAgain"})
    make_profile(root, "Default", preferences=preferences(safe_browsing="enhanced"),
                 secure_preferences=secure_preferences({
                     PAGE_HELPER: extension("Helper\x00\nPro " + "x" * 200, hosts=["<all_urls>"])}))
    result = scan(root, check=False)
    labels = {n.type: n.label for n in result.nodes}
    assert labels[NodeType.BROWSER_PROFILE] == "Me[2J Again"
    name = labels[NodeType.EXTENSION]
    assert name.startswith("Helper Pro xxx") and len(name) == 80 and name.isprintable()
    assert all(f.title.isprintable() for f in result.findings)


# --- version check ---

@pytest.mark.parametrize("installed,severity", [
    ("129.0.6668.100", "high"),  # two majors behind
    ("130.0.6723.117", "medium"),
    ("131.0.6778.69", "medium"),  # same major, missing a security update
    ("131.0.6778.86", None),
    ("132.0.6834.6", None),  # a beta ahead of stable
])
def test_version_check(tmp_path, installed, severity):
    root = minimal(tmp_path, last_version=installed)
    http = stable("130.0.6723.117", "131.0.6778.86", "129.0.6668.100")  # the newest wins, not the first
    result = scan(root, http=http)
    outdated = [f for f in result.findings if f.exposure_type == "chrome_outdated"]
    assert [f.severity.value for f in outdated] == ([severity] if severity else [])
    assert result.status == SourceStatus.OK
    assert http.calls == [("GET", VERSION_URL, None, None)]  # a bare GET: nothing about the user
    browser = next(n for n in result.nodes if n.id == BROWSER_NODE_ID)
    assert browser.attrs == {"version": installed, "latest_version": "131.0.6778.86"}
    if outdated:
        assert outdated[0].remediation.url == "chrome://settings/help"
        assert outdated[0].evidence["latest"] == "131.0.6778.86"


def _offline(method, url, form, headers):
    raise urllib.error.URLError("network is unreachable")


@pytest.mark.parametrize("answer", [
    _offline,
    json_response(503, {"error": "unavailable"}),
    Response(200, b"<html>not json</html>"),
    json_response(200, {"versions": [{"version": "not a version"}]}),
])
def test_version_check_failure_degrades(tmp_path, answer):
    result = scan(minimal(tmp_path, last_version="120.0.1"), http=FakeHttp().route(VERSION_URL, answer))
    assert result.status == SourceStatus.PARTIAL and result.findings == []
    assert any("up to date" in n for n in result.notes)


def test_missing_version_file_skips_the_check(tmp_path):
    http = FakeHttp()
    result = scan(minimal(tmp_path, last_version=None), http=http)
    assert result.status == SourceStatus.PARTIAL and http.calls == []
    assert any("version" in n for n in result.notes)


# --- pure helpers ---

@pytest.mark.parametrize("name,host,kind", [
    ("SID", ".google.com", "auth"), ("__Secure-1PSID", ".google.com", "auth"),
    ("__Host-GAPS", "accounts.google.com", "auth"), ("user_session", "github.com", "auth"),
    ("PHPSESSID", "shop.example", "auth"), ("JSESSIONID", "app.example", "auth"),
    ("connect.sid", "app.example", "auth"), ("li_at", ".linkedin.com", "auth"),
    ("c_user", ".facebook.com", "auth"), ("xs", ".facebook.com", "auth"), ("auth_token", ".x.com", "auth"),
    ("ct0", ".x.com", "auth"), ("laravel_session", "app.example", "auth"),
    ("__Secure-next-auth.session-token", "app.example", "auth"),
    ("remember_web_59ba36", "app.example", "auth"),
    ("wordpress_logged_in_abc123", "blog.example", "auth"), ("jwt", "api.example", "auth"),
    ("_ga", ".example.com", "tracking"), ("_ga_ABC123", ".example.com", "tracking"),
    ("_gid", ".example.com", "tracking"), ("_gat_gtag_UA_1", ".example.com", "tracking"),
    ("_fbp", ".example.com", "tracking"), ("_fbc", ".example.com", "tracking"),
    ("fr", ".facebook.com", "tracking"),
    ("IDE", ".doubleclick.net", "tracking"), ("__utmz", ".example.com", "tracking"),
    ("_hjSessionUser_1", ".example.com", "tracking"), ("_hjid", ".example.com", "tracking"),
    ("mp_abc_mixpanel", ".example.com", "tracking"), ("ajs_user_id", ".example.com", "tracking"),
    ("MUID", ".bing.com", "tracking"), ("anj", ".adnxs.com", "tracking"), ("uuid2", ".adnxs.com", "tracking"),
    ("_uetsid", ".example.com", "tracking"), ("_gcl_au", ".example.com", "tracking"),
    ("session", ".doubleclick.net", "tracking"), ("_pin_unauth", ".pinterest.com", "tracking"),
    ("AMP_TOKEN", ".example.com", "tracking"),
    ("csrftoken", "app.example", "other"), ("XSRF-TOKEN", "app.example", "other"),
    ("logged_in", ".github.com", "other"), ("theme", "app.example", "other"), ("NID", ".google.com", "other"),
])
def test_cookie_classification(name, host, kind):
    assert classify_cookie(name, host) == kind


def test_chrome_time():
    assert chrome_time_to_unix(0) is None and chrome_time_to_unix(None) is None
    assert chrome_time_to_unix(chrome_time(NOW)) == NOW
    assert chrome_time_to_unix("13350000000000000") == 13_350_000_000 - 11_644_473_600
    assert chrome_time_to_unix(11_644_473_600 * 1_000_000) == 0.0


@pytest.mark.parametrize("realm,domain", [
    ("https://accounts.google.com/", "google.com"),
    ("https://login.example.co.uk/path", "example.co.uk"),
    ("android://AbC/dEf+==@com.spotify.music/", "spotify.com"),
    ("android://hash@uk.co.bbc.iplayer/", "bbc.co.uk"),
    ("android://hash@app/", ""),
    ("federation://accounts.example.com/idp.example.org", "example.com"),
    ("http://192.168.1.1/", "192.168.1.1"),
    ("", ""),
])
def test_realm_domain(realm, domain):
    assert realm_domain(realm) == domain


@pytest.mark.parametrize("pattern,broad", [
    ("<all_urls>", True), ("*://*/*", True), ("http://*/*", True), ("https://*/*", True),
    ("file:///*", True), ("https://*/", True), ("*://*:8080/*", True),
    ("https://*.google.com/*", False), ("https://mail.google.com/*", False),
    ("file:///Users/someone/page.html", False), ("storage", False), ("", False),
])
def test_is_broad_host(pattern, broad):
    assert is_broad_host(pattern) is broad


def test_parse_version():
    assert parse_version("131.0.6778.86") == (131, 0, 6778, 86)
    assert parse_version(" 131.0.1 ") == (131, 0, 1, 0)
    assert parse_version("131") == (131, 0, 0, 0)
    assert parse_version("131.0.abc") is None and parse_version("") is None and parse_version(None) is None


def test_safe_browsing_defaults():
    assert safe_browsing_level({}) == "standard"  # Chrome leaves defaults out of Preferences
    assert safe_browsing_level({"safebrowsing": {"enhanced": True}}) == "enhanced"
    assert safe_browsing_level({"safebrowsing": {"enabled": False, "enhanced": True}}) == "off"


def test_reuse_pairs_all_pairs_then_ring():
    assert reuse_pairs(["a"]) == [] and reuse_pairs([]) == []
    assert sorted(reuse_pairs(["b", "a", "b"])) == [("a", "b"), ("b", "a")]
    assert len(reuse_pairs([f"c{i:02}" for i in range(15)])) == 15 * 14
    ids = [f"c{i:02}" for i in range(20)]
    ring = reuse_pairs(ids)
    assert len(ring) == len(set(ring)) == 40
    for node in ids:
        assert sum(a == node for a, _ in ring) == 2 and sum(b == node for _, b in ring) == 2
    assert ("c19", "c00") in ring and ("c00", "c19") in ring  # the ring closes
