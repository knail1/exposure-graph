"""Google Chrome collector (local only).

Chrome keeps its state in per-profile folders under
`~/Library/Application Support/Google/Chrome`. This collector scans every
profile, not just `Default`, and reads private copies of Chrome's databases
(Chrome keeps them locked while it runs). It reproduces the parts of Chrome's
Safety Check that leave a trace on disk, plus a few more:

- cookies: names, domains and expiry dates only, to find long-lived sign-in
  sessions (an account-takeover risk if the browser's cookies are stolen)
- saved passwords: where they are saved, and the flags Chrome's password check
  stores next to them (leaked, phished, weak, reused)
- Safe Browsing level, extensions and their permissions, and the sites allowed
  to use the camera, microphone, location or notifications
- the Chrome version, compared with the current stable release (one anonymous
  GET to Google's public version API; nothing about the user is sent)

Privacy (README, "Consent & privacy"): nothing is decrypted, and no cookie
value, password or username is ever read. Every query names its columns, and
every connection also gets an SQLite authorizer that turns any read of a secret
column into NULL, so even a careless `SELECT *` can't pull a secret into memory.
"""

from __future__ import annotations

import http.client
import json
import math
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, NamedTuple

from ..classify.domains import host_of, identity_provider, is_ip, registrable_domain, service_node_id
from ..graph.model import Edge, EdgeType, Graph, Node, NodeType
from ..model import Breadth, CollectorResult, Effort, Finding, Remediation, ScanContext, SourceStatus
from ..system import open_sqlite_copy, table_columns

SOURCE = "chrome"
BROWSER_NODE_ID = "browser:chrome"
VERSION_URL = "https://versionhistory.googleapis.com/v1/chrome/platforms/mac/channels/stable/versions"

CHROME_EPOCH_OFFSET = 11_644_473_600  # seconds from 1601-01-01 (Chrome's epoch) to 1970-01-01, UTC
DAY = 86_400
LONG_LIVED_AFTER = 30 * DAY  # an auth cookie that outlives this is a long-lived session
UNUSED_AFTER = 90 * DAY  # a session whose cookies weren't touched for this long is probably forgotten

SKIPPED_PROFILE_DIRS = frozenset({"System Profile", "Guest Profile"})
LOGIN_DATABASES = ("Login Data", "Login Data For Account")  # on-device store, Google Account store

INDIVIDUAL_PASSWORD_FINDINGS = 25  # per profile and flag; any more are grouped into one finding
EVIDENCE_DOMAINS = 50
EVIDENCE_SITES = 20
ALL_PAIRS_REUSE_LIMIT = 15

CHECKUP_URL = "chrome://password-manager/checkup"
SECURITY_URL = "chrome://settings/security"
ALL_SITES_URL = "chrome://settings/content/all"
UPDATE_URL = "chrome://settings/help"

STAT_KEYS = (
    "profiles", "cookies", "auth_cookies", "long_lived_session_domains", "tracking_cookies",
    "saved_passwords", "insecure_credentials", "muted", "extensions", "risky_extensions", "site_permissions",
)

# Columns that hold secrets or personal data in Chrome's databases. No query
# here names them, and the authorizer turns any read of them into NULL.
SECRET_COLUMNS = frozenset({
    "value", "encrypted_value",  # cookies (and meta.value / password_notes.value, never needed)
    "password_value", "username_value", "username",  # logins, stats, legacy compromised_credentials
    "display_name", "possible_username_pairs", "form_data", "keychain_identifier",
    "sender_email", "sender_name", "sender_profile_image_url",  # shared passwords
})

COOKIE_COLUMNS = (
    "host_key", "name", "expires_utc", "has_expires", "is_persistent",
    "is_secure", "is_httponly", "samesite", "last_access_utc",
)
COOKIE_COLUMN_ALIASES = {  # names in very old Cookies databases
    "is_secure": "secure", "is_httponly": "httponly", "samesite": "firstpartyonly",
    "is_persistent": "persistent",
}

# Chrome's InsecureType enum (password_manager::InsecureType); the legacy
# compromised_credentials.compromise_type used the same numbers.
INSECURITY_TYPES = {0: "leaked", 1: "phished", 2: "weak", 3: "reused"}
CREDENTIAL_FLAGS = ("leaked", "phished", "weak", "reused")

# extensions::mojom::ManifestLocation
LOCATION_UNPACKED = 4
LOCATION_COMPONENT = 5
LOCATION_COMMAND_LINE = 8
LOCATION_EXTERNAL_COMPONENT = 10
LOCATION_POLICY = (7, 9)
STATE_ENABLED = 1
STATE_EXTERNAL_UNINSTALLED = 2
WEBSTORE_UPDATE_HOST = "clients2.google.com"  # manifest update_url of Chrome Web Store extensions
BLOCKLIST_REASONS = {
    1: "malware", 2: "security_vulnerability", 3: "policy_violation", 4: "potentially_unwanted",
}
SENSITIVE_APIS = (
    "cookies", "webRequest", "webRequestBlocking", "debugger", "nativeMessaging",
    "proxy", "history", "clipboardRead", "management",
)
_SENSITIVE_BY_LOWER = {api.lower(): api for api in SENSITIVE_APIS}
_EXTENSION_ID = re.compile(r"[a-p]{32}")
_LOCALE = re.compile(r"[A-Za-z]{2,3}(?:_[A-Za-z0-9]{2,4})?")
_VERSION = re.compile(r"\d{1,6}(?:\.\d{1,6}){0,3}")

# --- cookie classification, by name and domain only ---
_AUTH_COOKIE_NAMES = frozenset({
    "sid", "ssid", "hsid", "apisid", "sapisid", "lsid", "osid", "gaps",  # Google
    "user_session", "phpsessid", "jsessionid", "connect.sid", "asp.net_sessionid", ".aspxauth",
    "li_at",  # LinkedIn
    "c_user", "xs",  # Facebook
    "auth_token", "ct0",  # X
})
_AUTH_COOKIE_FRAGMENTS = ("psid", "sess", "session", "auth", "token", "jwt", "login", "remember")
_AUTH_COOKIE_PREFIXES = ("wordpress_logged_in", "wordpress_sec")
_NOT_AUTH_FRAGMENTS = ("csrf", "xsrf", "unauth")  # anti-forgery tokens, "not signed in" markers
_TRACKING_COOKIE_NAMES = frozenset({
    "_ga", "_gid", "_gat", "_fbp", "_fbc", "ide", "fr", "_gcl_au", "_hjid", "_uetsid", "_uetvid",
    "muid", "anj", "uuid2", "amp_token", "_pin_unauth",
})
_TRACKING_COOKIE_PREFIXES = ("_ga_", "_gat_", "__utm", "_gcl_", "_hj", "mp_", "ajs_")
_TRACKER_DOMAINS = frozenset({
    "doubleclick.net", "google-analytics.com", "googleadservices.com", "googlesyndication.com",
    "adnxs.com", "adsrvr.org", "criteo.com", "criteo.net", "scorecardresearch.com", "quantserve.com",
    "taboola.com", "outbrain.com", "rubiconproject.com", "pubmatic.com", "casalemedia.com",
    "demdex.net", "bluekai.com", "rlcdn.com", "mathtag.com", "agkn.com",
})
_SECURE_NAME_PREFIXES = ("__host-", "__secure-")


def default_user_data_dir(home: Path) -> Path:
    return Path(home) / "Library" / "Application Support" / "Google" / "Chrome"


def chrome_time_to_unix(value: Any) -> float | None:
    """Chrome counts microseconds since 1601-01-01 UTC; 0 means "none" (a session cookie)."""
    t = _int(value, 0)
    return t / 1_000_000 - CHROME_EPOCH_OFFSET if t > 0 else None


def classify_cookie(name: str, host: str) -> str:
    """'auth', 'tracking' or 'other', judged from the cookie's name and domain (never its value)."""
    base = (name or "").strip().lower()
    for prefix in _SECURE_NAME_PREFIXES:
        if base.startswith(prefix):
            base = base[len(prefix):]
            break
    if registrable_domain(host) in _TRACKER_DOMAINS:
        return "tracking"
    if base in _TRACKING_COOKIE_NAMES or base.startswith(_TRACKING_COOKIE_PREFIXES):
        return "tracking"
    if any(f in base for f in _NOT_AUTH_FRAGMENTS):
        return "other"
    if (base in _AUTH_COOKIE_NAMES or base.startswith(_AUTH_COOKIE_PREFIXES) or base.endswith("_session")
            or any(f in base for f in _AUTH_COOKIE_FRAGMENTS)):
        return "auth"
    return "other"


def realm_domain(realm: str) -> str:
    """Registrable domain of a saved login's signon_realm.

    Android app logins look like `android://<cert hash>@com.spotify.music/`.
    Package names are reverse-DNS, so reversing the labels gives the service's
    domain (`spotify.com`) often enough to link it to the right service node.
    """
    realm = (realm or "").strip()
    if realm.lower().startswith("android://"):
        package = realm.rsplit("@", 1)[-1].split("/", 1)[0]
        labels = [part for part in package.lower().split(".") if part]
        return registrable_domain(".".join(reversed(labels))) if len(labels) >= 2 else ""
    return registrable_domain(realm)


def is_broad_host(pattern: str) -> bool:
    """Whether an extension match pattern covers every website (or every local file)."""
    p = (pattern or "").strip().lower()
    if p == "<all_urls>":
        return True
    scheme, sep, rest = p.partition("://")
    if not sep:
        return False
    if scheme == "file":
        return rest.startswith("/*")
    return rest.split("/", 1)[0].split(":", 1)[0] == "*"


def parse_version(value: Any) -> tuple[int, ...] | None:
    """'131.0.6778.86' → (131, 0, 6778, 86), padded to four parts; None if it isn't a version."""
    if not isinstance(value, str) or not _VERSION.fullmatch(value.strip()):
        return None
    parts = [int(x) for x in value.strip().split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def reuse_pairs(credential_ids: list[str]) -> list[tuple[str, str]]:
    """REUSED_ACROSS edges among one profile's credentials that Chrome marked as reused.

    Chrome stores only that each credential's password is reused, not which
    other credentials share it. Reuse is symmetric and spreads (one breach
    exposes every site with that password), so we connect the reused
    credentials to each other: every pair in both directions when there are at
    most ALL_PAIRS_REUSE_LIMIT of them; beyond that, each one to its two
    neighbours in a ring over the sorted ids (both directions), which keeps the
    edge count linear while every reused credential still reaches every other.
    """
    ids = sorted(set(credential_ids))
    if len(ids) < 2:
        return []
    if len(ids) <= ALL_PAIRS_REUSE_LIMIT:
        return [(a, b) for a in ids for b in ids if a != b]
    pairs: list[tuple[str, str]] = []
    for i, a in enumerate(ids):
        b = ids[(i + 1) % len(ids)]
        pairs += [(a, b), (b, a)]
    return pairs


def credential_node_id(profile_dir: str, domain: str) -> str:
    return f"credential:chrome:{profile_dir}:{domain}"


def extension_node_id(extension_id: str) -> str:
    return f"extension:chrome:{extension_id}"


def safe_browsing_level(prefs: dict) -> str:
    """'off', 'standard' or 'enhanced'. Chrome omits defaults: enabled is on, enhanced is off."""
    sb = _dict(prefs.get("safebrowsing"))
    enabled = sb.get("enabled")
    if enabled is not None and not enabled:
        return "off"
    return "enhanced" if sb.get("enhanced") else "standard"


@dataclass(frozen=True)
class ChromeProfile:
    dir_name: str  # "Default", "Profile 1", ...
    path: Path
    label: str  # the name the user sees in Chrome's profile menu

    @property
    def node_id(self) -> str:
        return f"browser_profile:chrome:{self.dir_name}"


def discover_profiles(root: Path, local_state: dict) -> list[ChromeProfile]:
    """Profiles listed in Local State plus any folder holding a Preferences file.

    Raises PermissionError when the user-data folder itself can't be listed.
    """
    cache = _dict(_dict(local_state.get("profile")).get("info_cache"))
    names = {k for k in cache if _plain_name(k) and _is_dir(root / k)}
    for child in root.iterdir():
        if child.name not in names and _is_dir(child) and _is_file(child / "Preferences"):
            names.add(child.name)
    profiles = []
    for name in sorted(names - SKIPPED_PROFILE_DIRS, key=_profile_order):
        display = _label(_dict(cache.get(name)).get("name"))
        profiles.append(ChromeProfile(name, root / name, display or name))
    return profiles


@dataclass
class ChromeExtension:
    id: str
    name: str
    version: str
    location: int
    enabled: bool
    sideloaded: bool  # not from the Chrome Web Store
    broad_hosts: list[str]
    sensitive_apis: list[str]
    flagged: str | None  # malware, security_vulnerability, policy_violation, potentially_unwanted, harmful


def parse_extension(profile_dir: Path, ext_id: str, entry: dict) -> ChromeExtension | None:
    """One `extensions.settings` entry; None for Chrome's own components and leftover entries."""
    if not _EXTENSION_ID.fullmatch(ext_id):
        return None
    location = _int(entry.get("location"), 0)
    state = entry.get("state")
    if location in (LOCATION_COMPONENT, LOCATION_EXTERNAL_COMPONENT):
        return None
    if state is not None and _int(state, -1) == STATE_EXTERNAL_UNINSTALLED:
        return None
    manifest = _dict(entry.get("manifest")) or _manifest_on_disk(profile_dir, entry)
    if not manifest and not ("location" in entry and ("active_permissions" in entry or "path" in entry)):
        return None  # a leftover preference, not an installed extension

    active = entry.get("active_permissions")
    if isinstance(active, dict):  # what the user actually granted
        apis = _names(active.get("api")) + _names(active.get("manifest_permissions"))
        hosts = _names(active.get("explicit_host")) + _names(active.get("scriptable_host"))
    else:  # fall back to what the manifest asks for
        declared = _names(manifest.get("permissions"))
        apis = [p for p in declared if not _is_host_pattern(p)]
        hosts = [p for p in declared if _is_host_pattern(p)] + _names(manifest.get("host_permissions"))
        for script in _list(manifest.get("content_scripts")):
            hosts += _names(_dict(script).get("matches"))

    reasons = entry.get("disable_reasons")  # an int bit mask in older Chrome, a list in newer
    disabled = bool(reasons) if isinstance(reasons, list) else _int(reasons, 0) != 0
    from_webstore = entry.get("from_webstore")
    if location in (LOCATION_UNPACKED, LOCATION_COMMAND_LINE):
        sideloaded = True
    elif from_webstore is True or host_of(_text(manifest.get("update_url"))) == WEBSTORE_UPDATE_HOST:
        sideloaded = False
    else:
        sideloaded = from_webstore is False  # unknown provenance isn't held against it

    blocklist = _int(entry.get("blacklist_state", entry.get("blocklist_state")), 0)
    omaha = _dict(entry.get("omaha_attributes"))
    if omaha.get("_malware") is True or blocklist == 1:
        flagged: str | None = "malware"
    elif blocklist in BLOCKLIST_REASONS:
        flagged = BLOCKLIST_REASONS[blocklist]
    elif omaha.get("_policy_violation") is True:
        flagged = "policy_violation"
    elif omaha.get("_potentially_uws") is True:
        flagged = "potentially_unwanted"
    else:
        flagged = "harmful" if blocklist > 0 else None

    version = manifest.get("version")
    sensitive = {_SENSITIVE_BY_LOWER[a.lower()] for a in apis if a.lower() in _SENSITIVE_BY_LOWER}
    return ChromeExtension(
        id=ext_id,
        name=_extension_name(profile_dir, entry, manifest, ext_id),
        version=version if isinstance(version, str) else "",
        location=location,
        enabled=(state is None or _int(state, -1) == STATE_ENABLED) and not disabled,
        sideloaded=sideloaded,
        broad_hosts=sorted({h for h in hosts if is_broad_host(h)}),
        sensitive_apis=sorted(sensitive),
        flagged=flagged,
    )


class ChromeCollector:
    """Scans every local Chrome profile. See the module docstring for what is read and what never is."""

    name = SOURCE

    def __init__(self, user_data_dir: Path | None = None, check_latest_version: bool = True):
        self.user_data_dir = Path(user_data_dir) if user_data_dir is not None else None
        self.check_latest_version = check_latest_version

    def collect(self, ctx: ScanContext) -> CollectorResult:
        root = self.user_data_dir if self.user_data_dir is not None else default_user_data_dir(ctx.home)
        return _Scan(ctx, root, self.check_latest_version).run()


# --- one scan ---

class _UnknownFormat(Exception):
    """A Chrome file exists but lacks the tables or columns this collector knows."""


_READ_ERRORS = (sqlite3.Error, OSError, _UnknownFormat)


@dataclass
class _Credential:
    saved: int = 0
    flags: set[str] = field(default_factory=set)


@dataclass
class _Session:
    cookies: int = 0
    expires: float = 0.0
    last_access: float = 0.0


class _SitePermission(NamedTuple):
    setting: str  # key under profile.content_settings.exceptions
    exposure_type: str
    can: str  # completes "<n> sites ..."
    page: str  # chrome://settings/content/<page>
    action: str
    why: str
    sensitivity: float
    exploitability: float
    min_sites: int


SITE_PERMISSIONS = (
    _SitePermission(
        "media_stream_camera", "sites_with_camera_access", "can use your camera", "camera",
        "Remove camera access from sites you don't need it on",
        "These sites can turn on your camera without asking again.", 0.5, 0.3, 1),
    _SitePermission(
        "media_stream_mic", "sites_with_microphone_access", "can use your microphone", "microphone",
        "Remove microphone access from sites you don't need it on",
        "These sites can listen through your microphone without asking again.", 0.5, 0.3, 1),
    _SitePermission(
        "geolocation", "sites_with_location_access", "can see your location", "location",
        "Remove location access from sites you don't need it on",
        "These sites can see where you are without asking again.", 0.5, 0.3, 1),
    _SitePermission(
        "notifications", "sites_with_notifications", "can send you notifications", "notifications",
        "Block notifications from sites you don't need them from",
        "Scam sites use notifications to push fake virus alerts and ads.", 0.3, 0.4, 10),
)


class _Scan:
    """One run of the collector: accumulates the graph, findings and stats."""

    def __init__(self, ctx: ScanContext, root: Path, check_latest_version: bool):
        self.ctx = ctx
        self.root = root
        self.check_latest_version = check_latest_version
        self.now = float(ctx.clock())
        self.result = CollectorResult(SOURCE)
        self.graph = Graph()  # dedupes nodes and refuses edges to unknown nodes
        self.stats = dict.fromkeys(STAT_KEYS, 0)
        self.multi_profile = False

    def run(self) -> CollectorResult:
        result = self.result
        try:
            if not self.root.is_dir():
                result.status = SourceStatus.SKIPPED
                result.notes.append("Google Chrome wasn't found")
                return result
            local_state = self._read_json(self.root / "Local State", "Chrome's list of profiles",
                                          required=False)
            profiles = discover_profiles(self.root, local_state or {})
        except OSError as exc:
            denied = isinstance(exc, PermissionError)
            result.status = SourceStatus.PERMISSION_DENIED if denied else SourceStatus.ERROR
            result.notes.append(f"Couldn't open Chrome's profile folder ({_reason(exc)})")
            return result

        self.ctx.report(SOURCE, "profiles", profiles=len(profiles))
        version = self._installed_version()
        self.graph.add_node(Node(self.ctx.device_id, NodeType.DEVICE))
        self.graph.add_node(Node(BROWSER_NODE_ID, NodeType.BROWSER, "Google Chrome",
                                 {"version": version} if version else {}))
        self.graph.add_edge(Edge(BROWSER_NODE_ID, self.ctx.device_id, EdgeType.RUNS_ON))
        self.stats["profiles"] = len(profiles)
        self.multi_profile = len(profiles) > 1
        if not profiles:
            self._degrade("Chrome is installed but has no profiles to scan")
        for i, profile in enumerate(profiles, 1):
            self._scan_profile(profile)
            self.ctx.report(SOURCE, "profile", scanned=i, profiles=len(profiles))
        self._check_version(version)

        result.nodes = list(self.graph.nodes.values())
        result.edges = self.graph.edges
        result.stats = self.stats
        self.ctx.report(SOURCE, "done", profiles=len(profiles), findings=len(result.findings))
        return result

    # --- per profile ---

    def _scan_profile(self, p: ChromeProfile) -> None:
        prefs = self._read_json(p.path / "Preferences", f"the settings of Chrome profile '{p.dir_name}'")
        secure = self._read_json(p.path / "Secure Preferences",
                                 f"the protected settings of Chrome profile '{p.dir_name}'", required=False)
        # Chrome splits one preference tree over two files; extension settings
        # usually live in Secure Preferences, everything else in Preferences.
        merged = _deep_merge(prefs or {}, secure or {})

        attrs: dict[str, Any] = {"dir": p.dir_name}
        level = safe_browsing_level(merged) if prefs is not None else None
        if level:
            attrs["safe_browsing"] = level
        self.graph.add_node(Node(p.node_id, NodeType.BROWSER_PROFILE, p.label, attrs))
        self.graph.add_edge(Edge(self.ctx.device_id, p.node_id, EdgeType.CONTROLS))

        if level:
            self._safe_browsing(p, level)
        if prefs is not None or secure is not None:
            self._extensions(p, merged)
        if prefs is not None:
            self._site_permissions(p, merged)
        self._cookies(p)
        self._passwords(p)

    def _safe_browsing(self, p: ChromeProfile, level: str) -> None:
        evidence = {"profile": p.dir_name, "level": level}
        if level == "off":
            self._add(
                exposure_type="safe_browsing_off",
                title=f"Chrome won't warn you about dangerous sites or downloads{self._in(p)}",
                asset=p.node_id, sensitivity=0.8, breadth=Breadth.PUBLIC, exploitability=0.6,
                entry_points=(),  # a missing defense, not a way into the profile by itself
                remediation=Remediation("Turn on Safe Browsing", SECURITY_URL, Effort.LOW,
                                        "Choose Enhanced protection for the strongest setting."),
                why="With Safe Browsing off, Chrome doesn't block known phishing pages or malware.",
                evidence=evidence,
            )
        elif level == "standard":
            self._add(
                exposure_type="safe_browsing_standard",
                title=f"Chrome uses standard, not enhanced, protection against dangerous sites{self._in(p)}",
                asset=p.node_id, sensitivity=0.5, breadth=Breadth.PUBLIC, exploitability=0.2,
                entry_points=(),
                remediation=Remediation("Turn on Enhanced protection", SECURITY_URL, Effort.LOW),
                why="Enhanced protection checks pages and downloads in real time and catches new scams "
                    "sooner.",
                evidence=evidence,
            )

    def _extensions(self, p: ChromeProfile, prefs: dict) -> None:
        settings = _dict(_dict(prefs.get("extensions")).get("settings"))
        for ext_id in sorted(settings):
            ext = parse_extension(p.path, ext_id, _dict(settings[ext_id]))
            if ext is None:
                continue
            self.stats["extensions"] += 1
            if ext.enabled:  # a disabled extension can't run, so it gets neither node nor finding
                self._extension(p, ext)

    def _extension(self, p: ChromeProfile, ext: ChromeExtension) -> None:
        node_id = extension_node_id(ext.id)
        attrs: dict[str, Any] = {
            "version": ext.version, "sideloaded": ext.sideloaded, "broad_host_access": bool(ext.broad_hosts),
            "sensitive_apis": ext.sensitive_apis, "flagged": ext.flagged is not None,
        }
        if ext.flagged:
            attrs["flag_reason"] = ext.flagged
        self.graph.add_node(Node(node_id, NodeType.EXTENSION, ext.name, attrs))
        if ext.broad_hosts:
            self.graph.add_edge(Edge(node_id, p.node_id, EdgeType.HAS_ACCESS_TO, {"hosts": ext.broad_hosts}))

        name, where = ext.name, self._in(p)
        url = f"chrome://extensions/?id={ext.id}"
        detail = ("If Chrome says your organization installed it, ask whoever manages this Mac."
                  if ext.location in LOCATION_POLICY else "")
        evidence = {
            "profile": p.dir_name, "extension_id": ext.id, "version": ext.version,
            "from_web_store": not ext.sideloaded, "broad_hosts": ext.broad_hosts,
            "sensitive_apis": ext.sensitive_apis, "location": ext.location,
        }
        if ext.flagged:
            title, why, sensitivity, exploitability = {
                "malware": (f'Chrome flagged the "{name}" extension as malware',
                            "Malware extensions watch what you do in Chrome and steal sign-ins.", 1.0, 1.0),
                "security_vulnerability": (
                    f'Chrome flagged the "{name}" extension as unsafe',
                    "It has a known security flaw attackers can use to get into your browser.", 0.9, 0.9),
                "policy_violation": (
                    f'The "{name}" extension was removed from the Chrome Web Store',
                    "Google removed it for breaking Web Store rules, often for misusing data.", 0.9, 0.8),
                "potentially_unwanted": (
                    f'Chrome flagged the "{name}" extension as unwanted software',
                    "Unwanted software injects ads, tracks you or changes your settings.", 0.9, 0.8),
            }.get(ext.flagged, (f'Chrome flagged the "{name}" extension as harmful',
                                "Chrome found it harmful, and it can watch what you do in Chrome.", 0.9, 0.8))
            evidence["reason"] = ext.flagged
            self._add(
                exposure_type="malicious_extension", title=title + where, asset=node_id, key=p.dir_name,
                # PUBLIC: like a leaked password, the browser is already in an attacker's hands.
                sensitivity=sensitivity, breadth=Breadth.PUBLIC, exploitability=exploitability,
                remediation=Remediation(f'Remove the "{name}" extension', url, Effort.LOW, detail),
                why=why, evidence=evidence,
            )
        elif ext.broad_hosts or ext.sideloaded:
            if ext.broad_hosts:
                title = f'The "{name}" extension can read and change your data on all websites{where}'
                high = ext.sideloaded or bool(ext.sensitive_apis)
                sensitivity, exploitability = (0.9, 0.9) if high else (0.9, 0.5)
            else:
                title = f'The "{name}" extension wasn\'t installed from the Chrome Web Store{where}'
                sensitivity, exploitability = 0.7, 0.7
            if ext.broad_hosts and ext.sideloaded:
                why = "It can see everything you do on the web, and it didn't come from the Chrome Web Store."
            elif ext.broad_hosts and ext.sensitive_apis:
                why = ("It can see everything you do on the web and use powerful features "
                       f"({', '.join(ext.sensitive_apis)}); a bad update could take over your accounts.")
            elif ext.broad_hosts:
                why = ("It can see everything you do on the web; if it's sold or hijacked, an update could "
                       "steal data.")
            else:
                why = "Extensions from outside the Chrome Web Store aren't reviewed and often carry adware."
            self._add(
                exposure_type="risky_extension", title=title, asset=node_id, key=p.dir_name,
                sensitivity=sensitivity, breadth=Breadth.LOCAL, exploitability=exploitability,
                remediation=Remediation(f'Remove the "{name}" extension if you don\'t use it', url,
                                        Effort.LOW, detail),
                why=why, evidence=evidence,
            )
        else:
            return
        self.stats["risky_extensions"] += 1

    def _site_permissions(self, p: ChromeProfile, prefs: dict) -> None:
        exceptions = _dict(_dict(_dict(prefs.get("profile")).get("content_settings")).get("exceptions"))
        for perm in SITE_PERMISSIONS:
            sites = set()
            for pattern, raw in _dict(exceptions.get(perm.setting)).items():
                entry = _dict(raw)
                if _int(entry.get("setting"), 0) != 1:  # 1 allow, 2 block, 3 ask
                    continue
                expires = chrome_time_to_unix(entry.get("expiration"))
                if expires is not None and expires <= self.now:  # a grant that already ran out
                    continue
                sites.add(_site_origin(pattern))
            self.stats["site_permissions"] += len(sites)
            if not sites or len(sites) < perm.min_sites:
                continue
            ordered = sorted(sites)
            self._add(
                exposure_type=perm.exposure_type,
                title=f"{_count(len(ordered), 'site')} {perm.can}{self._in(p)}",
                asset=p.node_id, sensitivity=perm.sensitivity, breadth=Breadth.PEOPLE,
                exploitability=perm.exploitability,
                entry_points=(),  # the sites get the camera (or location), not the profile's passwords
                remediation=Remediation(perm.action, f"chrome://settings/content/{perm.page}",
                                        Effort.LOW if len(ordered) <= 3 else Effort.MEDIUM),
                why=perm.why,
                evidence={"profile": p.dir_name, "count": len(ordered), "sites": ordered[:EVIDENCE_SITES]},
            )

    def _cookies(self, p: ChromeProfile) -> None:
        path = next((c for c in (p.path / "Network" / "Cookies", p.path / "Cookies") if _present(c)), None)
        if path is None:
            return
        try:
            rows = _read_cookies(path)
        except _READ_ERRORS as exc:
            self._degrade(f"Couldn't read the cookies of Chrome profile '{p.dir_name}' ({_reason(exc)})")
            return
        sessions: dict[str, _Session] = {}
        for row in rows:
            self.stats["cookies"] += 1
            host = _text(row["host_key"])
            kind = classify_cookie(_text(row["name"]), host)
            if kind == "tracking":
                self.stats["tracking_cookies"] += 1  # a privacy matter, not account takeover: stats only
                continue
            if kind != "auth":
                continue
            self.stats["auth_cookies"] += 1
            expires = chrome_time_to_unix(row["expires_utc"])
            if expires is None or expires - self.now <= LONG_LIVED_AFTER:
                continue
            if any(row[c] is not None and not _int(row[c], 1) for c in ("is_persistent", "has_expires")):
                continue
            domain = registrable_domain(host)
            if not domain or is_ip(domain) or "." not in domain:  # local dev servers, routers
                continue
            s = sessions.setdefault(domain, _Session())
            s.cookies += 1
            s.expires = max(s.expires, expires)
            s.last_access = max(s.last_access, chrome_time_to_unix(row["last_access_utc"]) or 0.0)
        if sessions:
            self._sessions(p, sessions)

    def _sessions(self, p: ChromeProfile, sessions: dict[str, _Session]) -> None:
        self.stats["long_lived_session_domains"] += len(sessions)
        unused = sorted(d for d, s in sessions.items()
                        if s.last_access and self.now - s.last_access > UNUSED_AFTER)
        for domain, s in sorted(sessions.items()):
            self.graph.add_edge(Edge(p.node_id, self._service(domain), EdgeType.HAS_SESSION, {
                "cookies": s.cookies, "expires_in_days": int((s.expires - self.now) // DAY),
                "unused": domain in unused,
            }))
        domains = sorted(sessions)
        providers = sorted({identity_provider(d) for d in domains} - {None})
        n = len(domains)
        self._add(
            exposure_type="long_lived_sessions",
            title=f"{_count(n, 'site')} {'keeps' if n == 1 else 'keep'} you signed in for more than a month"
                  f"{self._in(p)}",
            asset=p.node_id, sensitivity=0.9 if providers else 0.6, breadth=Breadth.LOCAL,
            exploitability=0.45,
            remediation=Remediation("Sign out of sites you no longer use, or clear their cookies",
                                    ALL_SITES_URL, Effort.MEDIUM),
            why="Malware that copies browser cookies can use these sessions without your password or "
                "2-step verification.",
            evidence={
                "profile": p.dir_name, "count": n, "domains": domains[:EVIDENCE_DOMAINS],
                "unused_count": len(unused), "unused_domains": unused[:EVIDENCE_DOMAINS],
                "identity_providers": providers,
            },
        )

    def _passwords(self, p: ChromeProfile) -> None:
        creds: dict[str, _Credential] = {}
        for filename in LOGIN_DATABASES:
            path = p.path / filename
            if not _present(path):
                continue
            try:
                realms, issues = _read_logins(path)
            except _READ_ERRORS as exc:
                self._degrade(f"Couldn't read the saved passwords ({filename}) of Chrome profile "
                              f"'{p.dir_name}' ({_reason(exc)})")
                continue
            for realm in realms:
                self.stats["saved_passwords"] += 1
                domain = realm_domain(_text(realm))
                if domain:
                    creds.setdefault(domain, _Credential()).saved += 1
            for realm, insecurity_type, muted in issues:
                self.stats["insecure_credentials"] += 1
                if _int(muted, 0):  # the user dismissed this warning in Chrome
                    self.stats["muted"] += 1
                    continue
                flag = INSECURITY_TYPES.get(_int(insecurity_type, -1))
                domain = realm_domain(_text(realm))
                if flag and domain:
                    creds.setdefault(domain, _Credential()).flags.add(flag)
        if creds:
            self._credentials(p, creds)

    def _credentials(self, p: ChromeProfile, creds: dict[str, _Credential]) -> None:
        for domain, cred in sorted(creds.items()):
            cid = credential_node_id(p.dir_name, domain)
            attrs: dict[str, Any] = {flag: flag in cred.flags for flag in CREDENTIAL_FLAGS}
            attrs["saved"] = cred.saved
            self.graph.add_node(Node(cid, NodeType.CREDENTIAL, domain, attrs))
            self.graph.add_edge(Edge(p.node_id, cid, EdgeType.STORES))
            self.graph.add_edge(Edge(cid, self._service(domain), EdgeType.AUTHENTICATES))
        reused = sorted(d for d, c in creds.items() if "reused" in c.flags)
        for a, b in reuse_pairs([credential_node_id(p.dir_name, d) for d in reused]):
            self.graph.add_edge(Edge(a, b, EdgeType.REUSED_ACROSS, {"inferred": True}))
        weak = sorted(d for d, c in creds.items() if "weak" in c.flags)

        self._compromised(p, creds, "leaked", "leaked_password",
                          "Your password for {} was found in a data breach",
                          "Passwords for {} more sites were found in data breaches",
                          "Attackers trade breached passwords and try them on other sites automatically.")
        self._compromised(p, creds, "phished", "phished_password",
                          "You entered your {} password on a deceptive site",
                          "Passwords for {} more sites were entered on deceptive sites",
                          "You typed this password into a site Chrome flagged as a scam, so scammers "
                          "likely have it.")
        where = self._in(p)
        if reused:
            n = len(reused)
            self._add(
                exposure_type="reused_passwords",
                title=(f"Your password for {reused[0]} is also used on another site" if n == 1
                       else f"You reuse passwords across {n} sites") + where,
                asset=p.node_id, sensitivity=1.0 if _any_provider(reused) else 0.8, breadth=Breadth.PUBLIC,
                exploitability=0.6,
                entry_points=tuple(credential_node_id(p.dir_name, d) for d in reused),
                remediation=Remediation("Give each of these sites its own password", CHECKUP_URL,
                                        Effort.MEDIUM if n <= 5 else Effort.HIGH),
                why="When one of these sites is breached, attackers try the same password everywhere else.",
                evidence={"profile": p.dir_name, "count": n, "domains": reused[:EVIDENCE_DOMAINS]},
            )
        if weak:
            n = len(weak)
            self._add(
                exposure_type="weak_passwords",
                title=(f"Your password for {weak[0]} is easy to guess" if n == 1
                       else f"Passwords for {n} sites are easy to guess") + where,
                asset=p.node_id, sensitivity=0.8 if _any_provider(weak) else 0.6, breadth=Breadth.PUBLIC,
                exploitability=0.4,
                entry_points=tuple(credential_node_id(p.dir_name, d) for d in weak),
                remediation=Remediation("Replace weak passwords with strong ones Chrome suggests",
                                        CHECKUP_URL, Effort.MEDIUM if n <= 5 else Effort.HIGH),
                why="Short or common passwords can be guessed by automated tools.",
                evidence={"profile": p.dir_name, "count": n, "domains": weak[:EVIDENCE_DOMAINS]},
            )

    def _compromised(self, p: ChromeProfile, creds: dict[str, _Credential], flag: str, exposure_type: str,
                     one: str, more: str, why: str) -> None:
        """One finding per leaked (or phished) credential, identity providers first, the rest grouped."""
        domains = sorted((d for d, c in creds.items() if flag in c.flags), key=_identity_providers_first)
        for domain in domains[:INDIVIDUAL_PASSWORD_FINDINGS]:
            provider = identity_provider(domain)
            evidence = {"profile": p.dir_name, "domain": domain, "saved": creds[domain].saved}
            if provider:
                evidence["identity_provider"] = provider
            self._add(
                exposure_type=exposure_type, title=one.format(domain) + self._in(p),
                asset=credential_node_id(p.dir_name, domain),
                sensitivity=1.0 if provider else 0.8, breadth=Breadth.PUBLIC, exploitability=1.0,
                remediation=Remediation(f"Change your password for {domain}", CHECKUP_URL, Effort.MEDIUM),
                why=why, evidence=evidence,
            )
        rest = domains[INDIVIDUAL_PASSWORD_FINDINGS:]
        if rest:
            self._add(
                exposure_type=exposure_type, title=more.format(len(rest)) + self._in(p), asset=p.node_id,
                sensitivity=1.0 if _any_provider(rest) else 0.8, breadth=Breadth.PUBLIC, exploitability=1.0,
                entry_points=tuple(credential_node_id(p.dir_name, d) for d in rest),
                remediation=Remediation("Change the passwords listed in Chrome's Password Checkup",
                                        CHECKUP_URL, Effort.HIGH),
                why=why,
                evidence={"profile": p.dir_name, "count": len(rest), "domains": rest[:EVIDENCE_DOMAINS]},
            )

    # --- version ---

    def _installed_version(self) -> str | None:
        try:
            text = (self.root / "Last Version").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        return text if parse_version(text) else None

    def _check_version(self, installed: str | None) -> None:
        if not self.check_latest_version:
            self.result.notes.append("Didn't check whether Chrome is up to date (the online check is off)")
            return
        if installed is None:
            self._degrade("Couldn't tell which Chrome version is installed, so the update check was skipped")
            return
        self.ctx.report(SOURCE, "version")
        latest = self._latest_version()
        current = parse_version(installed)
        if latest is None or current is None:
            return
        latest_tuple, latest_text = latest
        self.graph.nodes[BROWSER_NODE_ID].attrs["latest_version"] = latest_text
        if current >= latest_tuple:
            return
        majors = latest_tuple[0] - current[0]
        high = majors >= 2
        if majors:
            title = f"Chrome is out of date (version {current[0]}; the latest is {latest_tuple[0]})"
        else:
            title = "Chrome is missing the latest security update"
        self._add(
            exposure_type="chrome_outdated", title=title, asset=BROWSER_NODE_ID,
            sensitivity=0.8 if high else 0.7, breadth=Breadth.PUBLIC, exploitability=0.6 if high else 0.4,
            remediation=Remediation("Update Chrome and relaunch it", UPDATE_URL, Effort.LOW,
                                    "Chrome downloads updates by itself but applies them only after a "
                                    "relaunch."),
            why="Updates fix security holes that malicious websites can use to attack your computer.",
            evidence={"installed": installed, "latest": latest_text, "majors_behind": majors},
        )

    def _latest_version(self) -> tuple[tuple[int, ...], str] | None:
        """Newest stable version from Google's public API. The request carries nothing about the user."""
        what = "Couldn't check whether Chrome is up to date"
        try:
            resp = self.ctx.http("GET", VERSION_URL)
        except (OSError, http.client.HTTPException):
            self._degrade(f"{what} (Google's version service couldn't be reached)")
            return None
        if not resp.ok:
            self._degrade(f"{what} (Google's version service answered HTTP {resp.status})")
            return None
        try:
            data = resp.json()
        except (ValueError, RecursionError):
            data = None
        best: tuple[tuple[int, ...], str] | None = None
        for item in _list(_dict(data).get("versions")):
            text = _dict(item).get("version")
            parsed = parse_version(text)
            if parsed is not None and (best is None or parsed > best[0]):
                best = (parsed, text.strip())
        if best is None:
            self._degrade(f"{what} (unexpected answer from Google's version service)")
        return best

    # --- helpers ---

    def _service(self, domain: str) -> str:
        sid = service_node_id(domain)
        self.graph.add_node(Node(sid, NodeType.SERVICE_ACCOUNT, registrable_domain(domain)))
        return sid

    def _in(self, p: ChromeProfile) -> str:
        """Names the profile in titles, but only when there is more than one."""
        return f' (Chrome profile "{p.label}")' if self.multi_profile else ""

    def _add(self, **fields: Any) -> None:
        self.result.findings.append(Finding(source=SOURCE, **fields))

    def _degrade(self, note: str) -> None:
        self.result.degrade(note)

    def _read_json(self, path: Path, what: str, required: bool = True) -> dict | None:
        try:
            data = json.loads(path.read_bytes())
        except FileNotFoundError:
            if required:
                self._degrade(f"Couldn't read {what} (the file is missing)")
            return None
        except (OSError, ValueError, RecursionError) as exc:
            self._degrade(f"Couldn't read {what} ({_reason(exc)})")
            return None
        if not isinstance(data, dict):
            self._degrade(f"Couldn't read {what} (unrecognized format)")
            return None
        return data


# --- database access ---

@contextmanager
def open_chrome_db(path: Path) -> Iterator[sqlite3.Connection]:
    """A private, query-only copy of a Chrome database whose secret columns always read as NULL."""
    with open_sqlite_copy(path) as conn:
        conn.set_authorizer(_hide_secrets)
        yield conn


def _hide_secrets(action: int, _table: str | None, column: str | None, _db: str | None,
                  _source: str | None) -> int:
    if action == sqlite3.SQLITE_READ and (column or "").lower() in SECRET_COLUMNS:
        return sqlite3.SQLITE_IGNORE  # the column reads as NULL
    return sqlite3.SQLITE_OK


def _read_cookies(path: Path) -> list[dict[str, Any]]:
    with open_chrome_db(path) as conn:
        present = table_columns(conn, "cookies")
        if not {"host_key", "name"} <= present:
            raise _UnknownFormat("cookies")
        # Column names come from the constants above, never from the database.
        select = ", ".join(_column_or_null(c, present, COOKIE_COLUMN_ALIASES) for c in COOKIE_COLUMNS)
        rows = conn.execute(f"SELECT {select} FROM cookies").fetchall()
    return [dict(zip(COOKIE_COLUMNS, row, strict=True)) for row in rows]


def _read_logins(path: Path) -> tuple[list[Any], list[tuple[Any, Any, Any]]]:
    """Signon realms of saved logins (not "never save" entries) and Chrome's password-check rows."""
    with open_chrome_db(path) as conn:
        logins = table_columns(conn, "logins")
        if "signon_realm" not in logins:
            raise _UnknownFormat("logins")
        where = " WHERE blacklisted_by_user = 0" if "blacklisted_by_user" in logins else ""
        realms = [row[0] for row in conn.execute(f"SELECT signon_realm FROM logins{where}")]

        issues: list[tuple[Any, Any, Any]] = []
        insecure = table_columns(conn, "insecure_credentials")
        legacy = table_columns(conn, "compromised_credentials")
        if insecure:
            if not {"parent_id", "insecurity_type"} <= insecure or "id" not in logins:
                raise _UnknownFormat("insecure_credentials")
            muted = "i.is_muted" if "is_muted" in insecure else "0"
            issues = [tuple(r) for r in conn.execute(
                f"SELECT l.signon_realm, i.insecurity_type, {muted} "
                "FROM insecure_credentials i JOIN logins l ON l.id = i.parent_id")]
        elif legacy:  # before Chrome keyed these rows to logins; never touch its username column
            realm = "signon_realm" if "signon_realm" in legacy else "url" if "url" in legacy else None
            if realm is None or "compromise_type" not in legacy:
                raise _UnknownFormat("compromised_credentials")
            muted = "is_muted" if "is_muted" in legacy else "0"
            issues = [tuple(r) for r in conn.execute(
                f"SELECT {realm}, compromise_type, {muted} FROM compromised_credentials")]
    return realms, issues


def _column_or_null(column: str, present: set[str], aliases: dict[str, str]) -> str:
    if column in present:
        return column
    alias = aliases.get(column)
    return alias if alias in present else "NULL"


# --- extension files (only inside the profile's own Extensions folder) ---

def _extension_dir(profile_dir: Path, entry: dict) -> Path | None:
    rel = entry.get("path")
    if not isinstance(rel, str) or not rel or Path(rel).is_absolute():
        return None  # unpacked extensions live elsewhere on disk; their manifest is in the prefs
    try:
        base = (profile_dir / "Extensions").resolve()
        target = (base / rel).resolve()
    except (OSError, RuntimeError):
        return None
    return target if base in target.parents else None


def _manifest_on_disk(profile_dir: Path, entry: dict) -> dict:
    folder = _extension_dir(profile_dir, entry)
    return _dict(_load_json(folder / "manifest.json")) if folder else {}


def _extension_name(profile_dir: Path, entry: dict, manifest: dict, ext_id: str) -> str:
    """The manifest name, resolving `__MSG_key__` placeholders from the extension's locale files."""
    name = _label(manifest.get("name"))
    match = re.fullmatch(r"__MSG_(\w+)__", name)
    if not match:
        return name or ext_id
    folder = _extension_dir(profile_dir, entry)
    if folder is None:
        return ext_id
    key = match.group(1).lower()
    for locale in dict.fromkeys((manifest.get("default_locale"), "en", "en_US")):
        if not isinstance(locale, str) or not _LOCALE.fullmatch(locale):
            continue
        for k, v in _dict(_load_json(folder / "_locales" / locale / "messages.json")).items():
            message = _label(_dict(v).get("message"))
            if k.lower() == key and message:
                return message
    return ext_id


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return None


# --- small tolerant helpers: Chrome's files are input, not trusted structure ---

def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _names(value: Any) -> list[str]:
    """Strings in a permission list; parameterized entries such as {"socket": [...]} give their key."""
    out: list[str] = []
    for item in _list(value):
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            out.extend(k for k in item if isinstance(k, str))
    return out


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return ""


def _label(value: Any, limit: int = 80) -> str:
    """A display name from a file anyone on the machine could write: one line, printable, bounded."""
    text = " ".join("".join(c for c in _text(value) if c.isprintable() or c.isspace()).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _int(value: Any, default: int = 0) -> int:
    if isinstance(value, int):  # bool included
        return int(value)
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else default
    if isinstance(value, (str, bytes)):
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _any_provider(domains: list[str]) -> bool:
    return any(identity_provider(d) for d in domains)


def _identity_providers_first(domain: str) -> tuple[bool, str]:
    return (identity_provider(domain) is None, domain)


def _site_origin(pattern: str) -> str:
    """`https://meet.example.com:443,*` → `https://meet.example.com`."""
    primary = str(pattern).split(",", 1)[0].strip()
    for scheme, port in (("https://", ":443"), ("http://", ":80")):
        if primary.startswith(scheme) and primary.endswith(port):
            return primary[: -len(port)]
    return primary


def _is_host_pattern(permission: str) -> bool:
    return permission == "<all_urls>" or "://" in permission


def _plain_name(name: Any) -> bool:
    """A single folder name: Local State is input, so no separators or '..'."""
    return (isinstance(name, str) and name not in ("", ".", "..")
            and not any(c in name for c in ("/", "\\", "\x00")))


def _profile_order(name: str) -> tuple[int, int, str]:
    if name == "Default":
        return (0, 0, name)
    match = re.fullmatch(r"Profile (\d+)", name)
    return (1, int(match.group(1)), name) if match else (2, 0, name)


def _is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _present(path: Path) -> bool:
    """Whether a file exists; unreadable counts as present, so reading it reports the problem."""
    try:
        return path.is_file()
    except PermissionError:
        return True
    except OSError:
        return False


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in override.items():
        out[k] = _deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def _reason(exc: BaseException) -> str:
    """A plain reason for a note. Never the exception text, which can contain paths and names."""
    if isinstance(exc, PermissionError):
        return "permission denied"
    if isinstance(exc, FileNotFoundError):
        return "the file is missing"
    if isinstance(exc, _UnknownFormat):
        return "unrecognized format"
    if isinstance(exc, sqlite3.Error):
        return "the database may be damaged"
    if isinstance(exc, (ValueError, RecursionError)):
        return "the file may be damaged"
    return "read error"
