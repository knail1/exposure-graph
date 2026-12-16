"""Synthetic scan results for the UI's demo mode (`exposure-graph ui --demo`) and for tests.

Everything here is made up and built in memory: nothing on this Mac is read, no network
request is made, and the Keychain is never touched. The person is Jordan Avery, with a
Google account (jordan.avery@example.com: Gmail and Drive) and a Microsoft work account
(j.avery@example.com: OneDrive). Addresses are on example.com or *.example; the services
are well-known public sites, as real collectors report them, plus a few made-up *.example
ones.

The results mirror what each real collector produces (node ids, attributes, exposure types,
titles, scores, fixes and entry points), so every part of the UI and the backend shows
something realistic. Drive and OneDrive go further: their results come from the collectors'
own `assess()` over a synthetic file listing, exactly as a real scan would build them.

The story the attack paths tell:
- Chrome saved a password for quickprint.example that turned up in a data breach (and
  quickprint.example sent a breach notice). It's the same password as the one saved for
  google.com, and the Google account controls the mailbox and Drive.
- The mailbox can reset 19 accounts, among them the Microsoft account, which owns a
  OneDrive where payroll is shared with the whole organization. All mail is also
  forwarded to an old mailbox elsewhere, and a tax return in Drive is public to anyone
  with the link.
- FileVault is off on this Mac, where Chrome runs and where iCloud Drive keeps an SSH key
  and a password export. A sideloaded extension can read the Chrome profile.

`after_fixes=True` is the rescan a week later, after the top fixes: the breached password
was changed, link sharing on the tax return was turned off, FileVault was turned on and
forwarding was turned off. The waiting security updates were installed (a macOS upgrade is
still offered, so that finding drops from high to medium), and Screen Sharing was turned on
in the meantime, which is new.
"""

from __future__ import annotations

import copy
import hashlib
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Iterable, Sequence

from .auth import google, microsoft
from .auth.accounts import Account
from .classify.domains import identity_provider
from .classify.files import FileSensitivity, classify_file
from .collectors.chrome import (
    ALL_SITES_URL, BROWSER_NODE_ID, CHECKUP_URL, SECURITY_URL, UPDATE_URL, credential_node_id,
    extension_node_id, reuse_pairs,
)
from .collectors.gdrive import (
    FOLDER_MIME, AccountScan, CloudCollector, CloudItem, GoogleDriveCollector, assess, drive_item, merge,
)
from .collectors.gdrive import STAT_KEYS as CLOUD_STAT_KEYS
from .collectors.gmail_findings import (
    BREACH_QUERY, DOCUMENT_ATTACHMENTS_QUERY, EXECUTABLE_ATTACHMENTS_QUERY, MICROSOFT_ACTIVITY_URL,
    SECRET_ATTACHMENTS_QUERY, SENSITIVE_MAIL_QUERIES, external_mailbox_id, gmail_search_url,
    gmail_settings_url,
)
from .collectors.icloud import REMEDIATION_ACTION, REMEDIATION_DETAIL, SHARING_NOTE, file_node_id
from .collectors.macos import (
    LOCK_SCREEN_URL, LOGIN_ITEMS_URL, NETWORK_URL, PRIVACY_SECURITY_URL, SHARING_URL, SOFTWARE_UPDATE_URL,
    WAYS_IN,
)
from .collectors.onedrive import OneDriveCollector, graph_grant, graph_item, scope_grant
from .graph.model import Edge, EdgeType, Node, NodeType
from .model import Breadth, CollectorResult, Effort, Finding, Remediation, ScanContext, SourceStatus
from .report.profile import build_profile
from .scan import new_scan_id

DEMO_DEVICE_ID = "device:demo"
SOURCES = ("macos", "chrome", "icloud", "gmail", "gdrive", "onedrive")  # the standard order

GOOGLE_EMAIL = "jordan.avery@example.com"
GOOGLE_SUB = "104729384756102938475"
MICROSOFT_EMAIL = "j.avery@example.com"
MICROSOFT_SUB = "mQ7v2KpX9cLr4TzN8bWf1sYh6dGu3EaJ0oViRkCxPnS"
GOOGLE_ACCOUNT_ID = f"email:google:{GOOGLE_SUB}"
MICROSOFT_ACCOUNT_ID = f"email:microsoft:{MICROSOFT_SUB}"
FORWARD_TO = "javery.old@mailhaven.example"
BREACHED_SITE = "quickprint.example"
# When the demo accounts were connected: fixed, since demo_accounts() takes no clock.
GOOGLE_ADDED_AT = 1_764_684_000.0  # 2025-12-02
MICROSOFT_ADDED_AT = 1_764_772_200.0  # 2025-12-03

DAY = 86_400
HISTORY_GAP = 7 * DAY  # between the two scans demo_history() returns


# --- made-up ids and times ---------------------------------------------------------------

_HEX = "0123456789abcdef"
_DIGITS = "0123456789"
_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_EXTENSION_LETTERS = "abcdefghijklmnop"  # Chrome extension ids use a-p only


def _token(seed: str, length: int, alphabet: str) -> str:
    """A made-up id shaped like a provider's: the same seed always gives the same id."""
    out = ""
    block = 0
    while len(out) < length:
        digest = hashlib.sha256(f"exposure-graph demo|{seed}|{block}".encode()).digest()
        out += "".join(alphabet[b % len(alphabet)] for b in digest)
        block += 1
    return out[:length]


def _message_ids(seed: str, n: int) -> list[str]:
    return [_token(f"{seed}:{i}", 16, _HEX) for i in range(min(n, 50))]


def _ago(now: int, days: float) -> int:
    return now - int(days * DAY)


def _rfc3339(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _iso_date(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).date().isoformat()


# --- macOS ---------------------------------------------------------------------------------

_UPDATE_STEPS = ("Open System Settings > General > Software Update and install the updates. "
                 "Save your work first if a restart is needed.")
_CAMERA_PANE_URL = "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"
# Apps in the user's privacy database (bundle id → permissions). The system database needs
# Full Disk Access, which the demo Mac hasn't granted.
_CAMERA_MIC_APPS = (
    ("com.google.Chrome", ("camera", "microphone")),
    ("com.hnc.Discord", ("microphone",)),
    ("com.microsoft.teams2", ("camera", "microphone")),
    ("com.obsproject.obs-studio", ("camera",)),
    ("com.tinyspeck.slackmacgap", ("microphone",)),
    ("us.zoom.xos", ("camera", "microphone")),
)
_LAUNCH_LABEL = "example.quickprint.agent"
_LAUNCH_PLIST = f"~/Library/LaunchAgents/{_LAUNCH_LABEL}.plist"
_XPROTECT_DAYS = 74
_MAC_NOTES = (
    "Full Disk Access isn't granted, so some app privacy permissions weren't checked",
    "Login items weren't listed because that needs an administrator; startup agents and daemons were "
    "still checked",
)
# Which progress stage of the macOS scan makes each finding.
_MAC_STAGE = {
    "filevault_off": "settings", "firewall_off": "settings", "remote_login_on": "settings",
    "screen_sharing_on": "settings", "screen_lock_delay_long": "settings",
    "auto_security_updates_off": "settings", "os_updates_pending": "updates", "xprotect_stale": "updates",
    "apps_with_camera_or_mic": "privacy", "suspicious_launch_item": "startup_items",
}


def _mac(exposure_type: str, key: str, title: str, why: str, risk: tuple[float, float], fix: Remediation,
         evidence: dict) -> Finding:
    sensitivity, exploitability = risk
    return Finding(
        source="macos", exposure_type=exposure_type, title=title, asset=DEMO_DEVICE_ID,
        sensitivity=sensitivity, breadth=Breadth.LOCAL, exploitability=exploitability,
        remediation=fix, why=why, evidence=evidence, key=key,
        entry_points=None if exposure_type in WAYS_IN else (),
    )


def _macos(now: int, fixed: bool) -> CollectorResult:
    os_version = "15.7.2" if fixed else "15.7.1"
    xprotect_date = _iso_date(_ago(now, _XPROTECT_DAYS))
    device = {
        "os": "macOS", "os_version": os_version, "filevault": "on" if fixed else "off", "gatekeeper": True,
        "sip": "enabled", "firewall": "off", "remote_login": True, "screen_sharing": fixed,
        "screen_lock_delay": 3600, "guest_account": False, "auto_login": False,
        "auto_security_updates": False, "xprotect_updated": xprotect_date, "xprotect_version": "5287",
        "mdm_enrolled": False,
    }
    findings: list[Finding] = []
    if not fixed:
        findings.append(_mac(
            "filevault_off", "filevault", "Your disk isn't encrypted",
            "Anyone who gets hold of this Mac can read your files without knowing your password.", (0.9, 0.9),
            Remediation("Turn on FileVault", PRIVACY_SECURITY_URL, Effort.MEDIUM,
                        "Open System Settings > Privacy & Security, scroll to FileVault and click Turn On. "
                        "Keep the recovery key somewhere safe away from this Mac. Encryption runs in the "
                        "background."),
            {"state": "off"}))
    findings.append(_mac(
        "firewall_off", "firewall", "The firewall is off",
        "Apps and sharing services on this Mac accept connections from anyone on the same network, such "
        "as public Wi-Fi.", (0.5, 0.3),
        Remediation("Turn on the firewall", NETWORK_URL, Effort.LOW,
                    "Open System Settings > Network > Firewall and turn it on."),
        {"state": "off"}))
    findings.append(_mac(
        "remote_login_on", "remote_login", "Remote login is turned on",
        "Anyone who can reach this Mac over the network can try to sign in with a password.", (0.8, 0.5),
        Remediation("Turn off Remote Login if you don't use it", SHARING_URL, Effort.LOW,
                    "Open System Settings > General > Sharing and turn off Remote Login. If you need it, "
                    "allow only specific users and sign in with SSH keys instead of passwords."),
        {"service": "com.openssh.sshd"}))
    if fixed:  # turned on during the week, for remote help
        findings.append(_mac(
            "screen_sharing_on", "screen_sharing", "Screen sharing is turned on",
            "Someone on your network who knows an account password can see and control this Mac.",
            (0.8, 0.5),
            Remediation("Turn off Screen Sharing if you don't use it", SHARING_URL, Effort.LOW,
                        "Open System Settings > General > Sharing and turn off Screen Sharing."),
            {"service": "com.apple.screensharing"}))
    findings.append(_mac(
        "screen_lock_delay_long", "screen_lock", "Your Mac waits 1 hour before asking for a password",
        "Someone who wakes your Mac within that time gets in without a password.", (0.5, 0.4),
        Remediation("Require a password immediately after the screen saver starts or the display turns "
                    "off", LOCK_SCREEN_URL, Effort.LOW,
                    "Open System Settings > Lock Screen and set \"Require password after screen saver "
                    "begins or display is turned off\" to Immediately."),
        {"delay_seconds": 3600}))
    findings.append(_mac(
        "auto_security_updates_off", "auto_updates", "Automatic security fixes are turned off",
        "Apple's urgent security fixes and malware definitions won't install on their own.", (0.8, 0.5),
        Remediation("Turn on automatic security responses and system files", SOFTWARE_UPDATE_URL, Effort.LOW,
                    "Open System Settings > General > Software Update, click the info button next to "
                    "Automatic Updates, and turn on \"Check for updates\" and \"Install Security Responses "
                    "and system files\"."),
        {"check_for_updates": True, "security_responses": True, "system_data_files": False}))
    if fixed:  # the security updates are in; only the next major version is still offered
        updates = ["macOS Tahoe 26.1"]
        findings.append(_mac(
            "os_updates_pending", "os_updates", "A newer version of macOS is available",
            "Only the newest version of macOS gets every security fix.", (0.6, 0.6),
            Remediation("Upgrade macOS when you're ready", SOFTWARE_UPDATE_URL, Effort.HIGH,
                        "Open System Settings > General > Software Update and choose Upgrade Now. A major "
                        "upgrade can take an hour; check that the apps you rely on support it first."),
            {"count": 1, "security": 0, "updates": updates, "restart_required": True,
             "os_version": os_version}))
    else:
        # Only the Sequoia update counts as a security fix: Safari is an app update and Tahoe an upgrade.
        updates = ["macOS Sequoia 15.7.2", "Safari 26.1", "macOS Tahoe 26.1"]
        findings.append(_mac(
            "os_updates_pending", "os_updates", "A security update is waiting to be installed",
            "Updates close security holes that attackers already know about.", (0.9, 0.8),
            Remediation("Install the waiting updates", SOFTWARE_UPDATE_URL, Effort.MEDIUM, _UPDATE_STEPS),
            {"count": 3, "security": 1, "updates": updates, "restart_required": True,
             "os_version": os_version}))
    findings.append(_mac(
        "xprotect_stale", "xprotect", f"Malware protection hasn't updated in {_XPROTECT_DAYS} days",
        "Apple's built-in malware definitions (XProtect) are out of date, so newer malware may not be "
        "recognized.", (0.7, 0.6),
        Remediation("Turn on automatic installation of security responses and system files",
                    SOFTWARE_UPDATE_URL, Effort.LOW,
                    "Open System Settings > General > Software Update, click the info button next to "
                    "Automatic Updates, and turn on \"Install Security Responses and system files\". Your "
                    "Mac then fetches new definitions on its own, usually within a day."),
        {"days_since_update": _XPROTECT_DAYS, "last_update": xprotect_date, "version": "5287"}))

    apps = sorted(bundle for bundle, _ in _CAMERA_MIC_APPS)
    findings.append(_mac(
        "apps_with_camera_or_mic", "camera_microphone", f"{len(apps)} apps can use your camera or microphone",
        "These apps can turn on the camera or microphone whenever they run.", (0.5, 0.3),
        Remediation("Remove camera and microphone access from apps that don't need it", _CAMERA_PANE_URL,
                    Effort.MEDIUM,
                    "Open System Settings > Privacy & Security > Camera, then Microphone, and turn off apps "
                    "you don't use for calls or recording."),
        {"count": len(apps), "apps": apps,
         "camera": sorted(b for b, perms in _CAMERA_MIC_APPS if "camera" in perms),
         "microphone": sorted(b for b, perms in _CAMERA_MIC_APPS if "microphone" in perms)}))
    findings.append(_mac(
        "suspicious_launch_item", _LAUNCH_LABEL,
        f"A startup item points to a program that no longer exists ({_LAUNCH_LABEL})",
        "Nothing runs now, but whatever is later put at that path would start automatically.", (0.5, 0.4),
        Remediation("Delete this leftover startup item", LOGIN_ITEMS_URL, Effort.MEDIUM,
                    "Open System Settings > General > Login Items & Extensions and turn off anything you "
                    "don't recognize under \"Allow in the Background\". To remove it for good, delete "
                    f"{_LAUNCH_PLIST} and restart your Mac."),
        {"label": _LAUNCH_LABEL, "kind": "user agent", "plist": _LAUNCH_PLIST,
         "program": "/Applications/QuickPrint.app/Contents/MacOS/QuickPrint Agent",
         "reasons": ["missing_program"], "signed": None, "run_at_load": True, "keep_alive": False,
         "disabled": False}))

    nodes = [Node(DEMO_DEVICE_ID, NodeType.DEVICE, "This Mac", device)]
    nodes += [Node(f"app:{bundle}", NodeType.APP, bundle) for bundle in apps]
    edges = [Edge(f"app:{bundle}", DEMO_DEVICE_ID, EdgeType.GRANTED, {"permissions": sorted(perms)})
             for bundle, perms in sorted(_CAMERA_MIC_APPS)]
    stats = {
        "updates_pending": len(updates), "needs_full_disk_access": 1,
        "privacy_grants": sum(len(perms) for _, perms in _CAMERA_MIC_APPS),
        "apps_with_permissions": len(apps),
        "launch_items": 7, "launch_items_skipped": 0, "launch_items_suspicious": 1, "codesign_checks": 4,
        "profiles_installed": 0, "apps_found": 38, "apps_assessed": 38, "apps_rejected": 0,
        "checks_run": 16, "checks_skipped": 1,
    }
    result = CollectorResult("macos", findings=findings, nodes=nodes, edges=edges, stats=stats)
    for note in _MAC_NOTES:
        result.degrade(note)
    return result


# --- Chrome --------------------------------------------------------------------------------

_PROFILE_DIR = "Default"
_PROFILE_ID = f"browser_profile:chrome:{_PROFILE_DIR}"
_PROFILE_LABEL = "Jordan"
_CHROME_VERSION = "143.0.7499.110"
_CHROME_LATEST = "143.0.7499.170"


@dataclass(frozen=True)
class _Extension:
    name: str
    version: str
    location: int  # Chrome's ManifestLocation: 1 Web Store, 2 installed by another app
    sideloaded: bool
    broad_hosts: tuple[str, ...] = ()
    sensitive_apis: tuple[str, ...] = ()

    @property
    def id(self) -> str:
        return _token(f"extension:{self.name}", 32, _EXTENSION_LETTERS)


_EXTENSIONS = (
    # Put there by the QuickPrint installer, outside the Chrome Web Store.
    _Extension("QuickPrint Helper", "3.2.1", 2, True, ("<all_urls>",), ("cookies", "webRequest")),
    _Extension("Calm Reading Mode", "1.8.0", 1, False),
    _Extension("Unit Converter Mini", "0.9.4", 1, False),
)
# Saved passwords: domain, Chrome's warnings on it, logins saved. In the rescan the breached
# password has been changed to a new, unique one.
_SAVED_PASSWORDS = (
    ("airbnb.com", (), 1),
    ("amazon.com", ("weak",), 1),
    ("dropbox.com", ("reused",), 1),
    ("figma.com", (), 1),
    ("gamevault.example", ("weak",), 1),
    ("github.com", (), 1),
    ("google.com", ("reused",), 2),
    ("linkedin.com", ("reused",), 1),
    ("netflix.com", ("weak",), 1),
    ("oldforum.example", ("reused",), 1),
    ("paypal.com", (), 1),
    (BREACHED_SITE, ("leaked", "reused"), 1),
    ("spotify.com", ("reused",), 2),
)
# Sign-ins that outlive a month: domain, auth cookies, days until they expire, unused for 90+ days.
_LONG_SESSIONS = (
    ("amazon.com", 3, 364, False),
    ("dropbox.com", 2, 179, False),
    ("figma.com", 2, 89, False),
    ("github.com", 2, 364, False),
    ("google.com", 6, 395, False),
    ("linkedin.com", 2, 364, False),
    ("oldforum.example", 1, 3285, True),
    ("slack.com", 2, 364, False),
    ("spotify.com", 1, 364, False),
)
_CAMERA_SITES = ("https://meet.google.com", "https://teams.microsoft.com", "https://zoom.us")
_NOTIFICATION_SITES = 6  # fewer than the 10 a finding needs


def _providers(domains: Iterable[str]) -> list[str]:
    return sorted({identity_provider(d) for d in domains} - {None})


def _chrome(now: int, fixed: bool) -> CollectorResult:
    nodes: dict[str, Node] = {}
    edges: list[Edge] = []
    findings: list[Finding] = []

    def node(n: Node) -> str:
        nodes.setdefault(n.id, n)
        return n.id

    def service(domain: str) -> str:
        return node(Node(f"service:{domain}", NodeType.SERVICE_ACCOUNT, domain))

    def add(**fields) -> None:
        findings.append(Finding(source="chrome", **fields))

    node(Node(DEMO_DEVICE_ID, NodeType.DEVICE))
    node(Node(BROWSER_NODE_ID, NodeType.BROWSER, "Google Chrome",
              {"version": _CHROME_VERSION, "latest_version": _CHROME_LATEST}))
    edges.append(Edge(BROWSER_NODE_ID, DEMO_DEVICE_ID, EdgeType.RUNS_ON))
    node(Node(_PROFILE_ID, NodeType.BROWSER_PROFILE, _PROFILE_LABEL,
              {"dir": _PROFILE_DIR, "safe_browsing": "standard"}))
    edges.append(Edge(DEMO_DEVICE_ID, _PROFILE_ID, EdgeType.CONTROLS))

    add(exposure_type="safe_browsing_standard",
        title="Chrome uses standard, not enhanced, protection against dangerous sites",
        asset=_PROFILE_ID, sensitivity=0.5, breadth=Breadth.PUBLIC, exploitability=0.2, entry_points=(),
        remediation=Remediation("Turn on Enhanced protection", SECURITY_URL, Effort.LOW),
        why="Enhanced protection checks pages and downloads in real time and catches new scams sooner.",
        evidence={"profile": _PROFILE_DIR, "level": "standard"})

    for ext in sorted(_EXTENSIONS, key=lambda e: e.id):
        ext_node = node(Node(extension_node_id(ext.id), NodeType.EXTENSION, ext.name, {
            "version": ext.version, "sideloaded": ext.sideloaded, "broad_host_access": bool(ext.broad_hosts),
            "sensitive_apis": list(ext.sensitive_apis), "flagged": False,
        }))
        if not ext.broad_hosts:
            continue
        edges.append(Edge(ext_node, _PROFILE_ID, EdgeType.HAS_ACCESS_TO, {"hosts": list(ext.broad_hosts)}))
        add(exposure_type="risky_extension",
            title=f'The "{ext.name}" extension can read and change your data on all websites',
            asset=ext_node, key=_PROFILE_DIR, sensitivity=0.9, breadth=Breadth.LOCAL, exploitability=0.9,
            remediation=Remediation(f'Remove the "{ext.name}" extension if you don\'t use it',
                                    f"chrome://extensions/?id={ext.id}", Effort.LOW, ""),
            why="It can see everything you do on the web, and it didn't come from the Chrome Web Store.",
            evidence={"profile": _PROFILE_DIR, "extension_id": ext.id, "version": ext.version,
                      "from_web_store": not ext.sideloaded, "broad_hosts": list(ext.broad_hosts),
                      "sensitive_apis": list(ext.sensitive_apis), "location": ext.location})

    add(exposure_type="sites_with_camera_access", title=f"{len(_CAMERA_SITES)} sites can use your camera",
        asset=_PROFILE_ID, sensitivity=0.5, breadth=Breadth.PEOPLE, exploitability=0.3, entry_points=(),
        remediation=Remediation("Remove camera access from sites you don't need it on",
                                "chrome://settings/content/camera", Effort.LOW),
        why="These sites can turn on your camera without asking again.",
        evidence={"profile": _PROFILE_DIR, "count": len(_CAMERA_SITES), "sites": list(_CAMERA_SITES)})

    for domain, cookies, expires_in, unused in _LONG_SESSIONS:
        edges.append(Edge(_PROFILE_ID, service(domain), EdgeType.HAS_SESSION,
                          {"cookies": cookies, "expires_in_days": expires_in, "unused": unused}))
    sessions = sorted(d for d, *_ in _LONG_SESSIONS)
    unused_domains = sorted(d for d, _, _, unused in _LONG_SESSIONS if unused)
    add(exposure_type="long_lived_sessions",
        title=f"{len(sessions)} sites keep you signed in for more than a month",
        asset=_PROFILE_ID, sensitivity=0.9 if _providers(sessions) else 0.6, breadth=Breadth.LOCAL,
        exploitability=0.45,
        remediation=Remediation("Sign out of sites you no longer use, or clear their cookies", ALL_SITES_URL,
                                Effort.MEDIUM),
        why="Malware that copies browser cookies can use these sessions without your password or 2-step "
            "verification.",
        evidence={"profile": _PROFILE_DIR, "count": len(sessions), "domains": sessions,
                  "unused_count": len(unused_domains), "unused_domains": unused_domains,
                  "identity_providers": _providers(sessions)})

    flags = {d: set(f) - ({"leaked", "reused"} if fixed and d == BREACHED_SITE else set())
             for d, f, _ in _SAVED_PASSWORDS}
    for domain, _, saved in _SAVED_PASSWORDS:
        cid = node(Node(credential_node_id(_PROFILE_DIR, domain), NodeType.CREDENTIAL, domain, {
            "leaked": "leaked" in flags[domain], "phished": False, "weak": "weak" in flags[domain],
            "reused": "reused" in flags[domain], "saved": saved,
        }))
        edges.append(Edge(_PROFILE_ID, cid, EdgeType.STORES))
        edges.append(Edge(cid, service(domain), EdgeType.AUTHENTICATES))
    reused = sorted(d for d, f in flags.items() if "reused" in f)
    weak = sorted(d for d, f in flags.items() if "weak" in f)
    edges += [Edge(a, b, EdgeType.REUSED_ACROSS, {"inferred": True})
              for a, b in reuse_pairs([credential_node_id(_PROFILE_DIR, d) for d in reused])]

    saved_logins = {d: n for d, _, n in _SAVED_PASSWORDS}
    for domain in sorted(d for d, f in flags.items() if "leaked" in f):
        add(exposure_type="leaked_password", title=f"Your password for {domain} was found in a data breach",
            asset=credential_node_id(_PROFILE_DIR, domain), sensitivity=1.0 if _providers([domain]) else 0.8,
            breadth=Breadth.PUBLIC, exploitability=1.0,
            remediation=Remediation(f"Change your password for {domain}", CHECKUP_URL, Effort.MEDIUM),
            why="Attackers trade breached passwords and try them on other sites automatically.",
            evidence={"profile": _PROFILE_DIR, "domain": domain, "saved": saved_logins[domain]})
    add(exposure_type="reused_passwords", title=f"You reuse passwords across {len(reused)} sites",
        asset=_PROFILE_ID, sensitivity=1.0 if _providers(reused) else 0.8,
        breadth=Breadth.PUBLIC, exploitability=0.6,
        entry_points=tuple(credential_node_id(_PROFILE_DIR, d) for d in reused),
        remediation=Remediation("Give each of these sites its own password", CHECKUP_URL,
                                Effort.MEDIUM if len(reused) <= 5 else Effort.HIGH),
        why="When one of these sites is breached, attackers try the same password everywhere else.",
        evidence={"profile": _PROFILE_DIR, "count": len(reused), "domains": reused})
    add(exposure_type="weak_passwords", title=f"Passwords for {len(weak)} sites are easy to guess",
        asset=_PROFILE_ID, sensitivity=0.8 if _providers(weak) else 0.6, breadth=Breadth.PUBLIC,
        exploitability=0.4,
        entry_points=tuple(credential_node_id(_PROFILE_DIR, d) for d in weak),
        remediation=Remediation("Replace weak passwords with strong ones Chrome suggests", CHECKUP_URL,
                                Effort.MEDIUM),
        why="Short or common passwords can be guessed by automated tools.",
        evidence={"profile": _PROFILE_DIR, "count": len(weak), "domains": weak})

    add(exposure_type="chrome_outdated", title="Chrome is missing the latest security update",
        asset=BROWSER_NODE_ID, sensitivity=0.7, breadth=Breadth.PUBLIC, exploitability=0.4,
        remediation=Remediation("Update Chrome and relaunch it", UPDATE_URL, Effort.LOW,
                                "Chrome downloads updates by itself but applies them only after a relaunch."),
        why="Updates fix security holes that malicious websites can use to attack your computer.",
        evidence={"installed": _CHROME_VERSION, "latest": _CHROME_LATEST, "majors_behind": 0})

    insecure = sum(len(f) for f in flags.values())
    stats = {
        "profiles": 1, "cookies": 2841, "auth_cookies": 96, "long_lived_session_domains": len(sessions),
        "tracking_cookies": 1210, "saved_passwords": sum(s for *_, s in _SAVED_PASSWORDS),
        "insecure_credentials": insecure + 1, "muted": 1,  # one weak-password warning was dismissed
        "extensions": len(_EXTENSIONS), "risky_extensions": 1,
        "site_permissions": len(_CAMERA_SITES) + _NOTIFICATION_SITES,
    }
    return CollectorResult("chrome", findings=findings, nodes=list(nodes.values()), edges=edges, stats=stats)


# --- iCloud Drive --------------------------------------------------------------------------

# Path in iCloud Drive, offloaded from this Mac, size and days since modified. A file with no
# size is an older-style placeholder (".W-2.pdf.icloud"), which says nothing about the file.
_ICLOUD_FILES = (
    ("Desktop/id_ed25519", False, 411, 412),
    ("Documents/Bank statement - March.pdf", True, 184_320, 262),
    ("Documents/Passwords export.csv", False, 18_944, 530),
    ("Documents/Scans/Passport scan.jpg", False, 2_457_600, 911),
    ("Documents/Taxes/W-2.pdf", True, None, None),
)
# Finding group (by file label, first match wins): exposure type, exploitability, nouns, why.
_ICLOUD_GROUPS = (
    ("secret", "secrets_in_icloud", 0.7, ("file with passwords or keys", "files with passwords or keys"),
     "Anyone who gets into your Apple Account, or any device signed in to it, can copy these and use them "
     "to get into your other accounts."),
    ("identity", "sensitive_documents_in_icloud", 0.75, ("identity document", "identity documents"),
     "ID and passport scans are what identity thieves need, and these are only as safe as your Apple "
     "Account."),
    ("financial", "sensitive_documents_in_icloud", 0.7,
     ("tax or financial document", "tax or financial documents"),
     "Tax and bank records give away account numbers and income, and these are only as safe as your Apple "
     "Account."),
    ("medical", "sensitive_documents_in_icloud", 0.7, ("medical document", "medical documents"),
     "Medical records are private and can't be taken back once out, and these are only as safe as your "
     "Apple Account."),
)


def _icloud(now: int, fixed: bool) -> CollectorResult:
    stats = {"files": 3842, "sensitive": len(_ICLOUD_FILES), "offloaded": 611, "skipped_dirs": 1}
    result = CollectorResult("icloud", stats=stats)
    result.notes.append(SHARING_NOTE)
    result.nodes.append(Node(DEMO_DEVICE_ID, NodeType.DEVICE))
    groups: dict[str, list[tuple[str, FileSensitivity, bool]]] = {}
    for rel, offloaded, size, days in _ICLOUD_FILES:
        sensitivity = classify_file(rel)
        attrs: dict = {"sensitivity": sensitivity.score, "labels": list(sensitivity.labels),
                       "breadth": Breadth.PRIVATE.value, "offloaded": offloaded}
        if size is not None:
            attrs["size"] = size
            attrs["modified"] = float(_ago(now, days))
        nid = file_node_id(rel)
        result.nodes.append(Node(nid, NodeType.FILE, rel, attrs))
        result.edges.append(Edge(DEMO_DEVICE_ID, nid, EdgeType.CONTROLS))
        group = next((g[0] for g in _ICLOUD_GROUPS if g[0] in sensitivity.labels), None)
        if group:
            groups.setdefault(group, []).append((rel, sensitivity, offloaded))
    for key, exposure_type, exploitability, (one, many), why in _ICLOUD_GROUPS:
        members = groups.get(key)
        if not members:
            continue
        n = len(members)
        result.findings.append(Finding(
            source="icloud", exposure_type=exposure_type,
            title=f"{n} {one if n == 1 else many} {'is' if n == 1 else 'are'} stored in iCloud Drive",
            asset=DEMO_DEVICE_ID,
            sensitivity=1.0 if key == "secret" else max(s.score for _, s, _ in members),
            breadth=Breadth.PRIVATE, exploitability=exploitability,
            remediation=Remediation(REMEDIATION_ACTION, None, Effort.MEDIUM, REMEDIATION_DETAIL),
            why=why,
            evidence={"count": n, "paths": sorted(rel for rel, _, _ in members), "more": 0,
                      "labels": sorted({label for _, s, _ in members for label in s.labels}),
                      "offloaded": sum(1 for *_, off in members if off)},
            key=key,
        ))
    return result


# --- Gmail ---------------------------------------------------------------------------------

# Accounts the mailbox can reset: domain, kinds of account mail, messages, and first and last
# seen in days ago. Four haven't written in over two years (dormant). google.com isn't here:
# Gmail never lists the mailbox's own provider as an account it can reset.
_MAIL_SERVICES = (
    ("airbnb.com", ("purchase", "signup"), 14, 1460, 95),
    ("amazon.com", ("password_reset", "purchase", "security_notice"), 212, 2900, 2),
    ("dropbox.com", ("account_notice", "signup"), 31, 2500, 40),
    ("etsy.com", ("purchase", "signup"), 18, 1700, 120),
    ("figma.com", ("login_code", "signup"), 22, 700, 9),
    ("gamevault.example", ("purchase", "signup"), 11, 3300, 820),
    ("github.com", ("login_code", "security_notice", "signup"), 88, 2100, 3),
    ("linkedin.com", ("account_notice", "password_reset", "signup"), 64, 3000, 20),
    ("microsoft.com", ("account_notice", "security_notice", "suspicious_activity"), 19, 600, 6),
    ("netflix.com", ("account_notice", "purchase"), 41, 2200, 33),
    ("oldforum.example", ("password_reset", "signup"), 6, 4200, 1100),
    ("paypal.com", ("purchase", "security_notice"), 120, 3100, 11),
    ("photoshare.example", ("account_notice", "signup"), 4, 3900, 950),
    (BREACHED_SITE, ("breach_notice", "purchase", "signup"), 9, 1300, 45),
    ("slack.com", ("login_code", "signup"), 25, 800, 5),
    ("spotify.com", ("password_reset", "purchase", "signup"), 57, 2600, 15),
    ("travelpoints.example", ("purchase", "signup"), 8, 3500, 1300),
    ("uber.com", ("purchase",), 73, 1900, 21),
    ("zoom.us", ("account_notice", "signup"), 12, 900, 60),
)
_DORMANT_DAYS = 730
_MESSAGES_SCANNED = 1843
_SPAM_LAST_YEAR = 214
# category, estimated emails, sensitivity, what they look like they contain
_SENSITIVE_MAIL = (
    ("financial", 46, 0.8, "bank statements, tax forms or payslips"),
    ("credentials", 12, 1.0, "passwords, login details or recovery codes"),
)
# Mail posing as PayPal and Microsoft from unrelated domains, and a look-alike of amazon.com.
_PHISHING_SENDERS = ("account-verify.example", "arnazon.example", "secure-billing-center.example")


def _gmail(now: int, fixed: bool) -> CollectorResult:
    mailbox = GOOGLE_ACCOUNT_ID
    nodes = [Node(mailbox, NodeType.EMAIL_ACCOUNT, GOOGLE_EMAIL, {"provider": "google"})]
    edges: list[Edge] = []
    findings: list[Finding] = []

    def finding(**fields) -> None:
        findings.append(Finding(source="gmail", **fields))

    def search(query: str) -> str:
        return gmail_search_url(GOOGLE_EMAIL, query)

    services = []
    for domain, categories, messages, first, last in _MAIL_SERVICES:
        first_seen, last_seen = _ago(now, first), _ago(now, last)
        edges.append(Edge(mailbox, f"service:{domain}", EdgeType.RECOVERS, {
            "categories": sorted(categories), "messages": messages, "first_seen": first_seen,
            "last_seen": last_seen,
        }))
        services.append(Node(f"service:{domain}", NodeType.SERVICE_ACCOUNT, domain, {
            "messages": messages, "categories": sorted(categories), "dormant": last > _DORMANT_DAYS,
            "first_seen": first_seen, "last_seen": last_seen,
        }))

    alerts = [_ago(now, days) for days in (6, 23, 51)]
    finding(
        exposure_type="recent_security_alerts", asset="service:microsoft.com", key=mailbox,
        title=f"{len(alerts)} security alerts from microsoft.com in the last 90 days",
        why="Sign-ins and password changes you don't recognize are often the first sign someone else is in.",
        sensitivity=0.8, breadth=Breadth.PRIVATE, exploitability=0.9,
        evidence={"service": "microsoft.com", "alerts": len(alerts), "warnings": True, "latest": max(alerts),
                  "message_ids": _message_ids("alerts:microsoft.com", len(alerts))},
        remediation=Remediation("Check that these sign-ins and changes were you", MICROSOFT_ACTIVITY_URL,
                                Effort.LOW,
                                "If any weren't, change the password now and sign out of other sessions."))
    finding(
        exposure_type="breach_notice", asset=f"service:{BREACHED_SITE}", key=mailbox,
        title=f"{BREACHED_SITE} sent you a data breach notice",
        why="Data from a breach is used to break into that account and anywhere the password was reused.",
        sensitivity=0.7, breadth=Breadth.PUBLIC, exploitability=0.6,
        evidence={"service": BREACHED_SITE, "notices": 1, "latest": _ago(now, 45),
                  "message_ids": _message_ids(f"breach:{BREACHED_SITE}", 1)},
        remediation=Remediation(
            f"Change your {BREACHED_SITE} password and turn on two-step verification",
            search(f"from:{BREACHED_SITE} " + BREACH_QUERY), Effort.MEDIUM,
            "Read the notice to see what was exposed. Go to the site by typing its address rather than "
            "following links in email, and change the password anywhere else you used it."))

    dormant = sorted((s for s in _MAIL_SERVICES if s[4] > _DORMANT_DAYS), key=lambda s: -s[4])
    finding(
        exposure_type="dormant_accounts", asset=mailbox,
        title=f"{len(dormant)} accounts you haven't used in over 2 years",
        why="Old accounts still hold your data and often a reused password; their breaches go unnoticed.",
        sensitivity=0.4, breadth=Breadth.PUBLIC, exploitability=min(0.5, 0.15 + 0.015 * len(dormant)),
        entry_points=tuple(f"service:{s[0]}" for s in dormant),
        evidence={"count": len(dormant), "domains": [s[0] for s in dormant],
                  "oldest_last_seen": _ago(now, dormant[0][4])},
        remediation=Remediation(
            "Close accounts you no longer use", None, Effort.HIGH,
            "Sign in to each service and delete the account, or at least change its password and remove "
            "saved cards."))

    for category, n, sensitivity, what in _SENSITIVE_MAIL:
        finding(
            exposure_type="sensitive_mail", asset=mailbox, key=category,
            title=f"About {n} emails look like they contain {what}",
            why="Anyone who gets into this mailbox can find these with one search.",
            sensitivity=sensitivity, breadth=Breadth.PRIVATE, exploitability=0.7 if n >= 10 else 0.5,
            evidence={"category": category, "estimated_count": n,
                      "message_ids": _message_ids(f"sensitive:{category}", n)},
            remediation=Remediation("Delete these emails or move what you need to encrypted storage",
                                    search(SENSITIVE_MAIL_QUERIES[category]), Effort.MEDIUM))

    senders = sorted(_PHISHING_SENDERS)
    finding(
        exposure_type="phishing_exposure", asset=mailbox, title="7 emails in your mailbox look like phishing",
        why="They pose as companies you know; one click on a fake sign-in page gives that account away.",
        sensitivity=0.7, breadth=Breadth.PRIVATE, exploitability=0.5,
        evidence={"suspicious_messages": 7, "impersonation": 4, "lookalike": 3,
                  "brands": ["microsoft", "paypal"], "imitated_domains": ["amazon.com"], "senders": senders,
                  "message_ids": _message_ids("phishing", 7), "spam_last_year": _SPAM_LAST_YEAR},
        remediation=Remediation(
            "Report these as phishing and delete them", search("from:(" + " OR ".join(senders) + ")"),
            Effort.LOW,
            "Open each one and choose More, then Report phishing. Don't click links or open attachments "
            "in them."))

    # What's exposed is the attachment in other people's mailboxes, not a way into this one.
    finding(
        exposure_type="executable_attachments", asset=mailbox, entry_points=(),
        title="About 3 emails have programs or scripts attached",
        why="Opening an attached program or script is one of the most common ways malware gets in.",
        sensitivity=0.8, breadth=Breadth.PRIVATE, exploitability=0.9,
        evidence={"estimated_count": 3, "message_ids": _message_ids("attachments:executable", 3)},
        remediation=Remediation("Delete emails with program or script attachments you don't need",
                                search(EXECUTABLE_ATTACHMENTS_QUERY), Effort.LOW))
    finding(
        exposure_type="secret_attachments", asset=mailbox, entry_points=(),
        title="About 2 emails have keys, certificates or password-vault files attached",
        why="These files unlock other systems for anyone in the thread or anyone who gets into this "
            "mailbox.",
        sensitivity=1.0, breadth=Breadth.PEOPLE, exploitability=0.7,
        evidence={"estimated_count": 2, "message_ids": _message_ids("attachments:secret", 2)},
        remediation=Remediation("Delete these attachments and replace the keys or passwords in them",
                                search(SECRET_ATTACHMENTS_QUERY), Effort.MEDIUM,
                                "Rotate any key, certificate or VPN profile that was emailed, then delete "
                                "the emails, including from Sent."))
    finding(
        exposure_type="sensitive_document_attachments", asset=mailbox, entry_points=(),
        title="About 9 emails have identity or financial documents attached",
        why="Copies of passports, licenses, tax returns and statements are what identity thieves look for.",
        sensitivity=0.8, breadth=Breadth.PEOPLE, exploitability=0.4,
        evidence={"estimated_count": 9, "message_ids": _message_ids("attachments:documents", 9)},
        remediation=Remediation("Delete these emails or move the documents to encrypted storage",
                                search(DOCUMENT_ATTACHMENTS_QUERY), Effort.MEDIUM))

    if not fixed:
        external = external_mailbox_id(FORWARD_TO)
        nodes.append(Node(external, NodeType.EXTERNAL_MAILBOX, FORWARD_TO))
        edges.append(Edge(external, mailbox, EdgeType.RECEIVES_MAIL_OF, {"via": ["auto_forwarding"]}))
        finding(
            exposure_type="auto_forwarding_on", asset=mailbox, key=external, entry_points=(external,),
            title=f"All your mail is automatically forwarded to {FORWARD_TO}",
            why="Every email, password resets included, also goes there; whoever reads it can take over.",
            sensitivity=1.0, breadth=Breadth.PEOPLE, exploitability=0.9,
            evidence={"forward_to": FORWARD_TO, "disposition": "leaveInInbox", "originals_hidden": False,
                      "verification_status": "accepted", "with_hiding_filter": False},
            remediation=Remediation(
                "Turn off automatic forwarding unless you set it up and still need it",
                gmail_settings_url(GOOGLE_EMAIL, "fwdandpop"), Effort.LOW,
                "In Gmail settings, open Forwarding and POP/IMAP, choose Disable forwarding, and remove "
                "addresses you don't recognize. If you didn't set it up, change your Google password too."))

    stats = {
        "accounts_scanned": 1, "messages_scanned": _MESSAGES_SCANNED, "services_found": len(_MAIL_SERVICES),
        "dormant": len(dormant), "breach_notices": 1, "security_alerts": len(alerts),
        "sensitive_mail": sum(n for _, n, _, _ in _SENSITIVE_MAIL), "spam_last_year": _SPAM_LAST_YEAR,
        "suspicious_messages": 7, "forwarding_rules": 0 if fixed else 1,
    }
    # Service nodes come last, as the collector adds them once every mailbox is read.
    return CollectorResult("gmail", findings=findings, nodes=nodes + services, edges=edges, stats=stats)


# --- Google Drive and OneDrive -------------------------------------------------------------
# A synthetic listing goes through the collectors' own parsing and assess(), as in a real scan.

_MIME = {
    "pdf": "application/pdf",
    "jpg": "image/jpeg",
    "txt": "text/plain",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}
_DRIVE_ROOT = "0AKdemoRootFolderUk9PVA"
# name, folder it's in, size (None for a folder), days since modified, days since you opened it,
# who else can open it ("anyone" with the link, or an address).
_DRIVE_ITEMS = (
    ("Taxes", None, None, 400, 30, ()),
    ("Tax return - signed copy.pdf", "Taxes", 1_048_576, 230, 30, ("anyone",)),
    ("W-2.pdf", "Taxes", 96_256, 240, 200, ()),
    ("Passport - Jordan Avery.pdf", None, 2_201_600, 180, 180, ("sam.rivera@example.com",)),
    ("Recovery codes.txt", None, 1_024, 610, 300, ()),
    ("Garden plan.docx", None, 24_576, 40, 12, ("anyone",)),
    ("Recipe ideas.docx", None, 18_432, 1100, 800, ("anyone",)),
    ("Team offsite photos", None, None, 200, 150, ("anyone",)),
    ("Wedding budget.xlsx", None, 31_744, 900, 700, ("casey.morgan@example.com",)),
)
_FIXED_LINK = "Tax return - signed copy.pdf"  # its link sharing is off in the rescan
# The rest of the drive only adds to the counts: 1,831 plain files and folders nobody else can
# open, and 37 files other people shared with you.
_DRIVE_MORE = {"files": 1790 + 37, "folders": 41, "owned": 1831, "shared_with_me": 37}

# name, folder it's in, size (None for a folder), days since modified, OneDrive's sharing
# summary (None: not shared).
_ONEDRIVE_ITEMS = (
    ("Finance", None, None, 300, None),
    ("Payroll - all staff.xlsx", "Finance", 88_064, 20, "organization"),
    ("Customer list.xlsx", None, 412_672, 75, "users"),
    ("Project plan.docx", None, 57_344, 12, "users"),
    ("Signed lease.pdf", None, 3_145_728, 400, None),
)
_ONEDRIVE_MORE = {"files": 600, "folders": 51, "owned": 651}


def _drive_id(name: str) -> str:
    return "1" + _token(f"gdrive:{name}", 32, _BASE62)


def _onedrive_id(name: str) -> str:
    return "01" + _token(f"onedrive:{name}", 32, _UPPER)


def _mime(name: str) -> str:
    return _MIME[name.rsplit(".", 1)[1]]


def _ignore_progress(listed: int) -> None:
    pass


def _cloud_result(collector: CloudCollector, account: Account, items: dict[str, CloudItem], now: int,
                  more: dict[str, int], notes: Sequence[str] = ()) -> CollectorResult:
    """What CloudCollector.collect returns for one account whose listing is already read."""
    result = CollectorResult(collector.name, stats=dict.fromkeys(CLOUD_STAT_KEYS, 0))
    scan = AccountScan(account=account, client=None, now=float(now), result=result, report=_ignore_progress)
    for note in notes:
        scan.degrade(note)
    node = Node(f"email:{collector.provider}:{account.sub}", NodeType.EMAIL_ACCOUNT, account.email,
                {"provider": collector.provider})
    merge(result, assess(items, account, node, collector.wording(scan), float(now)))
    for key, n in more.items():
        result.stats[key] += n
    collector.finish(result, [SourceStatus.PARTIAL if scan.degraded else SourceStatus.OK])
    return result


def _gdrive(now: int, fixed: bool) -> CollectorResult:
    owner = {"id": _token(f"drive:{GOOGLE_EMAIL}", 20, _DIGITS), "type": "user", "role": "owner",
             "emailAddress": GOOGLE_EMAIL}
    anyone = {"id": "anyoneWithLink", "type": "anyone", "role": "reader", "allowFileDiscovery": False}
    items: dict[str, CloudItem] = {}
    for name, parent, size, modified, viewed, shared_with in _DRIVE_ITEMS:
        fid = _drive_id(name)
        perms = [owner]
        for who in shared_with:
            if who != "anyone":
                perms.append({"id": _token(f"drive:{who}", 20, _DIGITS), "type": "user", "role": "writer",
                              "emailAddress": who})
            elif not (fixed and name == _FIXED_LINK):
                perms.append(anyone)
        raw = {
            "id": fid, "name": name, "mimeType": FOLDER_MIME if size is None else _mime(name),
            "modifiedTime": _rfc3339(_ago(now, modified)), "viewedByMeTime": _rfc3339(_ago(now, viewed)),
            "ownedByMe": True, "shared": len(perms) > 1,
            "webViewLink": (f"https://drive.google.com/drive/folders/{fid}" if size is None
                            else f"https://drive.google.com/file/d/{fid}/view?usp=drivesdk"),
            "parents": [_drive_id(parent) if parent else _DRIVE_ROOT],
            "permissions": perms,
        }
        if size is not None:
            raw["size"] = str(size)
        item = drive_item(raw, GOOGLE_EMAIL, float(now))
        if item is not None:
            items[item.id] = item
    return _cloud_result(GoogleDriveCollector([]), _google_account(), items, now, _DRIVE_MORE)


def _onedrive(now: int, fixed: bool) -> CollectorResult:
    owner = {"id": _token(f"onedrive:{MICROSOFT_EMAIL}", 24, _BASE62), "roles": ["owner"],
             "grantedToV2": {"user": {"email": MICROSOFT_EMAIL, "displayName": "Jordan Avery"}}}
    org_link = {"id": _token("onedrive:payroll link", 24, _BASE62), "roles": ["read"],
                "link": {"scope": "organization", "type": "view"}}
    colleague = {"id": _token("onedrive:alex.chen", 24, _BASE62), "roles": ["write"],
                 "grantedToV2": {"user": {"email": "alex.chen@example.com", "displayName": "Alex Chen"}}}
    # What the permissions call returned. For "Customer list.xlsx" it answered HTTP 403, so that
    # item is judged from OneDrive's sharing summary.
    permissions = {"Payroll - all staff.xlsx": [owner, org_link], "Project plan.docx": [owner, colleague]}
    items: dict[str, CloudItem] = {}
    unreadable = 0
    for name, parent, size, modified, scope in _ONEDRIVE_ITEMS:
        raw: dict = {"id": _onedrive_id(name), "name": name,
                     "lastModifiedDateTime": _rfc3339(_ago(now, modified)),
                     "parentReference": {"id": _onedrive_id(parent or "root")}}
        if size is None:
            raw["folder"] = {"childCount": 1}
        else:
            raw |= {"size": size, "file": {"mimeType": _mime(name)}}
        if scope:
            raw["shared"] = {"scope": scope, "sharedDateTime": _rfc3339(_ago(now, min(modified, 60)))}
        item = graph_item(raw)
        if item.shared_scope is not None:  # as OneDriveCollector.enrich does
            if name in permissions:
                item.grants = [g for g in (graph_grant(item.id, p, MICROSOFT_EMAIL, float(now))
                                           for p in permissions[name]) if g]
            else:
                item.grants = [scope_grant(item.id, item.shared_scope)]
                unreadable += 1
        items[item.id] = item
    note = (f"Couldn't read sharing details for {unreadable} item{'s' if unreadable != 1 else ''} in "
            f"{MICROSOFT_EMAIL}'s OneDrive (HTTP 403); they were judged from OneDrive's sharing summary.")
    return _cloud_result(OneDriveCollector([]), _microsoft_account(), items, now, _ONEDRIVE_MORE, [note])


# --- accounts ------------------------------------------------------------------------------


def _google_account() -> Account:
    return Account("google", GOOGLE_EMAIL, GOOGLE_SUB, list(google.scopes_for(("gmail", "drive"))),
                   GOOGLE_ADDED_AT)


def _microsoft_account() -> Account:
    return Account("microsoft", MICROSOFT_EMAIL, MICROSOFT_SUB, list(microsoft.DEFAULT_SCOPES),
                   MICROSOFT_ADDED_AT)


def demo_accounts() -> list[Account]:
    """The connected accounts: Google (Gmail and Drive) and Microsoft (OneDrive files)."""
    return [_google_account(), _microsoft_account()]


# --- results, history and collectors -------------------------------------------------------

_BUILDERS: dict[str, Callable[[int, bool], CollectorResult]] = {
    "macos": _macos, "chrome": _chrome, "icloud": _icloud, "gmail": _gmail, "gdrive": _gdrive,
    "onedrive": _onedrive,
}


def demo_results(now: float, *, after_fixes: bool = False) -> list[CollectorResult]:
    """One result per source, in the standard order. The same `now` always gives the same results."""
    t = int(now)
    return [_BUILDERS[source](t, after_fixes) for source in SOURCES]


def demo_history(now: float) -> list[dict]:
    """Two exposure profiles, oldest first: a scan a week ago and the rescan after the top fixes."""
    before_at = now - HISTORY_GAP
    before = build_profile(demo_results(before_at), scan_id=new_scan_id(before_at), created_at=before_at)
    after = build_profile(demo_results(now, after_fixes=True), scan_id=new_scan_id(now), created_at=now,
                          previous=before)
    return [before, after]


class DemoCollector:
    """Stands in for a real collector: reports a few progress stages, then returns its synthetic result.

    Sleeps `delay` seconds before each stage and before returning, so a scan in the UI takes
    a moment, like a real one. `collect` returns a deep copy, so callers may change it freely.
    """

    def __init__(self, result: CollectorResult, stages: Sequence[tuple[str, dict[str, int]]], *,
                 delay: float = 0.0, sleep: Callable[[float], None] = time.sleep):
        self.name = result.source
        self.delay = delay
        self._result = result
        self._stages = [(stage, dict(counts)) for stage, counts in stages]
        self._sleep = sleep

    def collect(self, ctx: ScanContext) -> CollectorResult:
        for stage, counts in self._stages:
            self._pause()
            ctx.report(self.name, stage, **counts)
        self._pause()
        return copy.deepcopy(self._result)

    def _pause(self) -> None:
        if self.delay > 0:
            self._sleep(self.delay)


# The macOS collector's stages, in order, and checks_run after each (16 of its 17 checks: the OS version
# first, then 9 settings, 2 update checks, privacy, launch items (login items need an administrator, see
# _MAC_NOTES), profiles and apps), as collectors/macos.py reports them.
_MAC_STAGES = (("settings", 10), ("updates", 12), ("privacy", 13), ("startup_items", 14), ("profiles", 15),
               ("apps", 16))


def _stages(result: CollectorResult) -> list[tuple[str, dict[str, int]]]:
    """Progress a real scan of this source would report, in the same order with the same stage names.

    scan.run_collectors adds "starting" before these and its own "done" after them; the macOS, Chrome
    and Gmail collectors also end with a "done" of their own, as the real ones do.
    """
    s = result.stats
    if result.source == "macos":
        out = []
        for i, (stage, checks_run) in enumerate(_MAC_STAGES):
            so_far = {name for name, _ in _MAC_STAGES[:i + 1]}
            findings = sum(1 for f in result.findings if _MAC_STAGE.get(f.exposure_type) in so_far)
            out.append((stage, {"checks_run": checks_run, "findings": findings}))
        return out + [("done", {"findings": len(result.findings)})]
    if result.source == "chrome":
        profiles = s["profiles"]
        return [("profiles", {"profiles": profiles}),
                *[("profile", {"scanned": i, "profiles": profiles}) for i in range(1, profiles + 1)],
                ("version", {}), ("done", {"profiles": profiles, "findings": len(result.findings)})]
    if result.source == "icloud":
        return [("walking", {"files": n}) for n in range(1000, s["files"] + 1, 1000)]
    if result.source == "gmail":
        found = {"messages": s["messages_scanned"], "accounts_found": s["services_found"]}
        return [("listing", {"messages": 0, "accounts_found": 0}),
                ("classifying", {"messages": 1000, "accounts_found": 12}),
                ("classifying", found), ("done", found)]
    listed = s["files"] + s["folders"]
    if result.source == "gdrive":
        return [("listing", {"files": 1000}), ("listing", {"files": listed})]
    shared = sum(1 for *_, scope in _ONEDRIVE_ITEMS if scope)
    return [("listing", {"files": 500}), ("listing", {"files": listed}), ("permissions", {"checked": shared})]


def demo_collectors(
    *,
    now: float,
    after_fixes: bool = False,
    delay: float = 0.0,
    sources: Iterable[str] | None = None,
) -> list[DemoCollector]:
    """Collectors that replay demo_results(now) with progress events, in the standard source order."""
    wanted = set(SOURCES if sources is None else sources)
    unknown = wanted - set(SOURCES)
    if unknown:
        raise ValueError(f"unknown demo source(s): {', '.join(sorted(unknown))}")
    t = int(now)
    return [DemoCollector(result, _stages(result), delay=delay)
            for result in (_BUILDERS[source](t, after_fixes) for source in SOURCES if source in wanted)]
