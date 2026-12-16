"""macOS device-posture collector (README §4, todo.md Phase 1).

Reads what macOS reports about the Mac the scan runs on: update level,
automatic security updates, disk encryption (FileVault), app checks
(Gatekeeper), System Integrity Protection, the application firewall, malware
definition freshness (XProtect), app privacy permissions (TCC), startup items,
configuration profiles, unsigned apps, Remote Login and Screen Sharing, screen
lock, the guest account and automatic login.

Rules this module keeps:
- Read-only and metadata only. Usernames (such as the automatic-login user or
  the name `profiles` prints), file contents and secrets never reach a finding,
  node, edge, stat or note. Paths inside the home folder are stored as `~/...`
  and other users' folders as `/Users/<user>/...`.
- Every command goes through `ctx.runner`, and every file is read below the
  constructor's `root`, so tests run on synthetic output and a tmp_path tree.
- A command or file that is unavailable, or output that isn't recognized,
  degrades the result with a plain-language note and the scan goes on; it is
  never turned into a finding. Only programming errors propagate. Without
  `sw_vers` (Linux, any non-Mac) the result is SKIPPED.

Two checks need more than a normal user has:
- App privacy permissions live in the TCC databases, which only a process with
  Full Disk Access can read. Without it the check degrades with a note and
  `stats["needs_full_disk_access"]` is set so the caller can guide the grant.
- `sfltool dumpbtm` (login items) needs an administrator. Run by a normal user
  it waits on an authorization prompt, so by default it only runs as root.

Output formats were checked against macOS 26 where a command runs without
admin rights; the variants handled are listed in each parser's docstring.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import posixpath
import re
import sqlite3
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from ..graph.model import Edge, EdgeType, Node, NodeType
from ..model import Breadth, CollectorResult, Effort, Finding, Remediation, ScanContext, SourceStatus
from ..system import CommandResult, CommandRunner, open_sqlite_copy, table_columns

SOURCE = "macos"

# Where things live. These are logical paths: "~" is the scanned user's home,
# and everything is read below the collector's `root` ("/" outside tests).
SYSTEM_TCC_DB = "/Library/Application Support/com.apple.TCC/TCC.db"
USER_TCC_DB = "~/Library/Application Support/com.apple.TCC/TCC.db"
LAUNCH_DIRS = ("~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons")
APP_DIRS = ("/Applications", "~/Applications")
SOFTWARE_UPDATE_PREFS = "/Library/Preferences/com.apple.SoftwareUpdate"
LOGIN_WINDOW_PREFS = "/Library/Preferences/com.apple.loginwindow"
FIREWALL_TOOL = "/usr/libexec/ApplicationFirewall/socketfilterfw"

# System Settings deep links.
_SETTINGS = "x-apple.systempreferences:"
PRIVACY_SECURITY_URL = _SETTINGS + "com.apple.settings.PrivacySecurity.extension"
SOFTWARE_UPDATE_URL = _SETTINGS + "com.apple.Software-Update-Settings.extension"
LOGIN_ITEMS_URL = _SETTINGS + "com.apple.LoginItems-Settings.extension"
SHARING_URL = _SETTINGS + "com.apple.Sharing-Settings.extension"
LOCK_SCREEN_URL = _SETTINGS + "com.apple.Lock-Screen-Settings.extension"
USERS_GROUPS_URL = _SETTINGS + "com.apple.Users-Groups-Settings.extension"
PROFILES_URL = _SETTINGS + "com.apple.Profiles-Settings.extension"
NETWORK_URL = _SETTINGS + "com.apple.Network-Settings.extension"


def _privacy_url(anchor: str) -> str:
    return f"{_SETTINGS}com.apple.preference.security?{anchor}"


# Timeouts in seconds.
QUICK = 15.0
SOFTWAREUPDATE_TIMEOUT = 90.0  # asks Apple's servers
PROFILER_TIMEOUT = 60.0
BTM_TIMEOUT = 30.0
ASSESS_TIMEOUT = 10.0  # per app

SCREEN_LOCK_OFF = -1  # parse_screen_lock's value for "never asks for a password"

# Exit codes system.subprocess_runner uses when a command didn't run at all.
_DID_NOT_RUN = (124, 126, 127)  # timed out, not permitted, not found


def _ran(res: CommandResult) -> bool:
    """The command ran (it may still have reported a failure)."""
    return res.returncode not in _DID_NOT_RUN


def _text(res: CommandResult) -> str:
    """stdout and stderr together: several tools print their answer on stderr."""
    return f"{res.stdout}\n{res.stderr}"


def _first(pattern: str, text: str, flags: int = 0) -> str | None:
    m = re.search(pattern, text, flags)
    return m.group(1) if m else None


def _sha16(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def redact_path(path: str, home: str) -> str:
    """A path that is safe to store: the home folder becomes `~` and other users' names are hidden."""
    home = home.rstrip("/")
    if home and (path == home or path.startswith(home + "/")):
        return "~" + path[len(home):]
    parts = path.split("/")
    for i in range(len(parts) - 1):  # also /System/Volumes/Data/Users/<name>/...
        if parts[i].lower() == "users" and parts[i + 1] and parts[i + 1].lower() != "shared":
            parts[i + 1] = "<user>"
            return "/".join(parts)
    return path


# --- OS version and software updates ---


def parse_os_version(text: str) -> str | None:
    """`sw_vers -productVersion`: "14.5"."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+){0,3})\s*", text)
    return m.group(1) if m else None


def _release(version: str | None) -> tuple[int, ...] | None:
    """The part of a macOS version that names a major release: (14,) for 14.5, (10, 15) for 10.15.7."""
    m = re.search(r"\b(\d+)(?:\.(\d+))?", version or "")
    if not m:
        return None
    if m.group(1) == "10" and m.group(2) is not None:
        return (10, int(m.group(2)))
    return (int(m.group(1)),)


@dataclass(frozen=True)
class PendingUpdate:
    label: str
    title: str
    version: str = ""
    restart: bool = False

    @property
    def name(self) -> str:
        """Title and version for display, such as "Safari 18.3"."""
        if self.version and self.version not in self.title:
            return f"{self.title} {self.version}"
        return self.title or self.label


_UPDATE_TITLE = re.compile(r"Title:\s*(?P<title>.*?),\s*Version:\s*(?P<version>[^,]*)")
_LEGACY_TITLE = re.compile(r"(?P<title>.*?)\s*\((?P<version>[^)]*)\)")


def parse_softwareupdate(text: str) -> list[PendingUpdate] | None:
    """Pending updates from `softwareupdate --list` (stdout and stderr together).

    Current format (macOS 10.15+), one pair of lines per update:
        * Label: macOS Sonoma 14.5-23F79
        \tTitle: macOS Sonoma 14.5, Version: 14.5, Size: 6939008KiB, Recommended: YES, Action: restart,
    Older format: `   * <label>` then `\t<title> (<version>), 1234K [recommended] [restart]`.
    "No new software available." means none. Anything else (no network, a server
    error) returns None.
    """
    lines = text.splitlines()
    updates: list[PendingUpdate] = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith("*"):
            continue
        label = stripped.lstrip("*").strip()
        label = label[len("Label:"):].strip() if label.startswith("Label:") else label.rstrip("-").strip()
        if not label:
            continue
        detail = lines[i + 1].strip() if i + 1 < len(lines) else ""
        if detail.startswith("*"):
            detail = ""
        title, version = label, ""
        m = _UPDATE_TITLE.search(detail) or _LEGACY_TITLE.match(detail)
        if m:
            title = m.group("title").strip() or label
            version = m.group("version").strip()
        restart = bool(re.search(r"Action:\s*restart|\[restart\]", detail, re.I))
        updates.append(PendingUpdate(label, title, version, restart))
    if updates:
        return updates
    if re.search(r"No new software available", text, re.I):
        return []
    return None


def classify_update(update: PendingUpdate, os_version: str | None) -> str:
    """'security', 'os' (a macOS update within the installed major release), 'upgrade' or 'other'."""
    text = f"{update.label} {update.title}"
    if re.search(r"security|xprotect|gatekeeper|\bmrt\b", text, re.I):
        return "security"  # Security Update, Rapid Security Response, Background Security Improvement
    if re.search(r"\bmac\s?os\b|\bos x\b", text, re.I):
        current, offered = _release(os_version), _release(update.version or update.title)
        if current and offered and offered > current:
            return "upgrade"  # a new major release, not a fix for this one
        return "os"
    return "other"


def parse_bool(text: str) -> bool | None:
    """A `defaults read` boolean: "1"/"0", or true/false and YES/NO when written as strings."""
    value = text.strip().lower()
    if value in ("1", "true", "yes"):
        return True
    if value in ("0", "false", "no"):
        return False
    return None


# --- Security settings ---


def parse_filevault(text: str) -> str | None:
    """`fdesetup status`: 'on', 'off', 'encrypting' or 'decrypting'.

    "FileVault is On." / "FileVault is Off.", sometimes followed by
    "Encryption in progress: Percent completed = 42.5", "Decryption in progress: ..."
    or "Deferred enablement appears to be active for user '<name>'.".
    """
    t = text.lower()
    if "decryption in progress" in t:
        return "decrypting"
    if "encryption in progress" in t:
        return "encrypting"
    if "filevault is on" in t:
        return "on"
    if "filevault is off" in t:
        return "off"
    return None


def parse_gatekeeper(text: str) -> bool | None:
    """`spctl --status`: "assessments enabled" or "assessments disabled"."""
    t = text.lower()
    if "assessments enabled" in t:
        return True
    if "assessments disabled" in t:
        return False
    return None


def parse_sip(text: str) -> tuple[str, list[str]] | None:
    """`csrutil status`: ('enabled' | 'disabled' | 'custom', protections turned off).

    "System Integrity Protection status: enabled." / "disabled.", or a custom
    configuration such as "status: unknown (Custom Configuration)." followed by
    one "\tFilesystem Protections: disabled" line per protection.
    """
    status = _first(r"System Integrity Protection status:\s*([a-z]+)", text, re.I)
    if status is None:
        return None
    status = status.lower()
    if status == "disabled":
        return "disabled", []
    if "custom configuration" in text.lower():
        lines = re.findall(r"^\s*([A-Za-z][A-Za-z ]*?):\s*(enabled|disabled)\s*$", text, re.M | re.I)
        off = [
            name.strip() for name, state in lines
            if state.lower() == "disabled" and name.strip().lower() != "apple internal"  # always off
        ]
        return ("custom", off) if off else ("enabled", [])
    if status == "enabled":
        return "enabled", []
    return None


def parse_firewall(text: str) -> int | None:
    """`socketfilterfw --getglobalstate`: 0 off, 1 on, 2 on and blocking all incoming connections.

    "Firewall is enabled. (State = 1)", "Firewall is disabled. (State = 0)".
    """
    state = _first(r"\(State\s*=\s*(\d)\)", text)
    if state is not None:
        return int(state)
    t = text.lower()
    if "firewall is disabled" in t:
        return 0
    if "block all" in t or "blocking all" in t:
        return 2
    if "firewall is enabled" in t:
        return 1
    return None


# --- XProtect freshness ---

_TIMESTAMP = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?)?\s*(Z|[+-]\d{2}:?\d{2})?",
    re.I,
)


def parse_timestamp(text: str) -> datetime | None:
    """An ISO-style date and time, with "Z", an offset ("+0000", "+00:00") or none (UTC)."""
    m = _TIMESTAMP.fullmatch(text.strip())
    if not m:
        return None
    year, month, day, hour, minute, second, tz = m.groups()
    try:
        offset = timezone.utc
        if tz and tz.upper() != "Z":
            digits = tz[1:].replace(":", "")
            delta = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
            offset = timezone(-delta if tz[0] == "-" else delta)
        return datetime(int(year), int(month), int(day), int(hour or 0), int(minute or 0),
                        int(second or 0), tzinfo=offset)
    except ValueError:
        return None


def parse_install_history(text: str) -> list[dict] | None:
    """`system_profiler SPInstallHistoryDataType -json`: the list of installs.

    {"SPInstallHistoryDataType": [{"_name", "install_date", "install_version", "package_source"}, ...]}
    """
    try:
        data = json.loads(text)
    except ValueError:
        return None
    items = data.get("SPInstallHistoryDataType") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return None
    return [item for item in items if isinstance(item, dict)]


def latest_xprotect(entries: Iterable[dict]) -> tuple[datetime, str] | None:
    """When XProtect last updated, and its definitions version.

    Install history has three kinds of XProtect entries: definitions
    (XProtectPlistConfigData), definitions pushed over iCloud on macOS 15+
    (XProtectCloudKitUpdate), and the Remediator scanner (XProtectPayloads,
    versioned separately). Any of them counts as an update; the version comes
    from the newest definitions entry.
    """
    newest: datetime | None = None
    version, version_date = "", None
    for entry in entries:
        name = entry.get("_name")
        if not isinstance(name, str) or "xprotect" not in name.lower():
            continue
        when = parse_timestamp(str(entry.get("install_date", "")))
        if when is None:
            continue
        if newest is None or when > newest:
            newest = when
        if "payloads" not in name.lower() and (version_date is None or when > version_date):
            version_date, version = when, str(entry.get("install_version", ""))
    return (newest, version) if newest else None


def parse_xprotect_version(text: str) -> tuple[str, datetime | None] | None:
    """`xprotect version` (macOS 15+): "Version: 5287 Installed: 2025-03-01 10:00:00 +0000"."""
    version = _first(r"Version:\s*(\S+)", text)
    if version is None:
        return None
    installed = _first(r"Installed:\s*(.+?)\s*$", text, re.M)
    return version, parse_timestamp(installed) if installed else None


# --- Privacy permissions (TCC) ---

# TCC service → the permission name used on GRANTED edges. Posting synthetic
# input events shows up under Accessibility in System Settings.
TCC_PERMISSIONS = {
    "kTCCServiceSystemPolicyAllFiles": "full_disk_access",
    "kTCCServiceScreenCapture": "screen_recording",
    "kTCCServiceAccessibility": "accessibility",
    "kTCCServicePostEvent": "accessibility",
    "kTCCServiceListenEvent": "input_monitoring",
    "kTCCServiceCamera": "camera",
    "kTCCServiceMicrophone": "microphone",
}


@dataclass(frozen=True)
class PrivacyGrant:
    permission: str  # a TCC_PERMISSIONS value
    client: str  # a bundle id, or an absolute path when is_path
    is_path: bool


def read_privacy_grants(conn: sqlite3.Connection) -> list[PrivacyGrant] | None:
    """Allowed grants in a TCC database for the services above, Apple's own apps left out.

    Big Sur and later store `auth_value` (2 = allowed); older releases `allowed`
    (1 = allowed). `client_type` is 0 for a bundle id and 1 for a path. Returns
    None when the `access` table isn't in a known shape.
    """
    cols = table_columns(conn, "access")
    if not {"service", "client"} <= cols:
        return None
    if "auth_value" in cols:
        allowed = "auth_value = 2"
    elif "allowed" in cols:
        allowed = "allowed = 1"
    else:
        return None
    client_type = "client_type" if "client_type" in cols else "NULL"
    marks = ", ".join("?" for _ in TCC_PERMISSIONS)
    sql = f"SELECT service, client, {client_type} FROM access WHERE {allowed} AND service IN ({marks})"
    grants = []
    for service, client, ctype in conn.execute(sql, tuple(TCC_PERMISSIONS)):
        if not isinstance(client, str) or not client.strip():
            continue
        is_path = ctype == 1 or client.startswith("/")
        if not is_path and client.startswith("com.apple."):
            continue
        grants.append(PrivacyGrant(TCC_PERMISSIONS[service], client, is_path))
    return grants


# --- Startup items ---


@dataclass(frozen=True)
class LaunchItem:
    label: str
    program: str  # Program, or ProgramArguments[0]
    arguments: tuple[str, ...] = ()  # ProgramArguments, argv[0] included
    run_at_load: bool = False
    keep_alive: bool = False
    disabled: bool = False


def _flag(value: Any) -> bool:
    return value is True or (isinstance(value, dict) and bool(value))


def parse_launch_item(data: Any, fallback_label: str = "") -> LaunchItem | None:
    """A launchd job from its parsed property list, or None if it names no program."""
    if not isinstance(data, dict):
        return None
    label = data.get("Label")
    label = label if isinstance(label, str) and label else fallback_label
    raw_args = data.get("ProgramArguments")
    args = tuple(a for a in raw_args if isinstance(a, str)) if isinstance(raw_args, list) else ()
    program = data.get("Program")
    program = program if isinstance(program, str) and program else (args[0] if args else "")
    if not label or not program:
        return None
    return LaunchItem(label, program, args, _flag(data.get("RunAtLoad")), _flag(data.get("KeepAlive")),
                      _flag(data.get("Disabled")))


_INTERPRETER = re.compile(r"(?:(?:ba|z|da|k|tc|c)?sh|python[\d.]*|perl[\d.]*|ruby|osascript|node|php|env)")


def launch_target(item: LaunchItem) -> tuple[str, bool]:
    """The file a launch item really runs, and whether it is a script handed to an interpreter."""
    if not _INTERPRETER.fullmatch(posixpath.basename(item.program)):
        return item.program, False
    for arg in item.arguments[1:]:
        if arg == "-c":
            break  # an inline command string, not a script file
        if arg.startswith("-") or _INTERPRETER.fullmatch(posixpath.basename(arg)):
            continue
        if arg.startswith("/"):
            return arg, True
        break
    return item.program, False


_TEMP_DIRS = ("/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders")
_SHARED_DIRS = ("/users/shared",)
_APPLE_DIRS = ("/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/")
LOCATION_CONCERNS = ("temporary_folder", "shared_folder", "hidden_path")


def location_concerns(path: str) -> list[str]:
    """Why a program's location is unusual for software that starts automatically."""
    normal = posixpath.normpath(path)
    low = normal.lower()
    concerns = []
    if any(low == d or low.startswith(d + "/") for d in _TEMP_DIRS):
        concerns.append("temporary_folder")
    if any(low == d or low.startswith(d + "/") for d in _SHARED_DIRS):
        concerns.append("shared_folder")
    if any(part.startswith(".") for part in normal.split("/") if part not in ("", ".", "..")):
        concerns.append("hidden_path")
    return concerns


def inline_command(item: LaunchItem) -> str | None:
    """The command string handed to an interpreter with -c or -e (`sh -c "..."`), if any."""
    if not _INTERPRETER.fullmatch(posixpath.basename(item.program)):
        return None
    args = item.arguments[1:]
    for i, arg in enumerate(args[:-1]):
        if arg in ("-c", "-e"):
            return args[i + 1]
    return None


def _paths_in(command: str) -> Iterator[str]:
    """Absolute paths mentioned in a shell-style command string."""
    for token in re.split(r"[\s'\";|&()<>=,]+", command):
        if token.startswith("/"):
            yield token


@dataclass(frozen=True)
class BackgroundItem:
    identifier: str
    name: str
    kind: str  # "app", "login item", "agent", "legacy daemon", ...
    enabled: bool
    path: str | None
    developer: str


def _file_url_path(url: str) -> str | None:
    if not url.startswith("file://"):
        return None
    return urllib.parse.unquote(urllib.parse.urlparse(url).path).rstrip("/") or None


def parse_btm(text: str) -> list[BackgroundItem] | None:
    """Items from `sfltool dumpbtm` (run as root), or None if the output isn't recognized.

    Each item is a "#N:" line followed by "Key: value" lines such as Name,
    Developer Name, Type ("legacy agent (0x10008)"), Disposition
    ("[enabled, allowed, visible, notified] (0xb)"), Identifier ("2.com.example.app"),
    URL ("file:///Applications/Example.app/") and Executable Path.
    """
    if not re.search(r"Records for UID|^\s*Items:", text, re.M):
        return None
    blocks: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in text.splitlines():
        if re.fullmatch(r"\s*#\d+:\s*", line):
            current = {}
            blocks.append(current)
        elif line.strip().startswith("==="):
            current = None
        elif current is not None:
            m = re.match(r"\s*([A-Z][A-Za-z ]*?):\s?(.*)$", line)
            if m:
                current.setdefault(m.group(1), m.group(2).strip())
    items = []
    for b in blocks:
        known = {k: v for k, v in b.items() if v and v != "(null)"}
        flags = re.search(r"\[([^\]]*)\]", known.get("Disposition", ""))
        enabled = bool(flags) and "enabled" in {f.strip() for f in flags.group(1).split(",")}
        path = known.get("Executable Path") or _file_url_path(known.get("URL", ""))
        name = known.get("Name", "")
        identifier = re.sub(r"^\d+\.", "", known.get("Identifier", "")) or name
        if identifier:
            items.append(BackgroundItem(identifier, name, known.get("Type", "").split("(")[0].strip(),
                                        enabled, path, known.get("Developer Name", "")))
    return items


# --- Profiles, apps, sharing, login window ---


def parse_mdm_enrollment(text: str) -> bool | None:
    """`profiles status -type enrollment`: "Enrolled via DEP: No" / "MDM enrollment: Yes (User Approved)"."""
    mdm = _first(r"^\s*MDM enrollment:\s*(\w+)", text, re.M)
    dep = _first(r"^\s*Enrolled via DEP:\s*(\w+)", text, re.M)
    if mdm is None and dep is None:
        return None
    return "yes" in ((mdm or "").lower(), (dep or "").lower())


def parse_profiles_list(text: str) -> tuple[int, list[str]] | None:
    """`profiles list`: (number installed, profile identifiers).

    "_computerlevel[1] attribute: profileIdentifier: com.example.wifi" lines and a
    summary such as "There are 2 configuration profiles installed", or "There are
    no configuration profiles installed for '<name>'". The user name is never kept.
    """
    identifiers = sorted(set(re.findall(r"profileIdentifier:\s*(\S+)", text)))
    counted = [int(n) for n in re.findall(r"There (?:are|is) (\d+)\b[^\n]*?profiles? installed", text, re.I)]
    if identifiers or counted:
        return max(len(identifiers), sum(counted)), identifiers
    if re.search(r"There are no\b[^\n]*profiles installed", text, re.I):
        return 0, []
    return None


def parse_assessment(res: CommandResult) -> tuple[str, str]:
    """`spctl --assess --type execute -v <app>`: ('accepted' | 'rejected' | 'unknown', source).

    "<path>: accepted" / "<path>: rejected" (exit 3), then "source=Notarized
    Developer ID", "source=no usable signature" or "source=Unnotarized Developer ID".
    With Gatekeeper off every app is "accepted" with "override=security disabled",
    which says nothing, so that is 'unknown'.
    """
    text = _text(res)
    source = (_first(r"^source=(.*)$", text, re.M) or "").strip()
    if "override=security disabled" in text:
        return "unknown", source
    if res.ok and re.search(r":\s*accepted\s*$", text, re.M):
        return "accepted", source
    rejected = re.search(r":\s*rejected\b(.*)$", text, re.M)
    if _ran(res) and not res.ok and rejected and "code is valid" not in rejected.group(1):
        return "rejected", source
    return "unknown", source


def _signature_problem(source: str) -> str:
    s = source.lower()
    if "no usable signature" in s:
        return "unsigned"
    if "unnotarized" in s:
        return "unnotarized"
    return "rejected"


def parse_launchctl_disabled(text: str) -> dict[str, bool] | None:
    """`launchctl print-disabled system`: service → whether it is disabled.

    Lines like `"com.openssh.sshd" => disabled` (or `=> enabled`); older macOS
    prints `=> true` (disabled) and `=> false` (enabled).
    """
    states: dict[str, bool] = {}
    for name, value in re.findall(r'^\s*"([^"]+)"\s*=>\s*(\w+)\s*$', text, re.M):
        v = value.lower()
        if v in ("disabled", "true"):
            states.setdefault(name, True)
        elif v in ("enabled", "false"):
            states.setdefault(name, False)
    if not states and "disabled services" not in text:
        return None
    return states


def parse_screen_lock(text: str) -> int | None:
    """`sysadminctl -screenLock status` (printed on stderr): seconds before a password is needed.

    "screenLock delay is immediate" → 0, "screenLock delay is 300 seconds" → 300,
    "screenLock is off" → SCREEN_LOCK_OFF.
    """
    t = text.lower()
    if re.search(r"screenlock is off", t):
        return SCREEN_LOCK_OFF
    m = re.search(r"screenlock delay is (immediate|(\d+) seconds?)", t)
    if not m:
        return None
    return 0 if m.group(1) == "immediate" else int(m.group(2))


def _duration(seconds: int) -> str:
    if seconds % 3600 == 0:
        return _count(seconds // 3600, "hour")
    if seconds % 60 == 0:
        return _count(seconds // 60, "minute")
    return _count(seconds, "second")


# Findings that give someone a way into this Mac, so attack paths may start at the device
# (graph/paths.py): physical access to an unencrypted, unlocked or auto-login Mac, a startup item
# that may be malware already running, and login services reachable from the network. Every other
# finding is a missing defense (updates, Gatekeeper, SIP, XProtect) or a grant to specific apps:
# it makes attacks likelier or worse but isn't a way in by itself, so it never starts a path.
WAYS_IN = frozenset({
    "filevault_off", "screen_lock_off", "screen_lock_delay_long", "auto_login_on",
    "suspicious_launch_item", "remote_login_on", "screen_sharing_on",
})


def local_device_id(runner: CommandRunner) -> str:
    """A stable, non-reversible graph id for this Mac, from its hardware UUID.

    Parses `"IOPlatformUUID" = "..."` from `ioreg -rd1 -c IOPlatformExpertDevice`
    and returns "device:" + the first 16 hex digits of its SHA-256, or
    "device:local" when the UUID can't be read.
    """
    res = runner(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], timeout=QUICK)
    uuid = _first(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', res.stdout) if res.ok else None
    return f"device:{_sha16(uuid)}" if uuid else "device:local"


def _load_plist(path: Path, max_bytes: int = 1_000_000) -> Any:
    """A property list (XML or binary), or None if it can't be read or parsed."""
    try:
        if path.stat().st_size > max_bytes:
            return None
        with path.open("rb") as f:
            return plistlib.load(f)
    except Exception:  # a malformed third-party file can raise many error types; skip it
        return None


def _exists(path: Path) -> bool | None:
    """Whether a file exists; None when that can't be told (a folder we may not look into)."""
    try:
        path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError):
        return None
    return True


def _running_as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


# --- Aggregated privacy findings ---


@dataclass(frozen=True)
class _PrivacyCheck:
    exposure_type: str
    key: str
    permissions: frozenset[str]
    ability: str  # completes "N apps ..."
    why: str
    action: str
    anchor: str
    detail: str
    risk: tuple[float, float]  # sensitivity, exploitability


_PRIVACY_CHECKS = (
    _PrivacyCheck(
        "apps_with_full_disk_access", "full_disk_access", frozenset({"full_disk_access"}),
        "can read all your files",
        "Full Disk Access lets an app read your mail, messages, browser data and every file, "
        "so one compromised app exposes all of it.",
        "Remove Full Disk Access from apps that don't need it", "Privacy_AllFiles",
        "Open System Settings > Privacy & Security > Full Disk Access and turn off apps you don't use "
        "or don't recognize. Backup and security tools usually need it; most other apps don't.",
        (0.8, 0.5),
    ),
    _PrivacyCheck(
        "apps_can_record_screen", "screen_recording", frozenset({"screen_recording"}),
        "can record your screen",
        "Screen recording captures everything you see, including messages, documents and account pages.",
        "Remove screen recording access from apps that don't need it", "Privacy_ScreenCapture",
        "Open System Settings > Privacy & Security > Screen & System Audio Recording (Screen Recording on "
        "older macOS) and turn off apps that don't need it. Video-call and screenshot apps usually do.",
        (0.7, 0.5),
    ),
    _PrivacyCheck(
        "apps_with_accessibility", "accessibility", frozenset({"accessibility"}),
        "can control your Mac",
        "Accessibility access lets an app click, type and read other apps' windows on your behalf.",
        "Remove Accessibility access from apps that don't need it", "Privacy_Accessibility",
        "Open System Settings > Privacy & Security > Accessibility and turn off apps you don't use or "
        "don't recognize.",
        (0.7, 0.5),
    ),
    _PrivacyCheck(
        "apps_with_input_monitoring", "input_monitoring", frozenset({"input_monitoring"}),
        "can see what you type",
        "Input Monitoring lets an app record every keystroke, passwords included.",
        "Remove Input Monitoring access from apps that don't need it", "Privacy_ListenEvent",
        "Open System Settings > Privacy & Security > Input Monitoring and turn off apps that aren't "
        "keyboard or mouse tools you use.",
        (0.75, 0.5),
    ),
    _PrivacyCheck(
        "apps_with_camera_or_mic", "camera_microphone", frozenset({"camera", "microphone"}),
        "can use your camera or microphone",
        "These apps can turn on the camera or microphone whenever they run.",
        "Remove camera and microphone access from apps that don't need it", "Privacy_Camera",
        "Open System Settings > Privacy & Security > Camera, then Microphone, and turn off apps you "
        "don't use for calls or recording.",
        (0.5, 0.3),
    ),
)


class MacOSCollector:
    """Device posture of the Mac the scan runs on.

    Every path is a logical path ("~" means the scanned user's home) read below
    `root`; tests point `root` at a tmp_path tree. `btm` runs `sfltool dumpbtm`
    for login items: None (the default) runs it only as root, because a normal
    user gets an administrator prompt instead.
    """

    name = SOURCE

    def __init__(
        self,
        *,
        root: str | Path = "/",
        system_tcc_db: str = SYSTEM_TCC_DB,
        user_tcc_db: str = USER_TCC_DB,
        launch_dirs: Sequence[str] = LAUNCH_DIRS,
        app_dirs: Sequence[str] = APP_DIRS,
        btm: bool | None = None,
        max_codesign: int = 50,
        max_apps: int = 200,
        app_time_budget: float = 120.0,
        xprotect_max_age_days: int = 60,
        screen_lock_max_delay: int = 300,
    ):
        self.root = Path(root)
        self.system_tcc_db = str(system_tcc_db)
        self.user_tcc_db = str(user_tcc_db)
        self.launch_dirs = tuple(str(d) for d in launch_dirs)
        self.app_dirs = tuple(str(d) for d in app_dirs)
        self.btm = _running_as_root() if btm is None else btm
        self.max_codesign = max_codesign
        self.max_apps = max_apps
        self.app_time_budget = app_time_budget
        self.xprotect_max_age_days = xprotect_max_age_days
        self.screen_lock_max_delay = screen_lock_max_delay

    def collect(self, ctx: ScanContext) -> CollectorResult:
        return _Scan(self, ctx).run()


class _Scan:
    """State for one run of the collector."""

    def __init__(self, cfg: MacOSCollector, ctx: ScanContext):
        self.cfg = cfg
        self.ctx = ctx
        self.home = str(ctx.home).rstrip("/") or "/"
        self.result = CollectorResult(SOURCE)
        self.stats = self.result.stats
        self.device: dict[str, Any] = {"os": "macOS"}
        self.os_version: str | None = None
        self.filevault: str | None = None
        self.gatekeeper: bool | None = None
        self.codesign_calls = 0
        self.codesign_capped = False
        self.flagged: set[str] = set()  # startup item labels already reported
        self.nodes: dict[str, Node] = {}  # app nodes, one per id
        user = posixpath.basename(self.home.rstrip("/"))
        self.user_name = (re.compile(rf"(?<![A-Za-z0-9]){re.escape(user)}(?![A-Za-z0-9])", re.I)
                          if len(user) >= 3 else None)

    def stages(self) -> list[tuple[str, list]]:
        return [
            ("settings", [self.check_filevault, self.check_gatekeeper, self.check_sip, self.check_firewall,
                          self.check_remote_access, self.check_screen_lock, self.check_guest_account,
                          self.check_auto_login, self.check_auto_updates]),
            ("updates", [self.check_software_updates, self.check_xprotect]),
            ("privacy", [self.check_privacy_permissions]),
            ("startup_items", [self.check_launch_items, self.check_login_items]),
            ("profiles", [self.check_profiles]),
            ("apps", [self.check_apps]),
        ]

    def run(self) -> CollectorResult:
        stages = self.stages()
        total = 1 + sum(len(checks) for _, checks in stages)
        res = self.cmd(["sw_vers", "-productVersion"])
        if res.returncode == 127:
            self.result.status = SourceStatus.SKIPPED
            self.result.notes.append("Not a Mac; device checks skipped")
            self.result.nodes.append(Node(self.ctx.device_id, NodeType.DEVICE, "This device"))
            self.stats.update(checks_run=0, checks_skipped=total)
            self.ctx.report(SOURCE, "done", findings=0)
            return self.result
        ran = int(self.check_os_version(res))
        for stage, checks in stages:
            for check in checks:
                ran += bool(check())
            self.ctx.report(SOURCE, stage, checks_run=ran, findings=len(self.result.findings))
        self.stats.update(checks_run=ran, checks_skipped=total - ran)
        device = Node(self.ctx.device_id, NodeType.DEVICE, "This Mac", dict(self.device))
        self.result.nodes = [device, *self.nodes.values()]
        self.ctx.report(SOURCE, "done", findings=len(self.result.findings))
        return self.result

    # --- helpers ---

    def cmd(self, argv: Sequence[str], timeout: float = QUICK) -> CommandResult:
        return self.ctx.runner(list(argv), timeout=timeout)

    def degrade(self, note: str) -> None:
        self.result.degrade(note)

    def node(self, node: Node) -> Node:
        """Add a node, or merge its attributes into the one already added under that id."""
        existing = self.nodes.setdefault(node.id, node)
        if existing is not node:
            for k, v in node.attrs.items():
                existing.attrs.setdefault(k, v)
        return existing

    def logical(self, path: str) -> str:
        """Expand "~" to the scanned user's home."""
        if path == "~" or path.startswith("~/"):
            return self.home.rstrip("/") + path[1:]
        return path

    def host(self, logical: str) -> Path:
        """Where a logical path is read from: below `root`."""
        return self.cfg.root / logical.lstrip("/")

    def scrub(self, text: str) -> str:
        """Hide the scanned user's account name where it appears inside a label or file name."""
        return self.user_name.sub("<user>", text) if self.user_name else text

    def redact(self, path: str) -> str:
        return self.scrub(redact_path(path, self.home))

    def read_default(self, domain: str, key: str) -> tuple[str, str]:
        """`defaults read domain key`: ('value', text), ('missing', '') or ('error', '')."""
        res = self.cmd(["defaults", "read", domain, key])
        if res.ok:
            return "value", res.stdout.strip()
        if _ran(res) and "does not exist" in _text(res):
            return "missing", ""
        return "error", ""

    def add(self, exposure_type: str, key: str, title: str, why: str, risk: tuple[float, float],
            fix: Remediation, evidence: dict[str, Any]) -> None:
        sensitivity, exploitability = risk
        self.result.findings.append(Finding(
            source=SOURCE, exposure_type=exposure_type, title=title, asset=self.ctx.device_id,
            sensitivity=sensitivity, breadth=Breadth.LOCAL, exploitability=exploitability,
            remediation=fix, why=why, evidence=evidence, key=key,
            entry_points=None if exposure_type in WAYS_IN else (),
        ))

    def days_since(self, when: datetime) -> int:
        return max(0, int((self.ctx.clock() - when.timestamp()) // 86400))

    # --- OS and updates ---

    def check_os_version(self, res: CommandResult) -> bool:
        version = parse_os_version(res.stdout) if res.ok else None
        if version is None:
            self.degrade("Couldn't read the macOS version")
            return False
        self.os_version = self.device["os_version"] = version
        return True

    def check_software_updates(self) -> bool:
        res = self.cmd(["softwareupdate", "--list"], SOFTWAREUPDATE_TIMEOUT)
        updates = parse_softwareupdate(_text(res)) if _ran(res) else None
        if updates is None:
            self.degrade("Couldn't check for software updates (Apple's update server may be unreachable)")
            return False
        self.stats["updates_pending"] = len(updates)
        if not updates:
            return True
        kinds = [classify_update(u, self.os_version) for u in updates]
        important = sum(k in ("security", "os") for k in kinds)
        restart = any(u.restart for u in updates)
        evidence = {"count": len(updates), "security": important, "updates": [u.name for u in updates][:20],
                    "restart_required": restart, "os_version": self.os_version}
        steps = ("Open System Settings > General > Software Update and install the updates. "
                 "Save your work first if a restart is needed.")
        if important:
            title = ("A security update is waiting to be installed" if important == 1
                     else f"{important} security updates are waiting to be installed")
            self.add("os_updates_pending", "os_updates", title,
                     "Updates close security holes that attackers already know about.", (0.9, 0.8),
                     Remediation("Install the waiting updates", SOFTWARE_UPDATE_URL, Effort.MEDIUM, steps),
                     evidence)
        elif all(k == "upgrade" for k in kinds):
            self.add("os_updates_pending", "os_updates", "A newer version of macOS is available",
                     "Only the newest version of macOS gets every security fix.", (0.6, 0.6),
                     Remediation("Upgrade macOS when you're ready", SOFTWARE_UPDATE_URL, Effort.HIGH,
                                 "Open System Settings > General > Software Update and choose Upgrade Now. "
                                 "A major upgrade can take an hour; check that the apps you rely on support "
                                 "it first."),
                     evidence)
        else:
            title = ("A software update is waiting to be installed" if len(updates) == 1
                     else f"{len(updates)} software updates are waiting to be installed")
            self.add("os_updates_pending", "os_updates", title,
                     "Updates often fix security problems in the apps they cover.", (0.6, 0.6),
                     Remediation("Install the waiting updates", SOFTWARE_UPDATE_URL,
                                 Effort.MEDIUM if restart else Effort.LOW, steps),
                     evidence)
        return True

    def check_auto_updates(self) -> bool:
        settings: dict[str, bool] = {}
        for key in ("AutomaticCheckEnabled", "CriticalUpdateInstall", "ConfigDataInstall"):
            state, raw = self.read_default(SOFTWARE_UPDATE_PREFS, key)
            value = True if state == "missing" else parse_bool(raw) if state == "value" else None
            if value is None:
                self.degrade("Couldn't read the automatic update settings")
                return False
            settings[key] = value
        check = settings["AutomaticCheckEnabled"]
        responses = settings["CriticalUpdateInstall"]
        data_files = settings["ConfigDataInstall"]
        self.device["auto_security_updates"] = check and responses and data_files
        if check and responses and data_files:
            return True
        high = not check or not (responses or data_files)
        self.add("auto_security_updates_off", "auto_updates", "Automatic security fixes are turned off",
                 "Apple's urgent security fixes and malware definitions won't install on their own.",
                 (0.9, 0.8) if high else (0.8, 0.5),
                 Remediation("Turn on automatic security responses and system files", SOFTWARE_UPDATE_URL,
                             Effort.LOW,
                             "Open System Settings > General > Software Update, click the info button next "
                             "to Automatic Updates, and turn on \"Check for updates\" and \"Install Security "
                             "Responses and system files\"."),
                 {"check_for_updates": check, "security_responses": responses,
                  "system_data_files": data_files})
        return True

    def check_xprotect(self) -> bool:
        res = self.cmd(["system_profiler", "SPInstallHistoryDataType", "-json"], PROFILER_TIMEOUT)
        entries = parse_install_history(res.stdout) if res.ok else None
        latest = latest_xprotect(entries) if entries else None
        updated, version = latest if latest else (None, "")
        if updated is None or self.days_since(updated) > self.cfg.xprotect_max_age_days:
            # macOS 15+ reports its own last update too; trust whichever is newer.
            xp = self.cmd(["xprotect", "version"])
            parsed = parse_xprotect_version(xp.stdout) if xp.ok else None
            if parsed:
                version = parsed[0]
                if parsed[1] and (updated is None or parsed[1] > updated):
                    updated = parsed[1]
        if updated is None:
            self.degrade("Couldn't tell when the built-in malware protection (XProtect) last updated")
            return False
        days = self.days_since(updated)
        self.device["xprotect_updated"] = updated.date().isoformat()
        if version:
            self.device["xprotect_version"] = version
        if days <= self.cfg.xprotect_max_age_days:
            return True
        if self.device.get("auto_security_updates") is False:
            fix = Remediation("Turn on automatic installation of security responses and system files",
                              SOFTWARE_UPDATE_URL, Effort.LOW,
                              "Open System Settings > General > Software Update, click the info button next "
                              "to Automatic Updates, and turn on \"Install Security Responses and system "
                              "files\". Your Mac then fetches new definitions on its own, usually within a "
                              "day.")
        else:
            fix = Remediation("Check for updates so your Mac fetches new malware definitions",
                              SOFTWARE_UPDATE_URL, Effort.LOW,
                              "Connect to the internet, open System Settings > General > Software Update and "
                              "let it check for updates. Click the info button next to Automatic Updates and "
                              "make sure \"Install Security Responses and system files\" is on.")
        self.add("xprotect_stale", "xprotect", f"Malware protection hasn't updated in {days} days",
                 "Apple's built-in malware definitions (XProtect) are out of date, so newer malware may "
                 "not be recognized.", (0.7, 0.6), fix,
                 {"days_since_update": days, "last_update": updated.date().isoformat(), "version": version})
        return True

    # --- Security settings ---

    def check_filevault(self) -> bool:
        res = self.cmd(["fdesetup", "status"])
        text = _text(res) if _ran(res) else ""
        state = parse_filevault(text)
        if state is None:
            self.degrade("Couldn't read the disk encryption (FileVault) status")
            return False
        self.filevault = self.device["filevault"] = state
        if state in ("on", "encrypting"):
            return True
        steps = ("Open System Settings > Privacy & Security, scroll to FileVault and click Turn On. Keep the "
                 "recovery key somewhere safe away from this Mac. Encryption runs in the background.")
        if state == "off" and "deferred enablement" in text.lower():
            self.add("filevault_off", "filevault", "Disk encryption hasn't finished turning on",
                     "FileVault turns on at the next logout; until then your files can be read without "
                     "your password.", (0.9, 0.7),
                     Remediation("Log out and back in to finish turning on FileVault", PRIVACY_SECURITY_URL,
                                 Effort.LOW, steps),
                     {"state": state, "deferred_enablement": True})
            return True
        title = "Your disk isn't encrypted"
        if state == "decrypting":
            title = "Disk encryption is being turned off"
        self.add("filevault_off", "filevault", title,
                 "Anyone who gets hold of this Mac can read your files without knowing your password.",
                 (0.9, 0.9), Remediation("Turn on FileVault", PRIVACY_SECURITY_URL, Effort.MEDIUM, steps),
                 {"state": state})
        return True

    def check_gatekeeper(self) -> bool:
        res = self.cmd(["spctl", "--status"])
        enabled = parse_gatekeeper(_text(res)) if _ran(res) else None
        if enabled is None:
            self.degrade("Couldn't tell whether app checks (Gatekeeper) are on")
            return False
        self.gatekeeper = self.device["gatekeeper"] = enabled
        if not enabled:
            self.add("gatekeeper_off", "gatekeeper", "App safety checks are turned off",
                     "Your Mac no longer blocks apps that aren't signed or checked by Apple, a common way "
                     "malware gets in.", (0.8, 0.8),
                     Remediation("Allow apps only from the App Store and known developers",
                                 PRIVACY_SECURITY_URL, Effort.LOW,
                                 "Open System Settings > Privacy & Security and, under Security, set \"Allow "
                                 "applications from\" to \"App Store & Known Developers\". If that choice is "
                                 "missing, run `sudo spctl --master-enable` in Terminal, then reopen System "
                                 "Settings."),
                     {"assessments": "disabled"})
        return True

    def check_sip(self) -> bool:
        res = self.cmd(["csrutil", "status"])
        parsed = parse_sip(_text(res)) if _ran(res) else None
        if parsed is None:
            self.degrade("Couldn't read the System Integrity Protection status")
            return False
        state, off = parsed
        self.device["sip"] = state
        if state == "enabled":
            return True
        partial = state == "custom"
        self.add("sip_off", "sip",
                 "Part of the core system protection is turned off" if partial
                 else "Core system protection is turned off",
                 "Malware with administrator rights can change macOS itself and hide there.",
                 (0.9, 0.6) if partial else (0.9, 0.8),
                 Remediation("Turn System Integrity Protection back on", None, Effort.HIGH,
                             "Restart into macOS Recovery: on Apple silicon, shut down, then press and hold "
                             "the power button until startup options appear and choose Options; on an Intel "
                             "Mac, hold Command-R while it starts. Open Utilities > Terminal, run "
                             "`csrutil enable`, then restart."),
                 {"state": state, "disabled_protections": off})
        return True

    def check_firewall(self) -> bool:
        res = self.cmd([FIREWALL_TOOL, "--getglobalstate"])
        state = parse_firewall(_text(res)) if _ran(res) else None
        if state is None:
            self.degrade("Couldn't read the firewall status")
            return False
        self.device["firewall"] = {0: "off", 2: "block_all"}.get(state, "on")
        if state == 0:
            self.add("firewall_off", "firewall", "The firewall is off",
                     "Apps and sharing services on this Mac accept connections from anyone on the same "
                     "network, such as public Wi-Fi.", (0.5, 0.3),
                     Remediation("Turn on the firewall", NETWORK_URL, Effort.LOW,
                                 "Open System Settings > Network > Firewall and turn it on."),
                     {"state": "off"})
        return True

    def check_remote_access(self) -> bool:
        res = self.cmd(["launchctl", "print-disabled", "system"])
        states = parse_launchctl_disabled(res.stdout) if res.ok else None
        if states is None:
            self.degrade("Couldn't read the Remote Login and Screen Sharing settings")
            return False
        ssh = states.get("com.openssh.sshd") is False  # absent means the default: off
        screen = states.get("com.apple.screensharing") is False
        self.device.update(remote_login=ssh, screen_sharing=screen)
        if ssh:
            self.add("remote_login_on", "remote_login", "Remote login is turned on",
                     "Anyone who can reach this Mac over the network can try to sign in with a password.",
                     (0.8, 0.5),
                     Remediation("Turn off Remote Login if you don't use it", SHARING_URL, Effort.LOW,
                                 "Open System Settings > General > Sharing and turn off Remote Login. If you "
                                 "need it, allow only specific users and sign in with SSH keys instead of "
                                 "passwords."),
                     {"service": "com.openssh.sshd"})
        if screen:
            self.add("screen_sharing_on", "screen_sharing", "Screen sharing is turned on",
                     "Someone on your network who knows an account password can see and control this Mac.",
                     (0.8, 0.5),
                     Remediation("Turn off Screen Sharing if you don't use it", SHARING_URL, Effort.LOW,
                                 "Open System Settings > General > Sharing and turn off Screen Sharing."),
                     {"service": "com.apple.screensharing"})
        return True

    def check_screen_lock(self) -> bool:
        res = self.cmd(["sysadminctl", "-screenLock", "status"])
        delay = parse_screen_lock(_text(res)) if _ran(res) else None
        if delay is None:
            self.degrade("Couldn't read the screen lock setting")
            return False
        self.device["screen_lock_delay"] = delay
        fix = Remediation("Require a password immediately after the screen saver starts or the display "
                          "turns off", LOCK_SCREEN_URL, Effort.LOW,
                          "Open System Settings > Lock Screen and set \"Require password after screen saver "
                          "begins or display is turned off\" to Immediately.")
        if delay == SCREEN_LOCK_OFF:
            self.add("screen_lock_off", "screen_lock",
                     "Your Mac doesn't ask for a password after sleep or the screen saver",
                     "Anyone who walks up to your Mac while you're away can use it.", (0.7, 0.6), fix,
                     {"state": "off"})
        elif delay > self.cfg.screen_lock_max_delay:
            self.add("screen_lock_delay_long", "screen_lock",
                     f"Your Mac waits {_duration(delay)} before asking for a password",
                     "Someone who wakes your Mac within that time gets in without a password.", (0.5, 0.4),
                     fix, {"delay_seconds": delay})
        return True

    def check_guest_account(self) -> bool:
        state, raw = self.read_default(LOGIN_WINDOW_PREFS, "GuestEnabled")
        enabled = False if state == "missing" else parse_bool(raw) if state == "value" else None
        if enabled is None:
            self.degrade("Couldn't read the guest account setting")
            return False
        self.device["guest_account"] = enabled
        if enabled:
            self.add("guest_account_on", "guest_account", "The guest account is turned on",
                     "Anyone can sign in to this Mac without a password.", (0.4, 0.4),
                     Remediation("Turn off the guest account", USERS_GROUPS_URL, Effort.LOW,
                                 "Open System Settings > Users & Groups, click the info button next to Guest "
                                 "User, and turn off \"Allow guests to log in to this computer\"."),
                     {"guest_enabled": True})
        return True

    def check_auto_login(self) -> bool:
        state, user = self.read_default(LOGIN_WINDOW_PREFS, "autoLoginUser")
        configured = state == "value" and bool(user)
        del user  # a username: never kept
        if state == "error":
            self.degrade("Couldn't read the automatic login setting")
            return False
        # macOS ignores automatic login while FileVault is on.
        active = configured and self.filevault not in ("on", "encrypting")
        self.device["auto_login"] = active
        if active:
            self.add("auto_login_on", "auto_login", "Your Mac signs in automatically without a password",
                     "Anyone who turns on this Mac gets straight into your account and files.", (0.9, 0.8),
                     Remediation("Turn off automatic login", USERS_GROUPS_URL, Effort.LOW,
                                 "Open System Settings > Users & Groups and set \"Automatically log in as\" "
                                 "to Off. Turning on FileVault also turns automatic login off."),
                     {"auto_login": True})
        return True

    # --- Privacy permissions ---

    def check_privacy_permissions(self) -> bool:
        grants: set[PrivacyGrant] = set()
        read = denied = broken = 0
        for db in (self.cfg.user_tcc_db, self.cfg.system_tcc_db):
            try:
                with open_sqlite_copy(self.host(self.logical(db))) as conn:
                    rows = read_privacy_grants(conn)
            except PermissionError:
                denied += 1
                continue
            except FileNotFoundError:
                continue
            except (OSError, sqlite3.Error):
                broken += 1
                continue
            if rows is None:
                broken += 1
                continue
            read += 1
            grants.update(rows)
        if denied:
            self.stats["needs_full_disk_access"] = 1
            some = "some " if read else ""
            self.degrade(f"Full Disk Access isn't granted, so {some}app privacy permissions weren't checked")
        if broken:
            self.degrade("Couldn't read the app privacy permissions database")
        if not read:
            if not denied and not broken:
                self.degrade("Couldn't find the app privacy permissions databases")
            return False
        self.stats["privacy_grants"] = len(grants)
        self.privacy_findings(grants)
        return True

    def privacy_findings(self, grants: set[PrivacyGrant]) -> None:
        held: dict[str, set[str]] = {}  # app node id → permissions
        labels: dict[str, str] = {}
        for g in sorted(grants, key=lambda g: (g.client, g.permission)):
            if g.is_path:
                shown = self.redact(g.client)
                node = Node("app:" + _sha16(shown), NodeType.APP, shown, {"client_type": "path"})
            else:
                node = Node(f"app:{g.client}", NodeType.APP, g.client)
            labels[node.id] = self.node(node).label
            held.setdefault(node.id, set()).add(g.permission)
        for app_id in sorted(held):
            self.result.edges.append(Edge(app_id, self.ctx.device_id, EdgeType.GRANTED,
                                          {"permissions": sorted(held[app_id])}))
        self.stats["apps_with_permissions"] = len(held)

        def holders(perms: Iterable[str]) -> list[str]:
            wanted = set(perms)
            return sorted(labels[a] for a, p in held.items() if p & wanted)

        for check in _PRIVACY_CHECKS:
            apps = holders(check.permissions)
            if not apps:
                continue
            evidence: dict[str, Any] = {"count": len(apps), "apps": apps[:50]}
            if len(check.permissions) > 1:
                evidence.update({p: holders([p])[:50] for p in sorted(check.permissions)})
            self.add(check.exposure_type, check.key, f"{_count(len(apps), 'app')} {check.ability}", check.why,
                     check.risk, Remediation(check.action, _privacy_url(check.anchor), Effort.MEDIUM,
                                             check.detail), evidence)

    # --- Startup items ---

    def check_launch_items(self) -> bool:
        self.stats.update(launch_items=0, launch_items_skipped=0, launch_items_suspicious=0)
        listed = False
        for d in self.cfg.launch_dirs:
            folder = self.logical(d).rstrip("/")
            try:
                files = sorted(p for p in self.host(folder).iterdir() if p.name.endswith(".plist"))
            except FileNotFoundError:
                listed = True  # nothing installed there
                continue
            except OSError:
                self.degrade("Couldn't list the startup items in one of the launch folders")
                continue
            listed = True
            kind = self.launch_kind(folder)
            for f in files:
                item = parse_launch_item(_load_plist(f), f.name[: -len(".plist")])
                if item is None:  # unreadable, or names no program
                    self.stats["launch_items_skipped"] += 1
                    continue
                self.stats["launch_items"] += 1
                self.review_launch_item(item, kind, f"{folder}/{f.name}")
        self.stats["codesign_checks"] = self.codesign_calls
        if self.codesign_capped:
            self.degrade(f"Only the first {self.cfg.max_codesign} startup programs were checked for a valid "
                         "signature")
        return listed

    def launch_kind(self, folder: str) -> str:
        if folder == self.home or folder.startswith(self.home.rstrip("/") + "/"):
            return "user agent"
        return "daemon" if folder.endswith("LaunchDaemons") else "agent"

    def codesign(self, path: str) -> bool | None:
        """Whether a program has a valid signature; None if it couldn't be checked."""
        if self.codesign_calls >= self.cfg.max_codesign:
            self.codesign_capped = True
            return None
        self.codesign_calls += 1
        res = self.cmd(["codesign", "--verify", path])
        if res.ok:
            return True
        if not _ran(res) or re.search(r"permission denied|not permitted|no such file", _text(res), re.I):
            return None
        return False

    def review_launch_item(self, item: LaunchItem, kind: str, plist: str) -> None:
        target, is_script = launch_target(item)
        reasons: list[str] = []
        exists: bool | None = None
        if target.startswith("/"):
            exists = _exists(self.host(target))
            if exists is False:
                reasons.append("missing_program")
            reasons += location_concerns(target)
        for path in _paths_in(inline_command(item) or ""):
            reasons += [c for c in location_concerns(path) if c != "hidden_path"]
        reasons = list(dict.fromkeys(reasons))
        signed = None
        if exists and not is_script and not target.startswith(_APPLE_DIRS):
            signed = self.codesign(target)
            if signed is False:
                reasons.append("unsigned")
        label = self.scrub(item.label)
        if not reasons or label in self.flagged:
            return
        self.flagged.add(label)
        self.stats["launch_items_suspicious"] += 1
        unusual = any(r in LOCATION_CONCERNS for r in reasons)
        if is_script and unusual:
            reasons.append("script")
        unsigned = "unsigned" in reasons or (is_script and unusual)
        if unsigned and unusual:
            what, risk = "A program without a valid signature starts automatically from an unusual folder", (
                0.9, 0.8)
        elif unusual:
            what, risk = "A program starts automatically from an unusual folder", (0.7, 0.5)
        elif unsigned:
            what, risk = "A program without a valid signature starts automatically", (0.7, 0.5)
        else:
            what, risk = "A startup item points to a program that no longer exists", (0.5, 0.4)
        if item.disabled:
            risk = (risk[0], risk[1] / 2)
        shown_plist = self.redact(plist)
        admin = " (files in /Library need an administrator password)" if plist.startswith("/Library/") else ""
        dangling_only = reasons == ["missing_program"]
        self.add(
            "suspicious_launch_item", label, f"{what} ({label})",
            "Nothing runs now, but whatever is later put at that path would start automatically."
            if dangling_only else
            "Programs that start on their own are how malware stays on a Mac, and this one doesn't look like "
            "a normal app's helper.",
            risk,
            Remediation(
                "Delete this leftover startup item" if dangling_only
                else "Remove this startup item if you don't recognize it",
                LOGIN_ITEMS_URL, Effort.MEDIUM,
                "Open System Settings > General > Login Items & Extensions and turn off anything you don't "
                f"recognize under \"Allow in the Background\". To remove it for good, delete {shown_plist}"
                f"{admin} and restart your Mac."),
            {"label": label, "kind": kind, "plist": shown_plist, "program": self.redact(target),
             "reasons": reasons, "signed": signed, "run_at_load": item.run_at_load,
             "keep_alive": item.keep_alive, "disabled": item.disabled},
        )

    def check_login_items(self) -> bool:
        if not self.cfg.btm:
            self.degrade("Login items weren't listed because that needs an administrator; startup agents "
                         "and daemons were still checked")
            return False
        res = self.cmd(["sfltool", "dumpbtm"], BTM_TIMEOUT)
        items = parse_btm(res.stdout) if res.ok else None
        if items is None:
            self.degrade("Couldn't list login items; startup agents and daemons were still checked")
            return False
        self.stats.update(login_items=len(items), login_items_enabled=sum(i.enabled for i in items))
        for item in items:
            concerns = location_concerns(item.path) if item.path and item.enabled else []
            label = self.scrub(item.identifier)
            if not concerns or label in self.flagged:
                continue
            self.flagged.add(label)
            self.stats["launch_items_suspicious"] = self.stats.get("launch_items_suspicious", 0) + 1
            self.add(
                "suspicious_launch_item", label,
                f"A program starts automatically from an unusual folder ({self.scrub(item.name) or label})",
                "Programs that start on their own are how malware stays on a Mac, and this one doesn't look "
                "like a normal app's helper.", (0.7, 0.5),
                Remediation("Remove this startup item if you don't recognize it", LOGIN_ITEMS_URL,
                            Effort.MEDIUM,
                            "Open System Settings > General > Login Items & Extensions and turn off anything "
                            "you don't recognize, then delete the program and restart your Mac."),
                {"label": label, "kind": item.kind, "program": self.redact(item.path or ""),
                 "reasons": concerns, "developer": item.developer},
            )
        return True

    # --- Configuration profiles ---

    def check_profiles(self) -> bool:
        res = self.cmd(["profiles", "status", "-type", "enrollment"])
        enrolled = parse_mdm_enrollment(_text(res)) if _ran(res) else None
        res = self.cmd(["profiles", "list"])
        listing = parse_profiles_list(_text(res)) if _ran(res) else None
        if enrolled is None or listing is None:
            self.degrade("Couldn't read the configuration profiles on this Mac")
            return False
        count, identifiers = listing
        self.device["mdm_enrolled"] = enrolled
        self.stats["profiles_installed"] = count
        if enrolled:
            self.result.notes.append("This Mac is managed by an organization (MDM), so its configuration "
                                     "profiles weren't flagged")
            return True
        if count:
            title = ("1 configuration profile is installed on this Mac" if count == 1
                     else f"{count} configuration profiles are installed on this Mac")
            self.add("configuration_profiles_installed", "profiles", title,
                     "Profiles can send your traffic through someone else's server, trust their "
                     "certificates or change security settings, a common trick in scams.", (0.7, 0.5),
                     Remediation("Remove profiles you don't recognize", PROFILES_URL, Effort.LOW,
                                 "Open System Settings > General > Device Management (Profiles on older "
                                 "macOS), select each profile you don't recognize and click the minus "
                                 "button. Keep profiles your school or employer asked you to install."),
                     {"count": count, "profiles": [self.scrub(i) for i in identifiers[:50]]})
        return True

    # --- Unsigned apps ---

    def check_apps(self) -> bool:
        if self.gatekeeper is False:
            self.degrade("Apps weren't checked for valid signatures because app checks (Gatekeeper) are off")
            return False
        apps: list[str] = []
        for d in self.cfg.app_dirs:
            folder = self.logical(d).rstrip("/")
            try:
                names = sorted(p.name for p in self.host(folder).iterdir() if p.name.endswith(".app"))
            except FileNotFoundError:
                continue
            except OSError:
                self.degrade("Couldn't list the apps in one of the Applications folders")
                continue
            apps += [f"{folder}/{name}" for name in names]
        # Each assessment takes a second or more, so App Store apps (signed by Apple) go last and are
        # the ones left out if the cap or the time budget runs out.
        apps.sort(key=lambda app: (self.from_app_store(app), app))
        self.stats["apps_found"] = len(apps)
        if len(apps) > self.cfg.max_apps:
            self.degrade(f"Only the first {self.cfg.max_apps} of {len(apps)} apps were checked for a valid "
                         "signature")
            apps = apps[: self.cfg.max_apps]
        started = self.ctx.clock()
        rejected: list[tuple[str, str]] = []  # (app path, problem)
        assessed = 0
        for i, app in enumerate(apps):
            if self.ctx.clock() - started > self.cfg.app_time_budget:
                self.degrade(f"App signature checks hit their time limit; {_count(len(apps) - i, 'app')} "
                             "weren't checked")
                break
            verdict, source = parse_assessment(
                self.cmd(["spctl", "--assess", "--type", "execute", "-v", app], ASSESS_TIMEOUT))
            if verdict == "unknown":
                continue
            assessed += 1
            if verdict == "rejected":
                rejected.append((app, _signature_problem(source)))
        self.stats.update(apps_assessed=assessed, apps_rejected=len(rejected))
        if apps and not assessed:
            self.degrade("Couldn't check whether apps are signed")
            return False
        if rejected:
            self.flag_unsigned_apps(rejected, assessed)
        return True

    def from_app_store(self, app: str) -> bool:
        return _exists(self.host(app) / "Contents" / "_MASReceipt" / "receipt") is True

    def bundle_id(self, app: str) -> str | None:
        info = _load_plist(self.host(app) / "Contents" / "Info.plist")
        bundle_id = info.get("CFBundleIdentifier") if isinstance(info, dict) else None
        return bundle_id if isinstance(bundle_id, str) and bundle_id else None

    def flag_unsigned_apps(self, rejected: list[tuple[str, str]], assessed: int) -> None:
        names = []
        for app, problem in rejected:
            name = self.scrub(posixpath.basename(app)[: -len(".app")])
            bundle_id = self.bundle_id(app)
            node_id = f"app:{bundle_id}" if bundle_id else "app:" + _sha16(self.redact(app))
            self.node(Node(node_id, NodeType.APP, name, {"signature": problem}))
            names.append(name)
        unsigned = sum(problem == "unsigned" for _, problem in rejected)
        n = len(rejected)
        self.add("unsigned_apps", "unsigned_apps",
                 "1 app isn't signed or checked by Apple" if n == 1
                 else f"{n} apps aren't signed or checked by Apple",
                 "Apps without a valid signature or Apple's malware check can't be traced to a known "
                 "developer and may have been tampered with.",
                 (0.6, 0.6) if unsigned else (0.5, 0.4),
                 Remediation("Remove apps you don't recognize and update the rest from their developers",
                             None, Effort.MEDIUM,
                             "Drag apps you don't recognize from Applications to the Trash. For apps you "
                             "need, download the current version from the developer's website or the App "
                             "Store."),
                 {"count": n, "apps": sorted(names)[:50], "unsigned": unsigned,
                  "unnotarized": sum(problem == "unnotarized" for _, problem in rejected),
                  "assessed": assessed})
