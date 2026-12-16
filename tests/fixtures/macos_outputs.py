"""Synthetic macOS command outputs and fixture builders for the macOS collector tests.

The formats follow what the real commands print (checked on macOS 26 where a
command runs without admin rights); every value is made up. No real user,
machine, or app inventory belongs here.

The collector reads files below a `root` folder, so a test builds a small fake
Mac under tmp_path (`MacTree`) and answers commands with a `FakeRunner`.
"""

from __future__ import annotations

import json
import plistlib
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Mapping, Sequence, Union

from exposure_graph.collectors.macos import (
    FIREWALL_TOOL, LOGIN_WINDOW_PREFS, SOFTWARE_UPDATE_PREFS, SYSTEM_TCC_DB,
)
from exposure_graph.system import CommandResult

USERNAME = "testuser"  # must never show up in a collector result
HOME = f"/Users/{USERNAME}"  # the scanned user's home, as the collector sees it
NOW = datetime(2026, 6, 1, tzinfo=timezone.utc).timestamp()

USER_TCC_DB = f"{HOME}/Library/Application Support/com.apple.TCC/TCC.db"
SU, LW = SOFTWARE_UPDATE_PREFS, LOGIN_WINDOW_PREFS


def ok(stdout: str = "", stderr: str = "") -> CommandResult:
    return CommandResult(0, stdout, stderr)


def failed(code: int = 1, stderr: str = "", stdout: str = "") -> CommandResult:
    return CommandResult(code, stdout, stderr)


Response = Union[CommandResult, Callable[[tuple], CommandResult]]


class FakeRunner:
    """Answers commands from canned results: exact argv first, then the longest matching prefix.

    Anything unknown answers like a missing binary (exit 127), as on Linux CI.
    """

    def __init__(self, responses: Mapping[tuple, Response] | None = None):
        self.responses: dict[tuple, Response] = dict(responses or {})
        self.calls: list[tuple[tuple, float]] = []

    def set(self, argv: Sequence[str], response: Response) -> FakeRunner:
        self.responses[tuple(argv)] = response
        return self

    def __call__(self, argv: Sequence[str], *, timeout: float = 30.0) -> CommandResult:
        key = tuple(argv)
        self.calls.append((key, timeout))
        response = self.responses.get(key)
        if response is None:
            prefixes = [k for k in self.responses if key[: len(k)] == k]
            if prefixes:
                response = self.responses[max(prefixes, key=len)]
        if response is None:
            return CommandResult(127, "", f"{key[0]}: command not found")
        return response(key) if callable(response) else response

    def called(self, *prefix: str) -> list[tuple]:
        return [argv for argv, _ in self.calls if argv[: len(prefix)] == prefix]

    def timeout_for(self, *prefix: str) -> float:
        return next(t for argv, t in self.calls if argv[: len(prefix)] == prefix)


# --- command outputs ---

FILEVAULT_ON = ok("FileVault is On.\n")
FILEVAULT_OFF = ok("FileVault is Off.\n")
FILEVAULT_ENCRYPTING = ok("FileVault is On.\nEncryption in progress: Percent completed = 42.5\n")
FILEVAULT_DECRYPTING = ok("FileVault is On.\nDecryption in progress: Percent completed = 10.0\n")
FILEVAULT_DEFERRED = ok("FileVault is Off.\n"
                        f"Deferred enablement appears to be active for user '{USERNAME}'.\n")

GATEKEEPER_ON = ok("assessments enabled\n")
GATEKEEPER_OFF = ok("assessments disabled\n")

SIP_ENABLED = ok("System Integrity Protection status: enabled.\n")
SIP_DISABLED = ok("System Integrity Protection status: disabled.\n")
SIP_CUSTOM = ok(
    "System Integrity Protection status: unknown (Custom Configuration).\n\n"
    "Configuration:\n"
    "\tApple Internal: disabled\n"
    "\tKext Signing: enabled\n"
    "\tFilesystem Protections: disabled\n"
    "\tDebugging Restrictions: enabled\n"
    "\tDTrace Restrictions: enabled\n"
    "\tNVRAM Protections: enabled\n"
    "\tBaseSystem Verification: enabled\n\n"
    "This is an unsupported configuration, likely to break in the future and leave your machine in an "
    "unknown state.\n"
)

FIREWALL_ON = ok("Firewall is enabled. (State = 1)\n")
FIREWALL_BLOCK_ALL = ok("Firewall is enabled. (State = 2)\n")
FIREWALL_OFF = ok("Firewall is disabled. (State = 0)\n")

_SU_HEADER = "Software Update Tool\n\nFinding available software\n"
SOFTWAREUPDATE_NONE = ok(_SU_HEADER, "No new software available.\n")
SOFTWAREUPDATE_UNREACHABLE = failed(1, _SU_HEADER + "Can't connect to the Apple Software Update server.\n")
SOFTWAREUPDATE_LEGACY = ok(
    _SU_HEADER + "Software Update found the following new or updated software:\n"
    "   * Security Update 2019-004-10.13.6\n"
    "\tSecurity Update 2019-004 (10.13.6), 1925460K [recommended] [restart]\n"
)


def softwareupdate(*updates: tuple[str, str, str, bool]) -> CommandResult:
    """`softwareupdate --list` with (label, title, version, restart) per update, macOS 10.15+ format."""
    lines = [_SU_HEADER + "Software Update found the following new or updated software:"]
    for label, title, version, restart in updates:
        action = " Action: restart," if restart else ""
        lines += [f"* Label: {label}",
                  f"\tTitle: {title}, Version: {version}, Size: 123456KiB, Recommended: YES,{action} "]
    return ok("\n".join(lines) + "\n")


OS_PATCH = ("macOS Sequoia 15.3-24D60", "macOS Sequoia 15.3", "15.3", True)
OS_UPGRADE = ("macOS Tahoe 26.1-25B78", "macOS Tahoe 26.1", "26.1", True)
BROWSER_UPDATE = ("Safari18.3SequoiaAuto-18.3", "Safari", "18.3", False)
SECURITY_RESPONSE = ("Background Security Improvement 15.2 (a)-24C101a",
                     "Background Security Improvement 15.2 (a)", "15.2 (a)", True)


def defaults_value(value: str) -> CommandResult:
    return ok(f"{value}\n")


def defaults_missing(domain: str, key: str) -> CommandResult:
    return failed(1, f"2026-01-01 10:00:00.000 defaults[4242:4242] \n"
                     f"The domain/default pair of ({domain}, {key}) does not exist\n")


def install_history(*entries: tuple[str, str, str]) -> CommandResult:
    """`system_profiler SPInstallHistoryDataType -json` with (name, install_date, version) entries."""
    items = [{"_name": "Example Editor", "install_date": "2026-01-02T03:04:05Z", "install_version": "2.0",
              "package_source": "package_source_other"}]
    items += [{"_name": n, "install_date": d, "install_version": v, "package_source": "package_source_apple"}
              for n, d, v in entries]
    return ok(json.dumps({"SPInstallHistoryDataType": items}, indent=2))


XPROTECT_FRESH = install_history(("XProtectPlistConfigData", "2026-05-20T08:00:00Z", "5300"),
                                 ("XProtectPayloads", "2026-05-25T08:00:00Z", "150"))
# 142 days before NOW
XPROTECT_OLD = install_history(("XProtectPlistConfigData", "2026-01-10T00:00:00Z", "5200"))


def xprotect_version(version: str, installed: str) -> CommandResult:
    return ok(f"Version: {version} Installed: {installed}\n")


def launchctl_disabled(enabled: Mapping[str, bool] | None = None, legacy: bool = False) -> CommandResult:
    """`launchctl print-disabled system`; `enabled` maps service → turned on."""
    states = {"com.apple.ftp-proxy": False, "com.openssh.sshd": False, "com.apple.screensharing": False}
    states.update(enabled or {})
    lines = []
    for name, on in states.items():
        word = ("false" if on else "true") if legacy else ("enabled" if on else "disabled")
        lines.append(f'\t\t"{name}" => {word}')
    return ok("\n\tdisabled services = {\n" + "\n".join(lines) + "\n\t}\n")


def screen_lock(delay: str) -> CommandResult:
    """`sysadminctl -screenLock status` answers on stderr: 'immediate', '300 seconds' or 'off'."""
    message = "screenLock is off" if delay == "off" else f"screenLock delay is {delay}"
    return ok("", f"2026-01-01 10:00:00.000 sysadminctl[4242:4242] {message}\n")


NOT_ENROLLED = ok("Enrolled via DEP: No\nMDM enrollment: No\n")
ENROLLED = ok("Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)\nMDM server: https://mdm.example.com/checkin\n")
NO_PROFILES = ok(f"There are no configuration profiles installed for '{USERNAME}'\n")
TWO_PROFILES = ok(
    f"{USERNAME}[1] attribute: profileIdentifier: com.example.proxy\n"
    f"{USERNAME}[2] attribute: profileIdentifier: com.example.rootca\n"
    f"There are 2 user configuration profiles installed for '{USERNAME}'\n"
)

BTM_OUTPUT = ok(
    "========================\n"
    " Records for UID 501 : 00000000-0000-0000-0000-000000000501\n"
    "========================\n\n"
    " ServiceManagement migrated: true\n"
    " SharedFileList migrated: true\n\n"
    " Items:\n\n"
    " #1:\n"
    "                 UUID: 11111111-2222-3333-4444-555555555555\n"
    "                 Name: Example Sync\n"
    "       Developer Name: Example Corp\n"
    "      Team Identifier: EXAMPLE123\n"
    "                 Type: app (0x2)\n"
    "          Disposition: [enabled, allowed, visible, notified] (0xb)\n"
    "           Identifier: 2.com.example.sync\n"
    "                  URL: file:///Applications/Example%20Sync.app/\n"
    "           Generation: 1\n"
    "    Bundle Identifier: com.example.sync\n"
    "    Embedded Item Identifiers:\n"
    "        #1: 4.com.example.sync.helper\n\n"
    " #2:\n"
    "                 UUID: 66666666-7777-8888-9999-000000000000\n"
    "                 Name: com.example.updater.plist\n"
    "       Developer Name: (null)\n"
    "                 Type: legacy agent (0x10008)\n"
    "          Disposition: [disabled, allowed, visible, notified] (0xa)\n"
    "           Identifier: com.example.updater\n"
    "                  URL: file:///Library/LaunchAgents/com.example.updater.plist\n"
    "      Executable Path: /Library/Application Support/Example/updater\n"
    "           Generation: 0\n"
)
BTM_HIDDEN_ITEM = ok(
    BTM_OUTPUT.stdout
    + "\n #3:\n"
    "                 UUID: 12121212-3434-5656-7878-909090909090\n"
    "                 Name: helper\n"
    "       Developer Name: (null)\n"
    "                 Type: login item (0x4)\n"
    "          Disposition: [enabled, allowed, visible, notified] (0xb)\n"
    "           Identifier: 4.com.hidden.helper\n"
    "                  URL: (null)\n"
    f"      Executable Path: {HOME}/.cache/.helper/helper\n"
)

IOREG_OUTPUT = ok(
    "+-o Mac15,3  <class IOPlatformExpertDevice, id 0x100000202, registered, matched, active, busy 0>\n"
    "    {\n"
    '      "IOPlatformSerialNumber" = "TESTSERIAL01"\n'
    '      "IOPlatformUUID" = "00000000-1111-2222-3333-444444444444"\n'
    '      "model" = <"Mac15,3">\n'
    "    }\n"
)


def codesign(unsigned: Iterable[str] = ()) -> Callable[[tuple], CommandResult]:
    """`codesign --verify <path>`: paths in `unsigned` fail like an unsigned binary does."""
    bad = set(unsigned)

    def answer(argv: tuple) -> CommandResult:
        path = argv[-1]
        return failed(1, f"{path}: code object is not signed at all\n") if path in bad else ok()

    return answer


def spctl_assess(rejected: Mapping[str, str] | None = None) -> Callable[[tuple], CommandResult]:
    """`spctl --assess --type execute -v <app>`: apps named in `rejected` ("Tool.app") get that source."""
    rejected = dict(rejected or {})

    def answer(argv: tuple) -> CommandResult:
        path = argv[-1]
        name = path.rsplit("/", 1)[-1]
        if name in rejected:
            return failed(3, f"{path}: rejected\nsource={rejected[name]}\n")
        return ok("", f"{path}: accepted\nsource=Notarized Developer ID\n")

    return answer


def healthy_mac(os_version: str = "15.2") -> FakeRunner:
    """A Mac where every check passes."""
    return FakeRunner({
        ("sw_vers", "-productVersion"): ok(f"{os_version}\n"),
        ("softwareupdate", "--list"): SOFTWAREUPDATE_NONE,
        ("defaults", "read", SU, "AutomaticCheckEnabled"): defaults_missing(SU, "AutomaticCheckEnabled"),
        ("defaults", "read", SU, "CriticalUpdateInstall"): defaults_value("1"),
        ("defaults", "read", SU, "ConfigDataInstall"): defaults_value("1"),
        ("fdesetup", "status"): FILEVAULT_ON,
        ("spctl", "--status"): GATEKEEPER_ON,
        ("csrutil", "status"): SIP_ENABLED,
        (FIREWALL_TOOL, "--getglobalstate"): FIREWALL_ON,
        ("system_profiler", "SPInstallHistoryDataType", "-json"): XPROTECT_FRESH,
        ("launchctl", "print-disabled", "system"): launchctl_disabled(),
        ("sysadminctl", "-screenLock", "status"): screen_lock("immediate"),
        ("defaults", "read", LW, "GuestEnabled"): defaults_value("0"),
        ("defaults", "read", LW, "autoLoginUser"): defaults_missing(LW, "autoLoginUser"),
        ("profiles", "status", "-type", "enrollment"): NOT_ENROLLED,
        ("profiles", "list"): NO_PROFILES,
        ("sfltool", "dumpbtm"): BTM_OUTPUT,
        ("codesign", "--verify"): codesign(),
        ("spctl", "--assess"): spctl_assess(),
    })


def risky_mac() -> FakeRunner:
    """A Mac where every simple posture check fails."""
    return healthy_mac().set(("softwareupdate", "--list"), softwareupdate(OS_PATCH, BROWSER_UPDATE)) \
        .set(("defaults", "read", SU, "CriticalUpdateInstall"), defaults_value("0")) \
        .set(("fdesetup", "status"), FILEVAULT_OFF) \
        .set(("spctl", "--status"), GATEKEEPER_OFF) \
        .set(("csrutil", "status"), SIP_DISABLED) \
        .set((FIREWALL_TOOL, "--getglobalstate"), FIREWALL_OFF) \
        .set(("system_profiler", "SPInstallHistoryDataType", "-json"), XPROTECT_OLD) \
        .set(("launchctl", "print-disabled", "system"),
             launchctl_disabled({"com.openssh.sshd": True, "com.apple.screensharing": True})) \
        .set(("sysadminctl", "-screenLock", "status"), screen_lock("off")) \
        .set(("defaults", "read", LW, "GuestEnabled"), defaults_value("1")) \
        .set(("defaults", "read", LW, "autoLoginUser"), defaults_value(USERNAME)) \
        .set(("profiles", "list"), TWO_PROFILES)


# --- files ---

MODERN_ACCESS = """CREATE TABLE access (
    service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL,
    auth_value INTEGER NOT NULL, auth_reason INTEGER NOT NULL, auth_version INTEGER NOT NULL,
    csreq BLOB, policy_id INTEGER, indirect_object_identifier_type INTEGER,
    indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED', indirect_object_code_identity BLOB,
    flags INTEGER, last_modified INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (service, client, client_type, indirect_object_identifier))"""

LEGACY_ACCESS = """CREATE TABLE access (
    service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL,
    allowed INTEGER NOT NULL, prompt_count INTEGER NOT NULL, csreq BLOB, policy_id INTEGER,
    indirect_object_identifier_type INTEGER, indirect_object_identifier TEXT,
    indirect_object_code_identity BLOB, flags INTEGER, last_modified INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (service, client, client_type, indirect_object_identifier))"""

Grant = tuple[str, str, int, bool]  # service, client, client_type (0 bundle id, 1 path), allowed


def make_tcc_db(path: Path, grants: Iterable[Grant], legacy: bool = False) -> Path:
    """A synthetic TCC.db with an `access` table in the Big Sur+ or the legacy shape."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute(LEGACY_ACCESS if legacy else MODERN_ACCESS)
        for service, client, client_type, allowed in grants:
            if legacy:
                conn.execute("INSERT INTO access (service, client, client_type, allowed, prompt_count, "
                             "indirect_object_identifier) VALUES (?, ?, ?, ?, 0, 'UNUSED')",
                             (service, client, client_type, int(allowed)))
            else:
                conn.execute("INSERT INTO access (service, client, client_type, auth_value, auth_reason, "
                             "auth_version) VALUES (?, ?, ?, ?, 4, 1)",
                             (service, client, client_type, 2 if allowed else 0))
        conn.commit()
    finally:
        conn.close()
    return path


def write_plist(path: Path, data: dict, binary: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML))
    return path


@dataclass
class MacTree:
    """A fake Mac's files below tmp_path; `path()` maps a path on the Mac into the tree."""

    root: Path

    def path(self, on_mac: str) -> Path:
        return self.root / on_mac.lstrip("/")

    def file(self, on_mac: str, data: bytes = b"\x00") -> Path:
        """A stand-in program at `on_mac` (never executed)."""
        p = self.path(on_mac)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def launch_item(self, folder: str, label: str, *, program: str | None = None,
                    arguments: Sequence[str] = (), binary: bool = False, **keys) -> Path:
        """A launchd property list in `folder` (such as "/Library/LaunchDaemons")."""
        data: dict = {"Label": label, "RunAtLoad": True, **keys}
        if program:
            data["Program"] = program
        if arguments:
            data["ProgramArguments"] = list(arguments)
        return write_plist(self.path(f"{folder}/{label}.plist"), data, binary)

    def app(self, folder: str, name: str, bundle_id: str | None = None, app_store: bool = False) -> Path:
        app = self.path(f"{folder}/{name}.app")
        (app / "Contents" / "MacOS").mkdir(parents=True, exist_ok=True)
        if app_store:
            (app / "Contents" / "_MASReceipt").mkdir()
            (app / "Contents" / "_MASReceipt" / "receipt").write_bytes(b"\x00")
        if bundle_id:
            info = {"CFBundleIdentifier": bundle_id, "CFBundleName": name}
            write_plist(app / "Contents" / "Info.plist", info)
        return app

    def tcc(self, grants: Iterable[Grant], *, system: bool, legacy: bool = False) -> Path:
        return make_tcc_db(self.path(SYSTEM_TCC_DB if system else USER_TCC_DB), grants, legacy)
