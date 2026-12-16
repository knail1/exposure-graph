"""Builders for synthetic Chrome user-data directories. No real profile data.

The SQLite schemas follow what Chrome writes: the current `Network/Cookies`
and `Login Data` schemas, plus older ones for the legacy paths and tables.
Every secret or personal column is filled with a value containing SENTINEL,
so tests can prove the collector never reads one.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable

CHROME_EPOCH_OFFSET = 11_644_473_600
SENTINEL = "SENTINEL"
COOKIE_VALUE = f"{SENTINEL}-cookie-value"
COOKIE_CIPHERTEXT = f"v10{SENTINEL}-cookie-ciphertext".encode()
PASSWORD_CIPHERTEXT = f"v10{SENTINEL}-password".encode()
USERNAME = f"{SENTINEL}-user@example.com"
PROFILE_EMAIL = f"{SENTINEL}-owner@example.com"
WEBSTORE_UPDATE_URL = "https://clients2.google.com/service/update2/crx"
INSTALL_TIME = 1_700_000_000


def chrome_time(unix_seconds: float) -> int:
    """Unix seconds → Chrome's microseconds since 1601-01-01 UTC."""
    return int(round((unix_seconds + CHROME_EPOCH_OFFSET) * 1_000_000))


def write_json(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1))
    return path


# --- user-data dir, profiles, preferences ---

def make_user_data_dir(root: Path, profiles: dict[str, str],
                       last_version: str | None = "131.0.6778.86") -> Path:
    """`Local State` listing `profiles` (folder name → display name), plus `Last Version`."""
    info_cache = {
        folder: {"name": name, "user_name": PROFILE_EMAIL, "gaia_name": f"{SENTINEL} Person",
                 "is_using_default_name": False, "avatar_icon": "chrome://theme/IDR_PROFILE_AVATAR_26"}
        for folder, name in profiles.items()
    }
    write_json(root / "Local State", {
        "profile": {"info_cache": info_cache, "last_used": next(iter(profiles), "Default"),
                    "profiles_order": list(profiles)},
        "browser": {"enabled_labs_experiments": []},
    })
    if last_version is not None:
        (root / "Last Version").write_text(last_version)
    return root


def make_profile(root: Path, folder: str, *, preferences: dict | None = None,
                 secure_preferences: dict | None = None) -> Path:
    profile = root / folder
    profile.mkdir(parents=True, exist_ok=True)
    if preferences is not None:
        write_json(profile / "Preferences", preferences)
    if secure_preferences is not None:
        write_json(profile / "Secure Preferences", secure_preferences)
    return profile


def preferences(*, safe_browsing: str | None = "standard", extensions: dict | None = None,
                exceptions: dict | None = None) -> dict:
    """A Preferences tree. safe_browsing None leaves the key out, so Chrome's defaults apply."""
    prefs: dict[str, Any] = {
        "profile": {"name": "Person 1", "content_settings": {"exceptions": exceptions or {}}},
        "browser": {"has_seen_welcome_page": True},
    }
    if safe_browsing == "off":
        prefs["safebrowsing"] = {"enabled": False}
    elif safe_browsing == "standard":
        prefs["safebrowsing"] = {"enabled": True}
    elif safe_browsing == "enhanced":
        prefs["safebrowsing"] = {"enabled": True, "enhanced": True}
    if extensions is not None:
        prefs["extensions"] = {"settings": extensions}
    return prefs


def secure_preferences(extensions: dict) -> dict:
    return {"extensions": {"settings": extensions}, "protection": {"macs": {"extensions": {"settings": {}}}}}


def permission(setting: int = 1, expires: float | None = None) -> dict:
    """One content-setting exception: 1 allow, 2 block, 3 ask."""
    entry: dict[str, Any] = {"last_modified": str(chrome_time(INSTALL_TIME)), "setting": setting}
    if expires is not None:
        entry["expiration"] = str(chrome_time(expires))
    return entry


def site_exceptions(allowed: dict[str, list[str]] | None = None,
                    blocked: dict[str, list[str]] | None = None) -> dict:
    """`profile.content_settings.exceptions`: {"media_stream_camera": ["https://x.example:443"], ...}."""
    out: dict[str, dict] = {}
    for setting, groups in ((1, allowed or {}), (2, blocked or {})):
        for kind, origins in groups.items():
            for origin in origins:
                out.setdefault(kind, {})[f"{origin},*"] = permission(setting)
    return out


# --- extensions ---

def extension(name: str, *, version: str = "1.0.0", location: int = 1, from_webstore: bool | None = True,
              api: Iterable[str] = (), hosts: Iterable[str] = (), scriptable: Iterable[str] = (),
              state: int | None = 1, disable_reasons: Any = None, blacklist_state: int | None = None,
              malware: bool | None = None, update_url: str | None = WEBSTORE_UPDATE_URL,
              manifest: dict | None = None, include_manifest: bool = True, active: bool = True,
              path: str | None = None) -> dict:
    """One `extensions.settings` entry, shaped like Chrome's."""
    man: dict[str, Any] = {"name": name, "version": version, "manifest_version": 3,
                           "permissions": list(api), "host_permissions": list(hosts)}
    if update_url:
        man["update_url"] = update_url
    man.update(manifest or {})
    entry: dict[str, Any] = {
        "location": location, "install_time": str(chrome_time(INSTALL_TIME)), "creation_flags": 9,
        "was_installed_by_default": False, "was_installed_by_oem": False,
    }
    if include_manifest:
        entry["manifest"] = man
    if from_webstore is not None:
        entry["from_webstore"] = from_webstore
    if active:
        entry["active_permissions"] = {"api": list(api), "explicit_host": list(hosts),
                                       "manifest_permissions": [], "scriptable_host": list(scriptable)}
    if state is not None:
        entry["state"] = state
    if disable_reasons is not None:
        entry["disable_reasons"] = disable_reasons
    if blacklist_state is not None:
        entry["blacklist_state"] = blacklist_state
    if malware is not None:
        entry["omaha_attributes"] = {"_malware": malware}
    if path is not None:
        entry["path"] = path
    return entry


def install_extension_files(profile: Path, ext_id: str, version: str, manifest: dict,
                            messages: dict[str, dict[str, str]] | None = None) -> str:
    """Unpack an extension under `<profile>/Extensions` the way Chrome does; returns the prefs `path`."""
    rel = f"{ext_id}/{version}_0"
    folder = profile / "Extensions" / rel
    write_json(folder / "manifest.json", manifest)
    for locale, strings in (messages or {}).items():
        write_json(folder / "_locales" / locale / "messages.json",
                   {key: {"message": text, "description": ""} for key, text in strings.items()})
    return rel


# --- cookies ---

COOKIE_SCHEMAS = {
    # <profile>/Network/Cookies, Chrome 120+
    "current": """
        CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
        CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL,
            top_frame_site_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL,
            encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL,
            is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL,
            has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL,
            samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL, source_port INTEGER NOT NULL,
            last_update_utc INTEGER NOT NULL, source_type INTEGER NOT NULL,
            has_cross_site_ancestor INTEGER NOT NULL);
        CREATE UNIQUE INDEX cookies_unique_index ON cookies(host_key, top_frame_site_key,
            has_cross_site_ancestor, name, path, source_scheme, source_port);
    """,
    # <profile>/Cookies, before Chrome 96 moved the file under Network/
    "legacy": """
        CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
        CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, name TEXT NOT NULL,
            value TEXT NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL,
            is_httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL,
            has_expires INTEGER NOT NULL DEFAULT 1, is_persistent INTEGER NOT NULL DEFAULT 1,
            priority INTEGER NOT NULL DEFAULT 1, encrypted_value BLOB DEFAULT '',
            samesite INTEGER NOT NULL DEFAULT -1, source_scheme INTEGER NOT NULL DEFAULT 0,
            UNIQUE (host_key, name, path));
    """,
    # years older: secure/httponly/firstpartyonly/persistent instead of the is_* columns
    "ancient": """
        CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
        CREATE TABLE cookies (creation_utc INTEGER NOT NULL UNIQUE PRIMARY KEY, host_key TEXT NOT NULL,
            name TEXT NOT NULL, value TEXT NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL,
            secure INTEGER NOT NULL, httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL,
            has_expires INTEGER NOT NULL DEFAULT 1, persistent INTEGER NOT NULL DEFAULT 1,
            priority INTEGER NOT NULL DEFAULT 1, encrypted_value BLOB DEFAULT '',
            firstpartyonly INTEGER NOT NULL DEFAULT 0);
    """,
}
COOKIE_SCHEMA_VERSIONS = {"current": "23", "legacy": "12", "ancient": "9"}


def cookie(host: str, name: str, *, expires: float | None, last_access: float | None = None,
           secure: bool = True, httponly: bool = True) -> dict:
    """A cookie row; expires=None makes a session cookie (expires_utc 0, not persistent)."""
    persistent = expires is not None
    return {
        "host_key": host, "top_frame_site_key": "", "name": name, "value": COOKIE_VALUE,
        "encrypted_value": COOKIE_CIPHERTEXT, "path": "/",
        "expires_utc": chrome_time(expires) if persistent else 0,
        "is_secure": int(secure), "secure": int(secure),
        "is_httponly": int(httponly), "httponly": int(httponly),
        "last_access_utc": chrome_time(last_access) if last_access else 0,
        "has_expires": int(persistent), "is_persistent": int(persistent), "persistent": int(persistent),
        "priority": 1, "samesite": -1, "firstpartyonly": 0, "source_scheme": 2, "source_port": 443,
        "last_update_utc": 0, "source_type": 0, "has_cross_site_ancestor": 0,
    }


def make_cookies_db(path: Path, cookies: list[dict], schema: str = "current") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.executescript(COOKIE_SCHEMAS[schema])
        _insert(conn, "meta", {"key": "version", "value": COOKIE_SCHEMA_VERSIONS[schema]})
        for i, row in enumerate(cookies):
            _insert(conn, "cookies", {**row, "creation_utc": chrome_time(INSTALL_TIME) + i})
        conn.commit()
    finally:
        conn.close()
    return path


# --- saved passwords ---

LOGIN_SCHEMA = """
    CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
    CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR,
        username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR,
        signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL,
        scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, form_data BLOB,
        display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR, skip_zero_click INTEGER,
        generation_upload_status INTEGER, possible_username_pairs BLOB,
        id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0,
        moving_blocked_for BLOB, date_password_modified INTEGER NOT NULL DEFAULT 0,
        sender_email VARCHAR, sender_name VARCHAR, date_received INTEGER,
        sharing_notification_displayed INTEGER NOT NULL DEFAULT 0, keychain_identifier BLOB,
        sender_profile_image_url VARCHAR, date_last_filled INTEGER NOT NULL DEFAULT 0,
        UNIQUE (origin_url, username_element, username_value, password_element, signon_realm));
    CREATE INDEX logins_signon ON logins (signon_realm);
    CREATE TABLE insecure_credentials (parent_id INTEGER REFERENCES logins ON UPDATE CASCADE
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED, insecurity_type INTEGER NOT NULL,
        create_time INTEGER NOT NULL, is_muted INTEGER NOT NULL DEFAULT 0,
        trigger_notification_from_backend INTEGER NOT NULL DEFAULT 0, UNIQUE (parent_id, insecurity_type));
    CREATE INDEX foreign_key_index ON insecure_credentials (parent_id);
    CREATE TABLE password_notes (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
        parent_id INTEGER NOT NULL REFERENCES logins ON UPDATE CASCADE ON DELETE CASCADE
        DEFERRABLE INITIALLY DEFERRED, key VARCHAR NOT NULL, value BLOB, date_created INTEGER NOT NULL,
        confidential INTEGER, UNIQUE (parent_id, key));
    CREATE TABLE stats (origin_domain VARCHAR NOT NULL, username_value VARCHAR, dismissal_count INTEGER,
        update_time INTEGER NOT NULL, UNIQUE(origin_domain, username_value));
"""

# Chrome ~83-88: password-check results keyed by realm and username, not by login row.
LEGACY_LOGIN_SCHEMA = """
    CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
    CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR,
        username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR,
        signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL,
        scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, form_data BLOB,
        date_synced INTEGER, display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR,
        skip_zero_click INTEGER, generation_upload_status INTEGER, possible_username_pairs BLOB,
        id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0,
        moving_blocked_for BLOB,
        UNIQUE (origin_url, username_element, username_value, password_element, signon_realm));
    CREATE TABLE compromised_credentials ({realm} VARCHAR NOT NULL, username VARCHAR,
        create_time INTEGER NOT NULL, compromise_type INTEGER NOT NULL, is_muted INTEGER DEFAULT 0,
        UNIQUE({realm}, username, compromise_type));
"""

LEAKED, PHISHED, WEAK, REUSED = 0, 1, 2, 3


def login(realm: str, *issues: int, muted: Iterable[int] = (), never_save: bool = False) -> dict:
    """A saved login with Chrome password-check issues (LEAKED, PHISHED, WEAK, REUSED).

    Issues listed in `muted` were dismissed by the user. never_save makes a "never save
    passwords for this site" entry instead of a saved password.
    """
    return {"realm": realm, "issues": list(issues), "muted": set(muted), "never_save": never_save}


def make_login_db(path: Path, logins: list[dict], *, legacy_realm_column: str | None = None) -> Path:
    """`Login Data` (or `Login Data For Account`).

    The current schema records issues in `insecure_credentials`; legacy_realm_column ("url" or
    "signon_realm") builds the older `compromised_credentials` table keyed by that column instead.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        if legacy_realm_column:
            conn.executescript(LEGACY_LOGIN_SCHEMA.format(realm=legacy_realm_column))
        else:
            conn.executescript(LOGIN_SCHEMA)
        _insert(conn, "meta", {"key": "version", "value": "29" if legacy_realm_column else "41"})
        created = chrome_time(INSTALL_TIME)
        for item in logins:
            never = item["never_save"]
            login_id = _insert(conn, "logins", {
                "origin_url": item["realm"], "action_url": item["realm"], "username_element": "email",
                "username_value": "" if never else USERNAME, "password_element": "password",
                "password_value": b"" if never else PASSWORD_CIPHERTEXT, "submit_element": "",
                "signon_realm": item["realm"], "date_created": created, "blacklisted_by_user": int(never),
                "scheme": 0, "password_type": 0, "times_used": 3, "form_data": SENTINEL.encode(),
                "display_name": f"{SENTINEL} Display Name", "icon_url": "", "federation_url": "",
                "skip_zero_click": 0, "generation_upload_status": 0,
                "possible_username_pairs": SENTINEL.encode(), "date_last_used": created,
                "sender_email": "", "sender_name": "", "keychain_identifier": SENTINEL.encode(),
            }).lastrowid
            if never:
                continue
            for issue in item["issues"]:
                muted = int(issue in item["muted"])
                if legacy_realm_column:
                    _insert(conn, "compromised_credentials", {
                        legacy_realm_column: item["realm"], "username": USERNAME, "create_time": created,
                        "compromise_type": issue, "is_muted": muted,
                    })
                else:
                    _insert(conn, "insecure_credentials", {
                        "parent_id": login_id, "insecurity_type": issue, "create_time": created,
                        "is_muted": muted, "trigger_notification_from_backend": 0,
                    })
            if not legacy_realm_column:
                _insert(conn, "password_notes", {
                    "parent_id": login_id, "key": "note", "value": f"{SENTINEL} note".encode(),
                    "date_created": created,
                })
        if not legacy_realm_column:
            _insert(conn, "stats", {"origin_domain": "https://example.com/", "username_value": USERNAME,
                                    "dismissal_count": 1, "update_time": created})
        conn.commit()
    finally:
        conn.close()
    return path


def _insert(conn: sqlite3.Connection, table: str, row: dict) -> sqlite3.Cursor:
    """Insert the keys of `row` that the table actually has, so one row dict fits every schema."""
    columns = [r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')]
    use = [c for c in columns if c in row]
    names = ", ".join(f'"{c}"' for c in use)
    marks = ", ".join("?" for _ in use)
    return conn.execute(f'INSERT INTO "{table}" ({names}) VALUES ({marks})', [row[c] for c in use])
