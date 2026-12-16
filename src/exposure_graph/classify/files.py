"""File sensitivity from names, extensions and MIME types. No file content is read.

Shared by the Drive, OneDrive and iCloud collectors and by the Gmail attachment
checks, so a tax return scores the same wherever it sits. Rules come first
(todo.md §8); an optional on-device content model can refine these scores later
without changing the interface.

Scores are 0..1 and mean "how bad if a stranger opened this":
1.0 secrets that unlock other things (keys, password exports); 0.9 identity
documents; 0.8 tax, financial and medical records; 0.6-0.7 backups, databases
and PII lists; 0.5 legal and scanned documents; 0.1 anything else.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SENSITIVE_THRESHOLD = 0.5  # files at or above this are worth a finding when shared


@dataclass(frozen=True)
class FileSensitivity:
    score: float
    labels: tuple[str, ...] = ()
    reason: str = ""

    @property
    def sensitive(self) -> bool:
        return self.score >= SENSITIVE_THRESHOLD


BASELINE = FileSensitivity(0.1, (), "no sensitive pattern matched")

# Exact file names (lowercased) that hold secrets.
_SECRET_NAMES = {
    ".env", ".env.local", ".env.production", ".npmrc", ".pypirc", ".netrc", ".pgpass",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "credentials.json",
    "service-account.json", "client_secret.json", "token.json", "secrets.json", "secrets.yaml",
    "secrets.yml", "wallet.dat", "keystore.jks", ".git-credentials", "authorized_keys",
}

# Extensions, without the dot.
_SECRET_EXTENSIONS = {
    "pem", "p12", "pfx", "jks", "keystore", "ppk", "asc", "gpg", "pgp", "ovpn",
    "kdbx", "kdb", "1pux", "1pif", "agilekeychain", "opvault", "keychain", "keychain-db",
    "psafe3", "mobileprovision",
}
_DATABASE_EXTENSIONS = {"sql", "sqlite", "sqlite3", "db", "dump", "mdb", "accdb", "bak"}
_ARCHIVE_EXTENSIONS = {"zip", "tar", "gz", "tgz", "7z", "rar", "dmg", "iso"}
_SPREADSHEET_EXTENSIONS = {"csv", "tsv", "xls", "xlsx", "numbers", "ods"}
_IMAGE_EXTENSIONS = {"jpg", "jpeg", "png", "heic", "tif", "tiff", "pdf", "gif", "webp"}

# ".key" is a private key on servers but usually a Keynote deck on a Mac, so it counts as a
# secret only when its MIME type or name says key (precision first, ADR 0003).
_KEYNOTE_MIMES = {"application/x-iwork-keynote-sffkey", "application/vnd.apple.keynote"}
_KEY_MIMES = {"application/x-pem-file", "application/pkcs8", "application/x-pkcs8",
              "application/pgp-keys", "application/x-x509-ca-cert"}
_HOSTNAME = re.compile(r"^(?:localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)+)$")

_MIME_EXTENSION = {
    "application/vnd.google-apps.spreadsheet": "xlsx",
    "application/vnd.google-apps.document": "docx",
    "application/x-pem-file": "pem",
    "application/x-pkcs12": "p12",
    "application/sql": "sql",
    "application/vnd.sqlite3": "sqlite",
    "application/zip": "zip",
    "text/csv": "csv",
}


def _rx(*words: str) -> re.Pattern[str]:
    return re.compile(r"(?:^|[^a-z0-9])(?:" + "|".join(words) + r")(?:$|[^a-z0-9])")


# Name patterns, checked against a normalized name: lowercase, separators as spaces.
_RULES: list[tuple[re.Pattern[str], float, str, str]] = [
    (_rx(r"passwords?", r"password (?:export|list)", r"lastpass", r"bitwarden export", r"1password",
         r"keepass", r"logins", r"login (?:details|credentials|info)", r"recovery codes?",
         r"backup codes?", r"(?:2fa|mfa) codes?", r"seed phrase", r"private keys?", r"api keys?"),
     0.95, "secret", "name suggests passwords, keys or recovery codes"),
    (_rx(r"passports?", r"driver s licen[cs]e", r"drivers licen[cs]e", r"driving licen[cs]e",
         r"licen[cs]e scan", r"id card", r"national id", r"ssn", r"social security",
         r"birth certificate", r"green card", r"residence permit", r"visa", r"i 9", r"id scan"),
     0.9, "identity", "name suggests an identity document"),
    (_rx(r"tax returns?", r"taxes", r"tax", r"1040", r"w ?2", r"w ?9", r"1099", r"k ?1",
         r"(?:bank|account|card|credit card|brokerage|monthly) statements?", r"pay ?slips?",
         r"pay ?stubs?", r"payroll", r"brokerage", r"routing", r"wire instructions",
         r"credit report", r"mortgage", r"loan application", r"salary"),
     0.8, "financial", "name suggests tax or financial records"),
    (_rx(r"medical", r"lab results?", r"diagnosis", r"prescriptions?", r"health insurance",
         r"eob", r"vaccination", r"immuni[sz]ation", r"therapy", r"patient", r"hipaa"),
     0.8, "medical", "name suggests medical records"),
    (_rx(r"contacts", r"customers", r"customer list", r"clients", r"client list", r"employees",
         r"employee list", r"members? list", r"mailing list", r"leads", r"addresses",
         r"phone numbers", r"dob", r"date of birth", r"ssns"),
     0.6, "pii", "name suggests a list of personal data"),
    (_rx(r"backups?", r"dump", r"export", r"archive", r"full backup"),
     0.6, "backup", "name suggests a backup or export"),
    (_rx(r"invoices?", r"receipts?"),
     0.5, "financial", "name suggests an invoice or receipt"),
    (_rx(r"contracts?", r"nda", r"agreement", r"last will", r"will and testament", r"testament",
         r"living trust", r"trust agreement", r"divorce", r"lease", r"power of attorney", r"deed",
         r"settlement"),
     0.5, "legal", "name suggests a legal document"),
    (_rx(r"scan", r"scanned", r"signed", r"signature"),
     0.5, "scan", "name suggests a scanned or signed document"),
]


_KEY_FILE_HINT = _rx(r"private", r"priv", r"server", r"client", r"ssl", r"tls", r"certs?", r"certificate",
                     r"rsa", r"ecdsa", r"ed25519", r"ssh", r"gpg", r"pgp", r"signing", r"secret", r"apns",
                     r"jwt", r"auth ?key")


def _normalize(name: str) -> str:
    return re.sub(r"[\s_\-.()\[\]+,'\u2018\u2019]+", " ", name.lower()).strip()




def _is_private_key_file(stem: str, mime_type: str) -> bool:
    mime = (mime_type or "").lower()
    if mime in _KEYNOTE_MIMES:
        return False
    if mime in _KEY_MIMES or _HOSTNAME.match(stem.lower()):
        return True
    return bool(_KEY_FILE_HINT.search(" " + _normalize(stem) + " "))


def _extension(name: str) -> str:
    base = name.lower().rsplit("/", 1)[-1]
    if base.startswith(".") and base.count(".") == 1:
        return ""  # dotfile such as .env, handled by exact name
    return base.rsplit(".", 1)[-1] if "." in base else ""


def classify_file(name: str, mime_type: str = "") -> FileSensitivity:
    """Score one file by its name and MIME type. `name` may include a path."""
    base = (name or "").rsplit("/", 1)[-1]
    lower = base.lower()
    ext = _extension(lower) or _MIME_EXTENSION.get((mime_type or "").lower(), "")

    if lower in _SECRET_NAMES or lower.startswith(".env.") or lower.startswith("id_rsa"):
        return FileSensitivity(1.0, ("secret",), "file name is a well-known secrets file")
    if ext in _SECRET_EXTENSIONS:
        return FileSensitivity(1.0, ("secret",), f".{ext} files hold keys, certificates or password vaults")
    if ext == "key" and _is_private_key_file(base[:-4], mime_type):
        return FileSensitivity(1.0, ("secret",), "a .key file named like a private key")

    stem = _normalize(base[: -(len(ext) + 1)] if ext and lower.endswith("." + ext) else base)
    best = BASELINE
    labels: list[str] = []
    for pattern, score, label, reason in _RULES:
        if pattern.search(" " + stem + " "):
            labels.append(label)
            if score > best.score:
                best = FileSensitivity(score, (), reason)

    if ext in _DATABASE_EXTENSIONS:
        labels.append("database")
        if best.score < 0.7:
            best = FileSensitivity(0.7, (), f".{ext} files are databases or backups")
    elif ext in _ARCHIVE_EXTENSIONS and "backup" in labels:
        best = FileSensitivity(max(best.score, 0.7), (), "archive that looks like a backup")
    elif ext in _SPREADSHEET_EXTENSIONS and "pii" in labels:
        best = FileSensitivity(max(best.score, 0.7), (), "spreadsheet that looks like a list of people")
    elif ext in _IMAGE_EXTENSIONS and "identity" in labels:
        best = FileSensitivity(max(best.score, 0.9), (), "image or PDF of an identity document")

    if not labels:
        return BASELINE
    return FileSensitivity(best.score, tuple(dict.fromkeys(labels)), best.reason)
