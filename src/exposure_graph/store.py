"""Encrypted local store for scan results and exposure profiles.

README "Securing exposure-graph itself": the exposure profile is a map of the
user's weakest points, so it's encrypted at rest and never leaves the device.

- SQLite file `$EXPOSURE_GRAPH_HOME/profiles.db` (directory 0700, file 0600).
- One row per scan. Everything about the scan (collector results, graph,
  profile) is a single AES-256-GCM encrypted, zlib-compressed JSON blob. Only
  the scan id and its timestamp are in clear, so scans can be listed.
- The 256-bit key is generated on first use and kept in the OS secret store
  (Keychain) under `store-key`, next to the OAuth refresh tokens.
- The blob's associated data is bound to its scan id, so ciphertext can't be
  moved between rows without failing authentication.
- `delete_all` removes the database and the key. Without the key, any copy of
  the file left in a backup can't be decrypted.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import zlib
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .auth.accounts import DEFAULT_HOME, SecretBackend

KEY_NAME = "store-key"
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    blob BLOB NOT NULL
)
"""


class StoreError(Exception):
    """The store can't be read: missing key, tampered data, or a wrong key."""


class ProfileStore:
    def __init__(self, secrets_backend: SecretBackend, home: Path = DEFAULT_HOME):
        self.secrets = secrets_backend
        self.home = Path(home)
        self.path = self.home / "profiles.db"

    # --- key management ---

    def _key(self, create: bool) -> bytes | None:
        encoded = self.secrets.get(KEY_NAME)
        if encoded:
            key = base64.b64decode(encoded)
            if len(key) != 32:
                raise StoreError("the store key in the secret store is malformed")
            return key
        if not create:
            return None
        if self.path.exists() and self._count() > 0:
            raise StoreError(
                "the store's key is missing from the secret store, so saved scans can't be read; "
                "run `exposure-graph profile delete --all` to start over"
            )
        key = AESGCM.generate_key(bit_length=256)
        self.secrets.set(KEY_NAME, base64.b64encode(key).decode())
        return key

    # --- database ---

    def _connect(self) -> sqlite3.Connection:
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not self.path.exists():
            fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
            os.close(fd)
        conn = sqlite3.connect(str(self.path))
        conn.execute(SCHEMA)
        return conn

    def _count(self) -> int:
        with closing(self._connect()) as conn:
            return conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]

    @staticmethod
    def _aad(scan_id: str) -> bytes:
        return f"exposure-graph:scan:{scan_id}".encode()

    # --- public API ---

    def save(self, scan_id: str, created_at: float, payload: dict) -> None:
        key = self._key(create=True)
        nonce = secrets.token_bytes(12)
        plaintext = zlib.compress(json.dumps(payload, separators=(",", ":")).encode())
        blob = nonce + AESGCM(key).encrypt(nonce, plaintext, self._aad(scan_id))
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT OR REPLACE INTO scans (id, created_at, blob) VALUES (?, ?, ?)",
                (scan_id, created_at, blob),
            )

    def load(self, scan_id: str) -> dict:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT blob FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            raise KeyError(scan_id)
        key = self._key(create=False)
        if key is None:
            raise StoreError("the store's key is missing from the secret store")
        blob = bytes(row[0])
        try:
            plaintext = AESGCM(key).decrypt(blob[:12], blob[12:], self._aad(scan_id))
        except InvalidTag as e:
            raise StoreError(f"scan {scan_id} failed authentication (tampered or wrong key)") from e
        return json.loads(zlib.decompress(plaintext))

    def list(self) -> list[tuple[str, float]]:
        """(scan id, created_at) pairs, newest first."""
        if not self.path.exists():
            return []
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT id, created_at FROM scans ORDER BY created_at DESC").fetchall()
        return [(r[0], r[1]) for r in rows]

    def latest(self) -> tuple[str, dict] | None:
        scans = self.list()
        if not scans:
            return None
        return scans[0][0], self.load(scans[0][0])

    def delete(self, scan_id: str) -> bool:
        if not self.path.exists():
            return False
        with closing(self._connect()) as conn, conn:
            return conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0

    def delete_all(self) -> None:
        """Delete every saved scan and the encryption key."""
        for suffix in ("", "-wal", "-shm", "-journal"):
            Path(str(self.path) + suffix).unlink(missing_ok=True)
        self.secrets.delete(KEY_NAME)
