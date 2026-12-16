"""Local system access: running commands and reading files other apps keep open.

Collectors never call `subprocess` or open another app's database directly.
They go through a `CommandRunner` and `open_sqlite_copy`, so tests can swap in
synthetic command output and fixture directories, and so the rules below hold
everywhere:

- Commands run without a shell, with a fixed PATH and `LC_ALL=C` (stable,
  parseable output), stdin closed, and a timeout.
- A missing binary, a timeout, or a permission error becomes a `CommandResult`
  with a non-zero code. It never raises, so one failed check degrades instead
  of aborting the scan.
- Databases that Chrome or macOS hold open are copied into a private temporary
  directory (mode 0700) and read there; the copies are deleted afterwards.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Protocol, Sequence

SAFE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/libexec"
SQLITE_SIDECARS = ("-wal", "-shm", "-journal")


@dataclass
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandRunner(Protocol):
    def __call__(self, argv: Sequence[str], *, timeout: float = 30.0) -> CommandResult: ...


def subprocess_runner(argv: Sequence[str], *, timeout: float = 30.0) -> CommandResult:
    """Run a command for real. Never raises for an unavailable or failing command."""
    env = {"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C", "HOME": os.environ.get("HOME", "")}
    try:
        p = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=env,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except FileNotFoundError:
        return CommandResult(127, "", f"{argv[0]}: command not found")
    except PermissionError:
        return CommandResult(126, "", f"{argv[0]}: permission denied")
    except subprocess.TimeoutExpired:
        return CommandResult(124, "", f"{argv[0]}: timed out after {timeout:g}s")
    return CommandResult(p.returncode, p.stdout, p.stderr)


@contextmanager
def private_tempdir(prefix: str = "exposure-graph-") -> Iterator[Path]:
    """A temporary directory only this user can read, removed on exit."""
    path = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        os.chmod(path, 0o700)
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@contextmanager
def readonly_copy(path: Path) -> Iterator[Path]:
    """Copy a file that another process may hold open, plus its SQLite sidecars.

    Raises PermissionError when the file can't be read (for example a TCC
    database without Full Disk Access) and FileNotFoundError when it's absent.
    """
    path = Path(path)
    with private_tempdir() as tmp:
        dest = tmp / path.name
        shutil.copyfile(path, dest)
        for suffix in SQLITE_SIDECARS:
            side = path.with_name(path.name + suffix)
            if side.exists():
                try:
                    shutil.copyfile(side, tmp / side.name)
                except OSError:
                    pass  # a sidecar vanishing mid-copy just means slightly older data
        os.chmod(dest, 0o600)
        yield dest


@contextmanager
def open_sqlite_copy(path: Path) -> Iterator[sqlite3.Connection]:
    """Open a private copy of a SQLite database that another app keeps locked.

    The copy is opened read-write so SQLite can fold the copied WAL into it,
    then switched to query-only. The original file is never opened.
    """
    with readonly_copy(path) as copy:
        conn = sqlite3.connect(str(copy))
        try:
            conn.execute("PRAGMA query_only = ON")
            yield conn
        finally:
            conn.close()


def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """Column names of a table, or an empty set if it doesn't exist."""
    rows = conn.execute("SELECT name FROM pragma_table_info(?)", (table,)).fetchall()
    return {r[0] for r in rows}
