"""Shared SQLite connection lifecycle and canonical JSON encoding for state stores."""

import json
import logging
import os
import sqlite3
import stat
import threading
import weakref
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

from ..config import default_state_database_path

logger = logging.getLogger(__name__)

_STATE_DIR_MODE = 0o700
_STATE_FILE_MODE = 0o600


def canonical_json(value: object) -> str:
    """Serialize a value to compact canonical JSON."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _chmod_if_needed(path: Path, *, directory: bool = False) -> None:
    """Restrict only the intended file type, without following symbolic links."""
    if os.name != "posix":
        return
    mode = _STATE_DIR_MODE if directory else _STATE_FILE_MODE
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    try:
        current_mode = path.lstat().st_mode
        if expected_type(current_mode) and stat.S_IMODE(current_mode) != mode:
            path.chmod(mode, follow_symlinks=False)
    except (OSError, NotImplementedError) as exc:
        logger.warning("Could not enforce mode %o on %s: %s", mode, path, type(exc).__name__)


def _ensure_private_file(path: Path) -> None:
    """Create the SQLite database file with mode 0o600 when absent and tighten existing permissions."""
    if os.name != "posix":
        return
    if not path.exists():
        try:
            fd = os.open(path, os.O_CREAT | os.O_RDWR, _STATE_FILE_MODE)
            os.close(fd)
        except (OSError, NotImplementedError) as exc:
            logger.warning("Could not pre-create %s with mode %o: %s", path, _STATE_FILE_MODE, type(exc).__name__)
            return
    _chmod_if_needed(path)


def _sqlite_sidecar_paths(database_path: Path) -> tuple[Path, Path, Path]:
    """Return the main SQLite database file and its WAL/SHM sidecar paths."""
    base = str(database_path)
    return (database_path, Path(f"{base}-wal"), Path(f"{base}-shm"))


class SqliteConnectionLifecycle:
    """Manage lazy SQLite setup, WAL mode, owner-only permissions, and finalizer-backed cleanup."""

    def __init__(
        self,
        database_path: Path | None,
        *,
        lock: threading.RLock,
        memory_if_none: bool,
        on_open: Callable[[sqlite3.Connection], None],
    ) -> None:
        """Configure lazy SQLite connection management for a state store."""
        self._database_path = database_path
        self._manage_directory = database_path == default_state_database_path()
        self._lock = lock
        self._memory_if_none = memory_if_none
        self._on_open = on_open
        self._connection: sqlite3.Connection | None = None
        self._finalizer: weakref.finalize[[], SqliteConnectionLifecycle] | None = None

    @property
    def connection(self) -> sqlite3.Connection | None:
        """Currently open SQLite connection, or None if unopened or closed."""
        return self._connection

    def enforce_permissions(self) -> None:
        """Restrict the app-owned directory and protect database files at any location."""
        if self._database_path is None or os.name != "posix":
            return
        if self._manage_directory:
            _chmod_if_needed(self._database_path.parent, directory=True)
        for path in _sqlite_sidecar_paths(self._database_path):
            if path.exists():
                _chmod_if_needed(path)

    def ensure(self) -> sqlite3.Connection | None:
        """Open and initialize the SQLite connection on first use, or return None when disabled."""
        if self._database_path is None and not self._memory_if_none:
            return None
        with self._lock:
            if self._connection is not None:
                return self._connection
            if self._database_path is None:
                connection = sqlite3.connect(":memory:", check_same_thread=False)
            else:
                self._database_path.parent.mkdir(parents=True, exist_ok=True, mode=_STATE_DIR_MODE)
                if self._manage_directory:
                    _chmod_if_needed(self._database_path.parent, directory=True)
                _ensure_private_file(self._database_path)
                connection = sqlite3.connect(self._database_path, check_same_thread=False)
            connection.row_factory = sqlite3.Row
            self._connection = connection
            self._finalizer = weakref.finalize(self, connection.close)
            try:
                with connection:
                    connection.execute("PRAGMA journal_mode=WAL")
                self._on_open(connection)
                self.enforce_permissions()
            except Exception:
                self.close()
                raise
            return connection

    def close(self) -> None:
        """Close the SQLite connection and release its file handle."""
        with self._lock:
            connection = self._connection
            if connection is None:
                return
            finalizer = self._finalizer
            if finalizer is not None and finalizer.alive:
                finalizer()
            else:
                with suppress(sqlite3.ProgrammingError):
                    connection.close()
            self._connection = None
            self._finalizer = None


__all__ = ["SqliteConnectionLifecycle", "canonical_json"]
