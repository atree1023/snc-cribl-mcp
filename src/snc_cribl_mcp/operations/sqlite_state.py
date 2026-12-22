"""Shared SQLite connection lifecycle and canonical JSON encoding for state stores."""

import json
import sqlite3
import threading
import weakref
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path


def canonical_json(value: object) -> str:
    """Serialize a value to compact canonical JSON."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class SqliteConnectionLifecycle:
    """Manage lazy SQLite setup, WAL mode, and finalizer-backed cleanup."""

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
        self._lock = lock
        self._memory_if_none = memory_if_none
        self._on_open = on_open
        self._connection: sqlite3.Connection | None = None
        self._finalizer: weakref.finalize[[], SqliteConnectionLifecycle] | None = None

    @property
    def connection(self) -> sqlite3.Connection | None:
        """Currently open SQLite connection, or None if unopened or closed."""
        return self._connection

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
                self._database_path.parent.mkdir(parents=True, exist_ok=True)
                connection = sqlite3.connect(self._database_path, check_same_thread=False)
            connection.row_factory = sqlite3.Row
            self._connection = connection
            self._finalizer = weakref.finalize(self, connection.close)
            try:
                with connection:
                    connection.execute("PRAGMA journal_mode=WAL")
                self._on_open(connection)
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
