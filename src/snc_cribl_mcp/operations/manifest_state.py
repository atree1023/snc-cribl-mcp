"""Durable plans and apply receipts for configuration-manifest workflows."""

import asyncio
import json
import sqlite3
import threading
from contextlib import suppress
from pathlib import Path
from typing import Any, cast

from .redaction import sanitize_persisted_payload
from .sqlite_state import SqliteConnectionLifecycle, canonical_json


class ManifestStateStore:
    """Persist immutable manifest plans and apply receipts in SQLite."""

    def __init__(self, database_path: Path | None = None) -> None:
        """Initialize a store; ``None`` selects an isolated in-memory database."""
        self._lock = threading.RLock()
        self._sqlite = SqliteConnectionLifecycle(
            database_path,
            lock=self._lock,
            memory_if_none=True,
            on_open=self._initialize,
        )

    def _ensure_connection(self) -> sqlite3.Connection:
        """Open and initialize the SQLite connection on first use."""
        return cast("sqlite3.Connection", self._sqlite.ensure())

    def _initialize(self, connection: sqlite3.Connection) -> None:
        """Configure SQLite pragmas and create state tables and indexes when missing."""
        with self._lock:
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute("PRAGMA busy_timeout=5000")
            with connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS manifest_plans (
                        plan_sha256 TEXT PRIMARY KEY,
                        operation TEXT NOT NULL,
                        intent_sha256 TEXT NOT NULL,
                        manifest_path TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        payload_json TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS manifest_receipts (
                        receipt_sha256 TEXT PRIMARY KEY,
                        job_id TEXT NOT NULL,
                        intent_sha256 TEXT NOT NULL,
                        manifest_path TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        payload_json TEXT NOT NULL
                    )
                    """
                )
                connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS manifest_receipts_job_id ON manifest_receipts(job_id)")
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS manifest_receipts_latest "
                    "ON manifest_receipts(manifest_path, intent_sha256, created_at)"
                )

    def close(self) -> None:
        """Close the SQLite connection and release its file handle."""
        self._sqlite.close()

    def __del__(self) -> None:
        """Best-effort cleanup for short-lived stores and test processes."""
        with suppress(Exception):
            self.close()

    @staticmethod
    def _payload(row: sqlite3.Row | None, *, description: str) -> dict[str, Any]:
        if row is None:
            msg = f"Unknown {description}."
            raise ValueError(msg)
        decoded = json.loads(cast("str", row["payload_json"]))
        if not isinstance(decoded, dict):
            msg = f"Stored {description} is invalid."
            raise TypeError(msg)
        return sanitize_persisted_payload(cast("dict[str, Any]", decoded))

    def save_plan(
        self,
        *,
        plan_sha256: str,
        operation: str,
        intent_sha256: str,
        manifest_path: str,
        created_at: str,
        payload: dict[str, Any],
    ) -> None:
        """Persist an immutable reviewed plan with sensitive error fields redacted."""
        sanitized_payload = sanitize_persisted_payload(payload)
        connection = self._ensure_connection()
        with self._lock:
            with connection:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO manifest_plans
                        (plan_sha256, operation, intent_sha256, manifest_path, created_at, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (plan_sha256, operation, intent_sha256, manifest_path, created_at, canonical_json(sanitized_payload)),
                )
            self._sqlite.enforce_permissions()

    def get_plan(self, plan_sha256: str, *, operation: str | None = None) -> dict[str, Any]:
        """Return a reviewed plan by digest and optionally enforce its operation."""
        connection = self._ensure_connection()
        with self._lock:
            row = connection.execute(
                "SELECT operation, payload_json FROM manifest_plans WHERE plan_sha256 = ?",
                (plan_sha256,),
            ).fetchone()
        payload = self._payload(row, description=f"manifest plan '{plan_sha256}'")
        if operation is not None and row is not None and row["operation"] != operation:
            msg = f"Manifest plan '{plan_sha256}' belongs to operation '{row['operation']}', not '{operation}'."
            raise ValueError(msg)
        return payload

    def save_receipt(
        self,
        *,
        receipt_sha256: str,
        job_id: str,
        intent_sha256: str,
        manifest_path: str,
        created_at: str,
        payload: dict[str, Any],
    ) -> None:
        """Persist an apply receipt used to authorize later commit/deploy."""
        sanitized_payload = sanitize_persisted_payload(payload)
        connection = self._ensure_connection()
        with self._lock:
            with connection:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO manifest_receipts
                        (receipt_sha256, job_id, intent_sha256, manifest_path, created_at, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (receipt_sha256, job_id, intent_sha256, manifest_path, created_at, canonical_json(sanitized_payload)),
                )
            self._sqlite.enforce_permissions()

    def latest_receipt(self, *, manifest_path: str, intent_sha256: str) -> dict[str, Any] | None:
        """Find the latest apply for exactly the same manifest and source snapshot."""
        connection = self._ensure_connection()
        with self._lock:
            row = connection.execute(
                "SELECT payload_json FROM manifest_receipts WHERE manifest_path = ? AND intent_sha256 = ? "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (manifest_path, intent_sha256),
            ).fetchone()
        return None if row is None else self._payload(row, description="latest manifest receipt")

    def get_receipt(self, *, receipt_sha256: str | None = None, job_id: str | None = None) -> dict[str, Any]:
        """Return one apply receipt by digest or apply job id."""
        if (receipt_sha256 is None) == (job_id is None):
            msg = "Provide exactly one of apply_receipt_sha256 or apply_job_id."
            raise ValueError(msg)
        connection = self._ensure_connection()
        with self._lock:
            if receipt_sha256 is not None:
                row = connection.execute(
                    "SELECT payload_json FROM manifest_receipts WHERE receipt_sha256 = ?",
                    (receipt_sha256,),
                ).fetchone()
                description = f"manifest receipt '{receipt_sha256}'"
            else:
                row = connection.execute(
                    "SELECT payload_json FROM manifest_receipts WHERE job_id = ?",
                    (job_id,),
                ).fetchone()
                description = f"manifest receipt for job '{job_id}'"
        return self._payload(row, description=description)

    async def asave_plan(
        self,
        *,
        plan_sha256: str,
        operation: str,
        intent_sha256: str,
        manifest_path: str,
        created_at: str,
        payload: dict[str, Any],
    ) -> None:
        """Persist an immutable reviewed plan off the asyncio event loop."""
        await asyncio.to_thread(
            self.save_plan,
            plan_sha256=plan_sha256,
            operation=operation,
            intent_sha256=intent_sha256,
            manifest_path=manifest_path,
            created_at=created_at,
            payload=payload,
        )

    async def aget_plan(self, plan_sha256: str, *, operation: str | None = None) -> dict[str, Any]:
        """Return a reviewed plan by digest off the asyncio event loop."""
        return await asyncio.to_thread(self.get_plan, plan_sha256, operation=operation)

    async def asave_receipt(
        self,
        *,
        receipt_sha256: str,
        job_id: str,
        intent_sha256: str,
        manifest_path: str,
        created_at: str,
        payload: dict[str, Any],
    ) -> None:
        """Persist an apply receipt off the asyncio event loop."""
        await asyncio.to_thread(
            self.save_receipt,
            receipt_sha256=receipt_sha256,
            job_id=job_id,
            intent_sha256=intent_sha256,
            manifest_path=manifest_path,
            created_at=created_at,
            payload=payload,
        )

    async def alatest_receipt(self, *, manifest_path: str, intent_sha256: str) -> dict[str, Any] | None:
        """Find the latest apply for the same manifest and source snapshot off the event loop."""
        return await asyncio.to_thread(
            self.latest_receipt,
            manifest_path=manifest_path,
            intent_sha256=intent_sha256,
        )

    async def aget_receipt(self, *, receipt_sha256: str | None = None, job_id: str | None = None) -> dict[str, Any]:
        """Return one apply receipt by digest or apply job id off the asyncio event loop."""
        return await asyncio.to_thread(
            self.get_receipt,
            receipt_sha256=receipt_sha256,
            job_id=job_id,
        )


__all__ = ["ManifestStateStore"]
