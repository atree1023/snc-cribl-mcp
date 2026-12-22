"""Durable, non-blocking execution jobs for Cribl configuration mutations."""

import asyncio
import json
import logging
import sqlite3
import threading
import weakref
from collections.abc import Awaitable, Callable, Iterable
from contextlib import AsyncExitStack, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast
from uuid import uuid4

from ..client.http_pool import aclose_http_clients
from ..config import MAX_JOB_POLL_INTERVAL_SECONDS, resolve_server_name
from .common import build_bounded_error_payload
from .redaction import sanitize_persisted_payload
from .sqlite_state import SqliteConnectionLifecycle, canonical_json

type JobRunner = Callable[[], Awaitable[dict[str, Any]]]
type ContextJobRunner = Callable[[JobContext], Awaitable[dict[str, Any]]]
type JobStatus = Literal["queued", "running", "completed", "failed", "interrupted"]

_DEFAULT_JOB_LIMIT = 20
_MAX_JOB_LIMIT = 100
_MAX_RETAINED_JOBS = 100


def _now() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(UTC).isoformat()


def _run_in_worker_loop(runner: JobRunner) -> dict[str, Any]:
    """Run one async mutation in a dedicated worker-thread event loop."""

    async def run_and_close() -> dict[str, Any]:
        try:
            return await runner()
        finally:
            # The server lifespan only closes clients on its own event loop.
            try:
                await aclose_http_clients()
            except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - preserve the actual mutation outcome
                logging.getLogger(__name__).warning("Worker HTTP pool cleanup failed (%s).", type(exc).__name__)

    return asyncio.run(run_and_close())


def _empty_target_details() -> dict[str, dict[str, Any]]:
    """Return a typed empty per-target detail mapping."""
    return {}


@dataclass(slots=True)
class _JobRecord:
    """Mutable internal state for one submitted mutation."""

    job_id: str
    operation: str
    server: str
    servers: tuple[str, ...]
    expected_plan_sha256: str | None
    status: JobStatus
    submitted_at: str
    started_at: str | None = None
    completed_at: str | None = None
    result: dict[str, Any] | None = None
    error: dict[str, Any] | None = None
    progress: dict[str, Any] | None = None
    request: dict[str, Any] | None = None
    resume_of: str | None = None
    target_details: dict[str, dict[str, Any]] = field(default_factory=_empty_target_details)
    finished: asyncio.Event = field(default_factory=asyncio.Event)

    def target_key(self, selector: str) -> str:
        """Resolve aliases against the submitted identities, even after a config change."""
        if selector in self.servers or selector in self.target_details:
            return selector
        return next((name for name in self.servers if name.lower() == selector.lower()), selector)

    def as_dict(self, *, include_result: bool, target: str | None = None) -> dict[str, Any]:
        """Return a stable public job snapshot."""
        snapshot: dict[str, Any] = {
            "job_id": self.job_id,
            "operation": self.operation,
            "server": self.server,
            "servers": list(self.servers),
            "status": self.status,
            "expected_plan_sha256": self.expected_plan_sha256,
            "submitted_at": self.submitted_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }
        if self.resume_of is not None:
            snapshot["resume_of"] = self.resume_of
        if self.progress is not None:
            snapshot["progress"] = self.progress
        if self.error is not None:
            snapshot["error"] = self.error
        if target is not None:
            detail = self.target_details.get(target)
            if detail is None:
                if target not in self.servers:
                    msg = f"Job '{self.job_id}' does not include target '{target}'."
                    raise ValueError(msg)
                detail = {
                    "server": target,
                    "status": "pending" if self.status in {"queued", "running"} else "unavailable",
                    "message": (
                        "Target detail is not available yet."
                        if self.status in {"queued", "running"}
                        else "The job ended before target detail was recorded."
                    ),
                }
            snapshot["target"] = target
            snapshot["target_detail"] = detail
        elif include_result and self.result is not None:
            snapshot["result"] = self.result
        return snapshot


@dataclass(frozen=True, slots=True)
class _JobRow:
    """Immutable snapshot of a job row for off-lock SQLite persistence."""

    job_id: str
    operation: str
    server: str
    servers: tuple[str, ...]
    expected_plan_sha256: str | None
    status: JobStatus
    submitted_at: str
    started_at: str | None
    completed_at: str | None
    result: dict[str, Any] | None
    error: dict[str, Any] | None
    progress: dict[str, Any] | None
    request: dict[str, Any] | None
    resume_of: str | None


class JobContext:
    """Thread-safe progress and detail writer supplied to aggregate job runners."""

    def __init__(self, manager: VersionControlJobManager, job_id: str) -> None:
        """Bind progress updates to one durable job."""
        self.job_id = job_id
        self._manager = manager

    def update_progress(self, progress: dict[str, Any]) -> None:
        """Persist a bounded aggregate progress snapshot."""
        self._manager._update_progress(self.job_id, progress)  # ruff: ignore[private-member-access]

    def set_target_detail(self, target: str, detail: dict[str, Any]) -> None:
        """Persist detail for one target without expanding the aggregate result."""
        self._manager._set_target_detail(  # ruff: ignore[private-member-access]
            self.job_id,
            target,
            detail,
        )

    def record_snapshot(
        self,
        *,
        progress: dict[str, Any] | None = None,
        target_details: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Atomically update and persist progress and multiple target details in one transaction."""
        self._manager._record_snapshot(  # ruff: ignore[private-member-access]
            self.job_id,
            progress=progress,
            target_details=target_details,
        )


class VersionControlJobManager:
    """Run mutations off the MCP event loop with optional durable SQLite state."""

    def __init__(
        self,
        *,
        max_retained_jobs: int = _MAX_RETAINED_JOBS,
        database_path: Path | None = None,
        poll_interval: Callable[[], int] = lambda: 60,
    ) -> None:
        """Initialize a bounded job registry and restore durable history when configured."""
        if max_retained_jobs < 1:
            msg = "max_retained_jobs must be at least 1."
            raise ValueError(msg)
        self._max_retained_jobs = max_retained_jobs
        self._database_path = database_path
        self.poll_interval = poll_interval
        self._jobs: dict[str, _JobRecord] = {}
        self._job_order: list[str] = []
        self._server_locks: dict[str, asyncio.Lock] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        # Strict lock separation: _state_lock and _db_lock are never nested.
        self._state_lock = threading.RLock()
        self._db_lock = threading.RLock()
        self._init_lock = threading.Lock()
        self._database_ready = database_path is None
        self._async_init_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = weakref.WeakKeyDictionary()
        self._sqlite = SqliteConnectionLifecycle(
            database_path,
            lock=self._db_lock,
            memory_if_none=False,
            on_open=self._on_database_open,
        )

    def _ensure_database(self) -> None:
        """Open durable state and restore job history on first use."""
        if self._database_path is None or (self._database_ready and self._sqlite.connection is not None):
            return
        with self._init_lock:
            if self._database_ready and self._sqlite.connection is not None:
                return
            connection = self._sqlite.ensure()
            if connection is None:
                self._database_ready = True
                return
            try:
                self._restore_jobs(connection)
            except Exception:
                self._sqlite.close()
                raise
            self._database_ready = True

    async def _ensure_database_async(self) -> None:
        """Open and restore durable state off the event loop with per-loop coalescing."""
        if self._database_path is None or (self._database_ready and self._sqlite.connection is not None):
            return
        loop = asyncio.get_running_loop()
        lock = self._async_init_locks.setdefault(loop, asyncio.Lock())
        async with lock:
            if self._database_ready and self._sqlite.connection is not None:
                return
            await asyncio.to_thread(self._ensure_database)

    def _on_database_open(self, connection: sqlite3.Connection) -> None:
        """Initialize durable job tables when the SQLite connection opens."""
        self._initialize_database(connection)

    @staticmethod
    def _json(value: object) -> str | None:
        return None if value is None else canonical_json(value)

    @staticmethod
    def _decoded(value: object) -> dict[str, Any] | None:
        if not isinstance(value, str):
            return None
        decoded = json.loads(value)
        return sanitize_persisted_payload(cast("dict[str, Any]", decoded)) if isinstance(decoded, dict) else None

    @staticmethod
    def _snapshot_row(record: _JobRecord) -> _JobRow:
        """Capture an immutable row snapshot while holding _state_lock."""
        return _JobRow(
            job_id=record.job_id,
            operation=record.operation,
            server=record.server,
            servers=record.servers,
            expected_plan_sha256=record.expected_plan_sha256,
            status=record.status,
            submitted_at=record.submitted_at,
            started_at=record.started_at,
            completed_at=record.completed_at,
            result=record.result,
            error=record.error,
            progress=record.progress,
            request=record.request,
            resume_of=record.resume_of,
        )

    def _initialize_database(self, connection: sqlite3.Connection) -> None:
        """Configure SQLite pragmas and create durable job tables when absent."""
        with self._db_lock:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            with connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS config_jobs (
                        job_id TEXT PRIMARY KEY,
                        operation TEXT NOT NULL,
                        server TEXT NOT NULL,
                        servers_json TEXT NOT NULL,
                        expected_plan_sha256 TEXT,
                        status TEXT NOT NULL,
                        submitted_at TEXT NOT NULL,
                        started_at TEXT,
                        completed_at TEXT,
                        result_json TEXT,
                        error_json TEXT,
                        progress_json TEXT,
                        request_json TEXT,
                        resume_of TEXT
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS config_job_target_details (
                        job_id TEXT NOT NULL,
                        target TEXT NOT NULL,
                        detail_json TEXT NOT NULL,
                        PRIMARY KEY (job_id, target)
                    )
                    """
                )

    def close(self) -> None:
        """Close the optional durable SQLite connection."""
        with self._init_lock:
            self._database_ready = self._database_path is None
            self._sqlite.close()

    def __del__(self) -> None:
        """Best-effort cleanup for short-lived managers and test processes."""
        with suppress(Exception):
            self.close()

    def _restore_jobs(self, connection: sqlite3.Connection) -> None:
        """Restore jobs in two bulk queries and mark active work interrupted in one transaction."""
        restored_records: list[_JobRecord] = []
        interrupted_updates: list[tuple[str, str, str | None, str]] = []
        with self._db_lock:
            rows = connection.execute("SELECT * FROM config_jobs ORDER BY submitted_at").fetchall()
            detail_cursor = connection.cursor()
            detail_cursor.row_factory = None
            detail_rows = detail_cursor.execute("SELECT job_id, target, detail_json FROM config_job_target_details").fetchall()
            detail_cursor.close()
            loads = json.loads
            details_by_job: dict[str, dict[str, dict[str, Any]]] = {}
            for raw_job_id, raw_target, raw_detail in detail_rows:
                job_id = str(raw_job_id)
                target_map = details_by_job.get(job_id)
                if target_map is None:
                    target_map = {}
                    details_by_job[job_id] = target_map
                target_map[str(raw_target)] = sanitize_persisted_payload(cast("dict[str, Any]", loads(str(raw_detail))))
            for row in rows:
                status = cast("JobStatus", row["status"])
                completed_at = cast("str | None", row["completed_at"])
                error = self._decoded(row["error_json"])
                original_status = status
                if status in {"queued", "running"}:
                    status = "interrupted"
                    completed_at = _now()
                    error = {
                        "type": "ProcessRestart",
                        "message": "The MCP process restarted before this job completed; resume the job to continue.",
                    }
                servers_value = cast("object", json.loads(cast("str", row["servers_json"])))
                servers = (
                    tuple(str(item) for item in cast("list[object]", servers_value))
                    if isinstance(servers_value, list)
                    else (str(row["server"]),)
                )
                job_id = str(row["job_id"])
                record = _JobRecord(
                    job_id=job_id,
                    operation=str(row["operation"]),
                    server=str(row["server"]),
                    servers=servers,
                    expected_plan_sha256=cast("str | None", row["expected_plan_sha256"]),
                    status=status,
                    submitted_at=str(row["submitted_at"]),
                    started_at=cast("str | None", row["started_at"]),
                    completed_at=completed_at,
                    result=self._decoded(row["result_json"]),
                    error=error,
                    progress=self._decoded(row["progress_json"]),
                    request=self._decoded(row["request_json"]),
                    resume_of=cast("str | None", row["resume_of"]),
                    target_details=details_by_job.get(job_id, {}),
                )
                restored_records.append(record)
                if original_status != status and completed_at is not None:
                    interrupted_updates.append((status, completed_at, self._json(error), job_id))
            if interrupted_updates:
                with connection:
                    connection.executemany(
                        """
                        UPDATE config_jobs
                        SET status = ?, completed_at = ?, error_json = ?
                        WHERE job_id = ?
                        """,
                        interrupted_updates,
                    )
        with self._state_lock:
            for record in restored_records:
                if record.job_id not in self._jobs:
                    self._job_order.append(record.job_id)
                self._jobs[record.job_id] = record

    def _persist_row(self, row: _JobRow) -> None:
        """Persist one complete job snapshot without holding _state_lock."""
        sanitized_result = sanitize_persisted_payload(row.result) if row.result is not None else None
        sanitized_error = sanitize_persisted_payload(row.error) if row.error is not None else None
        sanitized_progress = sanitize_persisted_payload(row.progress) if row.progress is not None else None
        sanitized_request = sanitize_persisted_payload(row.request) if row.request is not None else None
        params = (
            row.job_id,
            row.operation,
            row.server,
            self._json(list(row.servers)),
            row.expected_plan_sha256,
            row.status,
            row.submitted_at,
            row.started_at,
            row.completed_at,
            self._json(sanitized_result),
            self._json(sanitized_error),
            self._json(sanitized_progress),
            self._json(sanitized_request),
            row.resume_of,
        )
        with self._db_lock:
            connection = self._sqlite.connection
            if connection is None:
                return
            with connection:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO config_jobs (
                        job_id, operation, server, servers_json, expected_plan_sha256, status,
                        submitted_at, started_at, completed_at, result_json, error_json,
                        progress_json, request_json, resume_of
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    params,
                )
            self._sqlite.enforce_permissions()

    def _persist(self, record: _JobRecord) -> None:
        """Snapshot and persist one complete job record."""
        with self._state_lock:
            row = self._snapshot_row(record)
        self._persist_row(row)

    async def submit(
        self,
        *,
        operation: str,
        server: str | None,
        expected_plan_sha256: str | None,
        runner: JobRunner,
    ) -> dict[str, Any]:
        """Queue one legacy single-server mutation and return a polling handle."""

        async def _context_runner(_context: JobContext) -> dict[str, Any]:
            return await runner()

        return await self.submit_aggregate(
            operation=operation,
            servers=(server or None,),
            expected_plan_sha256=expected_plan_sha256,
            runner=_context_runner,
        )

    async def submit_aggregate(
        self,
        *,
        operation: str,
        servers: Iterable[str | None],
        expected_plan_sha256: str | None,
        runner: ContextJobRunner,
        request: dict[str, Any] | None = None,
        resume_of: str | None = None,
        initial_progress: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Queue a durable aggregate mutation serialized across every target server."""
        poll_interval = self.poll_interval()
        normalized_servers = tuple(
            dict.fromkeys(
                resolve_server_name(server.strip() if server is not None else None)
                for server in servers
                if server is None or server.strip()
            )
        )
        if not normalized_servers:
            msg = "Aggregate jobs require at least one server."
            raise ValueError(msg)
        await self._ensure_database_async()
        await self._prune_completed_jobs_async()
        if resume_of is not None:
            with self._state_lock:
                prior = self._require_record(resume_of)
                prior_operation = prior.operation
                prior_status = prior.status
            if prior_operation != operation:
                msg = f"Job '{resume_of}' belongs to operation '{prior_operation}', not '{operation}'."
                raise ValueError(msg)
            if prior_status not in {"failed", "interrupted", "completed"}:
                msg = f"Job '{resume_of}' is still {prior_status} and cannot be resumed."
                raise ValueError(msg)
        job_id = str(uuid4())
        submitted_at = _now()
        progress = (
            dict(initial_progress)
            if initial_progress is not None
            else {
                "unit": "targets",
                "total": len(normalized_servers),
                "completed": 0,
                "failed": 0,
                "running": 0,
            }
        )
        record = _JobRecord(
            job_id=job_id,
            operation=operation,
            server=normalized_servers[0] if len(normalized_servers) == 1 else "multiple",
            servers=normalized_servers,
            expected_plan_sha256=expected_plan_sha256,
            status="queued",
            submitted_at=submitted_at,
            request=request,
            resume_of=resume_of,
            progress=progress,
        )
        with self._state_lock:
            self._jobs[job_id] = record
            self._job_order.append(job_id)
            row = self._snapshot_row(record)
        if self._sqlite.connection is not None:
            await asyncio.to_thread(self._persist_row, row)
        task = asyncio.create_task(self._execute(record, runner=runner), name=f"cribl-config-{operation}-{job_id}")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return {
            "status": "accepted",
            "job_id": job_id,
            "operation": operation,
            "server": record.server,
            "servers": list(normalized_servers),
            "expected_plan_sha256": expected_plan_sha256,
            "submitted_at": submitted_at,
            "resume_of": resume_of,
            "progress": dict(progress),
            "poll_with": "get_config_deployment_job",
            "poll_interval_seconds": poll_interval,
            "poll_guidance": "Use the configured long poll; do not add a short repeated polling loop.",
        }

    async def get(
        self,
        *,
        job_id: str | None = None,
        limit: int = _DEFAULT_JOB_LIMIT,
        target: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        """Return one detailed job or a compact list of recent jobs."""
        await self._ensure_database_async()
        if (
            isinstance(wait_seconds, bool)
            or not isinstance(wait_seconds, int)
            or not 0 <= wait_seconds <= MAX_JOB_POLL_INTERVAL_SECONDS
        ):
            msg = "wait_seconds must be an integer between 0 and 300."
            raise ValueError(msg)
        if limit < 1 or limit > _MAX_JOB_LIMIT:
            msg = f"limit must be between 1 and {_MAX_JOB_LIMIT}."
            raise ValueError(msg)
        if target is not None and job_id is None:
            msg = "target requires job_id."
            raise ValueError(msg)
        if job_id is not None:
            with self._state_lock:
                record = self._require_record(job_id.strip())
                normalized_target = record.target_key(target.strip()) if target is not None else None
                # Validate target before waiting. Progress alone does not end the wait:
                # frequent progress updates must not recreate the client's tight loop.
                record.as_dict(include_result=False, target=normalized_target)
                should_wait = bool(wait_seconds and record.status in {"queued", "running"})
            if should_wait:
                with suppress(TimeoutError):
                    await asyncio.wait_for(record.finished.wait(), timeout=wait_seconds)
            with self._state_lock:
                return record.as_dict(include_result=normalized_target is None, target=normalized_target)

        if wait_seconds:
            msg = "wait_seconds requires job_id."
            raise ValueError(msg)

        with self._state_lock:
            records = [self._jobs[candidate] for candidate in reversed(self._job_order) if candidate in self._jobs][
                :_MAX_JOB_LIMIT
            ][:limit]
            snapshots = [record.as_dict(include_result=False) for record in records]
        return {"count": len(snapshots), "jobs": snapshots}

    def resume_request(self, job_id: str, *, operation: str) -> dict[str, Any]:
        """Return the durable request payload for a compatible resumable job."""
        self._ensure_database()
        with self._state_lock:
            record = self._require_record(job_id)
            if record.operation != operation:
                msg = f"Job '{job_id}' belongs to operation '{record.operation}', not '{operation}'."
                raise ValueError(msg)
            if record.request is None:
                msg = f"Job '{job_id}' does not contain a resumable request."
                raise ValueError(msg)
            return dict(record.request)

    def target_details(self, job_id: str) -> dict[str, dict[str, Any]]:
        """Return durable per-target details for resumption logic."""
        self._ensure_database()
        with self._state_lock:
            return dict(self._require_record(job_id).target_details)

    async def _execute(self, record: _JobRecord, *, runner: ContextJobRunner) -> None:
        """Serialize mutations across all involved servers and isolate blocking SDK calls."""
        async with AsyncExitStack() as stack:
            for server_key in sorted(record.servers):
                lock = self._server_locks.setdefault(server_key, asyncio.Lock())
                await stack.enter_async_context(lock)
            with self._state_lock:
                record.status = "running"
                record.started_at = _now()
                running_row = self._snapshot_row(record)
            if self._sqlite.connection is not None:
                await asyncio.to_thread(self._persist_row, running_row)
            context = JobContext(self, record.job_id)

            async def _runner() -> dict[str, Any]:
                return await runner(context)

            try:
                result = await asyncio.to_thread(_run_in_worker_loop, _runner)
            except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - jobs report bounded failures for polling
                with self._state_lock:
                    record.status = "failed"
                    record.error = build_bounded_error_payload(exc)
            else:
                with self._state_lock:
                    record.result = result
                    record.status = "completed"
            finally:
                with self._state_lock:
                    record.completed_at = _now()
                    if record.progress is not None:
                        record.progress = {**record.progress, "phase": record.status}
                        if "running" in record.progress:
                            record.progress["running"] = 0
                        if "source_running" in record.progress:
                            record.progress["source_running"] = 0
                    final_row = self._snapshot_row(record)
                if self._sqlite.connection is not None:
                    await asyncio.to_thread(self._persist_row, final_row)
                record.finished.set()

    def _require_record(self, job_id: str) -> _JobRecord:
        record = self._jobs.get(job_id)
        if record is None:
            msg = f"Unknown configuration deployment job '{job_id}'."
            raise ValueError(msg)
        return record

    @staticmethod
    def _normalize_target_details(target_details: dict[str, dict[str, Any]] | None) -> list[tuple[str, dict[str, Any]]]:
        """Validate and copy target detail entries before acquiring _state_lock."""
        if not target_details:
            return []
        normalized: list[tuple[str, dict[str, Any]]] = []
        for target, detail in target_details.items():
            cleaned = target.strip()
            if not cleaned:
                msg = "Target detail key must not be blank."
                raise ValueError(msg)
            normalized.append((cleaned, sanitize_persisted_payload(dict(detail))))
        return normalized

    def _record_snapshot(
        self,
        job_id: str,
        *,
        progress: dict[str, Any] | None = None,
        target_details: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Update progress and target details in memory and persist them in one transaction."""
        normalized_details = self._normalize_target_details(target_details)
        if progress is None and not normalized_details:
            return
        progress_copy = sanitize_persisted_payload(dict(progress)) if progress is not None else None
        resolved_details: list[tuple[str, dict[str, Any]]] = []
        with self._state_lock:
            record = self._require_record(job_id)
            if progress_copy is not None:
                record.progress = progress_copy
            for cleaned, detail_copy in normalized_details:
                resolved_key = record.target_key(cleaned)
                record.target_details[resolved_key] = detail_copy
                resolved_details.append((resolved_key, detail_copy))
        if self._sqlite.connection is None:
            return
        progress_json = self._json(progress_copy) if progress_copy is not None else None
        detail_rows = [(job_id, key, self._json(detail)) for key, detail in resolved_details]
        with self._db_lock:
            connection = self._sqlite.connection
            if connection is None:
                return
            with connection:
                if progress_copy is not None:
                    connection.execute(
                        "UPDATE config_jobs SET progress_json = ? WHERE job_id = ?",
                        (progress_json, job_id),
                    )
                if detail_rows:
                    connection.executemany(
                        """
                        INSERT OR REPLACE INTO config_job_target_details (job_id, target, detail_json)
                        VALUES (?, ?, ?)
                        """,
                        detail_rows,
                    )
            self._sqlite.enforce_permissions()

    def _update_progress(self, job_id: str, progress: dict[str, Any]) -> None:
        """Replace and persist one aggregate progress snapshot."""
        self._record_snapshot(job_id, progress=progress)

    def _set_target_detail(self, job_id: str, target: str, detail: dict[str, Any]) -> None:
        """Replace and persist one target detail snapshot."""
        self._record_snapshot(job_id, target_details={target: detail})

    def _pop_pruned_job_ids(self) -> list[str]:
        """Remove expired terminal jobs from in-memory tracking and return their IDs."""
        terminal = {"completed", "failed", "interrupted"}
        pruned: list[str] = []
        with self._state_lock:
            removable = [job_id for job_id in self._job_order if self._jobs[job_id].status in terminal]
            while len(self._jobs) >= self._max_retained_jobs and removable:
                job_id = removable.pop(0)
                self._jobs.pop(job_id, None)
                self._job_order.remove(job_id)
                pruned.append(job_id)
        return pruned

    def _delete_jobs(self, job_ids: list[str]) -> None:
        """Delete pruned jobs and their target details in one SQLite transaction."""
        if not job_ids:
            return
        params = [(job_id,) for job_id in job_ids]
        with self._db_lock:
            connection = self._sqlite.connection
            if connection is None:
                return
            with connection:
                connection.executemany("DELETE FROM config_job_target_details WHERE job_id = ?", params)
                connection.executemany("DELETE FROM config_jobs WHERE job_id = ?", params)

    def _prune_completed_jobs(self) -> None:
        """Bound retained history without discarding active jobs."""
        self._delete_jobs(self._pop_pruned_job_ids())

    async def _prune_completed_jobs_async(self) -> None:
        """Bound retained history and offload batched SQLite deletions off the event loop."""
        pruned = self._pop_pruned_job_ids()
        if pruned and self._sqlite.connection is not None:
            await asyncio.to_thread(self._delete_jobs, pruned)


__all__ = ["ContextJobRunner", "JobContext", "JobRunner", "VersionControlJobManager"]
