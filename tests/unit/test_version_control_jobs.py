"""Unit tests for non-blocking version-control mutation jobs."""

import asyncio
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx
import pytest

from snc_cribl_mcp.client.http_pool import get_http_client
from snc_cribl_mcp.operations.version_control_jobs import JobContext, VersionControlJobManager

pytestmark = pytest.mark.usefixtures("job_servers")


async def test_job_aliases_share_a_lock_and_unrelated_servers_can_run() -> None:
    """Default, case variants and aggregate jobs must serialize on the same configured Leader."""
    manager = VersionControlJobManager()
    started, release, second_started = threading.Event(), threading.Event(), threading.Event()

    async def first() -> dict[str, Any]:
        started.set()
        release.wait(timeout=5)
        return {}

    async def second(context: JobContext) -> dict[str, Any]:
        second_started.set()
        context.set_target_detail("PROD", {"status": "noop"})
        return {}

    async def independent() -> dict[str, Any]:
        return {}

    initial = await manager.submit(operation="one", server=None, expected_plan_sha256=None, runner=first)
    try:
        assert await asyncio.to_thread(started.wait, 2)
        alias = await manager.submit_aggregate(
            operation="two",
            servers=["PROD", "prod", "test"],
            expected_plan_sha256=None,
            runner=second,
        )
        # A literal server named "default" is distinct from the implicit first server.
        other = await manager.submit(operation="other", server="default", expected_plan_sha256=None, runner=independent)
        assert (await manager.get(job_id=other["job_id"], wait_seconds=2))["status"] == "completed"
        assert initial["servers"] == ["prod"]
        assert alias["servers"] == ["prod", "test"]
        assert (await manager.get(job_id=alias["job_id"]))["status"] == "queued"
        assert not second_started.is_set()
    finally:
        release.set()
    assert (await manager.get(job_id=alias["job_id"], wait_seconds=2))["status"] == "completed"
    assert second_started.is_set()
    assert (await manager.get(job_id=alias["job_id"], target="Prod"))["target_detail"] == {"status": "noop"}
    assert manager.target_details(alias["job_id"]) == {"prod": {"status": "noop"}}


@pytest.mark.parametrize("fail", [True, False])
async def test_job_closes_its_own_http_pool(*, fail: bool) -> None:
    """Each worker must dispose of the clients on its event loop before shutdown."""
    manager = VersionControlJobManager()
    clients: list[httpx.AsyncClient] = []

    async def run() -> dict[str, Any]:
        clients.append(await get_http_client(verify_ssl=True, timeout_ms=1000))
        if fail:
            msg = "planned failure"
            raise RuntimeError(msg)
        return {}

    handle = await manager.submit(operation="probe", server="prod", runner=run, expected_plan_sha256=None)
    job = await manager.get(job_id=handle["job_id"], wait_seconds=3)
    assert job["status"] == ("failed" if fail else "completed")
    assert clients[0].is_closed


async def _wait_for_terminal(manager: VersionControlJobManager, job_id: str) -> dict[str, Any]:
    """Poll one job until it reaches a terminal state."""
    for _ in range(100):
        snapshot = await manager.get(job_id=job_id)
        if snapshot["status"] in {"completed", "failed"}:
            return snapshot
        await asyncio.sleep(0.01)
    msg = f"Timed out waiting for test job {job_id}."
    raise AssertionError(msg)


async def test_blocking_mutation_runs_off_event_loop_and_returns_bounded_result() -> None:
    """A blocking SDK operation should not prevent job status polling."""
    manager = VersionControlJobManager()
    started = threading.Event()
    release = threading.Event()

    async def _runner() -> dict[str, Any]:
        started.set()
        if not release.wait(timeout=2):
            msg = "Test worker was not released."
            raise RuntimeError(msg)
        return {"status": "deployed", "executed_plan_sha256": "plan-1"}

    accepted = await manager.submit(
        operation="commit_and_deploy_group",
        server="prod",
        expected_plan_sha256="plan-1",
        runner=_runner,
    )

    assert accepted["status"] == "accepted"
    assert accepted["poll_with"] == "get_config_deployment_job"
    assert await asyncio.to_thread(started.wait, 1)
    running = await asyncio.wait_for(manager.get(job_id=str(accepted["job_id"])), timeout=0.1)
    pending_target = await manager.get(job_id=str(accepted["job_id"]), target="prod")
    recent = await manager.get()
    assert running["status"] == "running"
    assert pending_target["target_detail"] == {
        "server": "prod",
        "status": "pending",
        "message": "Target detail is not available yet.",
    }
    with pytest.raises(ValueError, match="does not include target"):
        await manager.get(job_id=str(accepted["job_id"]), target="other")
    assert "result" not in recent["jobs"][0]

    release.set()
    completed = await _wait_for_terminal(manager, str(accepted["job_id"]))

    assert completed["status"] == "completed"
    assert completed["result"] == {"status": "deployed", "executed_plan_sha256": "plan-1"}
    assert completed["started_at"] is not None
    assert completed["completed_at"] is not None


async def test_jobs_serialize_per_server_and_report_worker_errors() -> None:
    """Mutations for one Leader should run in order while failures remain pollable."""
    manager = VersionControlJobManager()
    first_started = threading.Event()
    first_release = threading.Event()
    second_started = threading.Event()

    async def _first() -> dict[str, Any]:
        first_started.set()
        first_release.wait(timeout=2)
        return {"status": "completed"}

    async def _second() -> dict[str, Any]:
        second_started.set()
        return {"status": "completed"}

    first = await manager.submit(
        operation="first",
        server="prod",
        expected_plan_sha256="one",
        runner=_first,
    )
    second = await manager.submit(
        operation="second",
        server="prod",
        expected_plan_sha256="two",
        runner=_second,
    )
    assert await asyncio.to_thread(first_started.wait, 1)
    await asyncio.sleep(0.05)
    assert not second_started.is_set()

    first_release.set()
    assert (await _wait_for_terminal(manager, str(first["job_id"])))["status"] == "completed"
    assert (await _wait_for_terminal(manager, str(second["job_id"])))["status"] == "completed"
    assert second_started.is_set()

    class _StatusError(RuntimeError):
        status_code = 503

    async def _failure() -> dict[str, Any]:
        raise _StatusError("x" * 3000)

    failed = await manager.submit(
        operation="push_config_git",
        server="other",
        expected_plan_sha256="three",
        runner=_failure,
    )
    failure = await _wait_for_terminal(manager, str(failed["job_id"]))
    assert failure["status"] == "failed"
    assert failure["error"] == {
        "type": "_StatusError",
        "message": "x" * 2000,
        "message_truncated": True,
        "status_code": 503,
    }


async def test_job_registry_validates_queries_and_prunes_completed_history() -> None:
    """The process-local registry should remain bounded and reject invalid lookups."""
    with pytest.raises(ValueError, match="at least 1"):
        VersionControlJobManager(max_retained_jobs=0)

    manager = VersionControlJobManager(max_retained_jobs=1)

    async def _runner() -> dict[str, Any]:
        return {"status": "completed"}

    first = await manager.submit(
        operation="first",
        server=None,
        expected_plan_sha256=None,
        runner=_runner,
    )
    await _wait_for_terminal(manager, str(first["job_id"]))
    second = await manager.submit(
        operation="second",
        server=None,
        expected_plan_sha256=None,
        runner=_runner,
    )
    await _wait_for_terminal(manager, str(second["job_id"]))

    with pytest.raises(ValueError, match="Unknown"):
        await manager.get(job_id=str(first["job_id"]))
    with pytest.raises(ValueError, match="between 1 and 100"):
        await manager.get(limit=0)


async def test_durable_jobs_restore_progress_details_and_interrupted_request(tmp_path: Path) -> None:
    """Restart recovery should preserve request/detail state and mark active jobs resumable."""
    database = tmp_path / "jobs.sqlite3"
    manager = VersionControlJobManager(database_path=database)

    async def _runner(context: JobContext) -> dict[str, Any]:
        context.update_progress({"total": 2, "completed": 1, "failed": 0, "running": 1})
        context.set_target_detail("leader-a", {"status": "applied"})
        return {"status": "partial_failure"}

    accepted = await manager.submit_aggregate(
        operation="replicate_config_manifest",
        servers=("leader-a", "leader-b"),
        expected_plan_sha256="plan",
        runner=_runner,
        request={"manifest_path": "wave.yaml"},
    )
    completed = await _wait_for_terminal(manager, str(accepted["job_id"]))
    assert completed["servers"] == ["leader-a", "leader-b"]
    detail = await manager.get(job_id=str(accepted["job_id"]), target="leader-a")
    assert detail["target_detail"] == {"status": "applied"}

    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "UPDATE config_jobs SET status = 'running', completed_at = NULL WHERE job_id = ?",
            (accepted["job_id"],),
        )
    restored = VersionControlJobManager(database_path=database)
    interrupted = await restored.get(job_id=str(accepted["job_id"]))
    assert interrupted["status"] == "interrupted"
    assert interrupted["error"]["type"] == "ProcessRestart"
    assert restored.resume_request(str(accepted["job_id"]), operation="replicate_config_manifest") == {
        "manifest_path": "wave.yaml"
    }
    assert restored.target_details(str(accepted["job_id"]))["leader-a"] == {"status": "applied"}

    with pytest.raises(ValueError, match="belongs to operation"):
        restored.resume_request(str(accepted["job_id"]), operation="commit_and_deploy_manifest")
    with pytest.raises(ValueError, match="target requires job_id"):
        await restored.get(target="leader-a")

    manager.close()
    restored.close()


@pytest.mark.parametrize("fail", [False, True])
async def test_long_poll_returns_early_on_terminal_without_blocking_reads(*, fail: bool) -> None:
    """A single call waits for completion/failure while immediate reads remain responsive."""
    manager = VersionControlJobManager(poll_interval=lambda: 120)
    release = threading.Event()

    async def _runner() -> dict[str, Any]:
        await asyncio.to_thread(release.wait, 2)
        if fail:
            msg = "expected worker failure"
            raise RuntimeError(msg)
        return {"status": "done"}

    accepted = await manager.submit(operation="test", server="one", expected_plan_sha256=None, runner=_runner)
    assert accepted["poll_interval_seconds"] == 120
    poll = asyncio.create_task(manager.get(job_id=accepted["job_id"], wait_seconds=120))
    try:
        await asyncio.sleep(0.02)
        assert not poll.done()
        immediate = await asyncio.wait_for(manager.get(job_id=accepted["job_id"]), timeout=0.2)
        assert immediate["status"] == "running"
    finally:
        release.set()
    result = await asyncio.wait_for(poll, timeout=1)
    assert result["status"] == ("failed" if fail else "completed")
    assert await asyncio.wait_for(manager.get(job_id=accepted["job_id"], wait_seconds=120), timeout=0.2) == result


async def test_long_poll_timeout_and_cancellation_leave_job_running() -> None:
    """Waiting can time out or be cancelled without cancelling the durable mutation."""
    manager = VersionControlJobManager()
    release = threading.Event()

    async def _runner() -> dict[str, Any]:
        await asyncio.to_thread(release.wait, 5)
        return {"status": "done"}

    accepted = await manager.submit(operation="test", server="one", expected_plan_sha256=None, runner=_runner)
    try:
        result = await manager.get(job_id=accepted["job_id"], wait_seconds=1)
        assert result["status"] == "running"
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(manager.get(job_id=accepted["job_id"], wait_seconds=60), timeout=0.02)
        assert (await manager.get(job_id=accepted["job_id"]))["status"] == "running"
        with pytest.raises(ValueError, match="requires job_id"):
            await manager.get(wait_seconds=1)
        for invalid in (-1, 301):
            with pytest.raises(ValueError, match="wait_seconds"):
                await manager.get(job_id=accepted["job_id"], wait_seconds=invalid)
    finally:
        release.set()
    assert (await asyncio.wait_for(manager.get(job_id=accepted["job_id"], wait_seconds=60), 1))["status"] == "completed"


async def test_job_manager_without_database_path_skips_sqlite_and_closes_idempotently() -> None:
    """Passing database_path=None must keep job state purely in memory without opening SQLite."""
    manager = VersionControlJobManager(database_path=None)

    async def _runner() -> dict[str, Any]:
        return {"status": "completed"}

    manager.close()
    accepted = await manager.submit(operation="probe", server="prod", expected_plan_sha256=None, runner=_runner)
    completed = await _wait_for_terminal(manager, str(accepted["job_id"]))
    assert completed["status"] == "completed"
    assert manager._sqlite.connection is None

    manager.close()
    manager.close()
    assert (await manager.get(job_id=str(accepted["job_id"])))["status"] == "completed"
    assert manager._sqlite.connection is None


async def test_durable_job_manager_close_fallback_and_reopen(tmp_path: Path) -> None:
    """Durable managers must close via fallback when finalizer is inactive and reopen cleanly."""
    database = tmp_path / "nested" / "jobs.sqlite3"
    manager = VersionControlJobManager(database_path=database)

    async def _runner() -> dict[str, Any]:
        return {"status": "completed"}

    manager.close()
    accepted = await manager.submit(operation="probe", server="prod", expected_plan_sha256=None, runner=_runner)
    await _wait_for_terminal(manager, str(accepted["job_id"]))

    connection = manager._sqlite.connection
    finalizer = manager._sqlite._finalizer
    assert connection is not None
    assert finalizer is not None
    mode_row = connection.execute("PRAGMA journal_mode").fetchone()
    assert mode_row is not None
    assert str(mode_row[0]).lower() == "wal"

    finalizer.detach()
    assert not finalizer.alive
    manager.close()
    assert manager._sqlite.connection is None
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")

    manager.close()

    reopened = await manager.get(job_id=str(accepted["job_id"]))
    assert reopened["status"] == "completed"
    assert manager._sqlite.connection is not None
    sync_row = manager._sqlite.connection.execute("PRAGMA synchronous").fetchone()
    assert sync_row is not None
    assert int(sync_row[0]) == 1  # NORMAL
    recent = await manager.get()
    assert recent["count"] == 1
    manager.close()


async def test_restore_jobs_uses_two_select_queries_and_one_interrupted_commit(tmp_path: Path) -> None:
    """Restoring multiple retained jobs must avoid N+1 SELECTs and batch interrupted updates."""
    database = tmp_path / "restore.sqlite3"
    seed = VersionControlJobManager(database_path=database)

    async def _runner(context: JobContext) -> dict[str, Any]:
        context.record_snapshot(
            progress={"total": 3, "completed": 3, "failed": 0, "running": 0},
            target_details={
                "edge:f1": {"status": "deployed"},
                "edge:f2": {"status": "deployed"},
                "edge:f3": {"status": "deployed"},
            },
        )
        return {"status": "completed"}

    job_ids: list[str] = []
    for idx in range(5):
        accepted = await seed.submit_aggregate(
            operation=f"op-{idx}",
            servers=("prod",),
            expected_plan_sha256=None,
            runner=_runner,
        )
        job_id = str(accepted["job_id"])
        await _wait_for_terminal(seed, job_id)
        job_ids.append(job_id)
    seed.close()

    with closing(sqlite3.connect(database)) as raw, raw:
        raw.executemany(
            "UPDATE config_jobs SET status = 'running', completed_at = NULL WHERE job_id = ?",
            [(job_id,) for job_id in job_ids[:3]],
        )

    restored = VersionControlJobManager(database_path=database)
    statements: list[str] = []
    with closing(sqlite3.connect(database, check_same_thread=False)) as conn:
        conn.row_factory = sqlite3.Row
        conn.set_trace_callback(statements.append)
        restored._restore_jobs(conn)
        conn.set_trace_callback(None)

    selects = [stmt for stmt in statements if stmt.lstrip().upper().startswith("SELECT")]
    commits = [stmt for stmt in statements if stmt.strip().upper() == "COMMIT"]
    assert len(selects) <= 2
    assert len(commits) == 1
    for job_id in job_ids[:3]:
        assert restored._jobs[job_id].status == "interrupted"
        assert len(restored._jobs[job_id].target_details) == 3
    for job_id in job_ids[3:]:
        assert restored._jobs[job_id].status == "completed"
        assert len(restored._jobs[job_id].target_details) == 3
    restored.close()


async def test_state_lock_is_not_held_across_sqlite_commits(tmp_path: Path) -> None:
    """SQLite commits must run without holding _state_lock so readers never stall on disk I/O."""
    database = tmp_path / "lock_order.sqlite3"
    manager = VersionControlJobManager(database_path=database)
    await manager.get()
    conn = manager._sqlite.connection
    assert conn is not None

    commit_count = 0
    state_lock_blocked_on_commit = False

    def _probe_state_lock_from_other_thread() -> bool:
        acquired = manager._state_lock.acquire(blocking=False)
        if acquired:
            manager._state_lock.release()
        return acquired

    def _trace(sql: str) -> None:
        nonlocal commit_count, state_lock_blocked_on_commit
        if sql.strip().upper() != "COMMIT":
            return
        commit_count += 1
        result: list[bool] = []

        def _worker() -> None:
            result.append(_probe_state_lock_from_other_thread())

        probe = threading.Thread(target=_worker)
        probe.start()
        probe.join(timeout=2)
        if not result or not result[0]:
            state_lock_blocked_on_commit = True

    conn.set_trace_callback(_trace)
    try:

        async def _runner(context: JobContext) -> dict[str, Any]:
            context.record_snapshot(
                progress={"total": 2, "completed": 1, "running": 1},
                target_details={"prod": {"status": "running"}, "edge:a": {"status": "committed"}},
            )
            context.update_progress({"total": 2, "completed": 2, "running": 0})
            context.set_target_detail("edge:a", {"status": "deployed"})
            return {"status": "completed"}

        accepted = await manager.submit_aggregate(
            operation="lock-probe",
            servers=("prod",),
            expected_plan_sha256=None,
            runner=_runner,
        )
        completed = await _wait_for_terminal(manager, str(accepted["job_id"]))
        assert completed["status"] == "completed"
    finally:
        conn.set_trace_callback(None)
        manager.close()

    assert commit_count >= 5
    assert not state_lock_blocked_on_commit


async def test_record_snapshot_updates_progress_in_place_and_batches_prune(tmp_path: Path) -> None:
    """record_snapshot commits once with UPDATE progress_json, and pruning batches deletions."""
    database = tmp_path / "batched.sqlite3"
    manager = VersionControlJobManager(max_retained_jobs=2, database_path=database)
    await manager.get()
    conn = manager._sqlite.connection
    assert conn is not None

    statements: list[str] = []

    async def _runner(context: JobContext) -> dict[str, Any]:
        statements.clear()
        conn.set_trace_callback(statements.append)
        try:
            context.record_snapshot(
                progress={"total": 2, "completed": 2, "running": 0},
                target_details={"edge:a": {"status": "deployed"}, "edge:b": {"status": "deployed"}},
            )
        finally:
            conn.set_trace_callback(None)
        return {"status": "completed"}

    first = await manager.submit_aggregate(operation="op-1", servers=("prod",), expected_plan_sha256=None, runner=_runner)
    await _wait_for_terminal(manager, str(first["job_id"]))
    commits = [stmt for stmt in statements if stmt.strip().upper() == "COMMIT"]
    updates = [stmt for stmt in statements if "UPDATE config_jobs SET progress_json" in stmt]
    assert len(commits) == 1
    assert len(updates) == 1

    second = await manager.submit_aggregate(operation="op-2", servers=("prod",), expected_plan_sha256=None, runner=_runner)
    await _wait_for_terminal(manager, str(second["job_id"]))

    # Lower retention limit to force pruning multiple completed jobs in one call.
    manager._max_retained_jobs = 1
    prune_statements: list[str] = []
    conn.set_trace_callback(prune_statements.append)
    try:
        await manager._prune_completed_jobs_async()
    finally:
        conn.set_trace_callback(None)
    prune_commits = [stmt for stmt in prune_statements if stmt.strip().upper() == "COMMIT"]
    assert len(prune_commits) == 1
    assert len(manager._jobs) == 0
    manager.close()
