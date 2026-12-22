"""Tests for durable manifest plan and receipt storage."""

import asyncio
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

import pytest

from snc_cribl_mcp.operations.manifest_state import ManifestStateStore


def test_plans_and_receipts_survive_store_restart(tmp_path: Path) -> None:
    """Reviewed hashes and apply receipts must survive an MCP process restart."""
    path = tmp_path / "state.sqlite3"
    first = ManifestStateStore(path)
    first.save_plan(
        plan_sha256="plan-1",
        operation="replicate_config_manifest",
        intent_sha256="intent-1",
        manifest_path="wave.yaml",
        created_at="now",
        payload={"plan_sha256": "plan-1", "targets": []},
    )
    first.save_receipt(
        receipt_sha256="receipt-1",
        job_id="job-1",
        intent_sha256="intent-1",
        manifest_path="wave.yaml",
        created_at="later",
        payload={"receipt_sha256": "receipt-1", "targets": {}},
    )

    restored = ManifestStateStore(path)
    assert restored.get_plan("plan-1", operation="replicate_config_manifest")["targets"] == []
    assert restored.get_receipt(job_id="job-1")["receipt_sha256"] == "receipt-1"
    assert restored.get_receipt(receipt_sha256="receipt-1")["targets"] == {}

    with pytest.raises(ValueError, match="belongs to operation"):
        restored.get_plan("plan-1", operation="commit_and_deploy_manifest")
    with pytest.raises(ValueError, match="apply_receipt_sha256 or apply_job_id"):
        restored.get_receipt()
    with pytest.raises(ValueError, match="Unknown"):
        restored.get_plan("missing")


def test_latest_receipt_requires_same_path_and_source_intent(tmp_path: Path) -> None:
    """New plans must never adopt another manifest's or source snapshot's writes."""
    store = ManifestStateStore(tmp_path / "state.sqlite3")
    assert store.latest_receipt(manifest_path="wave.yaml", intent_sha256="intent") is None
    for index, (path, intent) in enumerate(
        [("wave.yaml", "intent"), ("wave.yaml", "intent"), ("wave.yaml", "changed-source"), ("other.yaml", "intent")]
    ):
        store.save_receipt(
            receipt_sha256=f"receipt-{index}",
            job_id=f"job-{index}",
            intent_sha256=intent,
            manifest_path=path,
            created_at="same-timestamp",
            payload={"receipt_sha256": f"receipt-{index}"},
        )
    store.close()
    assert store.latest_receipt(manifest_path="wave.yaml", intent_sha256="intent") == {"receipt_sha256": "receipt-1"}
    assert store.latest_receipt(manifest_path="wave.yaml", intent_sha256="missing") is None


def test_memory_fallback_is_isolated_and_close_is_idempotent() -> None:
    """ManifestStateStore(None) must use an isolated :memory: database and support idempotent close()."""
    first = ManifestStateStore(None)
    second = ManifestStateStore(None)
    first.close()
    first.save_plan(
        plan_sha256="plan-mem",
        operation="replicate_config_manifest",
        intent_sha256="intent-mem",
        manifest_path="wave.yaml",
        created_at="now",
        payload={"plan_sha256": "plan-mem"},
    )
    assert first.get_plan("plan-mem") == {"plan_sha256": "plan-mem"}
    with pytest.raises(ValueError, match="Unknown"):
        second.get_plan("plan-mem")

    first.close()
    first.close()
    second.close()


def test_inactive_finalizer_fallback_closes_connection_and_reopens(tmp_path: Path) -> None:
    """close() must still close the connection when its finalizer is inactive and allow clean reopen."""
    store = ManifestStateStore(tmp_path / "nested" / "state.sqlite3")
    store.save_plan(
        plan_sha256="plan-1",
        operation="replicate_config_manifest",
        intent_sha256="intent-1",
        manifest_path="wave.yaml",
        created_at="now",
        payload={"plan_sha256": "plan-1"},
    )

    connection = store._sqlite.connection
    finalizer = store._sqlite._finalizer
    assert connection is not None
    assert finalizer is not None
    finalizer.detach()
    assert not finalizer.alive

    store.close()
    assert store._sqlite.connection is None
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")

    store.close()
    assert store.get_plan("plan-1") == {"plan_sha256": "plan-1"}
    store.close()


def test_sqlite_pragmas_and_composite_index_on_existing_db(tmp_path: Path) -> None:
    """Opening an existing DB must configure WAL/NORMAL/busy_timeout and index latest_receipt without temp sort."""
    path = tmp_path / "legacy.sqlite3"
    with closing(sqlite3.connect(path)) as legacy, legacy:
        legacy.execute(
            """
            CREATE TABLE manifest_receipts (
                receipt_sha256 TEXT PRIMARY KEY,
                job_id TEXT NOT NULL,
                intent_sha256 TEXT NOT NULL,
                manifest_path TEXT NOT NULL,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        legacy.execute(
            "INSERT INTO manifest_receipts VALUES (?, ?, ?, ?, ?, ?)",
            ("r-old", "j-old", "intent-1", "wave.yaml", "2026-01-01T00:00:00Z", '{"receipt_sha256":"r-old"}'),
        )

    store = ManifestStateStore(path)
    try:
        assert store.latest_receipt(manifest_path="wave.yaml", intent_sha256="intent-1") == {"receipt_sha256": "r-old"}
        connection = store._sqlite.connection
        assert connection is not None

        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()
        synchronous = connection.execute("PRAGMA synchronous").fetchone()
        busy_timeout = connection.execute("PRAGMA busy_timeout").fetchone()
        assert journal_mode is not None
        assert str(journal_mode[0]).lower() == "wal"
        assert synchronous is not None
        assert int(synchronous[0]) == 1  # NORMAL
        assert busy_timeout is not None
        assert int(busy_timeout[0]) == 5000

        plan_rows = connection.execute(
            "EXPLAIN QUERY PLAN "
            "SELECT payload_json FROM manifest_receipts "
            "WHERE manifest_path = ? AND intent_sha256 = ? "
            "ORDER BY created_at DESC, rowid DESC LIMIT 1",
            ("wave.yaml", "intent-1"),
        ).fetchall()
        details = [str(row["detail"]) for row in plan_rows]
        assert any("USING INDEX manifest_receipts_latest" in detail for detail in details)
        assert not any("TEMP B-TREE" in detail for detail in details)
    finally:
        store.close()


async def test_async_wrappers_round_trip_tie_breaking_and_errors(tmp_path: Path) -> None:
    """Async thread-offload wrappers must preserve payloads, tie-breaking, and error contracts."""
    path = tmp_path / "async.sqlite3"
    store = ManifestStateStore(path)
    try:
        await store.asave_plan(
            plan_sha256="plan-a",
            operation="replicate_config_manifest",
            intent_sha256="intent-a",
            manifest_path="wave.yaml",
            created_at="2026-01-01T00:00:00Z",
            payload={"plan_sha256": "plan-a", "targets": ["t1"]},
        )
        assert await store.aget_plan("plan-a", operation="replicate_config_manifest") == {
            "plan_sha256": "plan-a",
            "targets": ["t1"],
        }

        for idx, created_at in enumerate(["2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"]):
            await store.asave_receipt(
                receipt_sha256=f"receipt-{idx}",
                job_id=f"job-{idx}",
                intent_sha256="intent-a",
                manifest_path="wave.yaml",
                created_at=created_at,
                payload={"receipt_sha256": f"receipt-{idx}"},
            )
        # Same-timestamp tie-breaking (first two) and newer-timestamp ordering (third)
        await store.asave_receipt(
            receipt_sha256="receipt-3",
            job_id="job-3",
            intent_sha256="intent-a",
            manifest_path="wave.yaml",
            created_at="2026-01-02T00:00:00Z",
            payload={"receipt_sha256": "receipt-3"},
        )
        assert await store.alatest_receipt(manifest_path="wave.yaml", intent_sha256="intent-a") == {
            "receipt_sha256": "receipt-3"
        }
        assert await store.alatest_receipt(manifest_path="wave.yaml", intent_sha256="missing") is None
        assert await store.aget_receipt(receipt_sha256="receipt-1") == {"receipt_sha256": "receipt-1"}
        assert await store.aget_receipt(job_id="job-2") == {"receipt_sha256": "receipt-2"}

        with pytest.raises(ValueError, match="belongs to operation"):
            await store.aget_plan("plan-a", operation="commit_and_deploy_manifest")
        with pytest.raises(ValueError, match="Unknown"):
            await store.aget_plan("missing")
        with pytest.raises(ValueError, match="apply_receipt_sha256 or apply_job_id"):
            await store.aget_receipt()
    finally:
        store.close()


async def test_async_writes_keep_event_loop_responsive_under_write_contention(tmp_path: Path) -> None:
    """Contended SQLite writes offloaded via asave_* must not stall concurrent asyncio tasks."""
    path = tmp_path / "contended.sqlite3"
    store = ManifestStateStore(path)
    try:
        await store.asave_plan(
            plan_sha256="seed",
            operation="replicate_config_manifest",
            intent_sha256="intent-seed",
            manifest_path="wave.yaml",
            created_at="2026-01-01T00:00:00Z",
            payload={"plan_sha256": "seed"},
        )

        lock_acquired = threading.Event()
        release_lock = threading.Event()

        def _hold_write_lock() -> None:
            with closing(sqlite3.connect(path, isolation_level=None)) as blocker:
                blocker.execute("BEGIN IMMEDIATE")
                lock_acquired.set()
                release_lock.wait(timeout=2.0)
                blocker.execute("ROLLBACK")

        blocker_thread = threading.Thread(target=_hold_write_lock, daemon=True)
        blocker_thread.start()
        assert lock_acquired.wait(timeout=2.0)

        ticks = 0
        max_gap = 0.0
        stop_heartbeat = asyncio.Event()

        async def _heartbeat() -> None:
            nonlocal ticks, max_gap
            last = time.perf_counter()
            while not stop_heartbeat.is_set():
                await asyncio.sleep(0.005)
                now = time.perf_counter()
                max_gap = max(max_gap, now - last)
                last = now
                ticks += 1

        async def _release_soon() -> None:
            await asyncio.sleep(0.15)
            release_lock.set()

        heartbeat_task = asyncio.create_task(_heartbeat())
        release_task = asyncio.create_task(_release_soon())
        try:
            await store.asave_plan(
                plan_sha256="contended-plan",
                operation="replicate_config_manifest",
                intent_sha256="intent-c",
                manifest_path="wave.yaml",
                created_at="2026-01-01T00:00:01Z",
                payload={"plan_sha256": "contended-plan"},
            )
            await store.asave_receipt(
                receipt_sha256="contended-receipt",
                job_id="job-c",
                intent_sha256="intent-c",
                manifest_path="wave.yaml",
                created_at="2026-01-01T00:00:02Z",
                payload={"receipt_sha256": "contended-receipt"},
            )
        finally:
            release_lock.set()
            await release_task
            stop_heartbeat.set()
            await heartbeat_task
            blocker_thread.join(timeout=2.0)

        assert ticks >= 5
        assert max_gap < 0.1
        assert await store.aget_plan("contended-plan") == {"plan_sha256": "contended-plan"}
        assert await store.aget_receipt(job_id="job-c") == {"receipt_sha256": "contended-receipt"}
    finally:
        store.close()
