"""Tests for aggregate configuration-manifest planning and execution."""

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

import pytest

import snc_cribl_mcp.operations.config_manifest as operations
from snc_cribl_mcp.models.config_manifest import (
    ConfigManifest,
    LoadedConfigManifest,
    ManifestContent,
    ManifestOptions,
    ManifestSource,
)
from snc_cribl_mcp.operations.manifest_state import ManifestStateStore

_WORKFLOW = ["commit_groups", "deploy_groups", "commit_leader", "push"]


class _JobContext:
    """Minimal progress sink used by operation tests."""

    def __init__(self, job_id: str = "job-1") -> None:
        self.job_id = job_id
        self.progress: list[dict[str, Any]] = []
        self.details: dict[str, dict[str, Any]] = {}

    def update_progress(self, progress: dict[str, Any]) -> None:
        self.progress.append(progress)

    def set_target_detail(self, target: str, detail: dict[str, Any]) -> None:
        self.details[target] = detail


def _loaded_manifest(*, targets: list[str] | None = None) -> LoadedConfigManifest:
    manifest = ConfigManifest.model_construct(
        schema_=1,
        wave="test",
        source=ManifestSource.model_construct(server="golden.oak", product="edge"),
        content=[ManifestContent.model_construct(group="fleet", kind="destinations", items=["out"])],
        targets=targets or ["leader-a", "leader-b"],
        options=ManifestOptions.model_construct(overwrite=True, append_routes=False, concurrency=2, on_drift="skip"),
    )
    return LoadedConfigManifest.model_construct(
        manifest=manifest,
        path=Path("/safe/wave.yaml"),
        relative_path="wave.yaml",
        file_sha256="file",
        manifest_sha256="manifest",
    )


def _snapshot() -> dict[str, Any]:
    return {
        "groups": {"fleet": "fleet"},
        "items": [
            {
                "group": "fleet",
                "group_id": "fleet",
                "kind": "destinations",
                "item_id": "out",
                "source_sha256": "source-item",
                "item": {"id": "out", "type": "devnull"},
            }
        ],
        "snapshot_sha256": "source-snapshot",
    }


def test_manifest_content_orders_edge_parents_and_resource_dependencies_first() -> None:
    """Selected parent content must precede child content while preserving kind dependencies."""
    loaded = _loaded_manifest()
    manifest = loaded.manifest.model_copy(
        update={
            "content": [
                *loaded.manifest.content,
                ManifestContent.model_construct(group="parent", kind="sources", items=["source"]),
                ManifestContent.model_construct(group="parent", kind="variables", items=["variable"]),
                ManifestContent.model_construct(group="child", kind="variables", items=["child-variable"]),
            ]
        }
    )
    ordered = operations._ordered_content(
        manifest,
        group_order={"parent": 0, "fleet": 1, "child": 2},
    )

    assert [(group, kind) for group, kind, _items in ordered] == [
        ("parent", "variables"),
        ("parent", "sources"),
        ("fleet", "destinations"),
        ("child", "variables"),
    ]


async def test_replication_plan_and_execution_emit_durable_receipt(monkeypatch: pytest.MonkeyPatch) -> None:
    """A reviewed aggregate plan should execute once and save bounded target detail plus a receipt."""
    loaded = _loaded_manifest()
    snapshot = _snapshot()
    state = ManifestStateStore()

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(operations, "load_config_manifest", _load)
    monkeypatch.setattr(operations, "_source_snapshot", AsyncMock(return_value=snapshot))

    async def _target_plan(target: str, **_kwargs: object) -> dict[str, Any]:
        await asyncio.sleep(0)
        return {
            "server": target,
            "git": {},
            "items": [
                {
                    "group": "fleet",
                    "group_id": "fleet",
                    "kind": "destinations",
                    "item_id": "out",
                    "action": "update",
                }
            ],
            "blocked_reasons": [],
            "target_plan_sha256": f"plan-{target}",
        }

    monkeypatch.setattr(operations, "_target_replication_plan", _target_plan)
    plan = await operations.plan_config_manifest_replication("wave.yaml", state_store=state)
    active = 0
    peak_active = 0
    both_started = asyncio.Event()

    async def _write(target: str, **_kwargs: object) -> dict[str, Any]:
        nonlocal active, peak_active
        active += 1
        peak_active = max(peak_active, active)
        if active == 2:
            both_started.set()
        await asyncio.wait_for(both_started.wait(), timeout=1)
        progress_callback = cast("Callable[[str, int], Awaitable[None]]", _kwargs["progress_callback"])
        await progress_callback("updated", 1)
        active -= 1
        return {
            "server": target,
            "status": "applied",
            "summary": {"updated": 1, "failed": 0},
            "items": [{"item_id": "out", "action": "updated"}],
            "receipt_groups": {"fleet": {"pending_diff_sha256": f"diff-{target}"}},
        }

    monkeypatch.setattr(operations, "_write_target", _write)
    context = _JobContext()
    result = await operations.execute_config_manifest_replication(
        "wave.yaml",
        expected_plan_sha256=str(plan["plan_sha256"]),
        state_store=state,
        job_context=context,  # ty: ignore[invalid-argument-type]
    )

    assert result["status"] == "completed"
    assert peak_active == 2
    assert result["summary"] == {"target_count": 2, "completed": 2, "skipped": 0, "failed": 0}
    assert plan["targets"][0]["action_items"]["update"]["items"][0]["item_id"] == "out"
    assert plan["apply_order"][0]["sequence"] == 1
    assert set(context.details) == {"leader-a", "leader-b"}
    assert any(item["phase"] == "revalidating" and item["revalidation_running"] == 2 for item in context.progress)
    assert context.progress[-1] == {
        "unit": "items",
        "total": 2,
        "completed": 2,
        "failed": 0,
        "skipped": 0,
        "running": 0,
        "target_total": 2,
        "targets_completed": 2,
        "targets_failed": 0,
        "targets_skipped": 0,
        "concurrency": 2,
        "phase": "applying",
        "source_running": 0,
        "revalidation_total": 2,
        "revalidated": 2,
        "revalidation_running": 0,
        "revalidation_failed": 0,
    }
    receipt = state.get_receipt(receipt_sha256=str(result["apply_receipt_sha256"]))
    assert receipt["job_id"] == "job-1"
    assert receipt["targets"]["leader-a"]["groups"]["fleet"]["pending_diff_sha256"] == "diff-leader-a"


async def test_replication_drift_can_skip_or_abort(monkeypatch: pytest.MonkeyPatch) -> None:
    """Per-target drift should skip only that target unless the manifest requests global abort."""
    loaded = _loaded_manifest(targets=["leader-a"])
    state = ManifestStateStore()

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(operations, "load_config_manifest", _load)
    monkeypatch.setattr(operations, "_source_snapshot", AsyncMock(return_value=_snapshot()))
    calls = 0

    async def _target_plan(target: str, **_kwargs: object) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {
            "server": target,
            "git": {},
            "items": [],
            "blocked_reasons": [],
            "target_plan_sha256": "reviewed" if calls == 1 else "drifted",
        }

    monkeypatch.setattr(operations, "_target_replication_plan", _target_plan)
    plan = await operations.plan_config_manifest_replication("wave.yaml", state_store=state)
    context = _JobContext()
    skipped = await operations.execute_config_manifest_replication(
        "wave.yaml",
        expected_plan_sha256=str(plan["plan_sha256"]),
        state_store=state,
        job_context=context,  # ty: ignore[invalid-argument-type]
        on_drift="skip",
    )
    assert skipped["status"] == "partial_skip"
    assert skipped["skipped_targets"] == ["leader-a"]
    assert skipped["failed_targets"] == []
    assert context.details["leader-a"]["status"] == "skipped_drift"

    with pytest.raises(ValueError, match="aborted"):
        await operations.execute_config_manifest_replication(
            "wave.yaml",
            expected_plan_sha256=str(plan["plan_sha256"]),
            state_store=state,
            job_context=_JobContext(),  # ty: ignore[invalid-argument-type]
            on_drift="abort",
        )


async def test_semantic_validation_tolerates_identity_differences(monkeypatch: pytest.MonkeyPatch) -> None:
    """Environment hostnames should be non-blocking while missing target objects remain blocking."""
    loaded = _loaded_manifest()
    source = _snapshot()
    source["items"][0]["item"] = {"id": "out", "type": "http", "host": "source.example"}

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(operations, "load_config_manifest", _load)
    monkeypatch.setattr(operations, "_source_snapshot", AsyncMock(return_value=source))

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(server_name=server)

    async def _target_item(target: SimpleNamespace, *_args: object, **_kwargs: object) -> dict[str, Any] | None:
        if target.server_name == "leader-b":
            return None
        return {"id": "out", "type": "http", "host": "target.example"}

    monkeypatch.setattr(operations, "connect_to_server", _connect)
    monkeypatch.setattr(operations, "_maybe_get_item", _target_item)
    result = await operations.validate_config_manifest("wave.yaml")

    assert result["status"] == "different"
    assert result["in_sync_count"] == 1
    first = next(target for target in result["targets"] if target["server"] == "leader-a")
    assert first["status"] == "in_sync"
    assert first["summary"]["noop"] == 1
    assert first["summary"]["create"] == 0
    assert first["summary"]["identity_differences"] == 1
    second = next(target for target in result["targets"] if target["server"] == "leader-b")
    assert second["summary"]["create"] == 1
    assert second["summary"]["update"] == 0


async def test_validation_pages_differences_and_can_include_noops(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validation detail should be pageable while action counts match replication semantics."""
    loaded = _loaded_manifest(targets=["leader-a"])
    source = _snapshot()
    source["items"] = [
        {
            "group": "fleet",
            "group_id": "fleet",
            "kind": "destinations",
            "item_id": item_id,
            "source_sha256": item_id,
            "item": {"id": item_id, "type": "devnull"},
        }
        for item_id in ("missing", "update", "noop")
    ]

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(operations, "load_config_manifest", _load)
    monkeypatch.setattr(operations, "_source_snapshot", AsyncMock(return_value=source))

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(server_name=server)

    async def _target_item(
        _target: SimpleNamespace,
        _kind: str,
        *,
        item_id: str,
        **_kwargs: object,
    ) -> dict[str, Any] | None:
        if item_id == "missing":
            return None
        if item_id == "update":
            return {"id": item_id, "type": "http"}
        return {"id": item_id, "type": "devnull"}

    monkeypatch.setattr(operations, "connect_to_server", _connect)
    monkeypatch.setattr(operations, "_maybe_get_item", _target_item)

    differences = await operations.validate_config_manifest(
        "wave.yaml",
        target="leader-a",
        offset=1,
        limit=1,
    )
    target_result = differences["targets"][0]
    assert target_result["summary"]["create"] == 1
    assert target_result["summary"]["update"] == 1
    assert target_result["summary"]["noop"] == 1
    assert target_result["difference_count"] == 2
    assert target_result["differences"][0]["action"] == "update"
    assert target_result["differences_next_offset"] is None

    all_items = await operations.validate_config_manifest(
        "wave.yaml",
        target="leader-a",
        offset=2,
        limit=1,
        detail_scope="all",
    )
    assert all_items["targets"][0]["items"][0]["item_id"] == "noop"
    assert all_items["targets"][0]["items"][0]["action"] == "noop"

    with pytest.raises(ValueError, match="not present"):
        await operations.validate_config_manifest("wave.yaml", target="leader-b")
    with pytest.raises(ValueError, match="limit must be"):
        await operations.validate_config_manifest("wave.yaml", limit=101)


async def test_commit_deploy_plan_and_execution_are_receipt_gated(monkeypatch: pytest.MonkeyPatch) -> None:
    """Commit/deploy should reuse only an exact apply receipt and reviewed inner plans."""
    loaded = _loaded_manifest()
    state = ManifestStateStore()
    receipt = {
        "receipt_sha256": "receipt",
        "job_id": "apply-job",
        "manifest_path": "wave.yaml",
        "manifest_sha256": "manifest",
        "intent_sha256": "intent",
        "targets": {
            "leader-a": {"status": "applied", "groups": {"fleet": {"pending_diff_sha256": "a"}}},
            "leader-b": {"status": "applied", "groups": {"fleet": {"pending_diff_sha256": "b"}}},
        },
    }
    state.save_receipt(
        receipt_sha256="receipt",
        job_id="apply-job",
        intent_sha256="intent",
        manifest_path="wave.yaml",
        created_at="now",
        payload=receipt,
    )

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(operations, "load_config_manifest", _load)
    monkeypatch.setattr(operations, "connect_to_server", _stub_connect)
    monkeypatch.setattr(operations, "_receipt_drift", AsyncMock(return_value=[]))

    async def _prepare(resolved: Any, **_kwargs: object) -> operations.PreparedAllPlan:  # ruff: ignore[any-type]
        server = str(resolved.server_name)
        return operations.PreparedAllPlan(
            plan={
                "plan_sha256": f"inner-{server}",
                "blocked_reasons": [],
                "push_action": "noop",
                "workflow": _WORKFLOW,
                "leader_commit": {"scope": "leader_level_files", "action": "commit", "file_count": 0, "files": []},
                "targets": [
                    {
                        "action": "commit_and_deploy",
                        "target": {"product": "edge", "id": "fleet"},
                    }
                ],
            },
            targets=[],
            reviewed_leader_files={},
            message="wave test",
            effective=True,
            push=False,
            stop_on_error=True,
            pending_diff_digests={},
        )

    async def _execute_prepared(resolved: Any, _prepared: object, **_kwargs: object) -> dict[str, Any]:  # ruff: ignore[any-type]
        server = str(resolved.server_name)
        progress_callback = _kwargs.get("progress_callback")
        if progress_callback is not None:
            await cast("Callable[[dict[str, Any]], Awaitable[None]]", progress_callback)(
                {"product": "edge", "group": "fleet", "phase": "deploy", "status": "deployed"}
            )
        return {
            "status": "completed",
            "summary": {"target_count": 1},
            "push": {"requested": False, "status": "not_requested"},
            "leader_commit": {"status": "committed", "commit": f"leader-{server}", "file_count": 1},
            "errors": [],
        }

    monkeypatch.setattr(operations, "prepare_commit_and_deploy_all", _prepare)
    monkeypatch.setattr(operations, "execute_prepared_commit_and_deploy_all", _execute_prepared)
    plan = await operations.plan_manifest_commit_deploy(
        "wave.yaml",
        apply_job_id="apply-job",
        apply_receipt_sha256=None,
        message="wave test",
        push=False,
        state_store=state,
    )
    # The reviewed plan states the fixed order and the Leader commit that closes it.
    assert all(target["workflow"] == _WORKFLOW for target in plan["targets"])
    assert all(target["leader_commit"]["action"] == "commit" for target in plan["targets"])
    context = _JobContext(job_id="deploy-job")
    result = await operations.execute_manifest_commit_deploy(
        "wave.yaml",
        expected_plan_sha256=str(plan["plan_sha256"]),
        message="wave test",
        push=False,
        state_store=state,
        job_context=context,  # ty: ignore[invalid-argument-type]
    )

    assert result["status"] == "completed"
    assert result["push_requested"] is False
    assert context.progress[-1]["unit"] == "fleets"
    assert context.progress[-1]["completed"] == 2
    assert set(context.details) == {"leader-a", "leader-b"}
    assert all(detail["status"] == "completed" for detail in context.details.values())
    assert {detail["leader_commit"]["commit"] for detail in context.details.values()} == {"leader-leader-a", "leader-leader-b"}
    assert result["push_summary"]["not_requested"] == 2
    assert all(set(item) == {"server", "status"} for item in result["push_results"])

    with pytest.raises(ValueError, match="message or push"):
        await operations.execute_manifest_commit_deploy(
            "wave.yaml",
            expected_plan_sha256=str(plan["plan_sha256"]),
            message="changed",
            push=False,
            state_store=state,
            job_context=_JobContext(),  # ty: ignore[invalid-argument-type]
        )


async def test_commit_deploy_honors_skip_for_leader_level_blockers(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unreviewable Leader file should skip its leader, not fail the aggregate job."""
    loaded = _loaded_manifest(targets=["leader-a"])
    state = ManifestStateStore()
    receipt = {
        "receipt_sha256": "receipt",
        "job_id": "apply-job",
        "manifest_path": "wave.yaml",
        "manifest_sha256": "manifest",
        "intent_sha256": "intent",
        "targets": {"leader-a": {"status": "applied", "groups": {"fleet": {"pending_diff_sha256": "a"}}}},
    }
    state.save_receipt(
        receipt_sha256="receipt",
        job_id="apply-job",
        intent_sha256="intent",
        manifest_path="wave.yaml",
        created_at="now",
        payload=receipt,
    )

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(operations, "load_config_manifest", _load)
    monkeypatch.setattr(operations, "connect_to_server", _stub_connect)
    monkeypatch.setattr(operations, "_receipt_drift", AsyncMock(return_value=[]))
    execution_calls = 0

    async def _prepare(_resolved: object, **_kwargs: object) -> operations.PreparedAllPlan:
        return operations.PreparedAllPlan(
            plan={
                "plan_sha256": "blocked-inner",
                "push_action": "noop",
                "workflow": _WORKFLOW,
                "leader_commit": {
                    "scope": "leader_level_files",
                    "action": "commit",
                    "file_count": 1,
                    "files": ["local/big.yml"],
                },
                "blocked_reasons": ["The Leader diff is incomplete; all pending Leader changes must be reviewable."],
                "targets": [
                    {
                        "action": "commit_and_deploy",
                        "target": {"product": "edge", "id": "fleet"},
                    }
                ],
            },
            targets=[],
            reviewed_leader_files={},
            message="blocked rollout",
            effective=True,
            push=False,
            stop_on_error=True,
            pending_diff_digests={},
        )

    async def _execute_prepared(_resolved: object, _prepared: object, **_kwargs: object) -> dict[str, Any]:
        nonlocal execution_calls
        execution_calls += 1
        return {}

    monkeypatch.setattr(operations, "prepare_commit_and_deploy_all", _prepare)
    monkeypatch.setattr(operations, "execute_prepared_commit_and_deploy_all", _execute_prepared)
    plan = await operations.plan_manifest_commit_deploy(
        "wave.yaml",
        apply_job_id="apply-job",
        apply_receipt_sha256=None,
        message="blocked rollout",
        push=False,
        state_store=state,
    )
    context = _JobContext()
    result = await operations.execute_manifest_commit_deploy(
        "wave.yaml",
        expected_plan_sha256=str(plan["plan_sha256"]),
        message="blocked rollout",
        push=False,
        state_store=state,
        job_context=context,  # ty: ignore[invalid-argument-type]
        on_drift="skip",
    )

    assert result["status"] == "partial_skip"
    assert result["skipped_targets"] == ["leader-a"]
    assert result["failed_targets"] == []
    assert context.details["leader-a"]["status"] == "skipped_drift"
    assert execution_calls == 0


async def test_check_manifest_receipt_validity_reports_stale_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Operators should be able to detect a stale receipt before creating a commit/deploy plan."""
    loaded = _loaded_manifest(targets=["leader-a"])
    state = ManifestStateStore()
    receipt = {
        "receipt_sha256": "receipt",
        "job_id": "apply-job",
        "manifest_path": "wave.yaml",
        "manifest_sha256": "manifest",
        "intent_sha256": "intent",
        "targets": {"leader-a": {"status": "applied", "groups": {"fleet": {"pending_diff_sha256": "a"}}}},
    }
    state.save_receipt(
        receipt_sha256="receipt",
        job_id="apply-job",
        intent_sha256="intent",
        manifest_path="wave.yaml",
        created_at="now",
        payload=receipt,
    )

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(operations, "load_config_manifest", _load)
    monkeypatch.setattr(
        operations,
        "_receipt_drift",
        AsyncMock(return_value=["Group/fleet 'fleet' changed after manifest replication."]),
    )

    result = await operations.check_manifest_receipt_validity(
        "wave.yaml",
        apply_job_id="apply-job",
        apply_receipt_sha256=None,
        state_store=state,
    )

    assert result["status"] == "stale"
    assert result["summary"] == {"target_count": 1, "valid": 0, "stale": 1, "error": 0}
    assert result["targets"][0]["status"] == "stale"


async def test_manifest_git_status_batches_thirty_leaders_with_partial_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """One bounded fan-out returns each Leader, selected fleet and descendant despite failures."""
    from snc_cribl_mcp.operations.version_control import GroupTarget  # ruff: ignore[import-outside-top-level]

    servers = [f"leader-{i:02d}" for i in range(30)]
    loaded = _loaded_manifest(targets=servers)
    monkeypatch.setattr(operations, "load_config_manifest", lambda _: loaded)
    active = peak = 0

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[Any]:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        try:
            await asyncio.sleep(0.001)
            if server == "leader-04":
                msg = "Leader unavailable"
                raise RuntimeError(msg)
            yield SimpleNamespace(server_name=server)
        finally:
            active -= 1

    inventory = [
        GroupTarget.from_payload(operations._product(loaded.manifest), {"id": "fleet"}),
        GroupTarget.from_payload(operations._product(loaded.manifest), {"id": "child", "inherits": "fleet"}),
        GroupTarget.from_payload(operations._product(loaded.manifest), {"id": "unrelated"}),
    ]
    monkeypatch.setattr(operations, "connect_to_server", _connect)
    monkeypatch.setattr(operations, "_list_targets", AsyncMock(return_value=inventory))
    monkeypatch.setattr(operations, "_global_status", AsyncMock(return_value={"clean": True, "ignored_paths": []}))
    monkeypatch.setattr(operations, "_group_status", AsyncMock(return_value={"local_changes": 0, "clean": True}))
    result = await operations.collect_manifest_git_status("wave.yaml", concurrency=3)
    assert result["summary"] == {"leader_count": 30, "leaders_ok": 29, "leaders_failed": 1}
    assert 1 < peak <= 3
    assert [row["server"] for row in result["targets"]] == servers
    assert result["targets"][4]["status"] == "error"
    assert [row["target"]["id"] for row in result["targets"][0]["targets"]] == ["fleet", "child"]
    with pytest.raises(ValueError, match="not present"):
        await operations.collect_manifest_git_status("wave.yaml", target="source")


async def test_manifest_git_status_reads_subfleet_without_selecting_its_parent(monkeypatch: pytest.MonkeyPatch) -> None:
    """A manifest naming only a subfleet must not report its existing parent as an unknown fleet."""
    from snc_cribl_mcp.operations.version_control import GroupTarget  # ruff: ignore[import-outside-top-level]

    loaded = _loaded_manifest(targets=["leader-a"])
    content = [ManifestContent.model_construct(group="appnodes", kind="destinations", items=["out"])]
    loaded = loaded.model_copy(update={"manifest": loaded.manifest.model_copy(update={"content": content})})
    monkeypatch.setattr(operations, "load_config_manifest", lambda _: loaded)

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[Any]:
        yield SimpleNamespace(server_name=server)

    product = operations._product(loaded.manifest)
    # Inventory order is deliberately child-before-parent, as Cribl does not sort it.
    inventory = [
        GroupTarget.from_payload(product, {"id": "appchild", "inherits": "appnodes"}),
        GroupTarget.from_payload(product, {"id": "appnodes", "inherits": "linux"}),
        GroupTarget.from_payload(product, {"id": "dbnodes", "inherits": "linux"}),
        GroupTarget.from_payload(product, {"id": "linux"}),
    ]
    monkeypatch.setattr(operations, "connect_to_server", _connect)
    monkeypatch.setattr(operations, "_list_targets", AsyncMock(return_value=inventory))
    monkeypatch.setattr(operations, "_global_status", AsyncMock(return_value={"clean": True, "ignored_paths": []}))
    monkeypatch.setattr(operations, "_group_status", AsyncMock(return_value={"local_changes": 0, "clean": True}))

    result = await operations.collect_manifest_git_status("wave.yaml")

    assert result["status"] == "ok"
    leader = result["targets"][0]
    assert leader["status"] == "ok"
    assert "error" not in leader
    # The subfleet and its own descendant are read parent-first; the parent and sibling stay out of scope.
    assert [row["target"]["id"] for row in leader["targets"]] == ["appnodes", "appchild"]


async def test_manifest_git_status_empty_scope_reports_only_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mappings-only manifests never expand to unrelated groups, and target filters narrow reads."""
    loaded = _loaded_manifest()
    loaded = loaded.model_copy(
        update={"manifest": loaded.manifest.model_copy(update={"content": [], "fleet_mappings": ["rule"]})}
    )
    monkeypatch.setattr(operations, "load_config_manifest", lambda _: loaded)

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[Any]:
        yield SimpleNamespace(server_name=server)

    monkeypatch.setattr(operations, "connect_to_server", _connect)
    monkeypatch.setattr(operations, "_global_status", AsyncMock(return_value={"clean": True}))
    monkeypatch.setattr(operations, "_list_targets", AsyncMock(return_value=[]))
    groups = AsyncMock()
    monkeypatch.setattr(operations, "_group_status", groups)
    result = await operations.collect_manifest_git_status("wave.yaml", target="leader-b")
    assert result["summary"]["leader_count"] == 1
    assert result["targets"][0]["server"] == "leader-b"
    assert result["targets"][0]["targets"] == []
    groups.assert_not_awaited()


async def test_manifest_classifies_late_route_drift_and_compares_lookup_contents(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validation and replication decisions agree on byte changes and functional changes after 100 IDs."""
    loaded = _loaded_manifest(targets=["leader-a"])
    source = _snapshot()
    metadata = {"size": 4, "modified": 1}
    source["items"] = [
        {
            **source["items"][0],
            "item_id": "default",
            "kind": "routes",
            "item": {"id": "default", "routes": [{"id": f"a-{i}"} for i in range(125)] + [{"pipeline": "keep"}]},
        },
        *[
            {**source["items"][0], "item_id": name, "kind": "lookups", "item": {"id": name, **metadata, "_content": b"k\n1\n"}}
            for name in ("same.csv", "changed.csv")
        ],
    ]

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(server_name=server)

    async def _read(_server: object, snapshot: dict[str, Any]) -> dict[str, Any]:
        if snapshot["kind"] == "routes":
            return {"id": "default", "routes": [{"id": f"b-{i}"} for i in range(125)] + [{"pipeline": "drop"}]}
        if snapshot["item_id"] == "same.csv":
            return {**snapshot["item"], "modified": 2}
        return {**snapshot["item"], "_content": b"k\n2\n"}

    monkeypatch.setattr(operations, "load_config_manifest", lambda _path: loaded)
    monkeypatch.setattr(operations, "_source_snapshot", AsyncMock(return_value=source))
    monkeypatch.setattr(operations, "connect_to_server", _connect)
    monkeypatch.setattr(operations, "_read_snapshot_item", _read)
    monkeypatch.setattr(operations, "_target_git_snapshot", AsyncMock(return_value=({"groups": {}}, [])))
    report = (await operations.validate_config_manifest("wave.yaml", detail_scope="all"))["targets"][0]
    plan = await operations._target_replication_plan("leader-a", loaded=loaded, source_snapshot=source)
    assert report["summary"]["identity_differences"] == 125
    assert report["items"][0]["functional_difference_count"] == 1
    for result in [report, plan]:
        assert {item["item_id"]: item["action"] for item in result["items"]} == {
            "default": "update",
            "same.csv": "noop",
            "changed.csv": "update",
        }


def _save_commit_deploy_receipt(state: ManifestStateStore, targets: list[str]) -> dict[str, Any]:
    receipt = {
        "receipt_sha256": "receipt",
        "job_id": "apply-job",
        "manifest_path": "wave.yaml",
        "manifest_sha256": "manifest",
        "intent_sha256": "intent",
        "targets": {target: {"status": "applied", "groups": {"fleet": {"pending_diff_sha256": target}}} for target in targets},
    }
    state.save_receipt(
        receipt_sha256="receipt",
        job_id="apply-job",
        intent_sha256="intent",
        manifest_path="wave.yaml",
        created_at="now",
        payload=receipt,
    )
    return receipt


def _inner_commit_plan(plan_sha256: str, *, blocked_reasons: list[str] | None = None) -> operations.PreparedAllPlan:
    return operations.PreparedAllPlan(
        plan={
            "plan_sha256": plan_sha256,
            "blocked_reasons": blocked_reasons or [],
            "push_action": "noop",
            "workflow": _WORKFLOW,
            "leader_commit": {"scope": "leader_level_files", "action": "commit", "file_count": 0, "files": []},
            "targets": [{"action": "commit_and_deploy", "target": {"product": "edge", "id": "fleet"}}],
        },
        targets=[],
        reviewed_leader_files={},
        message="test",
        effective=True,
        push=False,
        stop_on_error=True,
        pending_diff_digests={},
    )


async def test_commit_deploy_abort_preflight_blocks_all_targets_without_mutating(monkeypatch: pytest.MonkeyPatch) -> None:
    """on_drift='abort' should block before any mutation and preserve ordered deduplicated reasons."""
    loaded = _loaded_manifest(targets=["leader-a", "leader-b"])
    state = ManifestStateStore()
    _save_commit_deploy_receipt(state, ["leader-a", "leader-b"])
    monkeypatch.setattr(operations, "load_config_manifest", lambda _path: loaded)
    monkeypatch.setattr(operations, "connect_to_server", _stub_connect)
    drift_reasons: dict[str, list[str]] = {"leader-a": [], "leader-b": []}

    async def _drift(target_server: str, **_kwargs: object) -> list[str]:
        return list(drift_reasons[target_server])

    monkeypatch.setattr(operations, "_receipt_drift", _drift)
    plan_hashes = {"leader-a": "inner-a", "leader-b": "inner-b"}
    inner_reasons: dict[str, list[str]] = {"leader-a": [], "leader-b": []}
    execution_calls = 0

    async def _prepare(resolved: Any, **_kwargs: object) -> operations.PreparedAllPlan:  # ruff: ignore[any-type]
        server = str(resolved.server_name)
        return _inner_commit_plan(plan_hashes[server], blocked_reasons=inner_reasons[server])

    async def _execute_prepared(_resolved: object, _prepared: object, **_kwargs: object) -> dict[str, Any]:
        nonlocal execution_calls
        execution_calls += 1
        return {}

    monkeypatch.setattr(operations, "prepare_commit_and_deploy_all", _prepare)
    monkeypatch.setattr(operations, "execute_prepared_commit_and_deploy_all", _execute_prepared)
    plan = await operations.plan_manifest_commit_deploy(
        "wave.yaml",
        apply_job_id="apply-job",
        apply_receipt_sha256=None,
        message="abort test",
        push=False,
        state_store=state,
    )

    drift_reasons["leader-a"] = ["dup-reason", "drift-only", "dup-reason"]
    inner_reasons["leader-a"] = ["inner-only", "dup-reason"]
    plan_hashes["leader-a"] = "inner-a-changed"
    context = _JobContext(job_id="abort-job")
    result = await operations.execute_manifest_commit_deploy(
        "wave.yaml",
        expected_plan_sha256=str(plan["plan_sha256"]),
        message="abort test",
        push=False,
        state_store=state,
        job_context=context,  # ty: ignore[invalid-argument-type]
        on_drift="abort",
    )

    assert result["status"] == "blocked"
    assert result["skipped_targets"] == ["leader-a", "leader-b"]
    assert result["failed_targets"] == []
    assert execution_calls == 0
    assert context.details["leader-a"] == {
        "server": "leader-a",
        "status": "blocked",
        "blocked_reasons": [
            "dup-reason",
            "drift-only",
            "inner-only",
            "The target commit/deploy plan changed after review.",
        ],
    }
    assert context.details["leader-b"] == {
        "server": "leader-b",
        "status": "not_started_abort",
        "blocked_reasons": [],
    }


@pytest.mark.parametrize("on_drift", ["skip", "abort"])
async def test_commit_deploy_blocks_malformed_or_missing_inner_plan_sha256(
    monkeypatch: pytest.MonkeyPatch,
    on_drift: operations.DriftPolicy,
) -> None:
    """Stored plans with None or missing inner_plan_sha256 must still be blocked on execution."""
    loaded = _loaded_manifest(targets=["leader-a", "leader-b"])
    state = ManifestStateStore()
    _save_commit_deploy_receipt(state, ["leader-a", "leader-b"])
    monkeypatch.setattr(operations, "load_config_manifest", lambda _path: loaded)
    monkeypatch.setattr(operations, "connect_to_server", _stub_connect)
    monkeypatch.setattr(operations, "_receipt_drift", AsyncMock(return_value=[]))
    execution_calls = 0

    async def _prepare(resolved: Any, **_kwargs: object) -> operations.PreparedAllPlan:  # ruff: ignore[any-type]
        return _inner_commit_plan(f"inner-{resolved.server_name}")

    async def _execute_prepared(_resolved: object, _prepared: object, **_kwargs: object) -> dict[str, Any]:
        nonlocal execution_calls
        execution_calls += 1
        return {}

    monkeypatch.setattr(operations, "prepare_commit_and_deploy_all", _prepare)
    monkeypatch.setattr(operations, "execute_prepared_commit_and_deploy_all", _execute_prepared)
    stored_plan = {
        "operation": "commit_and_deploy_manifest",
        "manifest_path": "wave.yaml",
        "manifest_sha256": "manifest",
        "receipt_sha256": "receipt",
        "message": "malformed plan",
        "push": False,
        "groups": ["fleet"],
        "targets": [
            {"server": "leader-a", "inner_plan_sha256": None, "summary": {"target_count": 1}},
            {"server": "leader-b", "summary": {"target_count": 1}},
        ],
    }
    state.save_plan(
        plan_sha256="malformed-plan",
        operation="commit_and_deploy_manifest",
        intent_sha256="intent",
        manifest_path="wave.yaml",
        created_at="now",
        payload=stored_plan,
    )
    context = _JobContext(job_id=f"malformed-{on_drift}")
    result = await operations.execute_manifest_commit_deploy(
        "wave.yaml",
        expected_plan_sha256="malformed-plan",
        message="malformed plan",
        push=False,
        state_store=state,
        job_context=context,  # ty: ignore[invalid-argument-type]
        on_drift=on_drift,
    )

    assert execution_calls == 0
    assert result["skipped_targets"] == ["leader-a", "leader-b"]
    expected_status = "blocked" if on_drift == "abort" else "skipped_drift"
    for server in ("leader-a", "leader-b"):
        assert context.details[server]["status"] == expected_status
        assert context.details[server]["blocked_reasons"] == ["The target commit/deploy plan changed after review."]


async def test_commit_deploy_planning_skips_hash_check_and_deduplicates_reasons_in_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Planning mode skips inner_plan_sha256 comparison while preserving ordered reason deduplication."""
    loaded = _loaded_manifest(targets=["leader-a"])
    state = ManifestStateStore()
    _save_commit_deploy_receipt(state, ["leader-a"])
    monkeypatch.setattr(operations, "load_config_manifest", lambda _path: loaded)
    monkeypatch.setattr(operations, "connect_to_server", _stub_connect)
    monkeypatch.setattr(
        operations,
        "_receipt_drift",
        AsyncMock(return_value=["shared-reason", "drift-reason", "shared-reason"]),
    )
    captured_calls: list[dict[str, object]] = []

    async def _prepare(
        resolved: Any,  # ruff: ignore[any-type]
        *,
        message: str,
        product: str,
        effective: bool,
        push: bool,
        stop_on_error: bool,
        groups: list[str],
    ) -> operations.PreparedAllPlan:
        captured_calls.append(
            {
                "server": resolved.server_name,
                "message": message,
                "product": product,
                "effective": effective,
                "push": push,
                "stop_on_error": stop_on_error,
                "groups": groups,
            }
        )
        return _inner_commit_plan("inner-a", blocked_reasons=["inner-reason", "shared-reason", "inner-reason"])

    monkeypatch.setattr(operations, "prepare_commit_and_deploy_all", _prepare)
    plan = await operations.plan_manifest_commit_deploy(
        "wave.yaml",
        apply_job_id="apply-job",
        apply_receipt_sha256=None,
        message="plan check",
        push=True,
        state_store=state,
    )

    assert captured_calls == [
        {
            "server": "leader-a",
            "message": "plan check",
            "product": "edge",
            "effective": True,
            "push": True,
            "stop_on_error": True,
            "groups": ["fleet"],
        }
    ]
    assert plan["targets"][0]["inner_plan_sha256"] == "inner-a"
    assert plan["targets"][0]["blocked_reasons"] == ["shared-reason", "drift-reason", "inner-reason"]


@pytest.mark.parametrize("overwrite", [True, False])
async def test_write_target_skips_readback_for_noop_and_skipped_existing_only(
    monkeypatch: pytest.MonkeyPatch,
    *,
    overwrite: bool,
) -> None:
    """Unchanged noop/skipped_existing items skip post-write readbacks while mutations keep readback validation."""
    manifest = ConfigManifest.model_construct(
        schema_=1,
        wave="readback",
        source=ManifestSource.model_construct(server="golden.oak", product="edge"),
        content=[
            ManifestContent.model_construct(group="fleet", kind="destinations", items=["same", "changed", "missing"]),
            ManifestContent.model_construct(group="fleet", kind="routes", items=["default"]),
        ],
        targets=["leader-a"],
        options=ManifestOptions.model_construct(overwrite=overwrite, append_routes=True, concurrency=2, on_drift="skip"),
    )
    loaded = LoadedConfigManifest.model_construct(
        manifest=manifest,
        path=Path("/safe/readback.yaml"),
        relative_path="readback.yaml",
        file_sha256="file",
        manifest_sha256="manifest",
    )
    snapshot = {
        "groups": {"fleet": "fleet"},
        "items": [
            {
                "group": "fleet",
                "group_id": "fleet",
                "kind": "destinations",
                "item_id": "same",
                "source_sha256": "same",
                "item": {"id": "same", "type": "devnull"},
            },
            {
                "group": "fleet",
                "group_id": "fleet",
                "kind": "destinations",
                "item_id": "changed",
                "source_sha256": "changed",
                "item": {"id": "changed", "type": "devnull"},
            },
            {
                "group": "fleet",
                "group_id": "fleet",
                "kind": "destinations",
                "item_id": "missing",
                "source_sha256": "missing",
                "item": {"id": "missing", "type": "devnull"},
            },
            {
                "group": "fleet",
                "group_id": "fleet",
                "kind": "routes",
                "item_id": "default",
                "source_sha256": "routes",
                "item": {"id": "default", "routes": [{"id": "r1"}], "comments": [], "groups": {}},
            },
        ],
        "snapshot_sha256": "snap",
    }
    store: dict[str, dict[str, Any]] = {
        "same": {"id": "same", "type": "devnull"},
        "changed": {"id": "changed", "type": "http"},
        "default": {"id": "default", "routes": [], "comments": [], "groups": {}},
    }
    read_counts: dict[str, int] = {"same": 0, "changed": 0, "missing": 0, "default": 0}

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(
            server_name=server,
            client=SimpleNamespace(),
            config=SimpleNamespace(timeout_ms=1000),
            get_security=AsyncMock(return_value=SimpleNamespace()),
        )

    async def _maybe_get(_target: object, _kind: str, *, item_id: str, **_kwargs: object) -> dict[str, Any] | None:
        read_counts[item_id] += 1
        return store.get(item_id)

    async def _create(_client: object, _kind: str, *, item: dict[str, Any], **_kwargs: object) -> list[dict[str, Any]]:
        store[str(item["id"])] = dict(item)
        return [item]

    async def _update(
        _client: object, _kind: str, *, item_id: str, item: dict[str, Any], **_kwargs: object
    ) -> list[dict[str, Any]]:
        store[item_id] = dict(item)
        return [item]

    async def _append(
        _client: object, _kind: str, *, item_id: str, item: dict[str, Any], **_kwargs: object
    ) -> list[dict[str, Any]]:
        store[item_id] = dict(item)
        return [item]

    monkeypatch.setattr(operations, "connect_to_server", _connect)
    monkeypatch.setattr(operations, "_maybe_get_item", _maybe_get)
    monkeypatch.setattr(operations, "create_resource", _create)
    monkeypatch.setattr(operations, "update_resource", _update)
    monkeypatch.setattr(operations, "append_resource", _append)
    monkeypatch.setattr(
        operations,
        "collect_group_pending_diffs",
        AsyncMock(
            return_value={"fleet": {"pending_diff_sha256": "diff", "summary": {"paths_sha256": "paths", "file_count": 1}}}
        ),
    )

    detail = await operations._write_target("leader-a", loaded=loaded, source_snapshot=snapshot)
    assert detail["status"] == "applied"
    if overwrite:
        assert read_counts == {"same": 1, "changed": 2, "missing": 2, "default": 2}
        assert detail["summary"] == {"created": 1, "updated": 1, "appended": 1, "noop": 1, "skipped": 0, "failed": 0}
    else:
        assert read_counts == {"same": 1, "changed": 1, "missing": 2, "default": 1}
        assert detail["summary"] == {"created": 1, "updated": 0, "appended": 0, "noop": 3, "skipped": 0, "failed": 0}


def _bounded_fixture_manifest() -> tuple[LoadedConfigManifest, list[str], list[str], list[str]]:
    item_ids = [f"item-{idx:02d}" for idx in range(12)]
    group_ids = [f"group-{idx:02d}" for idx in range(12)]
    mapping_ids = [f"map-{idx:02d}" for idx in range(4)]
    manifest = ConfigManifest.model_construct(
        schema_=1,
        wave="bounded",
        source=ManifestSource.model_construct(server="golden.oak", product="edge"),
        content=[
            ManifestContent.model_construct(group=group_id, kind="destinations", items=[item_ids[idx]])
            for idx, group_id in enumerate(group_ids)
        ],
        fleet_mappings=mapping_ids,
        targets=["leader-a"],
        options=ManifestOptions.model_construct(overwrite=True, append_routes=False, concurrency=2, on_drift="skip"),
    )
    loaded = LoadedConfigManifest.model_construct(
        manifest=manifest,
        path=Path("/safe/bounded.yaml"),
        relative_path="bounded.yaml",
        file_sha256="file",
        manifest_sha256="manifest",
    )
    return loaded, item_ids, group_ids, mapping_ids


def _concurrency_tracker() -> tuple[dict[str, int], Callable[[int], Awaitable[None]]]:
    stats = {"active": 0, "peak": 0}

    async def _enter(rank: int) -> None:
        stats["active"] += 1
        stats["peak"] = max(stats["peak"], stats["active"])
        await asyncio.sleep(0.002 * ((12 - rank) % 4 + 1))

    return stats, _enter


@asynccontextmanager
async def _stub_connect(server: str) -> AsyncGenerator[SimpleNamespace]:
    yield SimpleNamespace(
        server_name=server,
        client=SimpleNamespace(),
        config=SimpleNamespace(timeout_ms=1000),
        get_security=AsyncMock(return_value=SimpleNamespace()),
    )


async def test_snapshot_plan_and_validation_bound_read_concurrency_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """Source snapshot, target planning, and validation fan out reads up to cap while preserving exact item order."""
    from snc_cribl_mcp.operations.version_control import GroupTarget  # ruff: ignore[import-outside-top-level]

    cap = operations._DEFAULT_READ_CONCURRENCY
    loaded, item_ids, group_ids, mapping_ids = _bounded_fixture_manifest()
    product = operations._product(loaded.manifest)
    inventory = [GroupTarget.from_payload(product, {"id": group_id}) for group_id in group_ids]
    monkeypatch.setattr(operations, "connect_to_server", _stub_connect)
    monkeypatch.setattr(operations, "_list_targets", AsyncMock(return_value=inventory))
    monkeypatch.setattr(operations, "load_config_manifest", lambda _path: loaded)

    src_stats, src_enter = _concurrency_tracker()

    async def _get_src(_client: object, _kind: str, *, item_id: str, **_kwargs: object) -> dict[str, Any]:
        await src_enter(int(item_id.split("-")[1]))
        try:
            return {"id": item_id, "type": "devnull"}
        finally:
            src_stats["active"] -= 1

    async def _read_map(_resolved: object, ruleset_id: str) -> dict[str, Any]:
        await src_enter(int(ruleset_id.split("-")[1]))
        try:
            return {"id": ruleset_id, "active": False, "conf": {"functions": []}}
        finally:
            src_stats["active"] -= 1

    monkeypatch.setattr(operations, "get_resource", _get_src)
    monkeypatch.setattr(operations.edge, "read_mapping", _read_map)
    snapshot = await operations._source_snapshot(loaded)
    assert 1 < src_stats["peak"] <= cap
    assert [item["item_id"] for item in snapshot["items"]] == [*item_ids, *mapping_ids]

    read_stats, read_enter = _concurrency_tracker()

    async def _read_item(_target: object, snapshot_item: dict[str, Any], **_kwargs: object) -> dict[str, Any]:
        await read_enter(int(str(snapshot_item["item_id"]).split("-")[1]))
        try:
            return cast("dict[str, Any]", snapshot_item["item"])
        finally:
            read_stats["active"] -= 1

    monkeypatch.setattr(operations, "_read_snapshot_item", _read_item)
    monkeypatch.setattr(operations, "_target_git_snapshot", AsyncMock(return_value=({"groups": {}}, [])))
    monkeypatch.setattr(operations, "_provisioning_git_preflight", AsyncMock(return_value=(None, [])))
    plan = await operations._target_replication_plan("leader-a", loaded=loaded, source_snapshot=snapshot)
    assert 1 < read_stats["peak"] <= cap
    assert [item["item_id"] for item in plan["items"]] == [*item_ids, *mapping_ids]

    read_stats["active"] = read_stats["peak"] = 0
    monkeypatch.setattr(operations, "_source_snapshot", AsyncMock(return_value=snapshot))
    validated = await operations.validate_config_manifest("bounded.yaml", detail_scope="all")
    assert 1 < read_stats["peak"] <= cap
    assert [item["item_id"] for item in validated["targets"][0]["items"]] == [*item_ids, *mapping_ids]


async def test_git_snapshot_and_manifest_status_bound_concurrency_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """Git snapshot and manifest Git status bound concurrent per-group reads while preserving exact group order."""
    from snc_cribl_mcp.operations.version_control import GroupTarget  # ruff: ignore[import-outside-top-level]

    cap = operations._DEFAULT_READ_CONCURRENCY
    loaded, _item_ids, group_ids, _mapping_ids = _bounded_fixture_manifest()
    product = operations._product(loaded.manifest)
    inventory = [GroupTarget.from_payload(product, {"id": group_id}) for group_id in group_ids]
    monkeypatch.setattr(operations, "connect_to_server", _stub_connect)
    monkeypatch.setattr(operations, "_list_targets", AsyncMock(return_value=inventory))
    monkeypatch.setattr(operations, "load_config_manifest", lambda _path: loaded)

    git_stats, git_enter = _concurrency_tracker()

    async def _group_status(_resolved: object, target: GroupTarget) -> dict[str, Any]:
        await git_enter(int(target.group_id.split("-")[1]))
        try:
            return {"clean": True, "behind": 0, "conflict_count": 0, "changed_paths_sha256": "clean", "local_changes": 0}
        finally:
            git_stats["active"] -= 1

    async def _fetch_diff(_resolved: object, target: GroupTarget) -> dict[str, Any]:
        await git_enter(int(target.group_id.split("-")[1]))
        try:
            return {"sha256": f"diff-{target.group_id}"}
        finally:
            git_stats["active"] -= 1

    async def _global_status(_resolved: object) -> dict[str, Any]:
        await git_enter(0)
        try:
            return {"clean": True, "behind": 0, "conflict_count": 0}
        finally:
            git_stats["active"] -= 1

    monkeypatch.setattr(operations, "_group_status", _group_status)
    monkeypatch.setattr(operations, "_fetch_diff", _fetch_diff)
    monkeypatch.setattr(operations, "_global_status", _global_status)
    async with _stub_connect("leader-a") as resolved_a:
        git_state, git_blocked = await operations._target_git_snapshot(
            cast("Any", resolved_a),
            product=product,
            groups={group_id: group_id for group_id in group_ids},
        )
    assert 1 < git_stats["peak"] <= cap
    assert git_blocked == []
    assert list(git_state["groups"]) == group_ids

    git_stats["active"] = git_stats["peak"] = 0
    status_report = await operations.collect_manifest_git_status("bounded.yaml")
    assert 1 < git_stats["peak"] <= cap
    assert [row["target"]["id"] for row in status_report["targets"][0]["targets"]] == group_ids


async def test_receipt_diff_and_drift_reads_bound_concurrency_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """Post-write receipt diff collection and receipt drift checks bound concurrent reads while preserving order."""
    from snc_cribl_mcp.operations import version_control as vc  # ruff: ignore[import-outside-top-level]

    cap = operations._DEFAULT_READ_CONCURRENCY
    loaded, item_ids, group_ids, mapping_ids = _bounded_fixture_manifest()
    monkeypatch.setattr(operations, "connect_to_server", _stub_connect)
    inventory = [vc.GroupTarget(product=vc.ProductsCore.EDGE, group_id=group_id, name=group_id) for group_id in group_ids]
    monkeypatch.setattr(vc, "_list_targets", AsyncMock(return_value=inventory))

    diff_stats, diff_enter = _concurrency_tracker()

    async def _fetch_diff(_resolved: object, target: vc.GroupTarget, **_kwargs: object) -> dict[str, Any]:
        await diff_enter(int(target.group_id.split("-")[1]))
        try:
            return {
                "sha256": f"diff-{target.group_id}",
                "summary": {"paths_sha256": f"paths-{target.group_id}", "file_count": 0},
            }
        finally:
            diff_stats["active"] -= 1

    monkeypatch.setattr(vc, "_fetch_diff", _fetch_diff)
    monkeypatch.setattr(
        operations,
        "_maybe_get_item",
        AsyncMock(side_effect=lambda _t, _k, *, item_id, **_kw: {"id": item_id, "type": "devnull"}),
    )
    monkeypatch.setattr(operations.edge, "write_leader_item", AsyncMock(return_value="noop"))
    monkeypatch.setattr(
        operations.edge,
        "leader_file_snapshot",
        AsyncMock(return_value={operations.edge.MAPPING_FILE: {"diff_sha256": "d", "file_count": 0}}),
    )
    snapshot = {
        "groups": {group_id: group_id for group_id in group_ids},
        "items": [
            {
                "group": group_id,
                "group_id": group_id,
                "kind": "destinations",
                "item_id": item_ids[idx],
                "source_sha256": item_ids[idx],
                "item": {"id": item_ids[idx], "type": "devnull"},
            }
            for idx, group_id in enumerate(group_ids)
        ]
        + [
            {
                "group": "@leader",
                "group_id": "@leader",
                "kind": "fleet_mappings",
                "item_id": map_id,
                "source_sha256": map_id,
                "item": {"id": map_id, "active": False, "conf": {"functions": []}},
            }
            for map_id in mapping_ids
        ],
        "snapshot_sha256": "snap",
    }
    detail = await operations._write_target("leader-a", loaded=loaded, source_snapshot=snapshot)
    assert 1 < diff_stats["peak"] <= cap
    assert list(detail["receipt_groups"]) == group_ids

    diff_stats["active"] = diff_stats["peak"] = 0
    receipt_target = {
        "status": "applied",
        "groups": {group_id: {"pending_diff_sha256": "stale"} for group_id in group_ids},
        "leader": {operations.edge.MAPPING_FILE: {"diff_sha256": "d", "file_count": 0}},
    }
    drift_reasons = await operations._receipt_drift("leader-a", loaded=loaded, receipt_target=receipt_target)
    assert 1 < diff_stats["peak"] <= cap
    assert drift_reasons == [f"Group/fleet '{group_id}' changed after manifest replication." for group_id in group_ids]


async def test_write_target_reuses_single_session_and_captures_per_group_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_write_target keeps one session open through receipt capture and isolates per-group diff failures."""
    from snc_cribl_mcp.operations import version_control as vc  # ruff: ignore[import-outside-top-level]

    manifest = ConfigManifest.model_construct(
        schema_=1,
        wave="receipt-errors",
        source=ManifestSource.model_construct(server="golden.oak", product="edge"),
        content=[
            ManifestContent.model_construct(group="fleet-a", kind="destinations", items=["dest-a"]),
            ManifestContent.model_construct(group="fleet-b", kind="destinations", items=["dest-b"]),
            ManifestContent.model_construct(group="fleet-missing", kind="destinations", items=["dest-m"]),
        ],
        targets=["leader-a"],
        options=ManifestOptions.model_construct(overwrite=True, append_routes=False, concurrency=2, on_drift="skip"),
    )
    loaded = LoadedConfigManifest.model_construct(
        manifest=manifest,
        path=Path("/safe/receipt-errors.yaml"),
        relative_path="receipt-errors.yaml",
        file_sha256="file",
        manifest_sha256="manifest",
    )
    connect_calls = 0

    @asynccontextmanager
    async def _counted_connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        nonlocal connect_calls
        connect_calls += 1
        yield SimpleNamespace(
            server_name=server,
            client=SimpleNamespace(),
            config=SimpleNamespace(timeout_ms=1000, base_url_str="https://cribl.example/api/v1"),
            get_security=AsyncMock(return_value=SimpleNamespace()),
        )

    monkeypatch.setattr(operations, "connect_to_server", _counted_connect)
    monkeypatch.setattr(
        operations,
        "_maybe_get_item",
        AsyncMock(side_effect=lambda _t, _k, *, item_id, **_kw: {"id": item_id, "type": "devnull"}),
    )
    inventory = [
        vc.GroupTarget(product=vc.ProductsCore.EDGE, group_id="fleet-a", name="fleet-a"),
        vc.GroupTarget(product=vc.ProductsCore.EDGE, group_id="fleet-b", name="fleet-b"),
    ]
    monkeypatch.setattr(vc, "_list_targets", AsyncMock(return_value=inventory))

    async def _flaky_diff(_resolved: object, target: vc.GroupTarget, **_kwargs: object) -> dict[str, Any]:
        if target.group_id == "fleet-b":
            msg = "group diff boom"
            raise RuntimeError(msg)
        return {"sha256": f"sha-{target.group_id}", "summary": {"paths_sha256": "p", "file_count": 1}}

    monkeypatch.setattr(vc, "_fetch_diff", _flaky_diff)
    snapshot = {
        "groups": {"fleet-a": "fleet-a", "fleet-b": "fleet-b", "fleet-missing": "fleet-missing"},
        "items": [
            {
                "group": gid,
                "group_id": gid,
                "kind": "destinations",
                "item_id": iid,
                "source_sha256": iid,
                "item": {"id": iid, "type": "devnull"},
            }
            for gid, iid in (("fleet-a", "dest-a"), ("fleet-b", "dest-b"), ("fleet-missing", "dest-m"))
        ],
        "snapshot_sha256": "snap",
    }

    detail = await operations._write_target("leader-a", loaded=loaded, source_snapshot=snapshot)
    assert connect_calls == 1
    assert detail["status"] == "partial_failure"
    assert detail["receipt_groups"]["fleet-a"] == {
        "pending_diff_sha256": "sha-fleet-a",
        "changed_paths_sha256": "p",
        "file_count": 1,
    }
    assert "group diff boom" in detail["receipt_groups"]["fleet-b"]["error"]["message"]
    assert "error" in detail["receipt_groups"]["fleet-missing"]


def _fake_diff_entry(path: str, content: str) -> dict[str, Any]:
    return {
        "newName": path,
        "addedLines": 1,
        "deletedLines": 0,
        "blocks": [{"lines": [{"content": content}]}],
    }


def _group_id_from_url(kwargs: dict[str, object]) -> str | None:
    server_url = str(kwargs.get("server_url") or "")
    return server_url.rsplit("/m/", maxsplit=1)[1] if "/m/" in server_url else None


def _make_fake_leader_client(
    group_ids: list[str],
    *,
    group_diffs: dict[str, str],
    leader_files: dict[str, str] | None = None,
    fleet_tags: dict[str, list[str]] | None = None,
) -> SimpleNamespace:
    """Build a minimal fake SDK client for multi-leader preflight and commit/deploy tests."""
    from itertools import starmap  # ruff: ignore[import-outside-top-level]

    committed: dict[str, str] = dict.fromkeys(group_ids, "commit-0")
    deployed: dict[str, str] = dict.fromkeys(group_ids, "commit-0")
    dirty: dict[str, bool] = dict.fromkeys(group_ids, True)
    commits_made: list[str] = []
    deploys_made: list[str] = []

    def _group_item(group_id: str) -> dict[str, Any]:
        return {
            "id": group_id,
            "name": group_id,
            "configVersion": deployed[group_id],
            "streamtags": (fleet_tags or {}).get(group_id, []),
            "git": {"commit": committed[group_id], "localChanges": int(dirty[group_id])},
        }

    async def _list_groups(**_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(count=len(group_ids), items=[_group_item(gid) for gid in group_ids])

    async def _get_group(**kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(count=1, items=[_group_item(str(kwargs["id"]))])

    async def _deploy_group(**kwargs: object) -> SimpleNamespace:
        gid = str(kwargs["id"])
        deployed[gid] = str(kwargs["version"])
        deploys_made.append(gid)
        return SimpleNamespace(count=1, items=[_group_item(gid)])

    async def _status_get(**kwargs: object) -> SimpleNamespace:
        gid = _group_id_from_url(kwargs)
        modified = ([f"groups/{gid}/local/conf.yml"] if dirty[gid] else []) if gid else list(leader_files or {})
        return SimpleNamespace(
            count=1,
            items=[{"modified": modified, "files": [], "conflicted": [], "ahead": 0, "behind": 0}],
        )

    async def _diff_get(**kwargs: object) -> SimpleNamespace:
        gid = _group_id_from_url(kwargs)
        if gid:
            files = [_fake_diff_entry(f"groups/{gid}/local/conf.yml", group_diffs[gid])] if dirty[gid] else []
        else:
            files = list(starmap(_fake_diff_entry, (leader_files or {}).items()))
        return SimpleNamespace(count=1, items=[{"diffJson": files}])

    async def _commit_create(**kwargs: object) -> SimpleNamespace:
        gid = _group_id_from_url(kwargs)
        if gid:
            dirty[gid] = False
            committed[gid] = f"c-{gid}"
            commits_made.append(gid)
            return SimpleNamespace(count=1, items=[{"commit": f"c-{gid}"}])
        commits_made.append("@leader")
        return SimpleNamespace(count=1, items=[{"commit": "c-leader"}])

    return SimpleNamespace(
        groups=SimpleNamespace(
            list_async=AsyncMock(side_effect=_list_groups),
            get_async=AsyncMock(side_effect=_get_group),
            deploy_async=AsyncMock(side_effect=_deploy_group),
        ),
        versions=SimpleNamespace(
            statuses=SimpleNamespace(get_async=AsyncMock(side_effect=_status_get)),
            commits=SimpleNamespace(
                diff_async=AsyncMock(side_effect=_diff_get),
                create_async=AsyncMock(side_effect=_commit_create),
                push_async=AsyncMock(return_value=SimpleNamespace(count=1, items=["ok"])),
            ),
            info=SimpleNamespace(get_async=AsyncMock(return_value=SimpleNamespace(count=1, items=[{"remote": "origin"}]))),
        ),
        commits_made=commits_made,
        deploys_made=deploys_made,
    )


async def _setup_multi_leader_rollout_env(
    monkeypatch: pytest.MonkeyPatch,
    leaders: list[str],
    group_ids: list[str],
) -> SimpleNamespace:
    """Install a multi-leader rollout harness with connection, list, and plan-build counters."""
    from snc_cribl_mcp.operations import version_control as vc  # ruff: ignore[import-outside-top-level]

    loaded = LoadedConfigManifest.model_construct(
        manifest=ConfigManifest.model_construct(
            schema_=1,
            wave="perf-regression",
            source=ManifestSource.model_construct(server="source", product="edge"),
            content=[ManifestContent.model_construct(group=gid, kind="destinations", items=["dest"]) for gid in group_ids],
            targets=leaders,
            options=ManifestOptions.model_construct(overwrite=True, append_routes=False, concurrency=4, on_drift="skip"),
        ),
        path=Path("/safe/perf.yaml"),
        relative_path="perf.yaml",
        file_sha256="file",
        manifest_sha256="manifest",
    )
    monkeypatch.setattr(operations, "load_config_manifest", lambda _path: loaded)

    def _build_clients() -> dict[str, SimpleNamespace]:
        return {
            leader: _make_fake_leader_client(group_ids, group_diffs={gid: f"+{leader}-{gid}" for gid in group_ids})
            for leader in leaders
        }

    env = SimpleNamespace(
        clients=_build_clients(),
        connects=0,
        active=0,
        build_calls=0,
        active_at_execute=[],
    )

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        env.connects += 1
        env.active += 1
        try:
            yield SimpleNamespace(
                server_name=server,
                config=SimpleNamespace(base_url_str="https://cribl.example/api/v1", timeout_ms=1000),
                client=env.clients[server],
            )
        finally:
            env.active -= 1

    monkeypatch.setattr(operations, "connect_to_server", _connect)
    monkeypatch.setattr(vc, "connect_to_server", _connect)

    orig_build = vc._build_all_plan

    async def _counted_build(*args: Any, **kwargs: Any) -> tuple[dict[str, Any], list[vc.GroupTarget], dict[str, str]]:  # ruff: ignore[any-type]
        env.build_calls += 1
        return await orig_build(*args, **kwargs)

    monkeypatch.setattr(vc, "_build_all_plan", _counted_build)
    orig_exec_prepared = operations.execute_prepared_commit_and_deploy_all

    async def _wrapped_exec(resolved: Any, prepared: Any, **kwargs: Any) -> dict[str, Any]:  # ruff: ignore[any-type]
        env.active_at_execute.append(env.active)
        return await orig_exec_prepared(resolved, prepared, **kwargs)

    monkeypatch.setattr(operations, "execute_prepared_commit_and_deploy_all", _wrapped_exec)

    receipt_targets: dict[str, Any] = {}
    for leader in leaders:
        diffs = await vc.collect_group_pending_diffs(leader, product=vc.ProductsCore.EDGE, groups=group_ids)
        receipt_targets[leader] = {
            "status": "applied",
            "groups": {gid: {"pending_diff_sha256": diffs[gid]["pending_diff_sha256"]} for gid in group_ids},
        }
    state = ManifestStateStore()
    state.save_receipt(
        receipt_sha256="receipt",
        job_id="apply-job",
        intent_sha256="intent",
        manifest_path="perf.yaml",
        created_at="now",
        payload={
            "receipt_sha256": "receipt",
            "job_id": "apply-job",
            "intent_sha256": "intent",
            "manifest_path": "perf.yaml",
            "manifest_sha256": "manifest",
            "targets": receipt_targets,
        },
    )

    def _reset(*, rebuild_clients: bool = False) -> None:
        if rebuild_clients:
            env.clients = _build_clients()
        env.connects = 0
        env.build_calls = 0
        env.active_at_execute.clear()
        for client in env.clients.values():
            client.groups.list_async.reset_mock()

    env.state = state
    env.reset = _reset
    return env


async def test_multi_leader_rollout_call_count_regression_and_abort_barrier_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Multi-leader rollouts stay within O(T) connections, O(T) group listings, and T plan builds."""
    leaders = [f"leader-{idx}" for idx in range(4)]
    group_ids = [f"fleet-{idx:02d}" for idx in range(8)]
    env = await _setup_multi_leader_rollout_env(monkeypatch, leaders, group_ids)

    # 1. check_manifest_receipt_validity: 1 connection & 1 groups.list_async per Leader.
    env.reset()
    validity = await operations.check_manifest_receipt_validity(
        "perf.yaml", apply_job_id="apply-job", apply_receipt_sha256=None, state_store=env.state
    )
    assert validity["status"] == "valid"
    assert env.connects == len(leaders)
    assert sum(client.groups.list_async.await_count for client in env.clients.values()) == len(leaders)

    # 2. plan_manifest_commit_deploy: 1 connection, 1 groups.list_async, 1 _build_all_plan per Leader.
    env.reset()
    plan = await operations.plan_manifest_commit_deploy(
        "perf.yaml",
        apply_job_id="apply-job",
        apply_receipt_sha256=None,
        message="perf test",
        push=False,
        state_store=env.state,
    )
    assert plan["blocked_target_count"] == 0
    assert env.connects == len(leaders)
    assert env.build_calls == len(leaders)
    assert sum(client.groups.list_async.await_count for client in env.clients.values()) == len(leaders)

    # 3. execute_manifest_commit_deploy(on_drift="skip"): 1 connection & 1 _build_all_plan per Leader.
    env.reset()
    skip_res = await operations.execute_manifest_commit_deploy(
        "perf.yaml",
        expected_plan_sha256=str(plan["plan_sha256"]),
        message="perf test",
        push=False,
        state_store=env.state,
        job_context=_JobContext(job_id="skip-job"),  # ty: ignore[invalid-argument-type]
        on_drift="skip",
    )
    assert skip_res["status"] == "completed"
    assert env.connects == len(leaders)
    assert env.build_calls == len(leaders)

    # 4. execute_manifest_commit_deploy(on_drift="abort"): <= 2*T connections, T plan builds, closed across barrier.
    env.reset(rebuild_clients=True)
    abort_res = await operations.execute_manifest_commit_deploy(
        "perf.yaml",
        expected_plan_sha256=str(plan["plan_sha256"]),
        message="perf test",
        push=False,
        state_store=env.state,
        job_context=_JobContext(job_id="abort-job"),  # ty: ignore[invalid-argument-type]
        on_drift="abort",
    )
    assert abort_res["status"] == "completed"
    assert env.connects == 2 * len(leaders)
    assert env.build_calls == len(leaders)
    assert env.active == 0
    assert all(count <= len(leaders) for count in env.active_at_execute)

    # 5. Partial-receipt resume skips already-completed Leaders without reconnecting.
    env.reset(rebuild_clients=True)
    resumed = await operations.execute_manifest_commit_deploy(
        "perf.yaml",
        expected_plan_sha256=str(plan["plan_sha256"]),
        message="perf test",
        push=False,
        state_store=env.state,
        job_context=_JobContext(job_id="resume-job"),  # ty: ignore[invalid-argument-type]
        on_drift="skip",
        resume_details={
            "leader-0": {"server": "leader-0", "status": "completed"},
            "leader-1": {"server": "leader-1", "status": "completed"},
        },
    )
    assert resumed["status"] == "completed"
    assert env.connects == 2
    assert env.build_calls == 2
    assert not env.clients["leader-0"].commits_made
    assert not env.clients["leader-1"].commits_made


@pytest.mark.parametrize("drift_kind", ["group", "fleet", "leader_file"])
@pytest.mark.parametrize("on_drift", ["abort", "skip"])
async def test_receipt_drift_on_group_fleet_or_leader_file_blocks_abort_and_skips_only_drifted(
    monkeypatch: pytest.MonkeyPatch,
    drift_kind: str,
    on_drift: operations.DriftPolicy,
) -> None:
    """Drift on a group, fleet, or Leader file aborts all Leaders under abort and skips only drifted under skip."""
    from snc_cribl_mcp.models.edge_fleet import EdgeFleet  # ruff: ignore[import-outside-top-level]
    from snc_cribl_mcp.operations import version_control as vc  # ruff: ignore[import-outside-top-level]

    leaders = ["leader-a", "leader-b"]
    group_ids = ["fleet-a"]
    fleets = [EdgeFleet.model_validate({"id": "fleet-a", "streamtags": ["v1"]})] if drift_kind == "fleet" else []
    fleet_mappings = ["map-1"] if drift_kind == "leader_file" else []
    loaded = LoadedConfigManifest.model_construct(
        manifest=ConfigManifest.model_construct(
            schema_=1,
            wave="drift-guard",
            source=ManifestSource.model_construct(server="source", product="edge"),
            fleets=fleets,
            fleet_mappings=fleet_mappings,
            content=[ManifestContent.model_construct(group="fleet-a", kind="destinations", items=["dest"])],
            targets=leaders,
            options=ManifestOptions.model_construct(overwrite=True, append_routes=False, concurrency=2, on_drift=on_drift),
        ),
        path=Path("/safe/drift.yaml"),
        relative_path="drift.yaml",
        file_sha256="file",
        manifest_sha256="manifest",
    )
    monkeypatch.setattr(operations, "load_config_manifest", lambda _path: loaded)

    leader_file_diffs = {
        leader: {operations.edge.MAPPING_FILE: "+mapping-v1"} if drift_kind == "leader_file" else {} for leader in leaders
    }
    group_diffs = {leader: {"fleet-a": "+group-v1"} for leader in leaders}
    fleet_tags = {leader: {"fleet-a": ["v1"]} for leader in leaders}
    clients = {
        leader: _make_fake_leader_client(
            group_ids,
            group_diffs=group_diffs[leader],
            leader_files=leader_file_diffs[leader],
            fleet_tags=fleet_tags[leader],
        )
        for leader in leaders
    }

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(
            server_name=server,
            config=SimpleNamespace(base_url_str="https://cribl.example/api/v1", timeout_ms=1000),
            client=clients[server],
        )

    monkeypatch.setattr(operations, "connect_to_server", _connect)
    monkeypatch.setattr(vc, "connect_to_server", _connect)
    monkeypatch.setattr(operations.edge, "connect_to_server", _connect)

    receipt_targets: dict[str, Any] = {}
    for leader in leaders:
        diffs = await vc.collect_group_pending_diffs(leader, product=vc.ProductsCore.EDGE, groups=group_ids)
        receipt_targets[leader] = {
            "status": "applied",
            "groups": {"fleet-a": {"pending_diff_sha256": diffs["fleet-a"]["pending_diff_sha256"]}},
            "fleets": await operations._fleet_receipt_snapshot(leader, loaded.manifest),
            "leader": await operations.edge.leader_file_snapshot(leader, operations._manifest_leader_files(loaded.manifest)),
        }
    state = ManifestStateStore()
    state.save_receipt(
        receipt_sha256="receipt",
        job_id="apply-job",
        intent_sha256="intent",
        manifest_path="drift.yaml",
        created_at="now",
        payload={
            "receipt_sha256": "receipt",
            "job_id": "apply-job",
            "intent_sha256": "intent",
            "manifest_path": "drift.yaml",
            "manifest_sha256": "manifest",
            "targets": receipt_targets,
        },
    )
    plan = await operations.plan_manifest_commit_deploy(
        "drift.yaml",
        apply_job_id="apply-job",
        apply_receipt_sha256=None,
        message="drift check",
        push=False,
        state_store=state,
    )
    assert plan["blocked_target_count"] == 0

    # Mutate only leader-a after planning.
    if drift_kind == "group":
        group_diffs["leader-a"]["fleet-a"] = "+group-v2-drifted"
    elif drift_kind == "fleet":
        fleet_tags["leader-a"]["fleet-a"] = ["v2-drifted"]
    else:
        leader_file_diffs["leader-a"][operations.edge.MAPPING_FILE] = "+mapping-v2-drifted"

    context = _JobContext(job_id=f"drift-{drift_kind}-{on_drift}")
    result = await operations.execute_manifest_commit_deploy(
        "drift.yaml",
        expected_plan_sha256=str(plan["plan_sha256"]),
        message="drift check",
        push=False,
        state_store=state,
        job_context=context,  # ty: ignore[invalid-argument-type]
        on_drift=on_drift,
    )
    if on_drift == "abort":
        assert result["status"] == "blocked"
        assert context.details["leader-a"]["status"] == "blocked"
        assert context.details["leader-b"]["status"] == "not_started_abort"
        assert not clients["leader-a"].commits_made
        assert not clients["leader-b"].commits_made
        assert not clients["leader-a"].deploys_made
        assert not clients["leader-b"].deploys_made
    else:
        assert result["status"] == "partial_skip"
        assert context.details["leader-a"]["status"] == "skipped_drift"
        assert context.details["leader-b"]["status"] == "completed"
        assert not clients["leader-a"].commits_made
        assert clients["leader-b"].commits_made
        assert clients["leader-b"].deploys_made == ["fleet-a"]
