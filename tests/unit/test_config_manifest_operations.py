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
    monkeypatch.setattr(operations, "_receipt_drift", AsyncMock(return_value=[]))

    async def _commit(server: str, *, dry_run: bool, **_kwargs: object) -> dict[str, Any]:
        if dry_run:
            return {
                "status": "planned",
                "plan": {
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
            }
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

    monkeypatch.setattr(operations, "commit_and_deploy_all", _commit)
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
    monkeypatch.setattr(operations, "_receipt_drift", AsyncMock(return_value=[]))
    execution_calls = 0

    async def _commit(_server: str, *, dry_run: bool, **_kwargs: object) -> dict[str, Any]:
        nonlocal execution_calls
        if not dry_run:
            execution_calls += 1
        return {
            "status": "planned",
            "plan": {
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
        }

    monkeypatch.setattr(operations, "commit_and_deploy_all", _commit)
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


def _inner_commit_plan(plan_sha256: str, *, blocked_reasons: list[str] | None = None) -> dict[str, Any]:
    return {
        "status": "planned",
        "plan": {
            "plan_sha256": plan_sha256,
            "blocked_reasons": blocked_reasons or [],
            "push_action": "noop",
            "workflow": _WORKFLOW,
            "leader_commit": {"scope": "leader_level_files", "action": "commit", "file_count": 0, "files": []},
            "targets": [{"action": "commit_and_deploy", "target": {"product": "edge", "id": "fleet"}}],
        },
    }


async def test_commit_deploy_abort_preflight_blocks_all_targets_without_mutating(monkeypatch: pytest.MonkeyPatch) -> None:
    """on_drift='abort' should block before any mutation and preserve ordered deduplicated reasons."""
    loaded = _loaded_manifest(targets=["leader-a", "leader-b"])
    state = ManifestStateStore()
    _save_commit_deploy_receipt(state, ["leader-a", "leader-b"])
    monkeypatch.setattr(operations, "load_config_manifest", lambda _path: loaded)
    drift_reasons: dict[str, list[str]] = {"leader-a": [], "leader-b": []}

    async def _drift(target_server: str, **_kwargs: object) -> list[str]:
        return list(drift_reasons[target_server])

    monkeypatch.setattr(operations, "_receipt_drift", _drift)
    plan_hashes = {"leader-a": "inner-a", "leader-b": "inner-b"}
    inner_reasons: dict[str, list[str]] = {"leader-a": [], "leader-b": []}
    execution_calls = 0

    async def _commit(server: str, *, dry_run: bool, **_kwargs: object) -> dict[str, Any]:
        nonlocal execution_calls
        if not dry_run:
            execution_calls += 1
        return _inner_commit_plan(plan_hashes[server], blocked_reasons=inner_reasons[server])

    monkeypatch.setattr(operations, "commit_and_deploy_all", _commit)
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
    monkeypatch.setattr(operations, "_receipt_drift", AsyncMock(return_value=[]))
    execution_calls = 0

    async def _commit(server: str, *, dry_run: bool, **_kwargs: object) -> dict[str, Any]:
        nonlocal execution_calls
        if not dry_run:
            execution_calls += 1
        return _inner_commit_plan(f"inner-{server}")

    monkeypatch.setattr(operations, "commit_and_deploy_all", _commit)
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
    monkeypatch.setattr(
        operations,
        "_receipt_drift",
        AsyncMock(return_value=["shared-reason", "drift-reason", "shared-reason"]),
    )
    captured_calls: list[dict[str, object]] = []

    async def _commit(
        server: str,
        *,
        message: str,
        product: str,
        effective: bool,
        push: bool,
        stop_on_error: bool,
        dry_run: bool,
        groups: list[str],
    ) -> dict[str, Any]:
        captured_calls.append(
            {
                "server": server,
                "message": message,
                "product": product,
                "effective": effective,
                "push": push,
                "stop_on_error": stop_on_error,
                "dry_run": dry_run,
                "groups": groups,
            }
        )
        return _inner_commit_plan("inner-a", blocked_reasons=["inner-reason", "shared-reason", "inner-reason"])

    monkeypatch.setattr(operations, "commit_and_deploy_all", _commit)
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
            "dry_run": True,
            "groups": ["fleet"],
        }
    ]
    assert plan["targets"][0]["inner_plan_sha256"] == "inner-a"
    assert plan["targets"][0]["blocked_reasons"] == ["shared-reason", "drift-reason", "inner-reason"]
