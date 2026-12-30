"""Unit tests for Cribl version-control and deployment operations."""

import asyncio
import json
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import unquote

import httpx
import pytest
from cribl_control_plane.errors import CriblControlPlaneError
from cribl_control_plane.models.countedgitdiffresult import CountedGitDiffResult
from cribl_control_plane.models.countedstring import CountedString
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from pytest_httpx import HTTPXMock

from snc_cribl_mcp.client.cribl_client import ResolvedControlPlane, create_control_plane
from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.models.config_manifest import ConfigManifest, LoadedConfigManifest, ManifestContent, ManifestSource
from snc_cribl_mcp.models.json_types import canonical_json_digest
from snc_cribl_mcp.operations import config_manifest as manifest_ops
from snc_cribl_mcp.operations import leader_git
from snc_cribl_mcp.operations import version_control as vc
from snc_cribl_mcp.operations.common import MAX_ERROR_MESSAGE_CHARS, build_bounded_error_payload
from snc_cribl_mcp.operations.git_diff import MAX_DIFF_BYTES, bounded_diff
from snc_cribl_mcp.operations.manifest_state import ManifestStateStore


class _FakeModel:
    """Small generated-model stand-in for SDK response tests."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload

    def model_dump(self, **_: object) -> dict[str, Any]:
        """Return the configured serialized payload."""
        return self.payload


class _Counted:
    """Small counted SDK response stand-in."""

    def __init__(self, *items: dict[str, Any], count: int | None = None) -> None:
        self.items = [_FakeModel(item) for item in items]
        self.count = len(items) if count is None else count


class _Page:
    """Small paginated SDK wrapper for group inventory tests."""

    def __init__(self, *items: dict[str, Any], next_page: object | None = None) -> None:
        self.result = _Counted(*items)
        self._next_page = next_page

    async def next(self) -> object | None:
        """Return the configured next page."""
        return self._next_page


def _group_payload(
    group_id: str,
    *,
    product: ProductsCore,
    committed: str = "commit-1",
    deployed: str = "commit-0",
    local_changes: int = 1,
    inherits: str | None = None,
) -> dict[str, Any]:
    """Build mutable group/fleet state for the fake SDK harness."""
    return {
        "id": group_id,
        "name": f"Name {group_id}",
        "description": f"Description {group_id}",
        "type": product.value,
        "inherits": inherits,
        "configVersion": deployed,
        "git": {"commit": committed, "localChanges": local_changes},
        "workerCount": 3,
        "deployingWorkerCount": 0,
        "incompatibleWorkerCount": 0,
    }


class _Harness:
    """Stateful fake Cribl SDK surface for end-to-end workflow tests."""

    def __init__(self, *groups: tuple[ProductsCore, dict[str, Any]]) -> None:
        self.states = {(product, str(payload["id"])): payload for product, payload in groups}
        self.client = MagicMock()
        self.global_dirty = False
        self.global_extra_paths: list[str] = []
        self.global_path_lines: dict[str, int] = {}
        self.global_diff_calls = 0
        self.leader_commit_hash = "leader-sync"
        self.leader_commit_files: list[list[str]] = []
        self.mutation_order: list[str] = []
        self.global_ahead = 0
        self.global_behind = 0
        self.global_conflicts: list[str] = []
        self.remote: str | bool = "https://user:secret@git.example.test/cribl/config.git"
        self.versioning = True
        self.commit_order: list[str] = []
        self.deploy_order: list[str] = []
        self.diff_calls: list[dict[str, Any]] = []
        self.push_count = 0
        self.push_error: Exception | None = None
        self.commit_error_for: str | None = None
        self.deploy_error_for: str | None = None
        self.dirty_leader_on_group_commit = False
        self.inherit_on_commit: dict[str, list[str]] = {}
        self.inherit_versions_on_commit: dict[str, list[str]] = {}
        self.commit_response_deletions: dict[str, int] = {}
        self.changed_paths_by_group: dict[str, list[str]] = {}
        self.diff_paths_by_group: dict[str, list[str]] = {}
        self._commit_sequence = 1

        self.client.groups.list_async = AsyncMock(side_effect=self._list_groups)
        self.client.groups.get_async = AsyncMock(side_effect=self._get_group)
        self.client.groups.deploy_async = AsyncMock(side_effect=self._deploy)
        self.client.versions.statuses.get_async = AsyncMock(side_effect=self._status)
        self.client.versions.commits.list_async = AsyncMock(side_effect=self._history)
        self.client.versions.commits.diff_async = AsyncMock(side_effect=self._diff)
        self.client.versions.commits.create_async = AsyncMock(side_effect=self._commit)
        self.client.versions.commits.push_async = AsyncMock(side_effect=self._push)
        self.client.versions.configs.get_async = AsyncMock(side_effect=self._git_info)

    @staticmethod
    def _scope_group(server_url: str | None) -> str | None:
        if server_url is None or "/m/" not in server_url:
            return None
        return unquote(server_url.rsplit("/", maxsplit=1)[-1])

    def _state_for_id(self, group_id: str) -> dict[str, Any]:
        matches = [payload for (_, candidate), payload in self.states.items() if candidate == group_id]
        if len(matches) != 1:
            msg = f"Expected one fake state for {group_id}."
            raise AssertionError(msg)
        return matches[0]

    async def _list_groups(self, *, product: ProductsCore, **_: object) -> _Counted:
        return _Counted(*(payload for (candidate, _), payload in self.states.items() if candidate == product))

    async def _get_group(self, *, product: ProductsCore, id: str, **_: object) -> _Counted:  # ruff: ignore[builtin-parameter-shadowing]
        return _Counted(self.states[product, id])

    def _global_changed_paths(self) -> list[str]:
        """Model the single Leader repository: Leader files plus every dirty group's own files."""
        changed = [vc._LEADER_METADATA_PATH] if self.global_dirty else []
        changed += self.global_extra_paths
        changed += [
            f"groups/{group_id}/local/cribl/{group_id}.yml"
            for (_, group_id), payload in self.states.items()
            if payload["git"]["localChanges"]
        ]
        return changed

    async def _status(self, *, server_url: str | None = None, **_: object) -> _Counted:
        group_id = self._scope_group(server_url)
        if group_id is None:
            changed = self._global_changed_paths()
            return _Counted(
                {
                    "ahead": self.global_ahead,
                    "behind": self.global_behind,
                    "conflicted": self.global_conflicts,
                    "created": [],
                    "current": "main",
                    "deleted": [],
                    "files": [{"path": path, "index": "M", "working_dir": "M"} for path in changed],
                    "modified": changed,
                    "not_added": [],
                    "renamed": [],
                    "staged": [],
                }
            )

        state = self._state_for_id(group_id)
        dirty = bool(cast("dict[str, Any]", state["git"])["localChanges"])
        changed = self.changed_paths_by_group.get(group_id, [f"local/cribl/{group_id}.yml"] if dirty else [])
        return _Counted(
            {
                "ahead": 0,
                "behind": 0,
                "conflicted": [],
                "created": [],
                "current": "main",
                "deleted": [],
                "files": [{"path": path, "index": "M", "working_dir": "M"} for path in changed],
                "modified": changed,
                "not_added": [],
                "renamed": [],
                "staged": [],
            }
        )

    async def _history(self, *, server_url: str | None = None, **_: object) -> _Counted:
        group_id = self._scope_group(server_url)
        if group_id is None:
            return _Counted()
        state = self._state_for_id(group_id)
        return _Counted({"hash": cast("dict[str, Any]", state["git"])["commit"]})

    @staticmethod
    def _diff_file(group_id: str) -> dict[str, Any]:
        return {
            "addedLines": 2,
            "blocks": [],
            "deletedLines": 1,
            "isBinary": False,
            "isCombined": False,
            "isGitDiff": True,
            "isTooBig": False,
            "language": "yaml",
            "newName": f"local/cribl/{group_id}.yml",
            "oldName": f"local/cribl/{group_id}.yml",
        }

    async def _diff(
        self,
        *,
        commit: str | None = None,
        filename: str | None = None,
        diff_line_limit: int | None = None,
        server_url: str | None = None,
        **_: object,
    ) -> _Counted:
        group_id = self._scope_group(server_url)
        if group_id is None:
            paths = self._global_changed_paths()
            if filename is None:
                self.global_diff_calls += 1
            else:
                paths = [path for path in paths if path == filename]
            return _Counted(
                {
                    "diffJson": [
                        {
                            **self._diff_file("global"),
                            "newName": path,
                            "oldName": path,
                            "addedLines": self.global_path_lines.get(path, 2),
                        }
                        for path in paths
                    ]
                }
            )
        self.diff_calls.append(
            {
                "group": group_id,
                "commit": commit,
                "filename": filename,
                "diff_line_limit": diff_line_limit,
            }
        )
        state = self._state_for_id(group_id)
        git = cast("dict[str, Any]", state["git"])
        dirty = bool(git["localChanges"])
        differs_from_commit = commit is not None and commit != git["commit"]
        configured_paths = self.diff_paths_by_group.get(group_id)
        if configured_paths is not None:
            files = [
                {
                    **self._diff_file(group_id),
                    "newName": path,
                    "oldName": path,
                }
                for path in configured_paths
            ]
        else:
            files = [self._diff_file(group_id)] if dirty or differs_from_commit else []
        return _Counted({"diffJson": files})

    async def _commit(
        self,
        *,
        message: str,
        server_url: str | None = None,
        files: list[str] | None = None,
        **_: object,
    ) -> _Counted:
        group_id = self._scope_group(server_url)
        if group_id is None:
            # A Leader-scoped commit without an explicit Leader-only file list would sweep
            # in every group's pending files, which is the defect these workflows avoid.
            if not files or any(path.startswith("groups/") for path in files):
                msg = f"A Leader commit must name explicit Leader-level files, got {files!r}."
                raise AssertionError(msg)
            self.mutation_order.append("leader_commit")
            self.leader_commit_files.append(list(files))
            if vc._LEADER_METADATA_PATH in files:
                self.global_dirty = False
            self.global_extra_paths = [path for path in self.global_extra_paths if path not in files]
            self.global_ahead += 1
            return _Counted(
                {
                    "branch": "main",
                    "commit": self.leader_commit_hash,
                    "summary": {"changes": 1, "insertions": 1, "deletions": 1},
                    "files": {"modified": files},
                }
            )
        if group_id == self.commit_error_for:
            msg = f"commit failed for {group_id}"
            raise RuntimeError(msg)
        self.mutation_order.append(f"commit:{group_id}")
        self._commit_sequence += 1
        version = f"commit-{group_id}-{self._commit_sequence}"
        state = self._state_for_id(group_id)
        cast("dict[str, Any]", state["git"])["commit"] = version
        cast("dict[str, Any]", state["git"])["localChanges"] = 0
        self.commit_order.append(group_id)
        if self.dirty_leader_on_group_commit:
            self.global_dirty = True
        for descendant in self.inherit_on_commit.get(group_id, []):
            cast("dict[str, Any]", self._state_for_id(descendant)["git"])["localChanges"] = 1
        for descendant in self.inherit_versions_on_commit.get(group_id, []):
            descendant_git = cast("dict[str, Any]", self._state_for_id(descendant)["git"])
            descendant_git["commit"] = f"{version}-inherited-{descendant}"
            descendant_git["localChanges"] = 0
        return _Counted(
            {
                "branch": "main",
                "commit": version,
                "summary": {
                    "changes": 1,
                    "insertions": 2,
                    "deletions": self.commit_response_deletions.get(group_id, 1),
                },
                "files": {"modified": [f"local/cribl/{group_id}.yml"]},
                "message": message,
            }
        )

    async def _deploy(
        self,
        *,
        product: ProductsCore,
        id: str,  # ruff: ignore[builtin-parameter-shadowing]
        version: str,
        **_: object,
    ) -> _Counted:
        self.mutation_order.append(f"deploy:{id}")
        if id == self.deploy_error_for:
            msg = f"deploy failed for {id}"
            raise RuntimeError(msg)
        state = self.states[product, id]
        state["configVersion"] = version
        self.deploy_order.append(id)
        self.global_dirty = True
        return _Counted(state)

    async def _git_info(self, **_: object) -> _Counted:
        return _Counted({"remote": self.remote, "versioning": self.versioning})

    async def _push(self, **_: object) -> CountedString:
        self.mutation_order.append("push")
        if self.push_error is not None:
            raise self.push_error
        self.push_count += 1
        self.global_ahead = 0
        return CountedString(count=1, items=["raw remote push output"])


def _install_harness(monkeypatch: pytest.MonkeyPatch, harness: _Harness) -> None:
    """Patch the operation module to use one stateful fake control plane."""

    @asynccontextmanager
    async def _connect(_server: str | None) -> AsyncGenerator[ResolvedControlPlane]:
        resolved = SimpleNamespace(
            server_name="test",
            config=SimpleNamespace(base_url_str="https://cribl.example.test/api/v1", timeout_ms=1000),
            client=harness.client,
        )
        yield cast("ResolvedControlPlane", resolved)

    monkeypatch.setattr(vc, "connect_to_server", _connect)
    monkeypatch.setattr(manifest_ops, "connect_to_server", _connect)


def test_group_target_helpers_and_serialization() -> None:
    """Target and SDK response helpers should normalize common shapes."""
    payload = _group_payload("edge child", product=ProductsCore.EDGE, inherits="parent")
    target = vc.GroupTarget.from_payload(ProductsCore.EDGE, payload)

    assert target.group_id == "edge child"
    assert target.inherits == "parent"
    assert target.local_changes == 1
    assert target.deploying_worker_count == 0
    assert target.incompatible_worker_count == 0
    assert target.as_dict()["deployed_version"] == "commit-0"
    zero_target = vc.GroupTarget.from_payload(
        ProductsCore.STREAM,
        _group_payload("zero", product=ProductsCore.STREAM, local_changes=0),
    )
    assert zero_target.local_changes == 0
    assert zero_target.worker_count == 3
    assert vc._group_server_url("https://example/api/v1/", "edge child") == "https://example/api/v1/m/edge%20child"
    assert vc._serialize_counted_response(_Counted({"id": "one"}, count=None))["count"] == 1
    assert vc._first_counted_item(_Counted()) is None
    assert vc._optional_int(True) is None  # ruff: ignore[boolean-positional-value-in-call]
    assert vc._optional_int("12") == 12
    assert vc._optional_int(object()) is None
    with pytest.raises(TypeError, match="Expected an SDK model"):
        vc._serialize_model(object())
    with pytest.raises(ValueError, match="did not include an id"):
        vc.GroupTarget.from_payload(ProductsCore.STREAM, {})


def test_status_diff_and_remote_helpers_cover_response_shapes() -> None:
    """Status, diff, and remote helpers should retain safety-relevant metadata."""
    status = {
        "current": "main",
        "ahead": 2.0,
        "behind": 1,
        "conflicted": ["conflict.yml"],
        "created": ["created.yml"],
        "deleted": [],
        "modified": ["modified.yml"],
        "notAdded": ["new.yml"],
        "staged": [],
        "files": [{"path": "from-files.yml"}],
        "renamed": [{"from": "old.yml", "to": "new-name.yml"}],
    }
    summary = vc._status_summary(status)
    assert summary["ahead"] == 2
    assert summary["behind"] == 1
    assert summary["clean"] is False
    assert "new-name.yml" in summary["changed_paths"]

    diff_payload = {"items": [{"diffJson": [_Harness._diff_file("default")]}]}
    diff_summary = vc._diff_summary(diff_payload)
    assert diff_summary["file_count"] == 1
    assert diff_summary["added_lines"] == 2
    assert diff_summary["deleted_lines"] == 1
    assert canonical_json_digest(vc._diff_files(diff_payload)) == canonical_json_digest(vc._diff_files(diff_payload))
    assert vc._safe_remote("https://user:password@git.example.test/repo.git") == "https://git.example.test/repo.git"
    assert vc._safe_remote("git@example.test:repo.git") == "configured"
    bounded_error = build_bounded_error_payload(RuntimeError("x" * 3000))
    assert len(bounded_error["message"]) == MAX_ERROR_MESSAGE_CHARS
    assert bounded_error["message_truncated"] is True


async def test_group_git_status_uses_one_coherent_local_change_snapshot(monkeypatch: pytest.MonkeyPatch) -> None:
    """Inventory metadata must not contradict the Git status in one response."""
    state = _group_payload("default", product=ProductsCore.STREAM, local_changes=1)
    harness = _Harness((ProductsCore.STREAM, state))
    harness.changed_paths_by_group["default"] = []
    _install_harness(monkeypatch, harness)

    result = await vc.collect_group_git_status("test", product="stream", group="default")

    target_result = result["targets"][0]
    assert target_result["target"]["local_changes"] == 0
    assert target_result["git"]["local_changes"] == 0
    assert target_result["git"]["changed_count"] == 0
    assert target_result["git"]["clean"] is True


async def test_large_change_plan_and_execution_results_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Large replications should return one capped path preview and no raw mutation payloads."""
    state = _group_payload("default", product=ProductsCore.STREAM)
    harness = _Harness((ProductsCore.STREAM, state))
    paths = [f"local/cribl/config-{index:03}.yml" for index in range(107)]
    harness.changed_paths_by_group["default"] = paths
    harness.diff_paths_by_group["default"] = paths
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_group(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Replicate complete configuration",
    )
    plan = cast("dict[str, Any]", planned["plan"])
    changes = cast("dict[str, Any]", plan["changes"])

    assert changes["changed_count"] == 107
    assert len(changes["changed_paths"]) == vc._MAX_STATUS_PATHS
    assert changes["changed_paths_truncated"] is True
    assert len(changes["changed_paths_sha256"]) == 64
    assert "changed_paths" not in plan["git"]
    assert "pending_diff" not in plan
    assert json.dumps(planned).count(paths[0]) == 1
    assert len(json.dumps(planned)) < 12_000

    result = await vc.commit_and_deploy_group(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Replicate complete configuration",
        dry_run=False,
        expected_plan_sha256=plan["plan_sha256"],
    )
    serialized_result = json.dumps(result)

    assert result["status"] == "deployed"
    assert result["executed_plan_sha256"] == plan["plan_sha256"]
    assert "plan" not in result
    assert "commit_response" not in result
    assert "deployment" not in result
    assert all(path not in serialized_result for path in paths)
    assert len(serialized_result) < 4_000


def test_deployment_order_is_parent_first_and_validates_hierarchy() -> None:
    """Edge Fleet topological ordering should handle levels, missing parents, and cycles."""
    stream = vc.GroupTarget(ProductsCore.STREAM, "stream-b")
    parent = vc.GroupTarget(ProductsCore.EDGE, "parent")
    child = vc.GroupTarget(ProductsCore.EDGE, "child", inherits="parent")
    grandchild = vc.GroupTarget(ProductsCore.EDGE, "grandchild", inherits="child")

    order = vc._deployment_order([grandchild, child, stream, parent])
    assert [target.group_id for target in order] == ["stream-b", "parent", "child", "grandchild"]
    with pytest.raises(ValueError, match="unknown fleet"):
        vc._deployment_order([child])
    with pytest.raises(ValueError, match="contains a cycle"):
        vc._deployment_order(
            [
                vc.GroupTarget(ProductsCore.EDGE, "one", inherits="two"),
                vc.GroupTarget(ProductsCore.EDGE, "two", inherits="one"),
            ]
        )


async def test_collect_status_supports_one_subfleet_without_parent_access(monkeypatch: pytest.MonkeyPatch) -> None:
    """A targeted read should not require the parent Fleet to be in the selected result."""
    child = _group_payload("child", product=ProductsCore.EDGE, local_changes=0, inherits="hidden-parent")
    harness = _Harness((ProductsCore.EDGE, child))
    _install_harness(monkeypatch, harness)

    result = await vc.collect_group_git_status("test", product="edge", group="Name child")

    assert result["count"] == 1
    assert result["targets"][0]["target"]["id"] == "child"
    assert result["targets"][0]["git"]["deployment_pending"] is True
    with pytest.raises(ValueError, match="product must be"):
        await vc.collect_group_git_status("test", product="all", group="child")


async def test_collect_status_omits_internal_search_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stream status should cover worker groups without mutating internal Search groups."""
    workers = _group_payload("workers", product=ProductsCore.STREAM, local_changes=0)
    search = _group_payload("search", product=ProductsCore.STREAM, local_changes=0)
    search.update({"type": "search", "isSearch": True})
    harness = _Harness((ProductsCore.STREAM, search), (ProductsCore.STREAM, workers))
    _install_harness(monkeypatch, harness)

    result = await vc.collect_group_git_status("test", product="stream")

    assert result["count"] == 1
    assert result["targets"][0]["target"]["id"] == "workers"


async def test_collect_status_reads_current_sdk_group_result_wrapper(monkeypatch: pytest.MonkeyPatch) -> None:
    """Git status inventory should not turn SDK 0.11 group wrappers into zero targets."""
    workers = _group_payload("workers", product=ProductsCore.STREAM, local_changes=0)
    harness = _Harness((ProductsCore.STREAM, workers))

    async def _wrapped_groups(*, product: ProductsCore, **_: object) -> SimpleNamespace:
        payloads = [payload for (candidate, _), payload in harness.states.items() if candidate == product]
        return SimpleNamespace(result=_Counted(*payloads))

    harness.client.groups.list_async = AsyncMock(side_effect=_wrapped_groups)
    _install_harness(monkeypatch, harness)

    result = await vc.collect_group_git_status("test", product="stream")

    assert result["count"] == 1
    assert result["targets"][0]["target"]["id"] == "workers"


async def test_collect_status_exhausts_sdk_group_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    """Version-control target discovery should include groups from every SDK page."""
    first = _group_payload("first", product=ProductsCore.STREAM, local_changes=0)
    second = _group_payload("second", product=ProductsCore.STREAM, local_changes=0)
    harness = _Harness((ProductsCore.STREAM, first), (ProductsCore.STREAM, second))
    harness.client.groups.list_async = AsyncMock(return_value=_Page(first, next_page=_Page(second)))
    _install_harness(monkeypatch, harness)

    result = await vc.collect_group_git_status("test", product="stream")

    assert result["count"] == 2
    assert [entry["target"]["id"] for entry in result["targets"]] == ["first", "second"]


async def test_collect_diff_uses_deployed_baseline_and_full_pending_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Diff reads should compare with configVersion and hash the complete pending diff."""
    state = _group_payload("default", product=ProductsCore.STREAM)
    harness = _Harness((ProductsCore.STREAM, state))
    _install_harness(monkeypatch, harness)

    result = await vc.collect_group_git_diff(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        compare_to="deployed",
        filename="local/cribl/default.yml",
        diff_line_limit=10,
    )

    assert result["comparison_commit"] == "commit-0"
    assert result["summary"]["file_count"] == 1
    assert len(result["pending_diff_sha256"]) == 64
    assert harness.diff_calls[0]["commit"] == "commit-0"
    assert harness.diff_calls[1] == {
        "group": "default",
        "commit": None,
        "filename": None,
        "diff_line_limit": 0,
    }
    with pytest.raises(ValueError, match="zero or greater"):
        await vc.collect_group_git_diff(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            diff_line_limit=-1,
        )


async def test_commit_group_requires_reviewed_plan_and_reports_push_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Commit-only execution should enforce plan drift and preserve a successful commit on push failure."""
    state = _group_payload("default", product=ProductsCore.STREAM)
    harness = _Harness((ProductsCore.STREAM, state))
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Validated source update",
        push=True,
    )
    plan_hash = planned["plan"]["plan_sha256"]
    with pytest.raises(ValueError, match="stale"):
        await vc.commit_group_config(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            message="Validated source update",
            push=True,
            dry_run=False,
            expected_plan_sha256="stale",
        )

    harness.push_error = RuntimeError("remote rejected")
    result = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Validated source update",
        push=True,
        dry_run=False,
        expected_plan_sha256=plan_hash,
    )

    assert result["status"] == "partial_failure"
    assert result["completed_steps"] == ["group_commit"]
    assert result["commit"]["version"].startswith("commit-default-")
    assert result["push"]["status"] == "failed"
    assert "plan" not in result
    assert "commit_response" not in result


async def test_commit_group_uses_selected_file_diff_for_line_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Selective commits should report only the reviewed files' pre-commit line counts."""
    state = _group_payload("default", product=ProductsCore.STREAM)
    harness = _Harness((ProductsCore.STREAM, state))
    selected_path = "local/cribl/selected.yml"
    harness.changed_paths_by_group["default"] = [selected_path, "local/cribl/other.yml"]
    harness.diff_paths_by_group["default"] = [selected_path, "local/cribl/other.yml"]
    harness.commit_response_deletions["default"] = 0
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Commit one reviewed file",
        files=[selected_path],
    )
    result = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Commit one reviewed file",
        files=[selected_path],
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    assert planned["plan"]["changes"]["changed_paths"] == [selected_path]
    assert result["commit"]["line_changes"] == {"total": 3, "insertions": 2, "deletions": 1}


async def test_deploy_explicit_version_commits_leader_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    """Explicit deploy should use the requested hash and make a scoped Leader metadata commit."""
    state = _group_payload("default", product=ProductsCore.STREAM, local_changes=0)
    harness = _Harness((ProductsCore.STREAM, state))
    _install_harness(monkeypatch, harness)

    planned = await vc.deploy_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        version="rollback-123",
    )
    result = await vc.deploy_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        version="rollback-123",
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    assert result["status"] == "deployed"
    assert result["version"] == "rollback-123"
    assert result["leader_commit"]["files"] == ["local/cribl/groups.yml"]
    assert result["control_plane_version_confirmed"] is True
    assert harness.deploy_order == ["default"]

    harness.global_conflicts = ["unrelated-conflict.yml"]
    blocked = await vc.deploy_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        version="next-version",
    )
    assert "Leader Git working tree contains conflicts" in blocked["plan"]["blocked_reasons"][0]
    with pytest.raises(ValueError, match="contains conflicts"):
        await vc.deploy_group_config(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            version="next-version",
            dry_run=False,
            expected_plan_sha256=blocked["plan"]["plan_sha256"],
        )


async def test_commit_and_deploy_group_runs_complete_workflow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Single-target workflow should commit, deploy, sync the Leader, and push in order."""
    state = _group_payload("fleet", product=ProductsCore.EDGE)
    harness = _Harness((ProductsCore.EDGE, state))
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_group(
        "test",
        product=ProductsCore.EDGE,
        group="fleet",
        message="Tune Edge source",
        push=True,
    )
    result = await vc.commit_and_deploy_group(
        "test",
        product=ProductsCore.EDGE,
        group="fleet",
        message="Tune Edge source",
        push=True,
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    assert result["status"] == "deployed"
    assert result["completed_steps"] == ["group_commit", "deploy", "leader_commit", "push"]
    assert harness.commit_order == ["fleet"]
    assert harness.deploy_order == ["fleet"]
    assert harness.push_count == 1


async def test_commit_and_deploy_group_ignores_leader_metadata_before_deploy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ordinary Leader deployment metadata must not block group deployment."""
    state = _group_payload("default", product=ProductsCore.STREAM)
    harness = _Harness((ProductsCore.STREAM, state))
    harness.dirty_leader_on_group_commit = True
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_group(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Guard Leader state",
    )
    result = await vc.commit_and_deploy_group(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Guard Leader state",
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    assert result["status"] == "deployed"
    assert harness.deploy_order == ["default"]
    assert not harness.global_dirty


async def test_targeted_subfleet_blocks_until_parent_is_committed_and_deployed(monkeypatch: pytest.MonkeyPatch) -> None:
    """A specific subfleet workflow should not leapfrog pending parent configuration."""
    parent = _group_payload("parent", product=ProductsCore.EDGE, local_changes=1)
    child = _group_payload("child", product=ProductsCore.EDGE, local_changes=1, inherits="parent")
    harness = _Harness((ProductsCore.EDGE, child), (ProductsCore.EDGE, parent))
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_group(
        "test",
        product=ProductsCore.EDGE,
        group="child",
        message="Update one subfleet",
    )

    assert planned["plan"]["edge_ancestors"][0]["target"]["id"] == "parent"
    assert "pending configuration" in planned["plan"]["blocked_reasons"][0]
    with pytest.raises(ValueError, match="parent chain first"):
        await vc.commit_and_deploy_group(
            "test",
            product=ProductsCore.EDGE,
            group="child",
            message="Update one subfleet",
            dry_run=False,
            expected_plan_sha256=planned["plan"]["plan_sha256"],
        )


async def test_commit_and_deploy_all_rechecks_descendants_and_deploys_parent_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All-target workflow should capture inherited changes and preserve Edge hierarchy order."""
    parent = _group_payload("parent", product=ProductsCore.EDGE, local_changes=1)
    child = _group_payload(
        "child",
        product=ProductsCore.EDGE,
        local_changes=0,
        deployed="commit-1",
        inherits="parent",
    )
    grandchild = _group_payload(
        "grandchild",
        product=ProductsCore.EDGE,
        local_changes=0,
        deployed="commit-1",
        inherits="child",
    )
    harness = _Harness(
        (ProductsCore.EDGE, grandchild),
        (ProductsCore.EDGE, child),
        (ProductsCore.EDGE, parent),
    )
    harness.inherit_versions_on_commit = {"parent": ["child", "grandchild"]}
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all("test", message="Roll out inherited Edge settings", product="edge")
    plan_by_id = {item["target"]["id"]: item for item in planned["plan"]["targets"]}
    assert plan_by_id["parent"]["action"] == "commit_and_deploy"
    assert plan_by_id["child"]["action"] == "deploy_inherited"
    assert plan_by_id["child"]["inherited_deploy_from"] == "parent"
    assert plan_by_id["grandchild"]["action"] == "deploy_inherited"
    assert plan_by_id["grandchild"]["inherited_deploy_from"] == "parent"
    progress: list[dict[str, Any]] = []

    async def _progress(item: dict[str, Any]) -> None:
        progress.append(item)

    result = await vc.commit_and_deploy_all(
        "test",
        message="Roll out inherited Edge settings",
        product="edge",
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
        progress_callback=_progress,
    )

    assert result["status"] == "completed"
    assert harness.commit_order == ["parent"]
    assert harness.deploy_order == ["parent", "child", "grandchild"]
    commit_by_id = {item["target"]["id"]: item for item in result["commit_results"]}
    assert commit_by_id["child"]["status"] == "noop"
    assert commit_by_id["child"]["changes"]["changed_after_parent_commit"] is True
    assert commit_by_id["grandchild"]["status"] == "noop"
    assert commit_by_id["grandchild"]["changes"]["changed_after_parent_commit"] is True
    assert result["leader_commit"]["status"] == "committed"
    assert all(item["control_plane_version_confirmed"] for item in result["deploy_results"])
    assert [item["group"] for item in progress] == ["parent", "child", "grandchild"]
    assert harness.push_count == 0


async def test_leader_git_diff_exposes_only_deployment_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    """The read-only Leader diff should close the groups.yml blocker inspection loop."""
    harness = _Harness()
    harness.global_dirty = True
    _install_harness(monkeypatch, harness)

    result = await vc.collect_leader_git_diff("test", diff_line_limit=0)

    assert result["scope"] == "leader"
    assert result["filename"] == "local/cribl/groups.yml"
    assert result["summary"]["paths"] == ["local/cribl/groups.yml"]


async def test_commit_and_deploy_all_manifest_scope_includes_only_requested_edge_descendants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Manifest scope should include an affected subtree without committing unrelated fleets."""
    root = _group_payload("root", product=ProductsCore.EDGE, local_changes=0, deployed="commit-1")
    ancestor = _group_payload("linux", product=ProductsCore.EDGE, local_changes=0, deployed="commit-1", inherits="root")
    parent = _group_payload("parent", product=ProductsCore.EDGE, local_changes=1, inherits="linux")
    child = _group_payload("child", product=ProductsCore.EDGE, local_changes=0, inherits="parent")
    unrelated = _group_payload("unrelated", product=ProductsCore.EDGE, local_changes=1, inherits="linux")
    harness = _Harness(
        (ProductsCore.EDGE, unrelated),
        (ProductsCore.EDGE, child),
        (ProductsCore.EDGE, parent),
        (ProductsCore.EDGE, ancestor),
        (ProductsCore.EDGE, root),
    )
    harness.inherit_versions_on_commit = {"parent": ["child"]}
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all(
        "test",
        message="Deploy one manifest subtree",
        product="edge",
        groups=["parent"],
    )
    assert [item["target"]["id"] for item in planned["plan"]["targets"]] == ["parent", "child"]
    assert planned["plan"]["requested_groups"] == ["parent"]

    result = await vc.commit_and_deploy_all(
        "test",
        message="Deploy one manifest subtree",
        product="edge",
        groups=["parent"],
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )
    assert result["status"] == "completed"
    assert harness.commit_order == ["parent"]
    assert harness.deploy_order == ["parent", "child"]
    assert "unrelated" not in harness.commit_order


@pytest.mark.parametrize("ancestor_state", ["dirty", "undeployed", "unreadable"])
async def test_manifest_scope_blocks_unsettled_external_ancestors(monkeypatch: pytest.MonkeyPatch, ancestor_state: str) -> None:
    """Child-only scope must still require the entire external parent chain to be settled."""
    root = _group_payload(
        "root",
        product=ProductsCore.EDGE,
        local_changes=int(ancestor_state == "dirty"),
        deployed="commit-0" if ancestor_state == "undeployed" else "commit-1",
    )
    parent = _group_payload("linux", product=ProductsCore.EDGE, local_changes=0, deployed="commit-1", inherits="root")
    child = _group_payload("appnodes", product=ProductsCore.EDGE, inherits="linux")
    harness = _Harness(*((ProductsCore.EDGE, item) for item in (child, parent, root)))
    _install_harness(monkeypatch, harness)
    if ancestor_state == "unreadable":

        async def _status(*, server_url: str | None = None, **kwargs: object) -> _Counted:
            if harness._scope_group(server_url) == "root":
                msg = "Parent status unavailable"
                raise RuntimeError(msg)
            return await harness._status(server_url=server_url, **kwargs)

        harness.client.versions.statuses.get_async.side_effect = _status

    planned = await vc.commit_and_deploy_all("test", message="Child scope", product="edge", groups=["appnodes"])
    reason = "Cannot verify Edge ancestor 'root'" if ancestor_state == "unreadable" else "Edge ancestor 'root' has pending"
    assert any(reason in block for block in planned["plan"]["blocked_reasons"])
    with pytest.raises(ValueError, match=reason):
        await vc.commit_and_deploy_all(
            "test",
            message="Child scope",
            product="edge",
            groups=["appnodes"],
            dry_run=False,
            expected_plan_sha256=planned["plan"]["plan_sha256"],
        )
    assert harness.commit_order == harness.deploy_order == []
    assert harness.push_count == 0


@pytest.mark.parametrize("invalid_hierarchy", ["missing", "cycle"])
async def test_manifest_scope_rejects_invalid_full_hierarchy(monkeypatch: pytest.MonkeyPatch, invalid_hierarchy: str) -> None:
    """Filtering must not hide an actually missing parent or a cycle in its ancestor chain."""
    child = _group_payload("appnodes", product=ProductsCore.EDGE, inherits="linux")
    parent = _group_payload(
        "linux", product=ProductsCore.EDGE, inherits="absent" if invalid_hierarchy == "missing" else "appnodes"
    )
    harness = _Harness((ProductsCore.EDGE, child), (ProductsCore.EDGE, parent))
    _install_harness(monkeypatch, harness)
    reason = "unknown fleet 'absent'" if invalid_hierarchy == "missing" else "contains a cycle"
    with pytest.raises(ValueError, match=reason):
        await vc.commit_and_deploy_all("test", message="Invalid scope", product="edge", groups=["appnodes"])
    assert harness.commit_order == harness.deploy_order == []


@pytest.mark.parametrize(
    ("ancestor_drift", "push_outcome"),
    [
        ("none", "not_requested"),
        ("dirty", "not_requested"),
        ("redeployed", "not_requested"),
        ("none", "pushed"),
        ("none", "failed"),
    ],
)
async def test_manifest_child_only_receipt_uses_full_hierarchy(  # ruff: ignore[too-many-statements] - end-to-end receipt, deploy, and push outcomes
    monkeypatch: pytest.MonkeyPatch, ancestor_drift: str, push_outcome: str
) -> None:
    """Child-only manifests must preserve hierarchy guards and report actual push outcomes (#25/#26)."""
    parent = _group_payload("linux", product=ProductsCore.EDGE, local_changes=0, deployed="commit-1")
    appnodes = _group_payload("appnodes", product=ProductsCore.EDGE, inherits="linux")
    dbnodes = _group_payload("dbnodes", product=ProductsCore.EDGE, inherits="linux")
    descendant = _group_payload(
        "appchild", product=ProductsCore.EDGE, local_changes=0, deployed="commit-1", inherits="appnodes"
    )
    unrelated = _group_payload("unrelated", product=ProductsCore.EDGE, inherits="linux")
    harness = _Harness(*((ProductsCore.EDGE, item) for item in (descendant, dbnodes, appnodes, unrelated, parent)))
    harness.inherit_versions_on_commit = {"appnodes": ["appchild"]}
    push_requested = push_outcome != "not_requested"
    if push_outcome == "failed":
        harness.push_error = RuntimeError("remote rejected")
    _install_harness(monkeypatch, harness)
    loaded = LoadedConfigManifest.model_construct(
        manifest=ConfigManifest.model_construct(
            schema_=1,
            wave="child-only",
            source=ManifestSource.model_construct(server="source", product="edge"),
            content=[
                ManifestContent.model_construct(group="dbnodes", kind="sources", items=["source-lastlogin"]),
                ManifestContent.model_construct(group="appnodes", kind="sources", items=["source-net", "source-xml"]),
            ],
            targets=["test"],
        ),
        path=Path("/safe/child-only.yaml"),
        relative_path="child-only.yaml",
        file_sha256="file",
        manifest_sha256="manifest",
    )

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifest_ops, "load_config_manifest", _load)
    receipt_groups: dict[str, Any] = {}
    for group_id in ("appnodes", "dbnodes"):
        diff = await vc.collect_group_git_diff("test", product=ProductsCore.EDGE, group=group_id, diff_line_limit=0)
        receipt_groups[group_id] = {"pending_diff_sha256": diff["pending_diff_sha256"]}
    state = ManifestStateStore()
    state.save_receipt(
        receipt_sha256="receipt",
        job_id="apply-job",
        intent_sha256="intent",
        manifest_path=loaded.relative_path,
        created_at="now",
        payload={
            "receipt_sha256": "receipt",
            "intent_sha256": "intent",
            "manifest_path": loaded.relative_path,
            "manifest_sha256": loaded.manifest_sha256,
            "targets": {"test": {"status": "applied", "groups": receipt_groups}},
        },
    )
    planned = await manifest_ops.plan_manifest_commit_deploy(
        loaded.relative_path,
        apply_job_id="apply-job",
        apply_receipt_sha256=None,
        message="Deploy child-only manifest",
        push=push_requested,
        state_store=state,
    )
    assert planned["blocked_target_count"] == 0
    target_plan = planned["targets"][0]
    assert [(item["group"], item["action"]) for item in target_plan["ordered_actions"]] == [
        ("appnodes", "commit_and_deploy"),
        ("appchild", "deploy_inherited"),
        ("dbnodes", "commit_and_deploy"),
    ]
    assert target_plan["workflow"] == ["commit_groups", "deploy_groups", "commit_leader", "push"]
    assert target_plan["leader_commit"]["action"] == "commit"
    assert target_plan["leader_commit"]["files"] == []
    assert target_plan["summary"]["target_count"] == 3
    assert harness.commit_order == harness.deploy_order == []
    if ancestor_drift == "dirty":
        parent["git"]["localChanges"] = 1
    elif ancestor_drift == "redeployed":
        parent["git"]["commit"] = parent["configVersion"] = "commit-new"

    context = MagicMock(job_id="deploy-job")
    result = await manifest_ops.execute_manifest_commit_deploy(
        loaded.relative_path,
        expected_plan_sha256=planned["plan_sha256"],
        message="Deploy child-only manifest",
        push=push_requested,
        state_store=state,
        job_context=context,
        on_drift="skip",
    )
    assert "raw remote push output" not in json.dumps(result)
    if ancestor_drift == "none":
        assert result["status"] == ("partial_failure" if push_outcome == "failed" else "completed")
        assert result["failed_targets"] == (["test"] if push_outcome == "failed" else [])
        # Each manifest fleet is committed at its own scope, deployed at that commit, and only
        # then is the Leader committed and pushed. A failed push never undoes or prevents a deploy.
        assert harness.mutation_order == [
            "commit:appnodes",
            "commit:dbnodes",
            "deploy:appnodes",
            "deploy:appchild",
            "deploy:dbnodes",
            "leader_commit",
            *(["push"] if push_requested else []),
        ]
        assert harness.leader_commit_files == [[vc._LEADER_METADATA_PATH]]
        assert _deployed_at_own_commit(harness, "appnodes", "appchild", "dbnodes")
        # A fleet outside the manifest keeps its pending edits: it is neither committed nor deployed.
        assert unrelated["git"]["localChanges"] == 1
        assert unrelated["git"]["commit"] == "commit-1"
        assert unrelated["configVersion"] == "commit-0"
        assert context.update_progress.call_args.args[0]["completed"] == 3
        detail = context.set_target_detail.call_args.args[1]
        assert detail["push"]["requested"] is push_requested
        assert detail["push"]["status"] == push_outcome
        if push_outcome == "pushed":
            assert detail["push"]["verification"] == "api_reports_synced"
            assert detail["push"]["remote_sync_verified"] is False
        assert "raw remote push output" not in json.dumps(detail)
        assert harness.client.versions.commits.push_async.await_count == int(push_requested)
        assert detail["leader_commit"]["status"] == "committed"
        assert result["push_summary"][push_outcome] == 1
        assert "initial_push_summary" not in result
        if push_outcome == "failed":
            assert detail["errors"] == [{"phase": "push", "error": {"type": "RuntimeError", "message": "remote rejected"}}]
            assert harness.global_ahead > 0
        else:
            assert detail["errors"] == []
        if push_outcome == "pushed":
            assert harness.global_ahead == 0
            followup = await vc.push_config_git("test")
            assert followup["plan"]["action"] == "noop"
    else:
        assert result["status"] == "partial_skip"
        assert result["skipped_targets"] == ["test"]
        assert result["failed_targets"] == []
        assert harness.commit_order == harness.deploy_order == []
        assert harness.push_count == 0


async def test_commit_and_deploy_all_uses_precommit_diff_line_counts_across_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Alternating bad SDK deletion summaries must not corrupt commit audit results."""
    groups = [
        _group_payload(group_id, product=ProductsCore.STREAM, local_changes=1) for group_id in ("first", "second", "third")
    ]
    harness = _Harness(*((ProductsCore.STREAM, group) for group in groups))
    harness.commit_response_deletions = {"first": 0, "second": 1, "third": 0}
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all("test", message="Audit all line counts", product="stream")
    result = await vc.commit_and_deploy_all(
        "test",
        message="Audit all line counts",
        product="stream",
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    assert harness.commit_order == ["first", "second", "third"]
    for commit_result in result["commit_results"]:
        assert commit_result["commit"]["line_changes"] == {
            "total": 3,
            "insertions": 2,
            "deletions": 1,
        }
        assert commit_result["commit"]["line_changes"]["deletions"] == commit_result["changes"]["deleted_lines"]


async def test_commit_and_deploy_all_stops_before_deploy_after_commit_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default all-target failure handling should avoid starting a partial deployment phase."""
    first = _group_payload("a", product=ProductsCore.STREAM)
    second = _group_payload("b", product=ProductsCore.STREAM)
    harness = _Harness((ProductsCore.STREAM, first), (ProductsCore.STREAM, second))
    harness.commit_error_for = "b"
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all("test", message="Stream rollout", product="stream")
    result = await vc.commit_and_deploy_all(
        "test",
        message="Stream rollout",
        product="stream",
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    assert result["status"] == "partial_failure"
    assert result["errors"][0]["phase"] == "commit"
    assert harness.commit_order == ["a"]
    assert harness.deploy_order == []


async def test_commit_and_deploy_all_skips_descendants_after_parent_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    """Continue-on-error mode must keep failed Edge parents ahead of, and block, descendants."""
    parent = _group_payload("parent", product=ProductsCore.EDGE)
    child = _group_payload("child", product=ProductsCore.EDGE, inherits="parent")
    sibling = _group_payload("sibling", product=ProductsCore.EDGE)
    harness = _Harness(
        (ProductsCore.EDGE, child),
        (ProductsCore.EDGE, sibling),
        (ProductsCore.EDGE, parent),
    )
    harness.commit_error_for = "parent"
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all(
        "test",
        message="Continue independent fleets",
        product="edge",
        stop_on_error=False,
    )
    result = await vc.commit_and_deploy_all(
        "test",
        message="Continue independent fleets",
        product="edge",
        stop_on_error=False,
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    child_result = next(item for item in result["commit_results"] if item["target"]["id"] == "child")
    assert child_result["status"] == "skipped_dependency"
    assert child_result["blocked_by"] == "parent"
    assert harness.commit_order == ["sibling"]
    assert harness.deploy_order == ["sibling"]
    assert result["deploy_results"][0]["control_plane_version_confirmed"] is True


async def test_commit_and_deploy_all_skips_descendant_deploy_after_parent_deploy_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An Edge parent deployment failure must block descendant deployments in continue mode."""
    parent = _group_payload("parent", product=ProductsCore.EDGE)
    child = _group_payload("child", product=ProductsCore.EDGE, inherits="parent")
    sibling = _group_payload("sibling", product=ProductsCore.EDGE)
    harness = _Harness(
        (ProductsCore.EDGE, child),
        (ProductsCore.EDGE, sibling),
        (ProductsCore.EDGE, parent),
    )
    harness.deploy_error_for = "parent"
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all(
        "test",
        message="Continue independent fleet deploys",
        product="edge",
        stop_on_error=False,
    )
    result = await vc.commit_and_deploy_all(
        "test",
        message="Continue independent fleet deploys",
        product="edge",
        stop_on_error=False,
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    child_result = next(item for item in result["deploy_results"] if item["target"]["id"] == "child")
    assert child_result["status"] == "skipped_dependency"
    assert child_result["blocked_by"] == "parent"
    assert harness.deploy_order == ["sibling"]


async def test_sdk_group_history_fallback_requests_only_latest_commit(httpx_mock: HTTPXMock) -> None:
    """Use the current pagination contract when group inventory omits git.commit."""
    config = CriblConfig(url="https://cribl.example.test/api/v1", username="user", password="pass", timeout_ms=1000)
    security = Security(bearer_auth="test-token")
    latest = "123abcd" + "0" * 33
    target = vc.GroupTarget(product=ProductsCore.EDGE, group_id="linux", config_version=latest[:7])
    httpx_mock.add_response(
        method="GET",
        json={"count": 1, "items": [{"hash": latest}], "offset": 0, "limit": 1, "totalCount": 20},
    )
    async with create_control_plane(config, security=security) as client:
        resolved = ResolvedControlPlane(server_name="test", config=config, client=client, security=security)
        status, _ = await vc._group_status_from_raw(resolved, target, {})
    assert status["committed_version"] == latest
    assert status["deployment_pending"] is False
    [request] = httpx_mock.get_requests()
    assert request.url.path == "/api/v1/m/linux/version"
    assert dict(request.url.params) == {"limit": "1", "offset": "0"}


@pytest.mark.parametrize("messages", [["raw remote push output"], []])
async def test_push_accepts_real_sdk_string_response(httpx_mock: HTTPXMock, messages: list[str]) -> None:
    """The installed SDK must parse successful HTTP push responses without model-item serialization."""
    config = CriblConfig(url="https://cribl.example.test/api/v1", username="user", password="pass", timeout_ms=1000)
    security = Security(bearer_auth="test-token")
    httpx_mock.add_response(
        method="POST",
        url="https://cribl.example.test/api/v1/version/push",
        json={"count": len(messages), "items": messages},
    )
    async with create_control_plane(config, security=security) as client:
        resolved = ResolvedControlPlane(server_name="test", config=config, client=client, security=security)
        await vc._push(resolved)
    assert len(httpx_mock.get_requests()) == 1


async def _sdk_workflow_response(  # ruff: ignore[complex-structure] - model each HTTP route in the SDK contract test
    request: httpx.Request, *, harness: _Harness, mutations: list[tuple[str, str, dict[str, Any]]]
) -> httpx.Response:
    """Serve stateful Cribl responses while recording real SDK mutation requests."""
    path = request.url.path.removeprefix("/api/v1")
    scoped_url = None
    if path.startswith("/m/linux/"):
        scoped_url = "https://cribl.example.test/api/v1/m/linux"
        path = path.removeprefix("/m/linux")
    body: dict[str, Any] = json.loads(request.content) if request.content else {}
    if request.method != "GET":
        mutations.append((request.method, request.url.path, body))
    if path == "/products/edge/groups":
        result = _Counted() if request.url.params.get("offset") else await harness._list_groups(product=ProductsCore.EDGE)
    elif path == "/products/edge/groups/linux":
        result = await harness._get_group(product=ProductsCore.EDGE, id="linux")
    elif path == "/products/edge/groups/linux/deploy":
        assert request.method == "POST"
        result = await harness._deploy(product=ProductsCore.EDGE, id="linux", version=body["version"])
    elif path == "/version/status":
        result = await harness._status(server_url=scoped_url)
    elif path == "/version/info":
        result = await harness._git_info()
    elif path == "/version/diff":
        result = await harness._diff(
            server_url=scoped_url, filename=request.url.params.get("filename"), commit=request.url.params.get("commit")
        )
    elif path == "/version/commit":
        result = await harness._commit(server_url=scoped_url, **body)
    elif path == "/version/push":
        return httpx.Response(200, json=(await harness._push()).model_dump())
    else:
        pytest.fail(f"Unexpected Cribl request: {request.method} {path}")
    return httpx.Response(200, json={"count": result.count, "items": [item.payload for item in result.items]})


@pytest.mark.parametrize("push", [False, True])
@pytest.mark.parametrize("all_targets", [False, True])
async def test_sdk_commit_deploy_keeps_remote_push_separate(
    httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch, *, push: bool, all_targets: bool
) -> None:
    """Inspect actual SDK HTTP requests through the complete reviewed workflow."""
    harness = _Harness((ProductsCore.EDGE, _group_payload("linux", product=ProductsCore.EDGE)))
    config = CriblConfig(url="https://cribl.example.test/api/v1", username="user", password="pass", timeout_ms=1000)
    security = Security(bearer_auth="test-token")
    mutations: list[tuple[str, str, dict[str, Any]]] = []

    async def _respond(request: httpx.Request) -> httpx.Response:
        return await _sdk_workflow_response(request, harness=harness, mutations=mutations)

    httpx_mock.add_callback(_respond, is_reusable=True)
    async with create_control_plane(config, security=security) as client:

        @asynccontextmanager
        async def _connect(_server: str | None) -> AsyncGenerator[ResolvedControlPlane]:
            yield ResolvedControlPlane("test", config, client, security)

        monkeypatch.setattr(vc, "connect_to_server", _connect)
        operation = vc.commit_and_deploy_all if all_targets else vc.commit_and_deploy_group
        kwargs: dict[str, Any] = {"product": "edge", "message": "Reviewed rollout", "push": push}
        if not all_targets:
            kwargs.update(product=ProductsCore.EDGE, group="linux")
        plan = await operation("test", **kwargs)
        assert mutations == []
        result = await operation("test", **kwargs, dry_run=False, expected_plan_sha256=plan["plan"]["plan_sha256"])
        assert result["push"]["requested"] is push
        assert result["push"]["status"] == ("pushed" if push else "not_requested")
        if push and all_targets:
            assert result["push"]["verification"] == "api_reports_synced"
        assert harness.commit_order == ["linux"]
        assert harness.deploy_order == ["linux"]
        assert harness.push_count == int(push)
        assert [path for _, path, _ in mutations] == [
            "/api/v1/m/linux/version/commit",
            "/api/v1/products/edge/groups/linux/deploy",
            "/api/v1/version/commit",
            *(["/api/v1/version/push"] if push else []),
        ]
        assert mutations[0][2] == {
            "message": "Reviewed rollout [edge:linux]" if all_targets else "Reviewed rollout",
            "effective": True,
        }
        assert mutations[2][2]["files"] == ["local/cribl/groups.yml"]
        if not push:
            assert harness.global_ahead > 0
            followup = await vc.push_config_git("test")
            assert followup["plan"]["action"] == "push"
            await vc.push_config_git("test", dry_run=False, expected_plan_sha256=followup["plan"]["plan_sha256"])
            assert mutations[-1][1] == "/api/v1/version/push"
            assert harness.push_count == 1


@pytest.mark.parametrize("status_code", [401, 500])
async def test_push_preserves_real_sdk_errors(httpx_mock: HTTPXMock, status_code: int) -> None:
    """Rejected and failed pushes must still propagate the SDK error instead of reporting success."""
    config = CriblConfig(url="https://cribl.example.test/api/v1", username="user", password="pass", timeout_ms=1000)
    security = Security(bearer_auth="test-token")
    httpx_mock.add_response(
        method="POST",
        url="https://cribl.example.test/api/v1/version/push",
        status_code=status_code,
        json={"message": "remote rejected"},
    )
    async with create_control_plane(config, security=security) as client:
        resolved = ResolvedControlPlane(server_name="test", config=config, client=client, security=security)
        with pytest.raises(CriblControlPlaneError, match="remote rejected"):
            await vc._push(resolved)
    assert len(httpx_mock.get_requests()) == 1


async def test_commit_group_reports_string_push_success(monkeypatch: pytest.MonkeyPatch) -> None:
    """A commit-only workflow must mark a successful CountedString push as completed."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    _install_harness(monkeypatch, harness)
    planned = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Commit and push",
        push=True,
    )
    result = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Commit and push",
        push=True,
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )
    assert result["status"] == "committed"
    assert result["push"] == {"requested": True, "status": "pushed"}
    assert result["completed_steps"] == ["group_commit", "push"]
    assert "raw remote push output" not in json.dumps(result)
    assert harness.push_count == 1
    assert harness.global_ahead == 0


async def test_push_config_git_preflight_and_execution(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remote push should be review-gated and block unsafe remote states."""
    harness = _Harness()
    harness.global_ahead = 2
    _install_harness(monkeypatch, harness)

    planned = await vc.push_config_git("test")
    assert planned["plan"]["git_integration"]["remote"] == "https://git.example.test/cribl/config.git"
    result = await vc.push_config_git(
        "test",
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )
    assert result["status"] == "pushed"

    harness.remote = False
    harness.global_ahead = 1
    blocked = await vc.push_config_git("test")
    with pytest.raises(ValueError, match="No remote Git repository"):
        await vc.push_config_git(
            "test",
            dry_run=False,
            expected_plan_sha256=blocked["plan"]["plan_sha256"],
        )

    harness.remote = "https://git.example.test/cribl/config.git"
    harness.versioning = False
    versioning_blocked = await vc.push_config_git("test")
    with pytest.raises(ValueError, match="versioning is disabled"):
        await vc.push_config_git(
            "test",
            dry_run=False,
            expected_plan_sha256=versioning_blocked["plan"]["plan_sha256"],
        )


async def test_noop_paths_and_plan_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clean and already deployed targets should return no-op results without mutations."""
    state = _group_payload(
        "default",
        product=ProductsCore.STREAM,
        committed="same",
        deployed="same",
        local_changes=0,
    )
    harness = _Harness((ProductsCore.STREAM, state))
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_group(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="No changes",
    )
    with pytest.raises(ValueError, match="required"):
        await vc.commit_and_deploy_group(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            message="No changes",
            dry_run=False,
        )
    result = await vc.commit_and_deploy_group(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="No changes",
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )
    assert result["status"] == "noop"
    assert harness.commit_order == []
    assert harness.deploy_order == []

    state["configVersion"] = "older"
    harness.remote = False
    commit_only_plan = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Do not deploy",
        push=True,
    )
    assert commit_only_plan["plan"]["action"] == "noop"
    assert commit_only_plan["plan"]["blocked_reasons"] == []
    assert commit_only_plan["plan"]["git_integration"] is None
    commit_only_result = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Do not deploy",
        push=True,
        dry_run=False,
        expected_plan_sha256=commit_only_plan["plan"]["plan_sha256"],
    )
    assert commit_only_result["status"] == "noop"

    push_plan = await vc.push_config_git("test")
    push_result = await vc.push_config_git(
        "test",
        dry_run=False,
        expected_plan_sha256=push_plan["plan"]["plan_sha256"],
    )
    assert push_result["status"] == "noop"


def _large_diff_file(path: str, *, lines: int, content: str = "+ example") -> dict[str, Any]:
    """Build realistic SDK hunks whose total payload can exceed a client cap."""
    return {
        **_Harness._diff_file("fixture"),
        "newName": path,
        "oldName": path,
        "addedLines": lines,
        "deletedLines": 0,
        "blocks": [
            {
                "header": "@@ -0,0 +1 @@",
                "oldStartLine": 0,
                "newStartLine": 1,
                "lines": [{"type": "insert", "newNumber": i + 1, "content": f"{content} {i}"} for i in range(lines)],
            }
        ],
    }


@pytest.mark.parametrize("scope", ["group", "leader"])
@pytest.mark.parametrize("limit", [10, 120, 0])
async def test_diff_limits_bound_sdk_payload_and_preserve_full_hash(
    monkeypatch: pytest.MonkeyPatch, scope: str, limit: int
) -> None:
    """Both public diff tools cap oversized SDK results and can continue past the first page."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    _install_harness(monkeypatch, harness)
    path = "local/cribl/groups.yml" if scope == "leader" else "local/cribl/inputs.yml"
    files = [_large_diff_file(path, lines=2000, content="+" + "x" * 1024)]
    response = CountedGitDiffResult.model_validate({"count": 1, "items": [{"diffJson": files}]})
    harness.client.versions.commits.diff_async = AsyncMock(return_value=response)

    async def _read(offset: int = 0) -> dict[str, Any]:
        if scope == "leader":
            return await vc.collect_leader_git_diff("test", diff_line_limit=limit, line_offset=offset)
        return await vc.collect_group_git_diff(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            compare_to="head",
            diff_line_limit=limit,
            line_offset=offset,
        )

    result = await _read()
    assert len(json.dumps(result["diff"]).encode()) <= MAX_DIFF_BYTES
    assert len(json.dumps(result).encode()) < 1_000_000
    page = result["diff_page"]
    assert page["total_lines"] == 2000
    assert page["returned_lines"] == limit if limit else page["returned_lines"] > 0
    assert page["truncated"] is True
    following = await _read(page["next_line_offset"])
    first_line = following["diff"]["items"][0]["diffJson"][0]["blocks"][0]["lines"][0]
    assert first_line["newNumber"] == page["returned_lines"] + 1
    assert result["diff_sha256"] == following["diff_sha256"]
    assert result["summary"]["added_lines"] == 2000
    if scope == "group":
        assert result["pending_diff_sha256"] == following["pending_diff_sha256"]
    files[0]["blocks"][0]["lines"][-1]["content"] = "+ changed beyond page"
    harness.client.versions.commits.diff_async.return_value = CountedGitDiffResult.model_validate(
        {"count": 1, "items": [{"diffJson": files}]}
    )
    assert (await _read())["diff_sha256"] != result["diff_sha256"]


async def test_diff_long_unicode_lines_and_many_files_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Line and file metadata cannot defeat the byte cap; upstream truncation remains visible."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    _install_harness(monkeypatch, harness)
    files = [_large_diff_file(f"local/cribl/file-{i}.yml", lines=1, content="🔥" * 100_000) for i in range(3)]
    harness.client.versions.commits.diff_async.return_value = _Counted({"diffJson": files})
    harness.client.versions.commits.diff_async.side_effect = None
    result = await vc.collect_group_git_diff("test", product=ProductsCore.STREAM, group="default", diff_line_limit=10)
    assert result["diff_page"]["content_truncated"] is True
    assert len(json.dumps(result["diff"]).encode()) <= MAX_DIFF_BYTES
    files = [{**_Harness._diff_file(str(i)), "isTooBig": i == 101} for i in range(200)]
    harness.client.versions.commits.diff_async.return_value = _Counted({"diffJson": files})
    result = await vc.collect_group_git_diff("test", product=ProductsCore.STREAM, group="default", diff_line_limit=0)
    assert result["summary"]["file_count"] == 200
    assert result["diff_page"]["returned_files"] == 100
    assert result["diff_page"]["truncated"] is True
    assert result["diff_page"]["upstream_truncated"] is True


async def test_diff_line_budget_spans_files_without_mutating_raw_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    """The limit applies across files and pages preserve the original hunk line numbers."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    _install_harness(monkeypatch, harness)
    files = [_large_diff_file(f"local/cribl/{i}.yml", lines=7) for i in range(2)]
    harness.client.versions.commits.diff_async = AsyncMock(return_value=_Counted({"diffJson": files}))
    first = await vc.collect_group_git_diff("test", product=ProductsCore.STREAM, group="default", diff_line_limit=10)
    assert first["diff_page"]["returned_lines"] == 10
    second = await vc.collect_group_git_diff(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        diff_line_limit=10,
        line_offset=10,
    )
    assert second["diff_page"]["returned_lines"] == 4
    assert second["diff_page"]["next_line_offset"] is None
    assert second["diff"]["items"][0]["diffJson"][0]["newName"] == "local/cribl/1.yml"
    assert len(files[0]["blocks"][0]["lines"]) == 7
    with pytest.raises(ValueError, match="zero or greater"):
        await vc.collect_leader_git_diff("test", line_offset=-1)


@pytest.mark.parametrize("push_error", [False, True])
async def test_commit_leader_requires_review_and_limits_sdk_commit_to_selected_files(
    monkeypatch: pytest.MonkeyPatch, *, push_error: bool
) -> None:
    """The Leader tool clears selected pending metadata without committing/deploying any group."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    harness.global_dirty = True
    _install_harness(monkeypatch, harness)
    files = ["local/cribl/groups.yml"]
    planned = await vc.commit_leader_config("test", message="Review metadata", files=files, push=push_error)
    assert planned["plan"]["pending_files"] == files
    harness.client.versions.commits.create_async.assert_not_awaited()
    with pytest.raises(ValueError, match="required"):
        await vc.commit_leader_config("test", message="Review metadata", files=files, dry_run=False)
    with pytest.raises(ValueError, match="stale"):
        await vc.commit_leader_config(
            "test", message="Different message", files=files, dry_run=False, expected_plan_sha256=planned["plan"]["plan_sha256"]
        )
    harness.push_error = RuntimeError("remote rejected") if push_error else None
    result = await vc.commit_leader_config(
        "test",
        message="Review metadata",
        files=files,
        push=push_error,
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )
    assert result["status"] == ("partial_failure" if push_error else "committed")
    assert result["commit"]["version"] == "leader-sync"
    assert result["commit"]["line_changes"]["deletions"] == 1
    assert result["completed_steps"] == ["leader_commit"]
    harness.client.versions.commits.create_async.assert_awaited_once_with(
        message="Review metadata",
        files=files,
        timeout_ms=1000,
    )
    assert harness.commit_order == harness.deploy_order == []
    assert harness.global_dirty is False
    assert "plan" not in result
    assert "files" not in result


@pytest.mark.parametrize(
    "files",
    [
        [],
        ["groups/a/local/cribl/inputs.yml"],
        ["local"],
        ["../local/cribl/groups.yml"],
        ["/local/cribl/groups.yml"],
        ["local/*"],
        [":(top)**"],
        [".git/config"],
    ],
)
async def test_leader_commit_rejects_broad_or_nonleader_selection(monkeypatch: pytest.MonkeyPatch, files: list[str]) -> None:
    """Never turn an empty list, directory or pathspec into a global commit."""
    harness = _Harness()
    harness.global_dirty = True
    _install_harness(monkeypatch, harness)
    with pytest.raises(ValueError, match=r"Leader|directory"):  # ruff: ignore[pytest-raises-with-multiple-statements] - invalid syntax fails during planning
        planned = await vc.commit_leader_config("test", message="Review", files=files)
        await vc.commit_leader_config(
            "test", message="Review", files=files, dry_run=False, expected_plan_sha256=planned["plan"]["plan_sha256"]
        )
    harness.client.versions.commits.create_async.assert_not_awaited()


@pytest.mark.parametrize("failure", ["conflict", "remote", "behind", "versioning"])
async def test_leader_commit_blocks_unsafe_git_state(monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    """Leader commits retain conflict and optional push preflight safeguards."""
    harness = _Harness()
    harness.global_dirty = True
    harness.global_conflicts = ["local/cribl/groups.yml"] if failure == "conflict" else []
    harness.remote = False if failure == "remote" else harness.remote
    harness.global_behind = int(failure == "behind")
    harness.versioning = failure != "versioning"
    _install_harness(monkeypatch, harness)
    files = ["local/cribl/groups.yml"]
    plan = (await vc.commit_leader_config("test", message="Review", files=files, push=True))["plan"]
    assert plan["blocked_reasons"]
    with pytest.raises(ValueError, match="blocked"):
        await vc.commit_leader_config(
            "test", message="Review", files=files, push=True, dry_run=False, expected_plan_sha256=plan["plan_sha256"]
        )
    harness.client.versions.commits.create_async.assert_not_awaited()


async def test_leader_commit_hash_covers_unshown_content_and_supports_noop(monkeypatch: pytest.MonkeyPatch) -> None:
    """Changing content without changing file paths invalidates review; clean selections are no-ops."""
    harness = _Harness()
    harness.global_dirty = True
    _install_harness(monkeypatch, harness)
    files = ["local/cribl/groups.yml"]
    payload = [_large_diff_file(files[0], lines=300)]
    harness.client.versions.commits.diff_async = AsyncMock(return_value=_Counted({"diffJson": payload}))
    plan = (await vc.commit_leader_config("test", message="Review", files=files))["plan"]
    payload[0]["blocks"][0]["lines"][-1]["content"] = "+ later drift"
    with pytest.raises(ValueError, match="stale"):
        await vc.commit_leader_config(
            "test", message="Review", files=files, dry_run=False, expected_plan_sha256=plan["plan_sha256"]
        )
    harness.global_dirty = False
    plan = (await vc.commit_leader_config("test", message="Review", files=files))["plan"]
    result = await vc.commit_leader_config(
        "test", message="Review", files=files, dry_run=False, expected_plan_sha256=plan["plan_sha256"]
    )
    assert result["status"] == "noop"
    harness.client.versions.commits.create_async.assert_not_awaited()


@pytest.mark.parametrize("kind", ["missing", "truncated", "rename"])
async def test_leader_commit_blocks_incomplete_or_out_of_scope_diff(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    """A pending file cannot be committed without complete, in-scope review data."""
    harness = _Harness()
    harness.global_dirty = True
    _install_harness(monkeypatch, harness)
    file = _large_diff_file("local/cribl/groups.yml", lines=1)
    file["isTooBig"] = kind == "truncated"
    if kind == "rename":
        file["oldName"] = "groups/default/local/cribl/groups.yml"
    harness.client.versions.commits.diff_async = AsyncMock(
        return_value=_Counted({"diffJson": [] if kind == "missing" else [file]})
    )
    plan = (await vc.commit_leader_config("test", message="Review", files=["local/cribl/groups.yml"]))["plan"]
    assert plan["blocked_reasons"]
    with pytest.raises(ValueError, match="blocked"):
        await vc.commit_leader_config(
            "test", message="Review", files=["local/cribl/groups.yml"], dry_run=False, expected_plan_sha256=plan["plan_sha256"]
        )
    harness.client.versions.commits.create_async.assert_not_awaited()


async def test_explicit_leader_file_read_and_commit_preserve_unselected_changes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Inspect and commit a non-metadata Leader file, even beyond the capped status preview."""
    harness = _Harness()
    _install_harness(monkeypatch, harness)
    path = "local/cribl/zz-settings.yml"
    paths = [f"local/cribl/other-{i}.yml" for i in range(30)] + [path]
    raw_status = {"current": "main", "ahead": 0, "behind": 0, "conflicted": [], "modified": paths}
    harness.client.versions.statuses.get_async = AsyncMock(return_value=_Counted(raw_status))
    harness.client.versions.commits.diff_async = AsyncMock(
        return_value=_Counted({"diffJson": [_large_diff_file(path, lines=12)]})
    )
    diff = await vc.collect_leader_git_diff("test", filename=path, diff_line_limit=10)
    assert diff["filename"] == path
    assert diff["diff_page"]["returned_lines"] == 10
    assert diff["diff_page"]["next_line_offset"] == 10
    plan = (await vc.commit_leader_config("test", message="Settings", files=[path], push=True))["plan"]
    assert plan["pending_files"] == [path]
    assert plan["changes"]["added_lines"] == 12
    result = await vc.commit_leader_config(
        "test", message="Settings", files=[path], push=True, dry_run=False, expected_plan_sha256=plan["plan_sha256"]
    )
    assert result["status"] == "committed"
    assert result["push"]["status"] == "pushed"
    harness.client.versions.commits.create_async.assert_awaited_once_with(message="Settings", files=[path], timeout_ms=1000)
    assert harness.deploy_order == []


@pytest.mark.parametrize("readback", ["ahead", "unavailable", "diverged"])
async def test_push_success_is_separate_from_cached_or_failed_readback(monkeypatch: pytest.MonkeyPatch, readback: str) -> None:
    """A push acknowledged by Cribl must not fail or retry because its status read is stale."""
    harness = _Harness()
    harness.global_ahead = 3
    _install_harness(monkeypatch, harness)
    plan = await vc.push_config_git("test")

    async def _push(**_: object) -> CountedString:
        harness.push_count += 1
        if readback == "unavailable":
            harness.client.versions.statuses.get_async.side_effect = RuntimeError("status unavailable")
        elif readback == "diverged":
            harness.global_behind = 1
        return CountedString(count=1, items=["private push output"])

    harness.client.versions.commits.push_async.side_effect = _push
    result = await vc.push_config_git("test", dry_run=False, expected_plan_sha256=plan["plan"]["plan_sha256"])
    assert result["status"] == result["push"]["status"] == "pushed"
    assert (
        result["push"]["verification"]
        == {"ahead": "api_reports_ahead", "unavailable": "unavailable", "diverged": "api_reports_divergence"}[readback]
    )
    assert result["push"]["remote_sync_verified"] is False
    assert harness.push_count == 1
    assert "private push output" not in json.dumps(result)


_GROUP_STEPS = ["commit:parent", "commit:child", "deploy:parent", "deploy:child"]
_SETTINGS_PATH = "local/cribl/settings.yml"


def _deployed_at_own_commit(harness: _Harness, *group_ids: str) -> bool:
    """Return whether each group runs exactly the version its own files were committed at."""
    states = [harness._state_for_id(group_id) for group_id in group_ids]
    return all(state["configVersion"] == state["git"]["commit"] for state in states)


def _inject_workflow_failure(harness: _Harness, failure: str | None) -> None:
    """Make exactly one step of the all-target workflow fail."""
    if failure == "group_commit":
        harness.commit_error_for = "parent"
    if failure == "deploy":
        harness.deploy_error_for = "child"
    if failure == "push":
        harness.push_error = RuntimeError("push rejected")
    if failure != "leader_commit":
        return

    async def _commit(**kwargs: Any) -> _Counted:  # ruff: ignore[any-type]
        if kwargs.get("server_url") is None:
            msg = "leader commit rejected"
            raise RuntimeError(msg)
        return await harness._commit(**kwargs)

    harness.client.versions.commits.create_async.side_effect = _commit


@pytest.mark.parametrize(
    ("failure", "expected_order", "error_phase"),
    [
        (None, [*_GROUP_STEPS, "leader_commit", "push"], None),
        # A failed group commit stops before deployment, but the Leader is still closed out.
        ("group_commit", ["leader_commit", "push"], "commit"),
        ("deploy", [*_GROUP_STEPS, "leader_commit", "push"], "deploy"),
        ("leader_commit", [*_GROUP_STEPS, "push"], "leader_commit"),
        ("push", [*_GROUP_STEPS, "leader_commit", "push"], "push"),
    ],
)
async def test_groups_first_sequence_and_partial_failures(
    monkeypatch: pytest.MonkeyPatch, failure: str | None, expected_order: list[str], error_phase: str | None
) -> None:
    """Groups are committed and deployed first; the Leader commit and push always close the run."""
    parent = _group_payload("parent", product=ProductsCore.EDGE)
    child = _group_payload("child", product=ProductsCore.EDGE, inherits="parent", local_changes=0, deployed="commit-1")
    unrelated = _group_payload("unrelated", product=ProductsCore.EDGE)
    harness = _Harness(*((ProductsCore.EDGE, item) for item in (child, unrelated, parent)))
    harness.global_dirty = True
    harness.global_extra_paths = [_SETTINGS_PATH]
    harness.inherit_on_commit = {"parent": ["child"]}
    _install_harness(monkeypatch, harness)
    _inject_workflow_failure(harness, failure)

    kwargs: dict[str, Any] = {"message": "Wave", "product": "edge", "groups": ["parent"], "push": True}
    plan = (await vc.commit_and_deploy_all("test", **kwargs))["plan"]
    assert plan["blocked_reasons"] == []
    assert plan["workflow"] == ["commit_groups", "deploy_groups", "commit_leader", "push"]
    assert [(item["target"]["id"], item["action"]) for item in plan["targets"]] == [
        ("parent", "commit_and_deploy"),
        ("child", "deploy_inherited"),
    ]
    # The Leader review lists Leader-level files only: never another group's pending files.
    assert plan["leader_commit"]["action"] == "commit"
    assert plan["leader_commit"]["files"] == [_SETTINGS_PATH]
    assert plan["leader_commit"]["deployment_metadata_pending"] is True
    assert plan["push_action"] == "push"

    progress = AsyncMock()
    result = await vc.commit_and_deploy_all(
        "test", **kwargs, dry_run=False, expected_plan_sha256=plan["plan_sha256"], progress_callback=progress
    )
    assert result["status"] == ("completed" if failure is None else "partial_failure")
    assert harness.mutation_order == expected_order
    assert [error["phase"] for error in result["errors"]] == ([] if error_phase is None else [error_phase])
    assert {call.args[0]["group"] for call in progress.await_args_list} == {"parent", "child"}
    assert progress.await_count == 2

    # The unrelated fleet keeps its pending edits: it is neither committed nor deployed.
    assert "unrelated" not in {*harness.commit_order, *harness.deploy_order}
    assert unrelated["git"]["localChanges"] == 1
    # Deployments always use the fleet's own commit, never the Leader commit hash.
    deployments = [call.kwargs for call in harness.client.groups.deploy_async.await_args_list]
    assert all(call["version"].startswith(f"commit-{call['id']}-") for call in deployments)

    leader_committed = failure != "leader_commit"
    leader_files = [vc._LEADER_METADATA_PATH, _SETTINGS_PATH]
    assert harness.leader_commit_files == ([leader_files] if leader_committed else [])
    assert result["leader_commit"] == (
        {"status": "committed", "commit": "leader-sync", "file_count": 2, "files": leader_files, "files_truncated": False}
        if leader_committed
        else None
    )
    assert harness.global_dirty is not leader_committed
    assert result["push"]["status"] == ("failed" if failure == "push" else "pushed")
    assert (harness.global_ahead == 0) is (failure != "push")


async def test_groups_first_run_leaves_nothing_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    """After a clean run every selected fleet runs its own commit and the next plan is a no-op."""
    parent = _group_payload("parent", product=ProductsCore.EDGE)
    child = _group_payload("child", product=ProductsCore.EDGE, inherits="parent", local_changes=0, deployed="commit-1")
    harness = _Harness((ProductsCore.EDGE, child), (ProductsCore.EDGE, parent))
    harness.global_extra_paths = [_SETTINGS_PATH]
    harness.inherit_on_commit = {"parent": ["child"]}
    _install_harness(monkeypatch, harness)
    kwargs: dict[str, Any] = {"message": "Wave", "product": "edge", "push": True}
    plan = (await vc.commit_and_deploy_all("test", **kwargs))["plan"]
    result = await vc.commit_and_deploy_all("test", **kwargs, dry_run=False, expected_plan_sha256=plan["plan_sha256"])
    assert result["status"] == "completed"
    assert _deployed_at_own_commit(harness, "parent", "child")
    assert harness._global_changed_paths() == []
    assert harness.global_ahead == 0
    followup = (await vc.commit_and_deploy_all("test", **kwargs))["plan"]
    assert [item["action"] for item in followup["targets"]] == ["noop", "noop"]
    assert followup["leader_commit"]["action"] == "noop"
    assert followup["push_action"] == "noop"


async def test_leader_commit_plan_guards_paths_beyond_preview(monkeypatch: pytest.MonkeyPatch) -> None:
    """A Leader edit beyond the public preview still invalidates the reviewed plan."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    harness.global_extra_paths = [f"local/cribl/file-{i:03d}.yml" for i in range(50)]
    _install_harness(monkeypatch, harness)
    kwargs: dict[str, Any] = {"message": "Review all", "product": "stream", "groups": ["default"]}
    plan = (await vc.commit_and_deploy_all("test", **kwargs))["plan"]
    assert plan["leader_commit"]["file_count"] == 50
    assert plan["leader_commit"]["files_truncated"] is True
    assert len(plan["leader_commit"]["files"]) == 25
    assert plan["leader_commit"]["added_lines"] == 100
    harness.global_path_lines["local/cribl/file-049.yml"] = 9
    with pytest.raises(ValueError, match="stale"):
        await vc.commit_and_deploy_all("test", **kwargs, dry_run=False, expected_plan_sha256=plan["plan_sha256"])
    harness.client.versions.commits.create_async.assert_not_awaited()


async def test_leader_files_changed_during_the_run_are_left_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only content that was reviewed is committed; later edits are reported, never swept in."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    harness.global_extra_paths = ["local/cribl/kept.yml", "local/cribl/settings.yml"]
    _install_harness(monkeypatch, harness)

    async def _deploy(**kwargs: Any) -> _Counted:  # ruff: ignore[any-type]
        # Another operator edits the Leader while the reviewed deployment is running.
        harness.global_path_lines["local/cribl/settings.yml"] = 40
        harness.global_extra_paths.append("local/cribl/late.yml")
        return await harness._deploy(**kwargs)

    harness.client.groups.deploy_async.side_effect = _deploy
    plan = (await vc.commit_and_deploy_all("test", message="Drift", product="stream"))["plan"]
    result = await vc.commit_and_deploy_all(
        "test", message="Drift", product="stream", dry_run=False, expected_plan_sha256=plan["plan_sha256"]
    )
    assert result["status"] == "completed"
    assert harness.leader_commit_files == [["local/cribl/groups.yml", "local/cribl/kept.yml"]]
    assert result["leader_commit"]["left_pending"]["files"] == ["local/cribl/late.yml", "local/cribl/settings.yml"]
    assert "commit_leader_config" in result["leader_commit"]["left_pending"]["reason"]
    assert harness.global_extra_paths == ["local/cribl/settings.yml", "local/cribl/late.yml"]


async def test_mappings_only_selection_commits_leader_and_deploys_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty deployment selection still commits and pushes the reviewed Leader files."""
    unrelated = _group_payload("unrelated", product=ProductsCore.EDGE)
    harness = _Harness((ProductsCore.EDGE, unrelated))
    harness.global_extra_paths = ["local/cribl/fleet-mappings.yml"]
    _install_harness(monkeypatch, harness)
    kwargs: dict[str, Any] = {"message": "Mappings", "product": "edge", "groups": [], "push": True}
    plan = (await vc.commit_and_deploy_all("test", **kwargs))["plan"]
    assert plan["targets"] == []
    assert plan["leader_commit"]["action"] == "commit"
    result = await vc.commit_and_deploy_all("test", **kwargs, dry_run=False, expected_plan_sha256=plan["plan_sha256"])
    assert result["status"] == "completed"
    assert harness.mutation_order == ["leader_commit", "push"]
    assert harness.leader_commit_files == [["local/cribl/fleet-mappings.yml"]]
    assert result["push"]["status"] == "pushed"
    assert harness.commit_order == harness.deploy_order == []
    assert unrelated["git"]["localChanges"] == 1


@pytest.mark.parametrize("ahead", [0, 2])
async def test_stale_leader_metadata_is_committed_without_any_deployment(monkeypatch: pytest.MonkeyPatch, ahead: int) -> None:
    """A Leader left dirty by an earlier run is repaired even when every group is already deployed."""
    settled = _group_payload("default", product=ProductsCore.STREAM, local_changes=0, deployed="commit-1")
    harness = _Harness((ProductsCore.STREAM, settled))
    harness.global_dirty = True
    harness.global_ahead = ahead
    _install_harness(monkeypatch, harness)
    kwargs: dict[str, Any] = {"message": "Repair", "product": "stream", "push": True}
    plan = (await vc.commit_and_deploy_all("test", **kwargs))["plan"]
    assert [item["action"] for item in plan["targets"]] == ["noop"]
    assert plan["leader_commit"]["action"] == "commit"
    assert plan["leader_commit"]["file_count"] == 0
    assert plan["leader_commit"]["deployment_metadata_pending"] is True
    result = await vc.commit_and_deploy_all("test", **kwargs, dry_run=False, expected_plan_sha256=plan["plan_sha256"])
    assert result["status"] == "completed"
    assert harness.mutation_order == ["leader_commit", "push"]
    assert harness.leader_commit_files == [[vc._LEADER_METADATA_PATH]]
    # Deployment metadata is never digest-guarded, so reviewing it needs no global diff.
    assert harness.global_diff_calls == 0
    assert harness.global_ahead == 0


@pytest.mark.parametrize("ahead", [0, 3])
async def test_push_runs_only_when_there_is_something_to_push(monkeypatch: pytest.MonkeyPatch, ahead: int) -> None:
    """A settled Leader is a no-op; earlier unpushed commits are still pushed."""
    settled = _group_payload("default", product=ProductsCore.STREAM, local_changes=0, deployed="commit-1")
    harness = _Harness((ProductsCore.STREAM, settled))
    harness.global_ahead = ahead
    _install_harness(monkeypatch, harness)
    kwargs: dict[str, Any] = {"message": "Settle", "product": "stream", "push": True}
    plan = (await vc.commit_and_deploy_all("test", **kwargs))["plan"]
    assert plan["leader_commit"]["action"] == "noop"
    assert plan["push_action"] == ("push" if ahead else "noop")
    result = await vc.commit_and_deploy_all("test", **kwargs, dry_run=False, expected_plan_sha256=plan["plan_sha256"])
    assert result["status"] == "completed"
    assert result["leader_commit"]["status"] == "noop"
    assert result["push"]["status"] == ("pushed" if ahead else "noop")
    assert harness.mutation_order == (["push"] if ahead else [])


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        ("remote", "No remote Git repository"),
        ("versioning", "versioning is disabled"),
        ("behind", "behind its remote"),
        ("conflict", "contains conflicts"),
    ],
)
async def test_all_target_push_preflight_blocks_before_any_mutation(
    monkeypatch: pytest.MonkeyPatch, failure: str, reason: str
) -> None:
    """A push that cannot succeed blocks the reviewed plan instead of failing after deployment."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    harness.remote = False if failure == "remote" else harness.remote
    harness.versioning = failure != "versioning"
    harness.global_behind = int(failure == "behind")
    harness.global_conflicts = ["local/cribl/settings.yml"] if failure == "conflict" else []
    _install_harness(monkeypatch, harness)
    kwargs: dict[str, Any] = {"message": "Push", "product": "stream"}
    plan = (await vc.commit_and_deploy_all("test", **kwargs, push=True))["plan"]
    assert any(reason in item for item in plan["blocked_reasons"])
    with pytest.raises(ValueError, match="blocked"):
        await vc.commit_and_deploy_all("test", **kwargs, push=True, dry_run=False, expected_plan_sha256=plan["plan_sha256"])
    assert harness.mutation_order == []
    # Only a conflict also blocks the local half; a Leader without a remote still deploys with push=false.
    local = (await vc.commit_and_deploy_all("test", **kwargs, push=False))["plan"]
    assert bool(local["blocked_reasons"]) is (failure == "conflict")


@pytest.mark.parametrize("kind", ["no_diff", "too_big"])
async def test_unreviewable_leader_file_blocks_the_workflow(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    """A pending Leader file whose content cannot be reviewed blocks before any mutation."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    harness.global_extra_paths = ["local/cribl/settings.yml"]
    _install_harness(monkeypatch, harness)
    file = {**harness._diff_file("global"), "newName": "local/cribl/settings.yml", "oldName": "/dev/null", "isTooBig": True}

    async def _diff(*, server_url: str | None = None, **kwargs: Any) -> _Counted:  # ruff: ignore[any-type]
        if server_url is not None:
            return await harness._diff(server_url=server_url, **kwargs)
        return _Counted({"diffJson": [file] if kind == "too_big" else []})

    harness.client.versions.commits.diff_async.side_effect = _diff
    plan = (await vc.commit_and_deploy_all("test", message="Blocked", product="stream"))["plan"]
    assert any("must be reviewable" in reason for reason in plan["blocked_reasons"])
    with pytest.raises(ValueError, match="blocked"):
        await vc.commit_and_deploy_all(
            "test", message="Blocked", product="stream", dry_run=False, expected_plan_sha256=plan["plan_sha256"]
        )
    assert harness.mutation_order == []


@pytest.mark.parametrize(
    ("left", "right", "same"),
    [
        ("0b9d478", "0b9d4787fef77e2a56bbdddb9cee4d4621f04e11", True),
        ("0b9d4787fef77e2a56bbdddb9cee4d4621f04e11", "0b9d478", True),
        ("0B9D478", "0b9d4787fef77e2a56bbdddb9cee4d4621f04e11", True),
        ("fa11658", "0b9d4787fef77e2a56bbdddb9cee4d4621f04e11", False),
        ("0b9d47", "0b9d4787fef77e2a56bbdddb9cee4d4621f04e11", False),
        ("commit-1", "commit-1", True),
        ("commit-1", "commit-10", False),
        ("", "0b9d478", False),
        (None, "0b9d478", False),
        (None, None, False),
    ],
)
def test_same_version_matches_abbreviated_and_full_commit_hashes(left: str | None, right: str | None, *, same: bool) -> None:
    """Cribl reports one commit as a short group hash and a full Leader hash; both name one version."""
    assert vc._same_version(left, right) is same


async def test_full_hash_deployed_version_is_not_reported_as_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    """A group deployed at the full form of its abbreviated commit is in sync, not awaiting deployment."""
    full = "0b9d4787fef77e2a56bbdddb9cee4d4621f04e11"
    settled = _group_payload("default", product=ProductsCore.STREAM, committed=full[:7], deployed=full, local_changes=0)
    harness = _Harness((ProductsCore.STREAM, settled))
    _install_harness(monkeypatch, harness)
    status = await vc.collect_group_git_status("test", product="stream")
    assert status["targets"][0]["git"]["deployment_pending"] is False
    redeploy = await vc.deploy_group_config("test", product=ProductsCore.STREAM, group="default", version=full[:7])
    assert redeploy["plan"]["action"] == "noop"
    plan = (await vc.commit_and_deploy_all("test", message="In sync", product="stream"))["plan"]
    assert [item["action"] for item in plan["targets"]] == ["noop"]
    assert plan["leader_commit"]["action"] == "noop"


async def test_leader_commit_ignores_unrelated_files_returned_for_an_untracked_selection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cribl answers a diff for an untracked file with unrelated tracked files too; only the selection counts."""
    harness = _Harness()
    path = "local/cribl/banners.yml"
    harness.global_dirty = True
    harness.global_extra_paths = [path]
    _install_harness(monkeypatch, harness)
    untracked = {**_large_diff_file(path, lines=4), "oldName": "/dev/null"}
    unrelated = _large_diff_file(vc._LEADER_METADATA_PATH, lines=9)
    harness.client.versions.commits.diff_async = AsyncMock(return_value=_Counted({"diffJson": [unrelated, untracked]}))
    plan = (await vc.commit_leader_config("test", message="Banner", files=[path]))["plan"]
    assert plan["blocked_reasons"] == []
    assert plan["pending_files"] == [path]
    assert plan["changes"]["added_lines"] == 4
    result = await vc.commit_leader_config(
        "test", message="Banner", files=[path], dry_run=False, expected_plan_sha256=plan["plan_sha256"]
    )
    assert result["status"] == "committed"
    assert harness.leader_commit_files == [[path]]
    assert harness.global_dirty is True


async def test_leader_commit_fetches_one_global_diff_for_multi_file_selection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Planning and executing a multi-file Leader commit uses one global diff_async call per pass without filename."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    tracked_a = "local/cribl/settings.yml"
    tracked_b = "local/cribl/auth.yml"
    untracked = "local/cribl/banners.yml"
    unrelated_leader = vc._LEADER_METADATA_PATH
    unrelated_group = "groups/default/local/cribl/default.yml"
    selected = [tracked_a, tracked_b, untracked]
    harness.global_dirty = True
    harness.global_extra_paths = selected
    _install_harness(monkeypatch, harness)

    # Return diff entries out of pending_files order and mixed with unrelated Leader + group files.
    global_entries = [
        _large_diff_file(unrelated_group, lines=20),
        {**_large_diff_file(untracked, lines=4), "oldName": "/dev/null"},
        _large_diff_file(unrelated_leader, lines=9),
        _large_diff_file(tracked_a, lines=6),
        _large_diff_file(tracked_b, lines=3),
    ]
    diff_mock = AsyncMock(return_value=_Counted({"diffJson": global_entries}))
    harness.client.versions.commits.diff_async = diff_mock

    plan = (await vc.commit_leader_config("test", message="Multi-file", files=selected))["plan"]
    assert plan["blocked_reasons"] == []
    assert plan["pending_files"] == sorted(selected)
    assert plan["changes"]["added_lines"] == 13
    assert diff_mock.await_count == 1
    assert diff_mock.await_args_list[0].kwargs == {"diff_line_limit": 0, "timeout_ms": 1000}

    result = await vc.commit_leader_config(
        "test", message="Multi-file", files=selected, dry_run=False, expected_plan_sha256=plan["plan_sha256"]
    )
    assert result["status"] == "committed"
    assert diff_mock.await_count == 2
    assert diff_mock.await_args_list[1].kwargs == {"diff_line_limit": 0, "timeout_ms": 1000}
    assert harness.leader_commit_files == [sorted(selected)]


async def test_leader_commit_noop_plan_makes_zero_diff_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clean Leader commit plans and no-op executions must not call diff_async."""
    harness = _Harness()
    harness.global_dirty = False
    _install_harness(monkeypatch, harness)
    files = ["local/cribl/settings.yml", "local/cribl/banners.yml"]
    diff_mock = AsyncMock(side_effect=AssertionError("diff_async must not be called when no selected files are pending"))
    harness.client.versions.commits.diff_async = diff_mock

    plan = (await vc.commit_leader_config("test", message="No-op", files=files))["plan"]
    assert plan["action"] == "noop"
    assert plan["pending_files"] == []
    assert plan["blocked_reasons"] == []
    result = await vc.commit_leader_config(
        "test", message="No-op", files=files, dry_run=False, expected_plan_sha256=plan["plan_sha256"]
    )
    assert result["status"] == "noop"
    diff_mock.assert_not_awaited()


@pytest.mark.parametrize(
    ("kind", "expected_fragment"),
    [
        ("missing", "No diff was returned for pending Leader file 'local/cribl/b.yml'"),
        ("truncated", "incomplete; its full content is required for review"),
        ("rename", "select both sides of a Leader rename"),
    ],
)
async def test_leader_commit_multi_file_blocking_errors_use_single_global_diff(
    monkeypatch: pytest.MonkeyPatch, kind: str, expected_fragment: str
) -> None:
    """Missing, truncated, and out-of-scope rename blockers work identically with one global diff."""
    harness = _Harness()
    files = ["local/cribl/a.yml", "local/cribl/b.yml"]
    harness.global_extra_paths = files
    _install_harness(monkeypatch, harness)

    entry_a = _large_diff_file("local/cribl/a.yml", lines=2)
    entry_b = _large_diff_file("local/cribl/b.yml", lines=3)
    if kind == "truncated":
        entry_b["is_too_big"] = True
    elif kind == "rename":
        entry_b["oldName"] = "local/cribl/outside.yml"
    diff_entries = [entry_a] if kind == "missing" else [entry_a, entry_b]
    diff_mock = AsyncMock(return_value=_Counted({"diffJson": diff_entries}))
    harness.client.versions.commits.diff_async = diff_mock

    plan = (await vc.commit_leader_config("test", message="Blocked multi", files=files))["plan"]
    assert any(expected_fragment in reason for reason in plan["blocked_reasons"])
    assert diff_mock.await_count == 1
    assert diff_mock.await_args_list[0].kwargs == {"diff_line_limit": 0, "timeout_ms": 1000}
    with pytest.raises(ValueError, match="blocked"):
        await vc.commit_leader_config(
            "test", message="Blocked multi", files=files, dry_run=False, expected_plan_sha256=plan["plan_sha256"]
        )
    assert diff_mock.await_count == 2
    harness.client.versions.commits.create_async.assert_not_awaited()


def test_leader_paths_exclude_group_and_fleet_files() -> None:
    """Only files outside groups/ belong in a Leader commit."""
    assert leader_git.is_leader_path("local/cribl/groups.yml")
    assert leader_git.is_leader_path("local/cribl/fleet-mappings.yml")
    assert not leader_git.is_leader_path("groups/default/local/cribl/inputs.yml")


def test_status_ignores_only_exact_groups_metadata_and_keeps_conflicts() -> None:
    """Only the ordinary Leader metadata path is excluded, including from the digest."""
    path = vc._LEADER_METADATA_PATH
    clean = vc._status_summary({"modified": [path]}, ignore_groups_yml=True)
    assert clean["clean"]
    assert clean["changed_count"] == 0
    assert clean["ignored_paths"] == [path]
    assert clean["changed_paths_sha256"] == vc._status_summary({})["changed_paths_sha256"]
    changed = vc._status_summary({"modified": [path, "groups/one/local/cribl/groups.yml"]}, ignore_groups_yml=True)
    assert changed["changed_count"] == 1
    conflict = vc._status_summary({"conflicted": [path]}, ignore_groups_yml=True)
    assert not conflict["clean"]
    assert conflict["conflict_count"] == 1


@pytest.mark.parametrize(
    "invalid_path",
    [
        "",
        "   ",
        "a/" * 513,
        "local/cribl/inputs\n.yml",
        "local/\x00inputs.yml",
        "/local/cribl/inputs.yml",
        "local/cribl/",
        "local//inputs.yml",
        ".",
        "./local/cribl/inputs.yml",
        "../../local/cribl/groups.yml",
        "local/../inputs.yml",
        ".git/config",
        "local/.git/HEAD",
        "local/.GIT/config",
        r"local\cribl\inputs.yml",
        "*",
        "local/*.yml",
        "local/?.yml",
        "local/[a].yml",
        ":(top)local/inputs.yml",
        "--stat",
        "--all",
        "-p",
        "local/-flag.yml",
        "local/cribl/--all",
    ],
)
def test_validate_relative_git_path_rejects_unsafe_inputs(invalid_path: str) -> None:
    """Shared Git path validator should reject traversal, .git, globs, and leading dashes."""
    with pytest.raises(ValueError, match="relative file paths"):
        vc.validate_relative_git_path(invalid_path, scope="group")
    with pytest.raises(ValueError, match="relative Leader file paths"):
        vc.validate_relative_git_path(invalid_path, scope="leader")


def test_validate_relative_git_path_accepts_valid_paths_and_enforces_scope() -> None:
    """Valid relative paths are preserved; Leader scope still rejects groups/ paths."""
    assert vc.validate_relative_git_path("local/cribl/inputs.yml", scope="group") == "local/cribl/inputs.yml"
    assert vc.validate_relative_git_path("groups/default/local/cribl/inputs.yml", scope="group") == (
        "groups/default/local/cribl/inputs.yml"
    )
    assert vc.validate_relative_git_path("local/cribl/groups.yml", scope="leader") == "local/cribl/groups.yml"
    with pytest.raises(ValueError, match="Leader"):
        vc.validate_relative_git_path("groups/default/local/cribl/inputs.yml", scope="leader")


@pytest.mark.parametrize("bad_filename", ["../../local/cribl/groups.yml", "*", "--stat", ".git/config", ""])
async def test_group_git_diff_rejects_invalid_filename_before_api_call(
    monkeypatch: pytest.MonkeyPatch, bad_filename: str
) -> None:
    """Group diff must reject invalid filenames before opening any Cribl connection."""
    connect_mock = MagicMock(side_effect=AssertionError("connect_to_server must not be called"))
    monkeypatch.setattr(vc, "connect_to_server", connect_mock)
    with pytest.raises(ValueError, match="relative file paths"):
        await vc.collect_group_git_diff(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            filename=bad_filename,
        )
    connect_mock.assert_not_called()


@pytest.mark.parametrize("bad_filename", ["--stat", "-p", "local/-flag.yml", "../../local/cribl/groups.yml", "*"])
async def test_leader_git_diff_rejects_invalid_filename_before_api_call(
    monkeypatch: pytest.MonkeyPatch, bad_filename: str
) -> None:
    """Leader diff must reject leading-dash flags and unsafe paths before opening any Cribl connection."""
    connect_mock = MagicMock(side_effect=AssertionError("connect_to_server must not be called"))
    monkeypatch.setattr(vc, "connect_to_server", connect_mock)
    with pytest.raises(ValueError, match="Leader"):
        await vc.collect_leader_git_diff("test", filename=bad_filename)
    connect_mock.assert_not_called()


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize(
    "bad_files",
    [
        [],
        [f"local/cribl/file-{i}.yml" for i in range(101)],
        ["../../local/cribl/groups.yml", "*", "--all"],
        ["local/cribl/inputs.yml", "--stat"],
        [".git/config"],
    ],
)
async def test_group_commit_operations_reject_invalid_files_before_api_call(
    monkeypatch: pytest.MonkeyPatch,
    *,
    dry_run: bool,
    bad_files: list[str],
) -> None:
    """Group commit and commit-and-deploy must reject invalid files in both dry_run modes before connecting."""
    connect_mock = MagicMock(side_effect=AssertionError("connect_to_server must not be called"))
    monkeypatch.setattr(vc, "connect_to_server", connect_mock)
    with pytest.raises(ValueError, match=r"relative file paths"):
        await vc.commit_group_config(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            message="Commit test",
            files=bad_files,
            dry_run=dry_run,
            expected_plan_sha256="dummy" if not dry_run else None,
        )
    with pytest.raises(ValueError, match=r"relative file paths"):
        await vc.commit_and_deploy_group(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            message="Commit and deploy test",
            files=bad_files,
            dry_run=dry_run,
            expected_plan_sha256="dummy" if not dry_run else None,
        )
    connect_mock.assert_not_called()


async def test_group_commit_deduplicates_files_and_blocks_unpending_or_directory_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Group commit plans deduplicate valid pending paths and block unknown or directory paths."""
    state = _group_payload("default", product=ProductsCore.STREAM)
    harness = _Harness((ProductsCore.STREAM, state))
    extra_paths = [f"local/cribl/file-{i:02d}.yml" for i in range(30)]
    target_beyond_preview = extra_paths[-1]
    harness.changed_paths_by_group["default"] = extra_paths
    harness.diff_paths_by_group["default"] = [extra_paths[0], target_beyond_preview]
    _install_harness(monkeypatch, harness)

    # Deduplication and untruncated pending-path check (>25 files in Git status).
    planned = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Commit deduplicated",
        files=[target_beyond_preview, extra_paths[0], target_beyond_preview],
    )
    assert planned["plan"]["blocked_reasons"] == []
    assert planned["plan"]["files"] == [extra_paths[0], target_beyond_preview]
    result = await vc.commit_group_config(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        message="Commit deduplicated",
        files=[target_beyond_preview, extra_paths[0], target_beyond_preview],
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )
    assert result["status"] == "committed"
    harness.client.versions.commits.create_async.assert_awaited_once()
    assert harness.client.versions.commits.create_async.call_args.kwargs["files"] == [
        extra_paths[0],
        target_beyond_preview,
    ]

    # Reset and verify unpending file and directory prefix block both planning and execution.
    harness.client.versions.commits.create_async.reset_mock()
    state["git"]["localChanges"] = 1
    blocked_plan = (
        await vc.commit_group_config(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            message="Commit unknown",
            files=["local/cribl", "local/cribl/not-pending.yml"],
        )
    )["plan"]
    assert any("directory" in reason for reason in blocked_plan["blocked_reasons"])
    assert any("not-pending.yml" in reason for reason in blocked_plan["blocked_reasons"])
    with pytest.raises(ValueError, match="blocked"):
        await vc.commit_group_config(
            "test",
            product=ProductsCore.STREAM,
            group="default",
            message="Commit unknown",
            files=["local/cribl", "local/cribl/not-pending.yml"],
            dry_run=False,
            expected_plan_sha256=blocked_plan["plan_sha256"],
        )
    harness.client.versions.commits.create_async.assert_not_awaited()


async def test_refresh_target_falls_back_to_existing_target_when_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_refresh_target queries groups.get_async directly without listing and falls back on empty response."""
    state = _group_payload("default", product=ProductsCore.STREAM, committed="commit-1", deployed="commit-0")
    harness = _Harness((ProductsCore.STREAM, state))
    harness.client.groups.get_async = AsyncMock(return_value=_Counted())
    resolved = ResolvedControlPlane(
        server_name="test",
        config=CriblConfig(base_url="https://cribl.example.test", username="admin", password="secret"),
        client=harness.client,
        security=Security(bearer_auth="test-token"),
    )
    existing = vc.GroupTarget.from_payload(ProductsCore.STREAM, state)

    refreshed = await vc._refresh_target(resolved, existing)

    assert refreshed == existing
    harness.client.groups.list_async.assert_not_awaited()
    harness.client.groups.get_async.assert_awaited_once_with(
        product=ProductsCore.STREAM,
        id="default",
        fields=vc._GROUP_GIT_FIELDS,
        timeout_ms=resolved.config.timeout_ms,
    )


async def test_commit_and_deploy_all_refreshes_targets_directly_without_relisting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """commit_and_deploy_all must only list targets during planning, never inside commit or deploy loops."""
    harness = _Harness(
        (ProductsCore.STREAM, _group_payload("stream-a", product=ProductsCore.STREAM)),
        (ProductsCore.STREAM, _group_payload("stream-b", product=ProductsCore.STREAM)),
        (ProductsCore.EDGE, _group_payload("fleet-parent", product=ProductsCore.EDGE)),
        (ProductsCore.EDGE, _group_payload("fleet-child", product=ProductsCore.EDGE, inherits="fleet-parent")),
    )
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all("test", message="Deploy all")
    assert harness.client.groups.list_async.await_count == 2
    assert harness.client.groups.get_async.await_count == 0

    harness.client.groups.list_async.reset_mock()
    harness.client.groups.get_async.reset_mock()

    executed = await vc.commit_and_deploy_all(
        "test",
        message="Deploy all",
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    assert executed["status"] == "completed"
    # Only the single planning pass lists Stream + Edge; commit and post-deploy loops refresh by ID.
    assert harness.client.groups.list_async.await_count == 2
    assert harness.client.groups.get_async.await_count == 8
    assert harness.commit_order == ["stream-a", "stream-b", "fleet-parent", "fleet-child"]
    assert harness.deploy_order == ["stream-a", "stream-b", "fleet-parent", "fleet-child"]


async def test_build_all_plan_fetches_global_leader_status_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Planning must fetch global Leader Git status once and reuse it for Leader commit planning."""
    harness = _Harness(
        (ProductsCore.STREAM, _group_payload("stream-a", product=ProductsCore.STREAM)),
        (ProductsCore.EDGE, _group_payload("fleet-a", product=ProductsCore.EDGE)),
    )
    harness.global_extra_paths = ["local/cribl/auth/roles.yml"]
    harness.global_path_lines = {"local/cribl/auth/roles.yml": 3}
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all("test", message="Plan leader reuse", push=True)

    global_status_calls = [
        call for call in harness.client.versions.statuses.get_async.await_args_list if call.kwargs.get("server_url") is None
    ]
    assert len(global_status_calls) == 1
    assert planned["plan"]["leader_commit"]["action"] == "commit"
    assert planned["plan"]["leader_commit"]["files"] == ["local/cribl/auth/roles.yml"]
    assert planned["plan"]["leader_commit"]["added_lines"] == 3


def _concurrency_harness() -> tuple[list[tuple[ProductsCore, dict[str, Any]]], _Harness]:
    """Create a 12-target Stream+Edge harness for bounded concurrency tests."""
    groups: list[tuple[ProductsCore, dict[str, Any]]] = [
        (ProductsCore.STREAM, _group_payload(f"stream-{i:02d}", product=ProductsCore.STREAM)) for i in range(6)
    ]
    groups.append((ProductsCore.EDGE, _group_payload("edge-00", product=ProductsCore.EDGE)))
    groups.extend(
        (ProductsCore.EDGE, _group_payload(f"edge-{i:02d}", product=ProductsCore.EDGE, inherits="edge-00")) for i in range(1, 6)
    )
    return groups, _Harness(*groups)


async def test_collect_group_git_status_concurrent_reads_preserve_order_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """collect_group_git_status uses bounded concurrency, preserves sort order, and isolates per-target errors."""
    groups, harness = _concurrency_harness()
    _install_harness(monkeypatch, harness)

    active = 0
    max_conc = 0
    orig_status = harness._status

    async def _tracked_status(*, server_url: str | None = None, **kwargs: object) -> _Counted:
        nonlocal active, max_conc
        group_id = harness._scope_group(server_url)
        active += 1
        max_conc = max(max_conc, active)
        try:
            delay = 0.005 if group_id is None else 0.001 * (15 - int(group_id.rsplit("-", maxsplit=1)[-1]))
            await asyncio.sleep(delay)
            if group_id == "stream-03":
                msg = f"boom for {group_id}"
                raise RuntimeError(msg)
            return await orig_status(server_url=server_url, **kwargs)
        finally:
            active -= 1

    harness.client.versions.statuses.get_async = AsyncMock(side_effect=_tracked_status)

    status_result = await vc.collect_group_git_status("test")
    assert 1 < max_conc <= vc._DEFAULT_READ_CONCURRENCY
    expected_ids = sorted((product.value, str(payload["id"])) for product, payload in groups)
    actual_ids = [(item["target"]["product"], item["target"]["id"]) for item in status_result["targets"]]
    assert actual_ids == expected_ids
    failed = [item for item in status_result["targets"] if item["status"] == "error"]
    assert [item["target"]["id"] for item in failed] == ["stream-03"]
    assert len([item for item in status_result["targets"] if item["status"] == "ok"]) == len(groups) - 1


async def test_build_all_plan_concurrent_reads_preserve_plan_sha256(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_build_all_plan uses bounded concurrency and produces the exact same plan_sha256 as sequential reads."""
    _, harness = _concurrency_harness()
    _install_harness(monkeypatch, harness)

    active = 0
    max_conc = 0
    orig_status = harness._status
    orig_diff = harness._diff

    async def _tracked_status(*, server_url: str | None = None, **kwargs: object) -> _Counted:
        nonlocal active, max_conc
        group_id = harness._scope_group(server_url)
        active += 1
        max_conc = max(max_conc, active)
        try:
            delay = 0.005 if group_id is None else 0.001 * (15 - int(group_id.rsplit("-", maxsplit=1)[-1]))
            await asyncio.sleep(delay)
            return await orig_status(server_url=server_url, **kwargs)
        finally:
            active -= 1

    async def _tracked_diff(
        *,
        commit: str | None = None,
        filename: str | None = None,
        diff_line_limit: int | None = None,
        server_url: str | None = None,
        **_: object,
    ) -> _Counted:
        nonlocal active, max_conc
        active += 1
        max_conc = max(max_conc, active)
        try:
            await asyncio.sleep(0.003)
            return await orig_diff(
                commit=commit,
                filename=filename,
                diff_line_limit=diff_line_limit,
                server_url=server_url,
            )
        finally:
            active -= 1

    harness.client.versions.statuses.get_async = AsyncMock(side_effect=_tracked_status)
    harness.client.versions.commits.diff_async = AsyncMock(side_effect=_tracked_diff)

    concurrent_plan = (await vc.commit_and_deploy_all("test", message="Plan concurrent", push=True))["plan"]
    assert 1 < max_conc <= vc._DEFAULT_READ_CONCURRENCY

    monkeypatch.setattr(vc, "_DEFAULT_READ_CONCURRENCY", 1)
    active = 0
    max_conc = 0
    sequential_plan = (await vc.commit_and_deploy_all("test", message="Plan concurrent", push=True))["plan"]
    assert max_conc == 1
    assert concurrent_plan["plan_sha256"] == sequential_plan["plan_sha256"]
    assert concurrent_plan["targets"] == sequential_plan["targets"]


async def test_manifest_ancestor_preflight_reads_ancestors_concurrently_and_preserves_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """External Edge ancestor preflight fetches unique ancestors concurrently and keeps deterministic order."""
    harness = _Harness(
        (
            ProductsCore.EDGE,
            _group_payload("root-a", product=ProductsCore.EDGE, committed="c1", deployed="c1", local_changes=0),
        ),
        (
            ProductsCore.EDGE,
            _group_payload(
                "mid-a", product=ProductsCore.EDGE, committed="c1", deployed="c1", local_changes=0, inherits="root-a"
            ),
        ),
        (ProductsCore.EDGE, _group_payload("child-a", product=ProductsCore.EDGE, inherits="mid-a")),
        (
            ProductsCore.EDGE,
            _group_payload("root-b", product=ProductsCore.EDGE, committed="c1", deployed="c1", local_changes=0),
        ),
        (
            ProductsCore.EDGE,
            _group_payload(
                "mid-b", product=ProductsCore.EDGE, committed="c1", deployed="c1", local_changes=0, inherits="root-b"
            ),
        ),
        (ProductsCore.EDGE, _group_payload("child-b", product=ProductsCore.EDGE, inherits="mid-b")),
    )
    _install_harness(monkeypatch, harness)

    active = 0
    max_conc = 0
    orig_status = harness._status

    async def _delayed_status(*, server_url: str | None = None, **kwargs: object) -> _Counted:
        nonlocal active, max_conc
        group_id = harness._scope_group(server_url)
        if group_id in {"root-a", "mid-a", "root-b", "mid-b"}:
            active += 1
            max_conc = max(max_conc, active)
            try:
                await asyncio.sleep(0.01)
                return await orig_status(server_url=server_url, **kwargs)
            finally:
                active -= 1
        return await orig_status(server_url=server_url, **kwargs)

    harness.client.versions.statuses.get_async = AsyncMock(side_effect=_delayed_status)

    planned = await vc.commit_and_deploy_all(
        "test",
        product="edge",
        groups=["child-a", "child-b"],
        message="Plan subfleets",
    )

    assert max_conc > 1
    assert planned["plan"]["blocked_reasons"] == []
    assert [item["target"]["id"] for item in planned["plan"]["edge_ancestors"]] == [
        "root-a",
        "mid-a",
        "root-b",
        "mid-b",
    ]


@pytest.mark.parametrize("scope", ["leader", "group"])
@pytest.mark.parametrize("other_name", ["/dev/null", "local/cribl/renamed.yml"])
async def test_scoped_diff_excludes_unrelated_changes_before_paging_and_hashing(
    monkeypatch: pytest.MonkeyPatch, scope: str, other_name: str
) -> None:
    """Keep both sides of a scoped rename, and keep the group-wide pending guard."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    _install_harness(monkeypatch, harness)
    path = "local/cribl/inputs.yml"
    harness.global_extra_paths = [path]
    selected = {**_large_diff_file(path, lines=3), "newName": other_name}
    unrelated = _large_diff_file("local/cribl/unrelated.yml", lines=7)
    entries = [unrelated, selected]
    harness.client.versions.commits.diff_async = AsyncMock(return_value=_Counted({"diffJson": entries}))

    async def _read() -> dict[str, Any]:
        if scope == "leader":
            return await vc.collect_leader_git_diff("test", filename=path, diff_line_limit=1, line_offset=1)
        return await vc.collect_group_git_diff(
            "test", product=ProductsCore.STREAM, group="default", filename=path, diff_line_limit=1, line_offset=1
        )

    first = await _read()
    assert first["summary"]["file_count"] == first["diff_page"]["returned_files"] == 1
    assert first["summary"]["paths"] == [path if other_name == "/dev/null" else other_name]
    assert first["diff_page"]["total_lines"] == 3
    assert first["diff"]["items"][0]["diffJson"][0]["oldName"] == path
    assert first["diff_sha256"] == canonical_json_digest([selected])
    entries.pop(0)
    second = await _read()
    assert first["diff_sha256"] == second["diff_sha256"]
    if scope == "group":
        assert first["pending_diff_sha256"] != second["pending_diff_sha256"]


async def test_all_plan_blocks_push_only_conflicted_leader_without_duplicate_reasons(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A push-only all-target plan must block a conflicted Leader once while push=false stays unblocked."""
    settled = _group_payload("default", product=ProductsCore.STREAM, local_changes=0, deployed="commit-1")
    harness = _Harness((ProductsCore.STREAM, settled))
    harness.global_ahead = 1
    harness.global_conflicts = ["groups/other/local/cribl/inputs.yml"]
    _install_harness(monkeypatch, harness)

    push_plan = (await vc.commit_and_deploy_all("test", message="Push only", product="stream", push=True))["plan"]
    assert push_plan["targets"][0]["action"] == "noop"
    assert push_plan["leader_commit"]["action"] == "noop"
    assert push_plan["push_action"] == "push"
    assert push_plan["blocked_reasons"] == ["The Leader Git working tree contains conflicts."]
    with pytest.raises(ValueError, match="blocked"):
        await vc.commit_and_deploy_all(
            "test",
            message="Push only",
            product="stream",
            push=True,
            dry_run=False,
            expected_plan_sha256=push_plan["plan_sha256"],
        )
    assert harness.mutation_order == []

    local_plan = (await vc.commit_and_deploy_all("test", message="Push only", product="stream", push=False))["plan"]
    assert local_plan["push_action"] == "noop"
    assert local_plan["blocked_reasons"] == []


@pytest.mark.parametrize("scenario", ["dirty", "undeployed", "unreadable", "missing", "cycle"])
async def test_edge_ancestor_preflight_parity_between_single_target_and_manifest(
    monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    """Single-target and manifest Edge ancestor preflight must emit identical snapshots and blockers."""
    root = _group_payload(
        "root",
        product=ProductsCore.EDGE,
        local_changes=int(scenario == "dirty"),
        deployed="commit-0" if scenario == "undeployed" else "commit-1",
    )
    mid = _group_payload(
        "mid",
        product=ProductsCore.EDGE,
        local_changes=0,
        deployed="commit-1",
        inherits="child" if scenario == "cycle" else "root",
    )
    child = _group_payload("child", product=ProductsCore.EDGE, inherits="mid")
    groups = [(ProductsCore.EDGE, mid), (ProductsCore.EDGE, child)]
    if scenario != "missing":
        groups.insert(0, (ProductsCore.EDGE, root))
    harness = _Harness(*groups)
    _install_harness(monkeypatch, harness)
    if scenario == "unreadable":

        async def _status(*, server_url: str | None = None, **kwargs: object) -> _Counted:
            if harness._scope_group(server_url) == "root":
                msg = "Root status unavailable"
                raise RuntimeError(msg)
            return await harness._status(server_url=server_url, **kwargs)

        harness.client.versions.statuses.get_async.side_effect = _status

    async with vc.connect_to_server("test") as resolved:
        inventory = await vc._list_targets(resolved, (ProductsCore.EDGE,))
        edge_targets = {target.group_id: target for target in inventory}
        child_target = edge_targets["child"]
        single_ancestors, single_blocks = await vc._edge_ancestor_preflight(resolved, child_target)
        manifest_ancestors, manifest_blocks = await vc._manifest_ancestor_preflight(
            resolved, targets=[child_target], inventory=inventory
        )

    assert single_ancestors == manifest_ancestors
    assert single_blocks == manifest_blocks
    expected_fragments = {
        "dirty": "Edge ancestor 'root' has pending configuration",
        "undeployed": "Edge ancestor 'root' has pending configuration",
        "unreadable": "Cannot verify Edge ancestor 'root'",
        "missing": "Cannot inspect Edge ancestor 'root'",
        "cycle": "contains a cycle involving 'child'",
    }
    assert any(expected_fragments[scenario] in reason for reason in single_blocks)
    if scenario in {"dirty", "undeployed", "unreadable"}:
        assert [item["target"]["id"] for item in single_ancestors] == ["root", "mid"]


async def test_push_config_git_emits_canonical_leader_blocked_reason_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """push_config_git must report Leader Git blockers in canonical conflict/versioning/remote/behind order."""
    harness = _Harness()
    harness.global_ahead = 1
    harness.global_conflicts = ["local/cribl/settings.yml"]
    harness.versioning = False
    harness.remote = False
    harness.global_behind = 2
    _install_harness(monkeypatch, harness)

    planned = await vc.push_config_git("test")
    assert planned["plan"]["blocked_reasons"] == [
        "The Leader Git working tree contains conflicts.",
        "Git versioning is disabled for this Cribl Leader.",
        "No remote Git repository is configured for this Cribl Leader.",
        "The Leader branch is behind its remote; reconcile it before pushing.",
    ]


async def test_commit_and_deploy_all_skips_commit_loop_rereads_for_noop_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Noop targets without a committed Edge ancestor must trigger zero commit-loop re-reads."""
    harness = _Harness(
        (ProductsCore.STREAM, _group_payload("stream-changed", product=ProductsCore.STREAM, local_changes=1)),
        (
            ProductsCore.STREAM,
            _group_payload("stream-noop-a", product=ProductsCore.STREAM, local_changes=0, deployed="commit-1"),
        ),
        (
            ProductsCore.STREAM,
            _group_payload("stream-noop-b", product=ProductsCore.STREAM, local_changes=0, deployed="commit-1"),
        ),
        (ProductsCore.EDGE, _group_payload("edge-noop", product=ProductsCore.EDGE, local_changes=0, deployed="commit-1")),
    )
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all("test", message="Skip noop rereads", push=False)
    progress: list[dict[str, Any]] = []

    async def _progress(item: dict[str, Any]) -> None:
        progress.append(item)

    harness.client.groups.get_async.reset_mock()
    harness.client.versions.statuses.get_async.reset_mock()
    harness.client.versions.commits.diff_async.reset_mock()

    result = await vc.commit_and_deploy_all(
        "test",
        message="Skip noop rereads",
        push=False,
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
        progress_callback=_progress,
    )

    assert result["status"] == "completed"
    # groups.get_async is called only for stream-changed (commit loop + post-deploy verify), never for noop targets.
    get_ids = [call.kwargs["id"] for call in harness.client.groups.get_async.await_args_list]
    assert get_ids == ["stream-changed", "stream-changed"]
    # Scoped status and diff calls run once per target in _build_all_plan, and again only for stream-changed.
    status_groups = [
        harness._scope_group(call.kwargs.get("server_url"))
        for call in harness.client.versions.statuses.get_async.await_args_list
        if call.kwargs.get("server_url") is not None
    ]
    diff_groups = [
        harness._scope_group(call.kwargs.get("server_url"))
        for call in harness.client.versions.commits.diff_async.await_args_list
        if call.kwargs.get("server_url") is not None
    ]
    for noop_id in ("stream-noop-a", "stream-noop-b", "edge-noop"):
        assert status_groups.count(noop_id) == 1
        assert diff_groups.count(noop_id) == 1
    assert status_groups.count("stream-changed") == 2
    assert diff_groups.count("stream-changed") == 2

    commit_by_id = {item["target"]["id"]: item for item in result["commit_results"]}
    assert commit_by_id["stream-noop-a"]["status"] == "noop"
    assert commit_by_id["stream-noop-a"]["version"] == "commit-1"
    assert commit_by_id["stream-noop-a"]["commit"] is None
    assert commit_by_id["stream-noop-a"]["changes"] == {
        "changed_count": 0,
        "file_count": 0,
        "added_lines": 0,
        "deleted_lines": 0,
        "binary_file_count": 0,
        "too_big_file_count": 0,
        "changed_after_parent_commit": False,
    }
    assert [(item["group"], item["phase"], item["status"]) for item in progress] == [
        ("stream-noop-a", "commit", "noop"),
        ("stream-noop-b", "commit", "noop"),
        ("edge-noop", "commit", "noop"),
        ("stream-changed", "deploy", "deployed"),
    ]


async def test_commit_and_deploy_all_rereads_edge_descendants_and_gathers_status_concurrently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Edge descendants must re-read after a parent commit, and status must run concurrently with refresh and diff."""
    parent = _group_payload("parent", product=ProductsCore.EDGE, local_changes=1)
    child = _group_payload("child", product=ProductsCore.EDGE, local_changes=0, deployed="commit-1", inherits="parent")
    harness = _Harness((ProductsCore.EDGE, child), (ProductsCore.EDGE, parent))
    harness.inherit_versions_on_commit = {"parent": ["child"]}
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all("test", message="Edge gather", product="edge", push=False)
    in_flight: dict[str, set[str]] = {"parent": set(), "child": set()}
    peak_overlap: dict[str, int] = {"parent": 0, "child": 0}
    orig_get, orig_diff, orig_status = harness._get_group, harness._diff, harness._status

    async def _track(gid: str | None, kind: str, call: Callable[[], Awaitable[_Counted]]) -> _Counted:
        if gid in in_flight:
            in_flight[gid].add(kind)
            peak_overlap[gid] = max(peak_overlap[gid], len(in_flight[gid]))
        try:
            await asyncio.sleep(0.01)
            return await call()
        finally:
            if gid in in_flight:
                in_flight[gid].discard(kind)

    async def _tracked_get(*, product: ProductsCore, **kwargs: object) -> _Counted:
        group_id = str(kwargs["id"])
        return await _track(group_id, "get", lambda: orig_get(product=product, id=group_id))

    async def _tracked_diff(
        *,
        commit: str | None = None,
        filename: str | None = None,
        diff_line_limit: int | None = None,
        server_url: str | None = None,
        **_: object,
    ) -> _Counted:
        return await _track(
            harness._scope_group(server_url),
            "diff",
            lambda: orig_diff(
                commit=commit,
                filename=filename,
                diff_line_limit=diff_line_limit,
                server_url=server_url,
            ),
        )

    async def _tracked_status(*, server_url: str | None = None, **_: object) -> _Counted:
        return await _track(
            harness._scope_group(server_url),
            "status",
            lambda: orig_status(server_url=server_url),
        )

    harness.client.groups.get_async = AsyncMock(side_effect=_tracked_get)
    harness.client.versions.commits.diff_async = AsyncMock(side_effect=_tracked_diff)
    harness.client.versions.statuses.get_async = AsyncMock(side_effect=_tracked_status)

    result = await vc.commit_and_deploy_all(
        "test",
        message="Edge gather",
        product="edge",
        push=False,
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
    )

    assert result["status"] == "completed"
    assert harness.commit_order == ["parent"]
    assert harness.deploy_order == ["parent", "child"]
    assert peak_overlap["parent"] == 3
    assert peak_overlap["child"] == 3
    commit_by_id = {item["target"]["id"]: item for item in result["commit_results"]}
    assert commit_by_id["child"]["changes"]["changed_after_parent_commit"] is True


async def test_commit_and_deploy_all_batches_post_deploy_verification_with_bounded_concurrency_and_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Post-deploy verification must run concurrently up to _DEFAULT_READ_CONCURRENCY while preserving callback order."""
    target_ids = [f"stream-{i:02d}" for i in range(10)]
    harness = _Harness(*[(ProductsCore.STREAM, _group_payload(gid, product=ProductsCore.STREAM)) for gid in target_ids])
    _install_harness(monkeypatch, harness)

    planned = await vc.commit_and_deploy_all("test", message="Batch verify", product="stream", push=False)
    active = 0
    max_conc = 0
    orig_get = harness._get_group

    async def _tracked_get(*, product: ProductsCore, **kwargs: object) -> _Counted:
        nonlocal active, max_conc
        group_id = str(kwargs["id"])
        if len(harness.deploy_order) == len(target_ids):
            active += 1
            max_conc = max(max_conc, active)
            try:
                idx = int(group_id.rsplit("-", maxsplit=1)[-1])
                await asyncio.sleep(0.002 * (len(target_ids) - idx))
                if group_id == "stream-03":
                    msg = "verify read failed"
                    raise RuntimeError(msg)
                return await orig_get(product=product, id=group_id)
            finally:
                active -= 1
        return await orig_get(product=product, id=group_id)

    harness.client.groups.get_async = AsyncMock(side_effect=_tracked_get)
    progress: list[dict[str, Any]] = []

    async def _progress(item: dict[str, Any]) -> None:
        progress.append(item)

    result = await vc.commit_and_deploy_all(
        "test",
        message="Batch verify",
        product="stream",
        push=False,
        dry_run=False,
        expected_plan_sha256=planned["plan"]["plan_sha256"],
        progress_callback=_progress,
    )

    assert 1 < max_conc <= vc._DEFAULT_READ_CONCURRENCY
    assert harness.deploy_order == target_ids
    assert [item["target"]["id"] for item in result["deploy_results"]] == target_ids
    assert [item["group"] for item in progress] == target_ids
    assert result["status"] == "partial_failure"
    assert len(result["errors"]) == 1
    assert result["errors"][0]["phase"] == "verify"
    assert result["errors"][0]["target"]["id"] == "stream-03"
    deploy_by_id = {item["target"]["id"]: item for item in result["deploy_results"]}
    assert deploy_by_id["stream-03"]["control_plane_version_confirmed"] is None
    assert "verify read failed" in deploy_by_id["stream-03"]["verification_error"]["message"]
    assert all(deploy_by_id[gid]["control_plane_version_confirmed"] is True for gid in target_ids if gid != "stream-03")
    progress_by_id = {item["group"]: item for item in progress}
    assert (progress_by_id["stream-03"]["phase"], progress_by_id["stream-03"]["status"]) == ("verify", "failed")
    assert all(
        (progress_by_id[gid]["phase"], progress_by_id[gid]["status"]) == ("deploy", "deployed")
        for gid in target_ids
        if gid != "stream-03"
    )


async def test_collect_group_pending_diffs_lists_once_skips_status_refresh_and_captures_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """collect_group_pending_diffs lists once, skips refresh/status, and captures per-group errors."""
    groups = [
        _group_payload(f"fleet-{idx}", product=ProductsCore.EDGE, local_changes=1, deployed="commit-0") for idx in range(4)
    ]
    harness = _Harness(*((ProductsCore.EDGE, item) for item in groups))
    _install_harness(monkeypatch, harness)

    expected = await vc.collect_group_git_diff("test", product=ProductsCore.EDGE, group="fleet-0", compare_to="head")
    harness.client.groups.list_async.reset_mock()
    harness.client.groups.get_async.reset_mock()
    harness.client.versions.statuses.get_async.reset_mock()

    batched = await vc.collect_group_pending_diffs(
        "test",
        product=ProductsCore.EDGE,
        groups=["fleet-0", "fleet-1", "fleet-2", "fleet-3"],
    )
    assert list(batched) == ["fleet-0", "fleet-1", "fleet-2", "fleet-3"]
    assert batched["fleet-0"]["pending_diff_sha256"] == expected["pending_diff_sha256"]
    assert harness.client.groups.list_async.await_count == 1
    assert harness.client.groups.get_async.await_count == 0
    assert harness.client.versions.statuses.get_async.await_count == 0

    orig_diff = harness.client.versions.commits.diff_async.side_effect

    async def _flaky_diff(**kwargs: object) -> object:
        if "/m/fleet-2" in str(kwargs.get("server_url", "")):
            msg = "diff read failed"
            raise RuntimeError(msg)
        return await orig_diff(**kwargs)

    harness.client.versions.commits.diff_async = AsyncMock(side_effect=_flaky_diff)
    captured = await vc.collect_group_pending_diffs(
        "test",
        product=ProductsCore.EDGE,
        groups=["fleet-0", "missing-fleet", "fleet-2"],
        capture_errors=True,
    )
    assert list(captured) == ["fleet-0", "missing-fleet", "fleet-2"]
    assert captured["fleet-0"]["pending_diff_sha256"] == expected["pending_diff_sha256"]
    assert "error" in captured["missing-fleet"]
    assert "diff read failed" in captured["fleet-2"]["error"]["message"]


async def test_execute_prepared_commit_and_deploy_all_enforces_guards_without_rebuilding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """execute_prepared_commit_and_deploy_all enforces plan hash/blocked/push guards without rebuilding."""
    harness = _Harness(
        (ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM, local_changes=1, deployed="commit-0"))
    )
    _install_harness(monkeypatch, harness)

    build_calls = 0
    orig_build = vc._build_all_plan

    async def _counted_build(*args: Any, **kwargs: Any) -> tuple[dict[str, Any], list[vc.GroupTarget], dict[str, str]]:  # ruff: ignore[any-type]
        nonlocal build_calls
        build_calls += 1
        return await orig_build(*args, **kwargs)

    monkeypatch.setattr(vc, "_build_all_plan", _counted_build)

    async with vc.connect_to_server("test") as resolved:
        prepared = await vc.prepare_commit_and_deploy_all(
            resolved,
            message="Prepared rollout",
            product="stream",
            push=False,
        )
        assert build_calls == 1
        assert "default" in prepared.pending_diff_digests

        with pytest.raises(ValueError, match="expected_plan_sha256 is required"):
            await vc.execute_prepared_commit_and_deploy_all(resolved, prepared, expected_plan_sha256=None)

        with pytest.raises(ValueError, match="reviewed plan is stale"):
            await vc.execute_prepared_commit_and_deploy_all(resolved, prepared, expected_plan_sha256="wrong-hash")

        blocked_prepared = vc.PreparedAllPlan(
            plan={**prepared.plan, "blocked_reasons": ["blocked for test"]},
            targets=prepared.targets,
            reviewed_leader_files=prepared.reviewed_leader_files,
            message=prepared.message,
            effective=prepared.effective,
            push=prepared.push,
            stop_on_error=prepared.stop_on_error,
            pending_diff_digests=prepared.pending_diff_digests,
        )
        with pytest.raises(ValueError, match="Deployment plan is blocked"):
            await vc.execute_prepared_commit_and_deploy_all(
                resolved,
                blocked_prepared,
                expected_plan_sha256=str(blocked_prepared.plan["plan_sha256"]),
            )

        result = await vc.execute_prepared_commit_and_deploy_all(
            resolved,
            prepared,
            expected_plan_sha256=str(prepared.plan["plan_sha256"]),
        )
        assert build_calls == 1
        assert result["status"] == "completed"
        assert result["push"] == {"requested": False, "status": "not_requested"}
        assert harness.client.versions.commits.push_async.await_count == 0


@pytest.mark.parametrize(
    "sensitive_filename",
    [
        "local/cribl/auth/users.json",
        "local/cribl/auth/tokens.json",
        "local/cribl/auth",
        "LOCAL/CRIBL/AUTH/USERS.JSON",
        "local/cribl/secrets.yml",
        "local/cribl/secrets.json",
        "local/cribl/secrets/creds.yml",
        "local/cribl/git.yml",
        "local/cribl/certs/server.key",
        "local/cribl/certs/server.pem",
        "local/cribl/certs/bundle.p12",
        "local/cribl/certs/bundle.pfx",
        "local/cribl/certs/truststore.jks",
        "local/cribl/certs/SERVER.PEM",
    ],
)
async def test_leader_git_diff_rejects_sensitive_paths_before_api_call(
    monkeypatch: pytest.MonkeyPatch, sensitive_filename: str
) -> None:
    """Leader diff must block auth, secrets, Git credentials, and key/cert files before connecting."""
    connect_mock = MagicMock(side_effect=AssertionError("connect_to_server must not be called"))
    monkeypatch.setattr(vc, "connect_to_server", connect_mock)
    with pytest.raises(ValueError, match="Sensitive Leader auth, secrets, and credential files cannot be diffed"):
        await vc.collect_leader_git_diff("test", filename=sensitive_filename)
    connect_mock.assert_not_called()


def _diff_file_with_lines(path: str, contents: list[str]) -> dict[str, Any]:
    """Build one diffJson file entry with numbered diff lines."""
    return {
        "addedLines": len(contents),
        "deletedLines": 0,
        "isBinary": False,
        "isCombined": False,
        "isGitDiff": True,
        "isTooBig": False,
        "language": "yaml",
        "newName": path,
        "oldName": path,
        "blocks": [
            {
                "header": f"@@ -1,0 +1,{len(contents)} @@",
                "newStartLine": 1,
                "oldStartLine": 1,
                "lines": [
                    {"content": line, "type": "insert", "oldNumber": None, "newNumber": idx}
                    for idx, line in enumerate(contents, start=1)
                ],
            }
        ],
    }


async def test_group_git_diff_redacts_secrets_and_preserves_unredacted_hashes_and_pagination(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Group diffs scrub YAML, JSON, key=value, Bearer, URL, and PEM secrets without breaking hashes or paging."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    _install_harness(monkeypatch, harness)

    canaries = [
        "CANARY_GROUP_API_KEY_9d1e4b",
        "CANARY_YAML_PASSWORD_1a2b3c",
        "CANARY_JSON_TOKEN_4d5e6f",
        "CANARY_JSON_SECRET_7a8b9c",
        "CANARY_BEARER_JWT_0f1e2d",
        "CANARY_URL_PASS_3c4b5a",
        "CANARY_ENV_SECRET_6f7e8d",
        "CANARY_INLINE_PEM_BODY_112233",
        "CANARY_MULTILINE_PEM_BODY_445566",
    ]
    diff_lines = [
        "+  id: splunk_hec_dest",
        "+  host: ingest.example.test",
        "+  auth:",
        "+    disabled: false",
        f"+  apiKey: {canaries[0]}",
        f'+  password: "{canaries[1]}"',
        f'+  "token": "{canaries[2]}", "secret": "{canaries[3]}", "host": "keep.example.test"',
        f"+  Authorization: Bearer {canaries[4]}",
        f'+  headerValue: "Bearer {canaries[4]}"',
        f"+  remote: https://gituser:{canaries[5]}@git.example.test/cribl/config.git",
        f"+  query: https://api.example.test/ingest?api_key={canaries[6]}&source=cribl",
        f'+  "privateKey": "-----BEGIN RSA PRIVATE KEY-----\\n{canaries[7]}\\n-----END RSA PRIVATE KEY-----",',
        "+  privKey: |-",
        "+    -----BEGIN PRIVATE KEY-----",
        f"+    {canaries[8]}",
        "+    -----END PRIVATE KEY-----",
        "+  enabled: true",
    ]
    raw_files = [_diff_file_with_lines("local/cribl/outputs.yml", diff_lines)]
    expected_unredacted_sha = canonical_json_digest(raw_files)
    harness.client.versions.commits.diff_async = AsyncMock(return_value=_Counted({"diffJson": raw_files}))

    result = await vc.collect_group_git_diff(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        compare_to="head",
        filename="local/cribl/outputs.yml",
        diff_line_limit=100,
    )

    serialized = json.dumps(result)
    for canary in canaries:
        assert canary not in serialized

    returned_lines = [line["content"] for line in result["diff"]["items"][0]["diffJson"][0]["blocks"][0]["lines"]]
    assert returned_lines[0] == "+  id: splunk_hec_dest"
    assert returned_lines[1] == "+  host: ingest.example.test"
    assert returned_lines[2] == "+  auth:"
    assert returned_lines[3] == "+    disabled: false"
    assert returned_lines[4] == "+  apiKey: [REDACTED]"
    assert returned_lines[5] == '+  password: "[REDACTED]"'
    assert returned_lines[6] == '+  "token": "[REDACTED]", "secret": "[REDACTED]", "host": "keep.example.test"'
    assert returned_lines[7] == "+  Authorization: [REDACTED]"
    assert returned_lines[8] == '+  headerValue: "Bearer [REDACTED]"'
    assert returned_lines[9] == "+  remote: https://[REDACTED]@git.example.test/cribl/config.git"
    assert returned_lines[10] == "+  query: https://api.example.test/ingest?api_key=[REDACTED]&source=cribl"
    assert returned_lines[11] == '+  "privateKey": "[REDACTED]",'
    assert returned_lines[12] == "+  privKey: |-"
    assert returned_lines[13] == "+    [REDACTED]"
    assert returned_lines[14] == "+    [REDACTED]"
    assert returned_lines[15] == "+    [REDACTED]"
    assert returned_lines[16] == "+  enabled: true"

    # Original upstream diff objects remain unmutated and drive drift-guard hashes.
    assert result["diff_sha256"] == expected_unredacted_sha
    assert result["pending_diff_sha256"] == expected_unredacted_sha
    assert raw_files[0]["blocks"][0]["lines"][4]["content"] == f"+  apiKey: {canaries[0]}"

    # Paginating into the middle of a multi-line PEM block still redacts the key body.
    paged = await vc.collect_group_git_diff(
        "test",
        product=ProductsCore.STREAM,
        group="default",
        compare_to="head",
        filename="local/cribl/outputs.yml",
        diff_line_limit=3,
        line_offset=14,
    )
    paged_serialized = json.dumps(paged)
    assert canaries[8] not in paged_serialized
    paged_lines = paged["diff"]["items"][0]["diffJson"][0]["blocks"][0]["lines"]
    assert [line["newNumber"] for line in paged_lines] == [15, 16, 17]
    assert [line["content"] for line in paged_lines] == ["+    [REDACTED]", "+    [REDACTED]", "+  enabled: true"]


async def test_leader_git_diff_allows_non_sensitive_files_and_redacts_incidental_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-sensitive Leader diffs like groups.yml remain readable with incidental secrets redacted."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    harness.global_dirty = True
    _install_harness(monkeypatch, harness)

    canary = "CANARY_LEADER_SECRET_TOKEN_8f3a2c"
    raw_files = [
        _diff_file_with_lines(
            "local/cribl/groups.yml",
            [
                "+default:",
                "+  configVersion: abc1234",
                f"+  authToken: {canary}",
            ],
        )
    ]
    expected_sha = canonical_json_digest(raw_files)
    harness.client.versions.commits.diff_async = AsyncMock(return_value=_Counted({"diffJson": raw_files}))

    result = await vc.collect_leader_git_diff("test", filename="local/cribl/groups.yml", diff_line_limit=100)

    assert canary not in json.dumps(result)
    assert result["diff_sha256"] == expected_sha
    lines = [line["content"] for line in result["diff"]["items"][0]["diffJson"][0]["blocks"][0]["lines"]]
    assert lines == ["+default:", "+  configVersion: abc1234", "+  authToken: [REDACTED]"]


def test_bounded_diff_json_quoted_redaction_avoids_backtracking_and_handles_escapes() -> None:
    """Quoted JSON redaction stays linear on unclosed escaped strings and redacts escaped quotes."""
    unclosed_escaped = '+  "secret": "' + "\\a" * 500
    escaped_double = '+  "apiKey": "before\\"CANARY_ESC_1\\"after", "host": "keep.example.test"'
    escaped_single = "+  'password': 'before\\'CANARY_ESC_2\\'after', 'secret': ''"
    raw_files = [_diff_file_with_lines("local/cribl/outputs.yml", [unclosed_escaped, escaped_double, escaped_single])]

    diff, _ = bounded_diff(raw_files, line_limit=10, line_offset=0)
    returned = [line["content"] for line in diff["items"][0]["diffJson"][0]["blocks"][0]["lines"]]

    assert returned[0] == unclosed_escaped
    assert returned[1] == '+  "apiKey": "[REDACTED]", "host": "keep.example.test"'
    assert returned[2] == "+  'password': '[REDACTED]', 'secret': ''"
