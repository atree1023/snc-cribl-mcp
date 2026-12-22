"""Unit tests for whole group/fleet sync workflows."""

import asyncio
import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security

import snc_cribl_mcp.operations.group_sync as group_sync_module
import snc_cribl_mcp.operations.sync as sync_module
from snc_cribl_mcp.client import cribl_client
from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.operations.sync import ResolvedGroupSelector


def _group(group_id: str) -> ResolvedGroupSelector:
    return ResolvedGroupSelector(selector=group_id, group_id=group_id, matched_by="id")


def _make_stub_pair() -> tuple[SimpleNamespace, SimpleNamespace]:
    return (
        SimpleNamespace(server_name="source", config=SimpleNamespace(timeout_ms=1000), client=object()),
        SimpleNamespace(server_name="target", config=SimpleNamespace(timeout_ms=1000), client=object()),
    )


def _patch_stub_server_pair(monkeypatch: pytest.MonkeyPatch) -> tuple[SimpleNamespace, SimpleNamespace]:
    pair = _make_stub_pair()

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield pair

    monkeypatch.setattr(group_sync_module, "connect_server_pair", _pair)
    return pair


def test_coerce_content_kinds_validates_and_deduplicates() -> None:
    """Content kind parsing should preserve order and reject unknown values."""
    assert group_sync_module._coerce_content_kinds(["sources", "routes", "sources"]) == ("sources", "routes")
    with pytest.raises(ValueError, match="Unsupported group content kind"):
        group_sync_module._coerce_content_kinds(["nope"])


async def test_replicate_group_config_copies_group_then_contents(monkeypatch: pytest.MonkeyPatch) -> None:
    """The group workflow should resolve the source and copy sections in requested order."""
    pair = _patch_stub_server_pair(monkeypatch)
    resolve_group = AsyncMock(return_value=SimpleNamespace(group_id="default"))

    async def _copy_resource(kind: str, _source: str, _target: str, **_kwargs: object) -> dict[str, object]:
        return {"resource_kind": kind, "copied_count": 1}

    copy_resource = AsyncMock(side_effect=_copy_resource)

    monkeypatch.setattr(group_sync_module, "_resolve_group_selector", resolve_group)
    monkeypatch.setattr(group_sync_module, "copy_resource_config", copy_resource)

    result = await group_sync_module.replicate_group_config(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="Default Worker Group",
        content_kinds=["variables", "sources", "routes"],
    )

    assert result["copied_count"] == 4
    assert result["group_id"] == "default"
    assert list(result["content_results"]) == ["variables", "sources", "routes"]
    assert [call.args[0] for call in copy_resource.await_args_list] == ["groups", "variables", "sources", "routes"]
    assert copy_resource.await_args_list[0].kwargs["_server_pair"] == pair
    assert copy_resource.await_args_list[1].kwargs["group_id"] == "default"
    assert copy_resource.await_args_list[1].kwargs["target_group_id"] == "default"
    assert copy_resource.await_args_list[1].kwargs["_server_pair"] == pair


async def test_replicate_group_config_rejects_group_level_rename(monkeypatch: pytest.MonkeyPatch) -> None:
    """Group settings copy should reject target ids that differ from the source id."""
    _patch_stub_server_pair(monkeypatch)
    monkeypatch.setattr(
        group_sync_module,
        "_resolve_group_selector",
        AsyncMock(side_effect=[_group("default"), _group("renamed")]),
    )

    with pytest.raises(ValueError, match="different target group id"):
        await group_sync_module.replicate_group_config(
            "source",
            "target",
            product=ProductsCore.STREAM,
            source_group="default",
            target_group="renamed",
        )


async def test_replicate_group_config_allows_target_selector_that_resolves_to_same_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Group-level copy should compare resolved target IDs, not raw selector text."""
    _patch_stub_server_pair(monkeypatch)
    copy_resource = AsyncMock(return_value={"copied_count": 1})

    monkeypatch.setattr(
        group_sync_module,
        "_resolve_group_selector",
        AsyncMock(side_effect=[_group("default"), _group("default")]),
    )
    monkeypatch.setattr(group_sync_module, "copy_resource_config", copy_resource)

    result = await group_sync_module.replicate_group_config(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
        target_group="Default Worker Group",
        content_kinds=["sources"],
    )

    assert result["target_group_selector"] == "Default Worker Group"
    assert result["target_group_id"] == "default"
    assert [call.args[0] for call in copy_resource.await_args_list] == ["groups", "sources"]
    assert copy_resource.await_args_list[1].kwargs["target_group_id"] == "Default Worker Group"


async def test_resolve_target_group_id_uses_target_selector(monkeypatch: pytest.MonkeyPatch) -> None:
    """Target group selectors should be resolved on the target leader when provided."""
    source_client, target_client = _make_stub_pair()
    resolve_group = AsyncMock(side_effect=[_group("source-id"), _group("target-id")])
    monkeypatch.setattr(group_sync_module, "_resolve_group_selector", resolve_group)
    result = await group_sync_module._prepare_group_sync(
        "source",
        "target",
        server_pair=(source_client, target_client),  # ty: ignore[invalid-argument-type]
        source_group="Source Workers",
        target_group="Target Workers",
        product=ProductsCore.STREAM,
        content_kinds=None,
        include_group_settings=True,
    )
    assert result.target_group_id == "target-id"
    resolve_group.assert_any_await(target_client, selector="Target Workers", product=ProductsCore.STREAM)


async def test_replicate_group_config_can_skip_group_settings_and_append_only_routes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Group setting copies are optional, and append mode should only apply to routes."""
    _patch_stub_server_pair(monkeypatch)
    copy_resource = AsyncMock(return_value={"copied_count": 1})

    monkeypatch.setattr(group_sync_module, "_resolve_group_selector", AsyncMock(return_value=_group("default")))
    monkeypatch.setattr(group_sync_module, "copy_resource_config", copy_resource)

    result = await group_sync_module.replicate_group_config(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
        content_kinds=["sources", "routes"],
        include_group_settings=False,
        append_routes=True,
    )

    assert result["group_result"] is None
    assert [call.args[0] for call in copy_resource.await_args_list] == ["sources", "routes"]
    assert copy_resource.await_args_list[0].kwargs["append_routes"] is False
    assert copy_resource.await_args_list[1].kwargs["append_routes"] is True


def test_default_group_content_kinds_lock_expected_replication_order() -> None:
    """Default replication order should keep dependency-like resources first."""
    assert group_sync_module._coerce_content_kinds(None) == (
        "variables",
        "breakers",
        "lookups",
        "destinations",
        "pipelines",
        "sources",
        "routes",
    )


async def test_validate_group_config_reports_per_section_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validation should preserve errors for one content section without hiding the rest."""
    _patch_stub_server_pair(monkeypatch)

    async def _validate(kind: str, _source: str, _target: str, **_kwargs: object) -> dict[str, object]:
        if kind == "lookups":
            msg = "target lookup endpoint unavailable"
            raise RuntimeError(msg)
        return {"resource_kind": kind, "in_sync": True}

    monkeypatch.setattr(
        group_sync_module, "_resolve_group_selector", AsyncMock(return_value=SimpleNamespace(group_id="default"))
    )
    monkeypatch.setattr(group_sync_module, "validate_resource_sync", _validate)

    result = await group_sync_module.validate_group_config_sync(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
        content_kinds=["sources", "lookups"],
    )

    assert result["in_sync"] is False
    assert result["content_results"]["sources"]["in_sync"] is True
    assert result["content_results"]["lookups"]["error"]["message"] == "target lookup endpoint unavailable"


async def test_validate_group_config_reports_group_level_target_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validation should report unsupported group-level target ID drift."""
    _patch_stub_server_pair(monkeypatch)
    validate_resource = AsyncMock(return_value={"resource_kind": "sources", "in_sync": True})

    monkeypatch.setattr(
        group_sync_module,
        "_resolve_group_selector",
        AsyncMock(side_effect=[_group("default"), _group("renamed")]),
    )
    monkeypatch.setattr(group_sync_module, "validate_resource_sync", validate_resource)

    result = await group_sync_module.validate_group_config_sync(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
        target_group="renamed",
        content_kinds=["sources"],
    )

    assert result["in_sync"] is False
    assert result["group_result"]["error"] == "Group-level validation to a different target group id is not supported yet."
    assert result["content_results"]["sources"]["in_sync"] is True


async def test_validate_group_config_can_skip_group_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Group validation should support content-only comparisons."""
    _patch_stub_server_pair(monkeypatch)
    validate_resource = AsyncMock(return_value={"resource_kind": "sources", "in_sync": True})

    monkeypatch.setattr(
        group_sync_module,
        "_resolve_group_selector",
        AsyncMock(side_effect=[_group("source-id"), _group("target-id")]),
    )
    monkeypatch.setattr(group_sync_module, "validate_resource_sync", validate_resource)

    result = await group_sync_module.validate_group_config_sync(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="source-id",
        target_group="target-id",
        content_kinds=["sources"],
        include_group_settings=False,
    )

    assert result["in_sync"] is True
    assert result["group_result"] is None
    assert result["target_group_id"] == "target-id"
    validate_resource.assert_awaited_once()


@pytest.mark.parametrize("mode", ["single", "batch", "whole_group", "changed_batch"])
async def test_group_copy_patch_preserves_fresh_target_state(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    """Exercise the installed SDK request encoder for both cross-Leader entry points."""
    managed = {
        "configVersion": "bbbbbbb",
        "deployingWorkerCount": 0,
        "ephemeralCount": 7,
        "workerCount": 4,
        "incompatibleWorkerCount": 1,
        "lookupDeployments": [{"context": "local", "lookups": [{"file": "x.csv", "deployedVersion": "v1"}]}],
        "cloud": {"provider": "aws", "region": "west"},
        "onPrem": False,
        "provisioned": True,
    }
    target = {"id": "default", "description": "before", "streamtags": ["old"], **managed}
    source = {
        "id": "default",
        "description": "after",
        "streamtags": [],
        "workerRemoteAccess": False,
        "configVersion": "aaaaaaa",
        "workerCount": 42,
        "onPrem": True,
        "lookupDeployments": [],
    }
    writes: list[dict[str, Any]] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        single = request.url.path.endswith("/groups/default")
        if request.method == "PATCH":
            assert single
            assert request.url.host == "target.invalid"
            writes.append(json.loads(request.content))
            items = writes
        else:
            assert request.method == "GET"
            item = source if request.url.host == "source.invalid" else target
            if item is target and not single:
                item = {**item, "workerCount": 3, "configVersion": "ccccccc"}
            if item is target and single and mode == "changed_batch":
                item = {**item, "description": "external change"}
            items = [] if request.url.params.get("offset", "0") != "0" else [item]
        return httpx.Response(200, json={"items": items, "count": len(items)})

    @asynccontextmanager
    async def _connect(name: str) -> AsyncGenerator[cribl_client.ResolvedControlPlane]:
        config = CriblConfig(url=f"https://{name}.invalid", username="test", password="test")
        security = Security(bearer_auth="mock")
        async with (
            httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
            CriblControlPlane(server_url=config.base_url_str, security=security, async_client=http_client) as client,
        ):
            yield cribl_client.ResolvedControlPlane(name, config, client, security)

    monkeypatch.setattr(cribl_client, "connect_to_server", _connect)
    if mode == "whole_group":
        result = await group_sync_module.replicate_group_config(
            "source", "target", product=ProductsCore.STREAM, source_group="default", content_kinds=[], validate_after=False
        )
    else:
        item_id = "default" if mode == "single" else None
        plan = await sync_module.copy_resource_config(
            "groups", "source", "target", product=ProductsCore.STREAM, item_id=item_id, validate_after=False, dry_run=True
        )
        assert not writes
        result = await sync_module.copy_resource_config(
            "groups",
            "source",
            "target",
            product=ProductsCore.STREAM,
            item_id=item_id,
            validate_after=False,
            expected_plan_sha256=plan["plan_sha256"],
        )
    if mode == "changed_batch":
        assert not writes
        assert result["failed_count"] == 1
        return
    assert result["copied_count"] == 1, result
    assert writes == [{"id": "default", "description": "after", "streamtags": [], "workerRemoteAccess": False, **managed}]


@pytest.mark.parametrize("explicit_target", [False, True])
async def test_validation_reuses_resolved_selectors_only_for_one_call(
    monkeypatch: pytest.MonkeyPatch, *, explicit_target: bool
) -> None:
    """Each validation reads both inventories once even with several content kinds."""

    @asynccontextmanager
    async def _connect(name: str) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(server_name=name, config=SimpleNamespace(timeout_ms=1000), client=name)

    discoveries: list[str] = []

    async def _list(client: str, kind: str, **kwargs: object) -> list[dict[str, str]]:
        if kind == "groups":
            discoveries.append(client)
            return [{"id": "default", "name": f"{client} group"}]
        assert kwargs["group_id"] == "default"
        return []

    monkeypatch.setattr(cribl_client, "connect_to_server", _connect)
    monkeypatch.setattr(sync_module, "list_resource", _list)
    monkeypatch.setattr(sync_module, "get_resource", AsyncMock(return_value={"id": "default"}))
    for _ in range(2):
        result = await group_sync_module.validate_group_config_sync(
            "source",
            "target",
            product=ProductsCore.EDGE,
            source_group="source group",
            target_group="target group" if explicit_target else None,
        )
        assert result["in_sync"] is True, result
        assert len(result["content_results"]) == 7
        assert result["content_results"]["sources"]["source_group"]["matched_by"] == "name"
        assert result["content_results"]["routes"]["target_group"]["matched_by"] == ("name" if explicit_target else "id")
    assert discoveries == ["source", "target", "source", "target"]


async def test_validate_group_config_runs_sections_concurrently_and_preserves_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validation should run group settings and content kinds concurrently while preserving key order and error isolation."""
    _patch_stub_server_pair(monkeypatch)
    monkeypatch.setattr(
        group_sync_module,
        "_resolve_group_selector",
        AsyncMock(side_effect=[_group("default"), _group("default")]),
    )

    requested_kinds = ("variables", "breakers", "lookups", "destinations", "pipelines", "sources", "routes")
    active_content = 0
    max_active_content = 0
    overlap_ready = asyncio.Event()
    started_sections: set[str] = set()

    async def _validate(kind: str, _source: str, _target: str, **_kwargs: object) -> dict[str, object]:
        nonlocal active_content, max_active_content
        started_sections.add(kind)
        if kind != "groups":
            active_content += 1
            max_active_content = max(max_active_content, active_content)
        if "groups" in started_sections and active_content >= 2:
            overlap_ready.set()
        try:
            await asyncio.wait_for(overlap_ready.wait(), timeout=1.0)
            if kind == "lookups":
                msg = "lookup read failed"
                raise RuntimeError(msg)
            # Finish earlier kinds later to verify output key ordering is preserved.
            if kind in requested_kinds:
                await asyncio.sleep((len(requested_kinds) - requested_kinds.index(kind)) * 0.002)
            return {"resource_kind": kind, "in_sync": True}
        finally:
            if kind != "groups":
                active_content -= 1

    monkeypatch.setattr(group_sync_module, "validate_resource_sync", _validate)

    result = await group_sync_module.validate_group_config_sync(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
        content_kinds=requested_kinds,
    )

    assert result["in_sync"] is False
    assert result["group_result"] == {"resource_kind": "groups", "in_sync": True}
    assert tuple(result["content_results"]) == requested_kinds
    assert result["content_results"]["lookups"]["error"]["message"] == "lookup read failed"
    assert all(result["content_results"][kind]["in_sync"] is True for kind in requested_kinds if kind != "lookups")
    assert max_active_content >= 2
    assert max_active_content <= group_sync_module._GROUP_VALIDATION_CONCURRENCY


def _install_instrumented_empty_group_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> dict[str, Any]:
    """Install a mock HTTP transport + SDK client counter for an empty default Stream group."""
    stats: dict[str, Any] = {
        "client_creations": 0,
        "api_calls": [],
        "group_list_calls": 0,
    }
    group_payload = {"id": "default", "description": "Default Worker Group", "streamtags": []}

    def _handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        is_pagination_probe = request.url.params.get("offset", "0") != "0"
        if not is_pagination_probe:
            stats["api_calls"].append((request.method, request.url.host, path))
        if path.endswith("/products/stream/groups"):
            if not is_pagination_probe:
                stats["group_list_calls"] += 1
            items = [] if is_pagination_probe else [group_payload]
            return httpx.Response(200, json={"items": items, "count": len(items)})
        if path.endswith("/products/stream/groups/default"):
            return httpx.Response(200, json={"items": [group_payload], "count": 1})
        return httpx.Response(200, json={"items": [], "count": 0})

    @asynccontextmanager
    async def _connect(name: str) -> AsyncGenerator[cribl_client.ResolvedControlPlane]:
        config = CriblConfig(url=f"https://{name}.invalid", username="test", password="test")
        security = Security(bearer_auth="mock")
        stats["client_creations"] += 1
        async with (
            httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
            CriblControlPlane(server_url=config.base_url_str, security=security, async_client=http_client) as client,
        ):
            yield cribl_client.ResolvedControlPlane(name, config, client, security)

    monkeypatch.setattr(cribl_client, "connect_to_server", _connect)
    return stats


async def test_validate_group_config_instrumented_empty_group_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validation on an empty default Stream group should make 18 API calls, 2 group lists, and 2 clients."""
    stats = _install_instrumented_empty_group_transport(monkeypatch)

    result = await group_sync_module.validate_group_config_sync(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
    )

    assert result["in_sync"] is True
    assert tuple(result["content_results"]) == group_sync_module.DEFAULT_GROUP_CONTENT_KINDS
    assert stats["client_creations"] == 2
    assert stats["group_list_calls"] == 2
    assert len(stats["api_calls"]) == 18


async def test_replicate_group_config_instrumented_empty_group_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replication on an empty default Stream group should make 18 API calls, 2 group lists, and 2 clients in order."""
    stats = _install_instrumented_empty_group_transport(monkeypatch)

    result = await group_sync_module.replicate_group_config(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
    )

    assert result["copied_count"] == 0
    assert result["failed_count"] == 0
    assert tuple(result["content_results"]) == group_sync_module.DEFAULT_GROUP_CONTENT_KINDS
    assert stats["client_creations"] == 2
    assert stats["group_list_calls"] == 2
    assert len(stats["api_calls"]) == 18


async def test_replicate_group_config_resolves_target_once_after_group_creation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Replication should resolve a newly created target group once and reuse it with shared clients across all kinds."""
    source_client, target_client = _make_stub_pair()
    pair = (source_client, target_client)
    target_created = False
    resolved_calls: list[tuple[object, str | None]] = []
    copy_calls: list[tuple[str, dict[str, object]]] = []

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield pair

    async def _resolve(
        resolved: object,
        *,
        selector: str | None,
        product: ProductsCore | None,
    ) -> ResolvedGroupSelector:
        assert product == ProductsCore.STREAM
        resolved_calls.append((resolved, selector))
        if resolved is target_client and not target_created:
            msg = "Target group does not exist yet"
            raise ValueError(msg)
        return _group(selector or "default")

    async def _copy(kind: str, _source: str, _target: str, **kwargs: object) -> dict[str, object]:
        nonlocal target_created
        copy_calls.append((kind, kwargs))
        if kind == "groups":
            target_created = True
        return {"resource_kind": kind, "copied_count": 1}

    monkeypatch.setattr(group_sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(group_sync_module, "_resolve_group_selector", _resolve)
    monkeypatch.setattr(group_sync_module, "copy_resource_config", _copy)

    result = await group_sync_module.replicate_group_config(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="new-group",
    )

    assert result["group_id"] == "new-group"
    assert result["target_group_id"] == "new-group"
    assert resolved_calls == [(source_client, "new-group"), (target_client, "new-group")]
    assert [kind for kind, _ in copy_calls] == ["groups", *group_sync_module.DEFAULT_GROUP_CONTENT_KINDS]
    assert copy_calls[0][1]["_server_pair"] == pair
    expected_groups = (_group("new-group"), _group("new-group"))
    for _kind, kwargs in copy_calls[1:]:
        assert kwargs["_server_pair"] == pair
        assert kwargs["_resolved_groups"] == expected_groups
