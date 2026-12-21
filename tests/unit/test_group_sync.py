"""Unit tests for whole group/fleet sync workflows."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from cribl_control_plane.models.productscore import ProductsCore

import snc_cribl_mcp.operations.group_sync as group_sync_module
import snc_cribl_mcp.operations.sync as sync_module


def test_coerce_content_kinds_validates_and_deduplicates() -> None:
    """Content kind parsing should preserve order and reject unknown values."""
    assert group_sync_module._coerce_content_kinds(["sources", "routes", "sources"]) == ("sources", "routes")
    with pytest.raises(ValueError, match="Unsupported group content kind"):
        group_sync_module._coerce_content_kinds(["nope"])


@pytest.mark.asyncio
async def test_replicate_group_config_copies_group_then_contents(monkeypatch: pytest.MonkeyPatch) -> None:
    """The group workflow should resolve the source and copy sections in requested order."""

    @asynccontextmanager
    async def _source(_server: str) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(server_name="source", config=SimpleNamespace(timeout_ms=1000), client=object())

    resolve_group = AsyncMock(return_value=SimpleNamespace(group_id="default"))

    async def _copy_resource(kind: str, _source: str, _target: str, **_kwargs: object) -> dict[str, object]:
        return {"resource_kind": kind, "copied_count": 1}

    copy_resource = AsyncMock(side_effect=_copy_resource)

    monkeypatch.setattr(group_sync_module, "connect_to_server", _source)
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
    assert copy_resource.await_args_list[1].kwargs["group_id"] == "default"
    assert copy_resource.await_args_list[1].kwargs["target_group_id"] == "default"


@pytest.mark.asyncio
async def test_replicate_group_config_rejects_group_level_rename(monkeypatch: pytest.MonkeyPatch) -> None:
    """Group settings copy should reject target ids that differ from the source id."""
    monkeypatch.setattr(group_sync_module, "_resolve_group_id", AsyncMock(return_value="default"))
    monkeypatch.setattr(group_sync_module, "_resolve_target_group_id", AsyncMock(return_value="renamed"))

    with pytest.raises(ValueError, match="different target group id"):
        await group_sync_module.replicate_group_config(
            "source",
            "target",
            product=ProductsCore.STREAM,
            source_group="default",
            target_group="renamed",
        )


@pytest.mark.asyncio
async def test_replicate_group_config_allows_target_selector_that_resolves_to_same_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Group-level copy should compare resolved target IDs, not raw selector text."""
    copy_resource = AsyncMock(return_value={"copied_count": 1})

    monkeypatch.setattr(group_sync_module, "_resolve_group_id", AsyncMock(return_value="default"))
    monkeypatch.setattr(group_sync_module, "_resolve_target_group_id", AsyncMock(return_value="default"))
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


@pytest.mark.asyncio
async def test_resolve_target_group_id_uses_target_selector(monkeypatch: pytest.MonkeyPatch) -> None:
    """Target group selectors should be resolved on the target leader when provided."""
    resolve_group = AsyncMock(return_value="target-id")
    monkeypatch.setattr(group_sync_module, "_resolve_group_id", resolve_group)

    result = await group_sync_module._resolve_target_group_id(
        "target",
        target_group="Target Workers",
        source_group_id="source-id",
        product=ProductsCore.STREAM,
    )

    assert result == "target-id"
    resolve_group.assert_awaited_once_with("target", "Target Workers", ProductsCore.STREAM)


@pytest.mark.asyncio
async def test_replicate_group_config_can_skip_group_settings_and_append_only_routes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Group setting copies are optional, and append mode should only apply to routes."""
    copy_resource = AsyncMock(return_value={"copied_count": 1})

    monkeypatch.setattr(group_sync_module, "_resolve_group_id", AsyncMock(return_value="default"))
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


@pytest.mark.asyncio
async def test_validate_group_config_reports_per_section_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validation should preserve errors for one content section without hiding the rest."""

    @asynccontextmanager
    async def _source(_server: str) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(server_name="source", config=SimpleNamespace(timeout_ms=1000), client=object())

    async def _validate(kind: str, _source: str, _target: str, **_kwargs: object) -> dict[str, object]:
        if kind == "lookups":
            msg = "target lookup endpoint unavailable"
            raise RuntimeError(msg)
        return {"resource_kind": kind, "in_sync": True}

    monkeypatch.setattr(group_sync_module, "connect_to_server", _source)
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


@pytest.mark.asyncio
async def test_validate_group_config_reports_group_level_target_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validation should report unsupported group-level target ID drift."""
    validate_resource = AsyncMock(return_value={"resource_kind": "sources", "in_sync": True})

    monkeypatch.setattr(group_sync_module, "_resolve_group_id", AsyncMock(return_value="default"))
    monkeypatch.setattr(group_sync_module, "_resolve_target_group_id", AsyncMock(return_value="renamed"))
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


@pytest.mark.asyncio
async def test_validate_group_config_can_skip_group_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Group validation should support content-only comparisons."""
    validate_resource = AsyncMock(return_value={"resource_kind": "sources", "in_sync": True})

    monkeypatch.setattr(group_sync_module, "_resolve_group_id", AsyncMock(return_value="source-id"))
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


def _not_found_error(url: str) -> httpx.HTTPStatusError:
    """Build an httpx 404 status error matching resource lookup misses."""
    request = httpx.Request("GET", url)
    response = httpx.Response(404, request=request)
    return httpx.HTTPStatusError("Not Found", request=request, response=response)


@pytest.mark.asyncio
async def test_validate_group_config_sync_baseline_reuses_clients_and_resolved_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validating an empty default Stream group should use 2 clients, 2 GET /groups calls, and 18 API calls."""
    client_creations = 0
    api_calls: list[tuple[str, str, str]] = []
    clients: dict[object, str] = {}

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        nonlocal client_creations
        client_creations += 1
        client = object()
        clients[client] = server
        yield SimpleNamespace(server_name=server, config=SimpleNamespace(timeout_ms=1000), client=client)

    @asynccontextmanager
    async def _fail_pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        msg = "validate_resource_sync should reuse shared clients instead of calling connect_server_pair"
        raise AssertionError(msg)
        yield SimpleNamespace(), SimpleNamespace()

    default_group = {"id": "default", "name": "Default Worker Group", "description": "Default stream group"}

    async def _list_resource(client: object, kind: str, **_kwargs: object) -> list[dict[str, Any]]:
        api_calls.append(("list", clients[client], kind))
        if kind == "groups":
            return [default_group]
        return []

    async def _get_resource(client: object, kind: str, *, item_id: str, **_kwargs: object) -> dict[str, Any]:
        api_calls.append(("get", clients[client], kind))
        assert kind == "groups"
        assert item_id == "default"
        return default_group

    monkeypatch.setattr(group_sync_module, "connect_to_server", _connect)
    monkeypatch.setattr(sync_module, "connect_server_pair", _fail_pair)
    monkeypatch.setattr(sync_module, "list_resource", _list_resource)
    monkeypatch.setattr(sync_module, "get_resource", _get_resource)

    result = await group_sync_module.validate_group_config_sync(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
    )

    groups_list_calls = [call for call in api_calls if call[0] == "list" and call[2] == "groups"]
    assert result["in_sync"] is True
    assert client_creations == 2
    assert len(groups_list_calls) == 2
    assert len(api_calls) == 18
    assert list(result["content_results"]) == list(group_sync_module.DEFAULT_GROUP_CONTENT_KINDS)
    for kind in group_sync_module.DEFAULT_GROUP_CONTENT_KINDS:
        section = result["content_results"][kind]
        assert section["in_sync"] is True
        assert section["source_group"]["id"] == "default"
        assert section["target_group"]["id"] == "default"


@pytest.mark.asyncio
async def test_validate_group_config_sync_bounds_parallelism_and_preserves_kind_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read-only section validations should run concurrently up to the semaphore limit and keep requested order."""

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(server_name=server, config=SimpleNamespace(timeout_ms=1000), client=object())

    active = 0
    max_active = 0
    completion_order: list[str] = []
    delays = {
        "groups": 0.05,
        "variables": 0.06,
        "breakers": 0.05,
        "lookups": 0.04,
        "destinations": 0.03,
        "pipelines": 0.02,
        "sources": 0.01,
        "routes": 0.005,
    }

    async def _validate(kind: str, _source: str, _target: str, **_kwargs: object) -> dict[str, object]:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        try:
            await asyncio.sleep(delays[kind])
            completion_order.append(kind)
            return {"resource_kind": kind, "in_sync": True}
        finally:
            active -= 1

    monkeypatch.setattr(group_sync_module, "connect_to_server", _connect)
    monkeypatch.setattr(
        group_sync_module,
        "_resolve_group_selector",
        AsyncMock(return_value=sync_module.ResolvedGroupSelector(selector="default", group_id="default", matched_by="id")),
    )
    monkeypatch.setattr(group_sync_module, "validate_resource_sync", _validate)

    result = await group_sync_module.validate_group_config_sync(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
    )

    assert result["in_sync"] is True
    assert max_active > 1
    assert max_active <= group_sync_module._DEFAULT_VALIDATE_CONCURRENCY
    assert list(result["content_results"]) == list(group_sync_module.DEFAULT_GROUP_CONTENT_KINDS)
    assert completion_order != ["groups", *group_sync_module.DEFAULT_GROUP_CONTENT_KINDS]


@pytest.mark.asyncio
async def test_validate_group_config_sync_isolates_missing_implicit_target_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing implicit target group should report missing_on_target and per-section errors with only 2 GET /groups calls."""
    client_creations = 0
    groups_list_calls = 0
    clients: dict[object, str] = {}

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        nonlocal client_creations
        client_creations += 1
        client = object()
        clients[client] = server
        yield SimpleNamespace(server_name=server, config=SimpleNamespace(timeout_ms=1000), client=client)

    source_group_doc = {"id": "new-group", "name": "New Group"}

    async def _list_resource(client: object, kind: str, **_kwargs: object) -> list[dict[str, Any]]:
        nonlocal groups_list_calls
        if kind == "groups":
            groups_list_calls += 1
            return [source_group_doc] if clients[client] == "source" else []
        msg = f"Unexpected content list for {kind} when target group is missing"
        raise AssertionError(msg)

    async def _get_resource(client: object, kind: str, *, item_id: str, **_kwargs: object) -> dict[str, Any]:
        assert kind == "groups"
        if clients[client] == "source":
            return source_group_doc
        url = f"https://target.example/api/v1/master/groups/{item_id}"
        raise _not_found_error(url)

    monkeypatch.setattr(group_sync_module, "connect_to_server", _connect)
    monkeypatch.setattr(sync_module, "list_resource", _list_resource)
    monkeypatch.setattr(sync_module, "get_resource", _get_resource)

    result = await group_sync_module.validate_group_config_sync(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="new-group",
    )

    assert client_creations == 2
    assert groups_list_calls == 2
    assert result["in_sync"] is False
    assert result["group_result"]["in_sync"] is False
    assert result["group_result"]["items"] == [{"item_id": "new-group", "status": "missing_on_target", "differing_paths": []}]
    assert list(result["content_results"]) == list(group_sync_module.DEFAULT_GROUP_CONTENT_KINDS)
    for kind in group_sync_module.DEFAULT_GROUP_CONTENT_KINDS:
        section = result["content_results"][kind]
        assert section["in_sync"] is False
        assert section["error"]["type"] == "ValueError"
        assert "Could not resolve group selector 'new-group'" in section["error"]["message"]


class _SequentialCopyTracker:
    """Track active copy concurrency and write order for replication tests."""

    def __init__(self, target_groups: list[dict[str, Any]]) -> None:
        self.target_groups = target_groups
        self.copy_events: list[tuple[str, str]] = []
        self.active = 0
        self.max_active = 0

    async def write(self, _client: object, kind: str, *, item: dict[str, Any], **_kwargs: object) -> dict[str, Any]:
        """Record a create/update mutation and register newly created target groups."""
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        self.copy_events.append(("start", kind))
        try:
            await asyncio.sleep(0)
            if kind == "groups":
                self.target_groups.append(dict(item))
            return item
        finally:
            self.copy_events.append(("end", kind))
            self.active -= 1


@pytest.mark.asyncio
async def test_replicate_group_config_reuses_clients_resolves_after_group_create_and_copies_sequentially(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Replicating a new group should create it first, resolve target once, reuse 2 clients, and copy kinds sequentially."""
    client_creations = 0
    groups_list_calls = 0
    clients: dict[object, str] = {}
    target_groups: list[dict[str, Any]] = []
    tracker = _SequentialCopyTracker(target_groups)

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        nonlocal client_creations
        client_creations += 1
        client = object()
        clients[client] = server
        yield SimpleNamespace(server_name=server, config=SimpleNamespace(timeout_ms=1000), client=client)

    @asynccontextmanager
    async def _fail_pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        msg = "copy_resource_config should reuse shared clients instead of calling connect_server_pair"
        raise AssertionError(msg)
        yield SimpleNamespace(), SimpleNamespace()

    source_group_doc = {"id": "new-group", "name": "New Group"}

    async def _list_resource(client: object, kind: str, **_kwargs: object) -> list[dict[str, Any]]:
        nonlocal groups_list_calls
        if kind == "groups":
            groups_list_calls += 1
            return [source_group_doc] if clients[client] == "source" else list(target_groups)
        if clients[client] == "source":
            item_id = "default" if kind == "routes" else f"{kind}-1"
            return [{"id": item_id, "conf": {"kind": kind}}]
        return [{"id": "default", "conf": {"kind": "old-routes"}}] if kind == "routes" else []

    async def _get_resource(client: object, kind: str, *, item_id: str, **_kwargs: object) -> dict[str, Any]:
        assert kind == "groups"
        if clients[client] == "source" or any(group["id"] == item_id for group in target_groups):
            return source_group_doc
        url = f"https://target.example/api/v1/master/groups/{item_id}"
        raise _not_found_error(url)

    monkeypatch.setattr(group_sync_module, "connect_to_server", _connect)
    monkeypatch.setattr(sync_module, "connect_server_pair", _fail_pair)
    monkeypatch.setattr(sync_module, "list_resource", _list_resource)
    monkeypatch.setattr(sync_module, "get_resource", _get_resource)
    monkeypatch.setattr(sync_module, "create_resource", tracker.write)
    monkeypatch.setattr(sync_module, "update_resource", tracker.write)

    result = await group_sync_module.replicate_group_config(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="New Group",
        validate_after=False,
    )

    expected_order = ["groups", *group_sync_module.DEFAULT_GROUP_CONTENT_KINDS]
    assert client_creations == 2
    assert groups_list_calls == 2
    assert tracker.max_active == 1
    assert [kind for event, kind in tracker.copy_events if event == "start"] == expected_order
    assert list(result["content_results"]) == list(group_sync_module.DEFAULT_GROUP_CONTENT_KINDS)
    assert result["copied_count"] == len(expected_order)


@pytest.mark.asyncio
async def test_replicate_group_config_with_explicit_target_group_reuses_clients_and_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explicit target_group replication should still use at most 2 clients and 2 GET /groups calls."""
    client_creations = 0
    groups_list_calls = 0
    clients: dict[object, str] = {}

    @asynccontextmanager
    async def _connect(server: str) -> AsyncGenerator[SimpleNamespace]:
        nonlocal client_creations
        client_creations += 1
        client = object()
        clients[client] = server
        yield SimpleNamespace(server_name=server, config=SimpleNamespace(timeout_ms=1000), client=client)

    default_group = {"id": "default", "name": "Default Worker Group"}

    async def _list_resource(client: object, kind: str, **_kwargs: object) -> list[dict[str, Any]]:
        nonlocal groups_list_calls
        if kind == "groups":
            groups_list_calls += 1
            return [default_group]
        return []

    async def _get_resource(_client: object, kind: str, **_kwargs: object) -> dict[str, Any]:
        assert kind == "groups"
        return default_group

    monkeypatch.setattr(group_sync_module, "connect_to_server", _connect)
    monkeypatch.setattr(sync_module, "list_resource", _list_resource)
    monkeypatch.setattr(sync_module, "get_resource", _get_resource)

    result = await group_sync_module.replicate_group_config(
        "source",
        "target",
        product=ProductsCore.STREAM,
        source_group="default",
        target_group="Default Worker Group",
        validate_after=False,
    )

    assert client_creations == 2
    assert groups_list_calls == 2
    assert result["target_group_id"] == "default"
    assert list(result["content_results"]) == list(group_sync_module.DEFAULT_GROUP_CONTENT_KINDS)
