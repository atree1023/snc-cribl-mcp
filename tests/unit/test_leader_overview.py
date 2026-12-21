"""Unit tests for leader overview operation and MCP tool wrapper."""

import asyncio
import json
from collections.abc import Awaitable, Callable, Sequence
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cribl_control_plane.errors import CriblControlPlaneError, ResponseValidationError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Context
from pydantic import BaseModel, TypeAdapter, ValidationError

from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.operations import leader_overview as leader_overview_module
from snc_cribl_mcp.operations.common import DEFAULT_MAX_CONCURRENCY
from snc_cribl_mcp.operations.leader_overview import collect_leader_overview
from snc_cribl_mcp.tools.leader_overview import register as register_leader_overview


class _Model:
    """Tiny SDK-model stand-in with Pydantic-like serialization."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload

    def model_dump(self, mode: str = "json", *, exclude_none: bool = True) -> dict[str, Any]:
        return self.payload


class _Counted:
    """Tiny counted response payload."""

    def __init__(
        self,
        items: Sequence[object],
        count: int | None = None,
        total_count: int | None = None,
    ) -> None:
        self.items = list(items)
        self.count = len(self.items) if count is None else count
        self.total_count = total_count


class _Page:
    """Tiny SDK paginated response wrapper."""

    def __init__(
        self,
        items: Sequence[object],
        count: int | None = None,
        next_page: object | None = None,
        total_count: int | None = None,
    ) -> None:
        self.result = _Counted(items, count=count, total_count=total_count)
        self._next_page = next_page

    async def next(self) -> object | None:
        return self._next_page


class _FakeApp:
    """Minimal FastMCP stand-in that captures registered tools."""

    def __init__(self) -> None:
        self.tools: dict[str, Callable[..., Awaitable[dict[str, Any]]]] = {}

    def tool(
        self,
        *,
        name: str,
        description: str,
        annotations: dict[str, Any] | None = None,
    ) -> Callable[[Callable[..., Awaitable[dict[str, Any]]]], Callable[..., Awaitable[dict[str, Any]]]]:
        """Register a tool by name."""

        def _decorator(func: Callable[..., Awaitable[dict[str, Any]]]) -> Callable[..., Awaitable[dict[str, Any]]]:
            _ = (description, annotations)
            self.tools[name] = func
            return func

        return _decorator


@pytest.fixture
def config() -> CriblConfig:
    """Return a test Cribl config."""
    return CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
        server_name="prod",
    )


@pytest.fixture
def mock_ctx() -> Context:
    """Return a Context-like mock."""
    ctx = MagicMock(spec=Context)
    ctx.info = AsyncMock()
    ctx.warning = AsyncMock()
    ctx.error = AsyncMock()
    return cast("Context", ctx)


async def _system_info_handler(request: httpx.Request) -> httpx.Response:
    assert request.url.path == "/api/v1/system/info"
    assert request.headers["authorization"] == "Bearer test-token"
    return httpx.Response(
        200,
        json={
            "items": [
                {
                    "BUILD": {"VERSION": "4.18.1-37206a7f", "BRANCH": "v4.18.1"},
                    "distMode": "master",
                    "hostname": "cribl-leader",
                    "guid": "leader-guid",
                }
            ]
        },
    )


def _build_overview_client(config: CriblConfig, async_client: httpx.AsyncClient) -> MagicMock:
    """Build a mocked Cribl SDK client for leader overview tests."""
    client = MagicMock()
    client.sdk_configuration = SimpleNamespace(server_url=config.base_url_str, async_client=async_client)
    client.health.get_async = AsyncMock(
        return_value=_Model({"status": "healthy", "startTime": 1700000000000, "role": "primary"})
    )

    stream_groups = _Counted(
        [
            _Model({"id": "default", "name": "Default", "workerCount": 2, "configVersion": "abc123"}),
            _Model({"id": "empty", "name": "Empty", "workerCount": 0}),
        ],
        count=2,
    )
    edge_groups = _Counted([_Model({"id": "fleet-a", "name": "Fleet A", "workerCount": 3})], count=1)

    async def groups_list_async(product: ProductsCore, timeout_ms: int) -> _Counted:
        return stream_groups if product == ProductsCore.STREAM else edge_groups

    client.groups.list_async = AsyncMock(side_effect=groups_list_async)

    async def summary_async(product: object, timeout_ms: int) -> _Page:
        product_value = getattr(product, "value", product)
        summary = (
            {
                "groups": {"count": 2, "sources": 2, "destinations": 1},
                "workers": {"count": 3, "disconnectedCount": 1, "alive": 2},
            }
            if product_value == "stream"
            else {
                "groups": {"count": 1, "sources": 1, "destinations": 2},
                "workers": {"count": 3, "disconnectedCount": 0, "alive": 3},
            }
        )
        return _Page([_Model(summary)], count=1)

    client.nodes.summaries.get_async = AsyncMock(side_effect=summary_async)

    async def nodes_list_async(product: ProductsCore, limit: int, offset: int, timeout_ms: int) -> _Page:
        assert limit == 500
        assert offset == 0
        assert timeout_ms == config.timeout_ms
        if product == ProductsCore.STREAM:
            nodes = [
                _Model({"id": "s1", "group": "default", "status": "healthy", "info": {"cribl": {"version": "4.18.1"}}}),
                _Model({"id": "s2", "group": "default", "status": "healthy", "info": {"cribl": {"version": "4.18.1"}}}),
            ]
        else:
            nodes = [
                _Model({"id": "e1", "group": "fleet-a", "status": "healthy", "info": {"cribl": {"version": "4.18.1"}}}),
                _Model({"id": "e2", "group": "fleet-a", "status": "healthy", "info": {"cribl": {"version": "4.18.1"}}}),
                _Model({"id": "e3", "group": "fleet-a", "status": "healthy", "info": {"cribl": {"version": "4.18.1"}}}),
            ]
        return _Page(nodes, count=len(nodes))

    client.nodes.list_async = AsyncMock(side_effect=nodes_list_async)

    async def source_status_async(**kwargs: object) -> _Page:
        assert kwargs["limit"] == 500
        assert kwargs["offset"] == 0
        server_url = str(kwargs["server_url"])
        if server_url.endswith("/m/default"):
            return _Page(
                [
                    _Model({"id": "in_http", "status": {"health": "green", "healthCounts": {"green": 2}, "timestamp": 1}}),
                    _Model({"id": "in_syslog", "status": {"health": "red", "healthCounts": {"red": 1}, "timestamp": 1}}),
                ]
            )
        return _Page([_Model({"id": "edge_agent", "status": {"health": "green", "healthCounts": {"green": 3}}})])

    async def destination_status_async(**kwargs: object) -> _Page:
        assert kwargs["limit"] == 500
        assert kwargs["offset"] == 0
        server_url = str(kwargs["server_url"])
        if server_url.endswith("/m/default"):
            return _Page([_Model({"id": "devnull", "status": {"health": "green", "healthCounts": {"green": 2}}})])
        return _Page([_Model({"id": "s3", "status": {"health": "yellow", "healthCounts": {"yellow": 1}}})])

    client.sources.statuses.list_async = AsyncMock(side_effect=source_status_async)
    client.destinations.statuses.list_async = AsyncMock(side_effect=destination_status_async)
    return client


@pytest.mark.asyncio
async def test_collect_leader_overview_success(config: CriblConfig, mock_ctx: Context) -> None:
    """Leader overview should combine health, version, node counts, groups, and runtime statuses."""
    async_client = httpx.AsyncClient(transport=httpx.MockTransport(_system_info_handler))
    try:
        client = _build_overview_client(config, async_client)
        result = await collect_leader_overview(
            client,
            config=config,
            security=Security(bearer_auth="test-token"),
            products=(ProductsCore.STREAM, ProductsCore.EDGE),
            ctx=mock_ctx,
        )
    finally:
        await async_client.aclose()

    assert result["server"] == "prod"
    assert result["cribl_version"] == "4.18.1-37206a7f"
    assert result["system_info"]["build"]["VERSION"] == "4.18.1-37206a7f"
    assert result["system_info"]["version_source"] == "BUILD.VERSION"
    assert result["health"]["details"]["status"] == "healthy"

    stream = result["products"]["stream"]
    assert stream["node_counts"]["total"] == 3
    assert stream["node_counts"]["connected"] == 2
    assert stream["omitted_empty_group_count"] == 1
    assert stream["groups_with_nodes"][0]["id"] == "default"
    assert stream["groups_with_nodes"][0]["sources"]["health_counts"] == {"green": 1, "red": 1}

    edge = result["products"]["edge"]
    assert edge["groups_with_nodes"][0]["id"] == "fleet-a"
    assert edge["groups_with_nodes"][0]["destinations"]["health_counts"] == {"yellow": 1}


@pytest.mark.asyncio
async def test_group_runtime_status_retries_transient_network_errors(
    mock_ctx: Context,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Per-group status reads should recover with bounded exponential backoff."""
    client = MagicMock()
    client.sdk_configuration.server_url = "https://cribl.example/api/v1"
    overview_ctx = leader_overview_module.ProductOverviewContext(
        client=client,
        product=ProductsCore.EDGE,
        timeout_ms=10_000,
        ctx=mock_ctx,
    )
    request = httpx.Request("GET", "https://cribl.example/api/v1/m/fleet/sources/status")
    status_method = AsyncMock(side_effect=[httpx.ReadTimeout("", request=request), _Page([])])
    sleep = AsyncMock()
    monkeypatch.setattr(leader_overview_module, "sleep", sleep)

    result = await leader_overview_module._collect_group_statuses(
        overview_ctx,
        group_id="fleet",
        resource_type="sources",
        list_method=status_method,
    )

    assert result["status"] == "ok"
    assert status_method.await_count == 2
    sleep.assert_awaited_once_with(0.2)
    cast("AsyncMock", mock_ctx.warning).assert_awaited_once()


@pytest.mark.asyncio
async def test_group_runtime_status_exhaustion_is_structured_and_nonempty(
    mock_ctx: Context,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Retry exhaustion should remain distinguishable from a permanent API error."""
    client = MagicMock()
    client.sdk_configuration.server_url = "https://cribl.example/api/v1"
    overview_ctx = leader_overview_module.ProductOverviewContext(
        client=client,
        product=ProductsCore.EDGE,
        timeout_ms=10_000,
        ctx=mock_ctx,
    )
    request = httpx.Request("GET", "https://cribl.example/api/v1/m/fleet/sources/status")
    status_method = AsyncMock(
        side_effect=[httpx.ConnectError("", request=request) for _attempt in range(3)],
    )
    monkeypatch.setattr(leader_overview_module, "sleep", AsyncMock())

    result = await leader_overview_module._collect_group_statuses(
        overview_ctx,
        group_id="fleet",
        resource_type="sources",
        list_method=status_method,
    )

    assert result == {
        "status": "transient_error",
        "message": "Transient network error while listing sources status for group 'fleet' after 3 attempts: ConnectError",
        "error_type": "ConnectError",
        "transient": True,
        "retryable": True,
        "attempts": 3,
    }


def test_active_group_count_accepts_sdk_snake_case_and_group_name_matches() -> None:
    """Generated SDK field names and node group names should both identify active fleets."""
    group = {"id": "fleet-linux", "name": "Linux", "worker_count": 8}

    assert leader_overview_module._active_group_count(group, {"by_group": {}}) == 8
    assert leader_overview_module._active_group_count(group, {"by_group": {"linux": 9}}) == 9


@pytest.mark.asyncio
async def test_node_inventory_recovers_raw_items_after_sdk_schema_validation_error(mock_ctx: Context) -> None:
    """Valid node data should remain usable when an optional SDK field has schema drift."""
    with pytest.raises(ValidationError) as caught:
        TypeAdapter(bool).validate_python("unknown")
    validation_cause = caught.value

    body = json.dumps(
        {
            "count": 2,
            "items": [
                {
                    "id": "edge-one",
                    "groupId": "fleet-a",
                    "status": "healthy",
                    "info": {"cribl": {"version": "4.19.2"}},
                },
                {
                    "id": "edge-two",
                    "status": "healthy",
                    "info": {"cribl": {"group": "fleet-b", "version": "4.19.2"}},
                },
            ],
        }
    )
    raw_response = httpx.Response(
        200,
        request=httpx.Request("GET", "https://cribl.example/api/v1/products/edge/workers"),
        text=body,
    )
    validation_error = ResponseValidationError(
        "Node response failed generated model validation",
        raw_response,
        validation_cause,
        body=body,
    )
    validation_error.__cause__ = validation_cause
    client = MagicMock()
    client.nodes.list_async = AsyncMock(side_effect=validation_error)

    result = await leader_overview_module._collect_node_inventory(
        client,
        product=ProductsCore.EDGE,
        timeout_ms=10_000,
        ctx=mock_ctx,
    )

    assert result["status"] == "ok_with_warnings"
    assert result["count"] == 2
    assert result["reported_count"] == 2
    assert result["by_group"] == {"fleet-a": 1, "fleet-b": 1}
    assert result["versions"] == {"4.19.2": 2}
    assert result["schema_validation"]["error_count"] == 1


@pytest.mark.asyncio
async def test_collect_leader_overview_marks_unavailable_product(config: CriblConfig, mock_ctx: Context) -> None:
    """If a product's groups endpoint is unavailable, the overview should keep that product visible."""
    async_client = httpx.AsyncClient(transport=httpx.MockTransport(_system_info_handler))
    try:
        client = _build_overview_client(config, async_client)
        api_error_404 = CriblControlPlaneError(message="Not found", body=None, raw_response=MagicMock(status_code=404))

        async def groups_list_async(product: ProductsCore, timeout_ms: int) -> _Counted:
            if product == ProductsCore.EDGE:
                raise api_error_404
            return _Counted([_Model({"id": "default", "name": "Default", "workerCount": 0})], count=1)

        client.groups.list_async = AsyncMock(side_effect=groups_list_async)

        result = await collect_leader_overview(
            client,
            config=config,
            security=Security(bearer_auth="test-token"),
            products=(ProductsCore.STREAM, ProductsCore.EDGE),
            ctx=mock_ctx,
        )
    finally:
        await async_client.aclose()

    assert result["products"]["edge"]["status"] == "unavailable"
    assert result["products"]["edge"]["count"] == 0


@pytest.mark.asyncio
async def test_leader_overview_tool_registers_and_invokes_dependencies(config: CriblConfig, mock_ctx: Context) -> None:
    """The tool wrapper should resolve config, open the SDK client, and delegate to the operation."""
    security = Security(bearer_auth="test-token")
    token_manager = SimpleNamespace(get_security=AsyncMock(return_value=security))
    sdk_client = MagicMock()

    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=sdk_client)
    cm.__aexit__ = AsyncMock(return_value=None)

    collect_impl = AsyncMock(return_value={"status": "ok"})
    deps = SimpleNamespace(
        resolve_config=MagicMock(return_value=config),
        get_token_manager=MagicMock(return_value=token_manager),
        create_cp=MagicMock(return_value=cm),
        products=(ProductsCore.STREAM, ProductsCore.EDGE),
        collect_leader_overview=collect_impl,
    )

    app = _FakeApp()
    register_leader_overview(app, deps=deps)  # ty: ignore[invalid-argument-type]

    result = await app.tools["get_leader_overview"](mock_ctx, server="prod")

    assert result == {"status": "ok"}
    deps.resolve_config.assert_called_once_with("prod")
    deps.create_cp.assert_called_once_with(config, security=security)
    collect_impl.assert_awaited_once_with(
        sdk_client,
        config=config,
        security=security,
        products=(ProductsCore.STREAM, ProductsCore.EDGE),
        ctx=mock_ctx,
    )


@pytest.mark.asyncio
async def test_collect_paginated_items_parallel_bounds_concurrency_and_preserves_order() -> None:
    """Parallel offset pagination should cap in-flight fetches and preserve deterministic item order."""
    page_size = 5
    total = 50
    all_items = [_Model({"id": f"item-{idx}"}) for idx in range(total)]
    active = 0
    max_active = 0
    requested_offsets: list[int] = []

    async def fetch_page(offset: int) -> _Page:
        nonlocal active, max_active
        requested_offsets.append(offset)
        active += 1
        max_active = max(max_active, active)
        try:
            # Delay earlier offsets more than later ones to verify output stays ordered by offset.
            await asyncio.sleep(0.015 if offset < 25 else 0.002)
        finally:
            active -= 1
        return _Page(all_items[offset : offset + page_size], count=page_size, total_count=total)

    first_page = _Page(all_items[:page_size], count=page_size, total_count=total)
    items, reported_count = await leader_overview_module._collect_paginated_items(
        first_page,
        fetch_page=fetch_page,
        page_limit=page_size,
    )

    assert reported_count == total
    assert [item["id"] for item in items] == [f"item-{idx}" for idx in range(total)]
    assert requested_offsets == list(range(page_size, total, page_size))
    assert 1 < max_active <= leader_overview_module.PAGINATION_MAX_CONCURRENCY


@pytest.mark.asyncio
@pytest.mark.parametrize("node_count", [500, 2000])
async def test_node_inventory_skips_trailing_empty_page_on_exact_page_multiples(
    mock_ctx: Context,
    node_count: int,
) -> None:
    """Exact multiples of STATUS_PAGE_LIMIT should make N / 500 requests with zero trailing empty calls."""
    requested_offsets: list[int] = []
    next_called = False

    class _NoNextPage(_Page):
        async def next(self) -> object | None:
            nonlocal next_called
            next_called = True
            return None

    async def nodes_list_async(product: ProductsCore, limit: int, offset: int, timeout_ms: int) -> _NoNextPage:
        assert product == ProductsCore.STREAM
        assert limit == leader_overview_module.STATUS_PAGE_LIMIT
        requested_offsets.append(offset)
        end = min(offset + limit, node_count)
        page_items = [
            _Model(
                {
                    "id": f"node-{idx}",
                    "group": "default",
                    "status": "healthy",
                    "info": {"cribl": {"version": "4.18.1"}},
                }
            )
            for idx in range(offset, end)
        ]
        return _NoNextPage(page_items, count=len(page_items), total_count=node_count)

    client = MagicMock()
    client.nodes.list_async = AsyncMock(side_effect=nodes_list_async)

    result = await leader_overview_module._collect_node_inventory(
        client,
        product=ProductsCore.STREAM,
        timeout_ms=10_000,
        ctx=mock_ctx,
    )

    assert result["status"] == "ok"
    assert result["count"] == node_count
    assert result["reported_count"] == node_count
    assert result["by_group"] == {"default": node_count}
    assert result["versions"] == {"4.18.1": node_count}
    assert result["statuses"] == {"healthy": node_count}
    assert sorted(requested_offsets) == list(range(0, node_count, leader_overview_module.STATUS_PAGE_LIMIT))
    assert not next_called


@pytest.mark.asyncio
async def test_collect_paginated_items_falls_back_to_sequential_next_without_total_count() -> None:
    """Missing total_count should fall back to sequential next() pagination without calling fetch_page."""
    fetch_page = AsyncMock()
    page2 = _Page([_Model({"id": "b"})], count=1, next_page=None, total_count=None)
    page1 = _Page([_Model({"id": "a"})], count=1, next_page=page2, total_count=None)

    items, reported_count = await leader_overview_module._collect_paginated_items(
        page1,
        fetch_page=fetch_page,
        page_limit=1,
    )

    assert [item["id"] for item in items] == ["a", "b"]
    assert reported_count == 2
    fetch_page.assert_not_awaited()


@pytest.mark.asyncio
async def test_collect_paginated_items_handles_live_growth_on_final_full_page() -> None:
    """When a full final page reports a higher total_count, additional offsets should be fetched."""
    requested_offsets: list[int] = []

    async def fetch_page(offset: int) -> _Page:
        requested_offsets.append(offset)
        if offset == 2:
            return _Page([_Model({"id": "n2"}), _Model({"id": "n3"})], count=2, total_count=5)
        if offset == 4:
            return _Page([_Model({"id": "n4"})], count=1, total_count=5)
        msg = f"Unexpected offset {offset}"
        raise AssertionError(msg)

    first_page = _Page([_Model({"id": "n0"}), _Model({"id": "n1"})], count=2, total_count=4)
    items, reported_count = await leader_overview_module._collect_paginated_items(
        first_page,
        fetch_page=fetch_page,
        page_limit=2,
    )

    assert [item["id"] for item in items] == ["n0", "n1", "n2", "n3", "n4"]
    assert reported_count == 5
    assert requested_offsets == [2, 4]


@pytest.mark.asyncio
async def test_collect_group_statuses_paginates_in_parallel_and_preserves_error_shapes(mock_ctx: Context) -> None:
    """Group status collection should use parallel offset fetches and preserve error shapes on page failures."""
    client = MagicMock()
    client.sdk_configuration.server_url = "https://cribl.example/api/v1"
    overview_ctx = leader_overview_module.ProductOverviewContext(
        client=client,
        product=ProductsCore.STREAM,
        timeout_ms=10_000,
        ctx=mock_ctx,
    )

    requested_offsets: list[int] = []

    async def status_list_ok(**kwargs: object) -> _Page:
        offset = cast("int", kwargs["offset"])
        requested_offsets.append(offset)
        if offset == 0:
            return _Page(
                [
                    _Model({"id": "s0", "status": {"health": "green"}}),
                    _Model({"id": "s1", "status": {"health": "green"}}),
                ],
                count=2,
                total_count=4,
            )
        return _Page(
            [
                _Model({"id": "s2", "status": {"health": "yellow"}}),
                _Model({"id": "s3", "status": {"health": "red"}}),
            ],
            count=2,
            total_count=4,
        )

    ok_result = await leader_overview_module._collect_group_statuses(
        overview_ctx,
        group_id="default",
        resource_type="sources",
        list_method=AsyncMock(side_effect=status_list_ok),
    )

    assert ok_result["status"] == "ok"
    assert ok_result["count"] == 4
    assert ok_result["reported_count"] == 4
    assert ok_result["health_counts"] == {"green": 2, "red": 1, "yellow": 1}
    assert requested_offsets == [0, 2]

    api_error_403 = CriblControlPlaneError(message="Forbidden", body=None, raw_response=MagicMock(status_code=403))

    async def status_list_fail_page2(**kwargs: object) -> _Page:
        offset = cast("int", kwargs["offset"])
        if offset == 0:
            return _Page([_Model({"id": "s0", "status": {"health": "green"}})], count=1, total_count=2)
        raise api_error_403

    error_result = await leader_overview_module._collect_group_statuses(
        overview_ctx,
        group_id="default",
        resource_type="sources",
        list_method=AsyncMock(side_effect=status_list_fail_page2),
    )

    assert error_result["status"] == "error"
    assert error_result["status_code"] == 403


@pytest.mark.asyncio
async def test_node_inventory_parallel_page_failure_preserves_error_shape(mock_ctx: Context) -> None:
    """A failure on a parallel node page fetch should produce the same error dict as page 1."""
    api_error_500 = CriblControlPlaneError(message="Server error", body=None, raw_response=MagicMock(status_code=500))

    async def nodes_list_async(product: ProductsCore, limit: int, offset: int, timeout_ms: int) -> _Page:
        if offset == 0:
            return _Page([_Model({"id": "n0", "group": "default", "status": "healthy"})], count=1, total_count=3)
        if offset == 1:
            raise api_error_500
        await asyncio.sleep(0.05)
        return _Page([_Model({"id": "n2", "group": "default", "status": "healthy"})], count=1, total_count=3)

    client = MagicMock()
    client.nodes.list_async = AsyncMock(side_effect=nodes_list_async)

    result = await leader_overview_module._collect_node_inventory(
        client,
        product=ProductsCore.STREAM,
        timeout_ms=10_000,
        ctx=mock_ctx,
    )

    assert result["status"] == "error"
    assert result["status_code"] == 500
    assert "stream nodes" in result["message"]


@pytest.mark.asyncio
async def test_collect_product_overview_overlaps_groups_summary_and_nodes(
    config: CriblConfig,
    mock_ctx: Context,
) -> None:
    """Product overview should start groups, summary, and node inventory concurrently."""
    started = 0
    all_started = asyncio.Event()

    async def mark_started() -> None:
        nonlocal started
        started += 1
        if started == 3:
            all_started.set()
        await asyncio.wait_for(all_started.wait(), timeout=1.0)

    client = MagicMock()
    client.sdk_configuration = SimpleNamespace(server_url=config.base_url_str, async_client=MagicMock())

    async def groups_list_async(product: ProductsCore, timeout_ms: int) -> _Counted:
        await mark_started()
        return _Counted([_Model({"id": "default", "name": "Default", "workerCount": 1})], count=1)

    async def summary_async(product: object, timeout_ms: int) -> _Page:
        await mark_started()
        return _Page([_Model({"workers": {"count": 1, "disconnectedCount": 0, "alive": 1}})], count=1)

    async def nodes_list_async(product: ProductsCore, limit: int, offset: int, timeout_ms: int) -> _Page:
        await mark_started()
        return _Page(
            [_Model({"id": "n1", "group": "default", "status": "healthy", "info": {"cribl": {"version": "4.18.1"}}})],
            count=1,
            total_count=1,
        )

    client.groups.list_async = AsyncMock(side_effect=groups_list_async)
    client.nodes.summaries.get_async = AsyncMock(side_effect=summary_async)
    client.nodes.list_async = AsyncMock(side_effect=nodes_list_async)
    client.sources.statuses.list_async = AsyncMock(return_value=_Page([], count=0, total_count=0))
    client.destinations.statuses.list_async = AsyncMock(return_value=_Page([], count=0, total_count=0))

    product_name, product_result = await leader_overview_module._collect_product_overview(
        client,
        product=ProductsCore.STREAM,
        timeout_ms=config.timeout_ms,
        ctx=mock_ctx,
    )

    assert product_name == "stream"
    assert product_result["status"] == "ok"
    assert product_result["node_inventory"]["count"] == 1
    assert product_result["node_counts"]["total"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_mode", ["unavailable", "runtime_error"])
async def test_collect_product_overview_cancels_sibling_tasks_when_groups_fail(
    config: CriblConfig,
    mock_ctx: Context,
    failure_mode: str,
) -> None:
    """In-flight summary and node inventory tasks should be canceled cleanly if groups are unavailable or fail."""
    summary_started = asyncio.Event()
    nodes_started = asyncio.Event()
    cancelled: list[str] = []

    client = MagicMock()
    client.sdk_configuration = SimpleNamespace(server_url=config.base_url_str, async_client=MagicMock())

    async def groups_list_async(product: ProductsCore, timeout_ms: int) -> _Counted:
        await asyncio.wait_for(asyncio.gather(summary_started.wait(), nodes_started.wait()), timeout=1.0)
        if failure_mode == "unavailable":
            raise CriblControlPlaneError(message="Not found", body=None, raw_response=MagicMock(status_code=404))
        raise CriblControlPlaneError(message="Boom", body=None, raw_response=MagicMock(status_code=500))

    async def summary_async(product: object, timeout_ms: int) -> _Page:
        summary_started.set()
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled.append("summary")
            raise
        return _Page([])

    async def nodes_list_async(product: ProductsCore, limit: int, offset: int, timeout_ms: int) -> _Page:
        nodes_started.set()
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled.append("nodes")
            raise
        return _Page([])

    client.groups.list_async = AsyncMock(side_effect=groups_list_async)
    client.nodes.summaries.get_async = AsyncMock(side_effect=summary_async)
    client.nodes.list_async = AsyncMock(side_effect=nodes_list_async)

    if failure_mode == "unavailable":
        product_name, result = await leader_overview_module._collect_product_overview(
            client,
            product=ProductsCore.EDGE,
            timeout_ms=config.timeout_ms,
            ctx=mock_ctx,
        )
        assert product_name == "edge"
        assert result["status"] == "unavailable"
    else:
        with pytest.raises(RuntimeError, match="Cribl API error while listing edge groups"):
            await leader_overview_module._collect_product_overview(
                client,
                product=ProductsCore.EDGE,
                timeout_ms=config.timeout_ms,
                ctx=mock_ctx,
            )

    assert sorted(cancelled) == ["nodes", "summary"]


@pytest.mark.asyncio
async def test_leader_overview_validation_errors_redact_secrets_in_ctx_error(
    config: CriblConfig,
    mock_ctx: Context,
) -> None:
    """Group statuses, product summary, and node inventory must emit redacted ctx.error notifications."""
    secret = "CANARY-LEADER-OVERVIEW-SECRET-777"

    class _Item(BaseModel):
        id: str

    class _Body(BaseModel):
        items: list[_Item]

    class _Envelope(BaseModel):
        body: _Body

    with pytest.raises(ValidationError) as exc_info:
        _Envelope.model_validate({"body": {"items": [{"token": secret}]}})

    body = json.dumps({"items": [{"token": secret}]})
    raw_response = httpx.Response(200, request=httpx.Request("GET", "https://cribl.example/api/v1/system/status"))
    validation_error = ResponseValidationError(
        "Validation failed",
        raw_response,
        exc_info.value,
        body=body,
    )
    validation_error.__cause__ = exc_info.value
    assert secret in str(validation_error)

    client = MagicMock()
    client.sdk_configuration = SimpleNamespace(server_url=config.base_url_str, async_client=MagicMock())
    client.nodes.summaries.get_async = AsyncMock(side_effect=validation_error)
    client.nodes.list_async = AsyncMock(side_effect=validation_error)

    overview_ctx = leader_overview_module.ProductOverviewContext(
        client=client,
        product=ProductsCore.STREAM,
        timeout_ms=config.timeout_ms,
        ctx=mock_ctx,
    )

    # 1. _collect_group_statuses
    status_result = await leader_overview_module._collect_group_statuses(
        overview_ctx,
        group_id="default",
        resource_type="sources",
        list_method=AsyncMock(side_effect=validation_error),
    )
    assert status_result["status"] == "validation_error"
    assert "[REDACTED]" in status_result["errors"][0]["actual_value"]

    # 2. _collect_product_summary
    summary_result = await leader_overview_module._collect_product_summary(
        client,
        product=ProductsCore.STREAM,
        timeout_ms=config.timeout_ms,
        ctx=mock_ctx,
    )
    assert summary_result["status"] == "validation_error"
    assert "[REDACTED]" in summary_result["errors"][0]["actual_value"]

    # 3. _collect_node_inventory
    nodes_result = await leader_overview_module._collect_node_inventory(
        client,
        product=ProductsCore.STREAM,
        timeout_ms=config.timeout_ms,
        ctx=mock_ctx,
    )
    assert nodes_result["status"] == "ok_with_warnings"
    assert "[REDACTED]" in nodes_result["schema_validation"]["errors"][0]["actual_value"]

    error_mock = cast("AsyncMock", mock_ctx.error)
    assert error_mock.await_count == 3
    logged_messages = [call.args[0] for call in error_mock.call_args_list]
    for message in logged_messages:
        assert secret not in message
        assert "stream" in message
    assert any("sources" in msg and "default" in msg for msg in logged_messages)
    assert any("summary" in msg for msg in logged_messages)
    assert any("nodes" in msg for msg in logged_messages)


@pytest.mark.parametrize("page_count", [1, 4])
async def test_collect_leader_overview_bounds_status_concurrency_across_stream_and_edge(
    page_count: int,
    config: CriblConfig,
    mock_ctx: Context,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """collect_leader_overview shares one status permit pool across 20 active Stream and Edge groups."""
    stream_group_ids = [f"stream-g{i:02d}" for i in range(10)]
    edge_group_ids = [f"edge-f{i:02d}" for i in range(10)]

    async def _run_with_limit(limit: int) -> tuple[dict[str, Any], int, int]:
        monkeypatch.setattr(leader_overview_module, "DEFAULT_MAX_CONCURRENCY", limit)
        in_flight = 0
        peak_in_flight = 0
        total_status_calls = 0

        async def _status_call(**kwargs: object) -> _Page:
            nonlocal in_flight, peak_in_flight, total_status_calls
            in_flight += 1
            total_status_calls += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                server_url = str(kwargs["server_url"])
                group_id = server_url.rsplit("/", maxsplit=1)[-1]
                await asyncio.sleep(0.004)
                return _Page(
                    [_Model({"id": f"st-{group_id}-{kwargs['offset']}", "status": {"health": "green"}})], total_count=page_count
                )
            finally:
                in_flight -= 1

        async with httpx.AsyncClient(transport=httpx.MockTransport(_system_info_handler)) as async_client:
            client = MagicMock()
            client.sdk_configuration = SimpleNamespace(server_url=config.base_url_str, async_client=async_client)
            client.health.get_async = AsyncMock(return_value=_Model({"status": "healthy"}))
            client.groups.list_async = AsyncMock(
                side_effect=lambda *, product, **_kwargs: _Counted(
                    [
                        _Model({"id": gid, "name": gid, "workerCount": 2})
                        for gid in (stream_group_ids if product == ProductsCore.STREAM else edge_group_ids)
                    ]
                )
            )
            client.nodes.summaries.get_async = AsyncMock(
                return_value=_Page([_Model({"workers": {"count": 20, "disconnectedCount": 0, "alive": 20}})])
            )
            client.nodes.list_async = AsyncMock(
                side_effect=lambda *, product, **_kwargs: _Page(
                    [
                        _Model({"id": f"n-{gid}", "group": gid, "status": "healthy"})
                        for gid in (stream_group_ids if product == ProductsCore.STREAM else edge_group_ids)
                    ]
                )
            )
            client.sources.statuses.list_async = AsyncMock(side_effect=_status_call)
            client.destinations.statuses.list_async = AsyncMock(side_effect=_status_call)

            result = await collect_leader_overview(
                client,
                config=config,
                security=Security(bearer_auth="test-token"),
                products=(ProductsCore.STREAM, ProductsCore.EDGE),
                ctx=mock_ctx,
            )
        return result, peak_in_flight, total_status_calls

    default_result, default_peak, default_calls = await _run_with_limit(DEFAULT_MAX_CONCURRENCY)
    assert default_calls == 40 * page_count
    assert 1 < default_peak <= DEFAULT_MAX_CONCURRENCY
    assert [g["id"] for g in default_result["products"]["stream"]["groups_with_nodes"]] == stream_group_ids
    assert [g["id"] for g in default_result["products"]["edge"]["groups_with_nodes"]] == edge_group_ids

    serial_result, serial_peak, serial_calls = await _run_with_limit(1)
    assert serial_calls == 40 * page_count
    assert serial_peak == 1
    assert [g["id"] for g in serial_result["products"]["stream"]["groups_with_nodes"]] == stream_group_ids
    assert [g["id"] for g in serial_result["products"]["edge"]["groups_with_nodes"]] == edge_group_ids
