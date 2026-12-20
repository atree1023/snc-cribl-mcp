"""Unit tests for the consolidated get_config_objects MCP tool."""

import asyncio
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import pytest
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Context

from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.tools.get_config_objects import _collect_product_results
from snc_cribl_mcp.tools.get_config_objects import register as register_get_config_objects


class _FakeApp:
    """Minimal stand-in for FastMCP app to capture registered tools."""

    def __init__(self) -> None:
        self.tools: dict[str, Callable[..., Awaitable[dict[str, Any]]]] = {}

    def tool(
        self,
        *,
        name: str,
        description: str,
        annotations: dict[str, Any] | None = None,
    ) -> Callable[
        [Callable[..., Awaitable[dict[str, Any]]]],
        Callable[..., Awaitable[dict[str, Any]]],
    ]:
        def _decorator(
            func: Callable[..., Awaitable[dict[str, Any]]],
        ) -> Callable[..., Awaitable[dict[str, Any]]]:
            _ = (description, annotations)
            self.tools[name] = func
            return func

        return _decorator


@pytest.fixture
def mock_ctx() -> Context:
    """Return a Context-like AsyncMock for tool logging."""
    ctx = MagicMock(spec=Context)
    ctx.info = AsyncMock()
    return cast("Context", ctx)


@pytest.fixture
def deps() -> SimpleNamespace:
    """Return injected dependencies for a compact get_config_objects tool run."""
    config = CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
    )
    token_manager = SimpleNamespace(get_security=AsyncMock(return_value=object()))
    mock_client = MagicMock()
    mock_cm = MagicMock()
    mock_cm.__aenter__ = AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = AsyncMock(return_value=None)

    async def collect_product_pipelines(
        _client: object,
        *,
        product: ProductsCore,
        timeout_ms: int,
        ctx: Context,
    ) -> dict[str, Any]:
        _ = (timeout_ms, ctx)
        if product == ProductsCore.STREAM:
            return {
                "status": "ok",
                "total_count": 1,
                "groups": [
                    {
                        "group_id": "default",
                        "items": [{"id": "parse_firewall", "conf": {"functions": []}}],
                    }
                ],
            }
        return {"status": "ok", "total_count": 0, "groups": []}

    return SimpleNamespace(
        resolve_config=MagicMock(return_value=config),
        get_token_manager=MagicMock(return_value=token_manager),
        products=(ProductsCore.STREAM, ProductsCore.EDGE),
        create_cp=MagicMock(return_value=mock_cm),
        collect_product_pipelines=collect_product_pipelines,
    )


@pytest.mark.asyncio
async def test_get_config_objects_tool_returns_shaped_pipelines(
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """The tool should collect and shape config objects for the requested product."""
    app = _FakeApp()
    register_get_config_objects(app, deps=deps)  # ty: ignore[invalid-argument-type]

    data = await app.tools["get_config_objects"](
        mock_ctx,
        kind="pipelines",
        product="stream",
        include_dependencies=True,
    )

    assert data["base_url"] == "https://cribl.example.com/api/v1"
    assert data["kind"] == "pipelines"
    assert data["returned_count"] == 1
    assert data["objects"][0]["id"] == "parse_firewall"


@pytest.mark.asyncio
async def test_get_config_objects_tool_rejects_unknown_kind(
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """Unknown object kinds should fail before any collector is invoked."""
    app = _FakeApp()
    register_get_config_objects(app, deps=deps)  # ty: ignore[invalid-argument-type]

    with pytest.raises(ValueError, match="Unsupported config object kind"):
        await app.tools["get_config_objects"](
            mock_ctx,
            kind="widgets",
        )


@pytest.mark.asyncio
async def test_get_config_objects_tool_rejects_unregistered_kind(
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """Supported kinds should fail clearly when their collector is not registered."""
    app = _FakeApp()
    register_get_config_objects(app, deps=deps)  # ty: ignore[invalid-argument-type]

    with pytest.raises(TypeError, match="not registered"):
        await app.tools["get_config_objects"](
            mock_ctx,
            kind="routes",
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "collector_attr"),
    [
        ("breakers", "collect_product_breakers"),
        ("lookups", "collect_product_lookups"),
        ("routes", "collect_product_routes"),
    ],
)
async def test_get_config_objects_tool_passes_security_to_direct_http_collectors(
    kind: str,
    collector_attr: str,
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """Breakers, lookups, and routes should receive the security object for direct HTTP collectors."""
    security = Security(bearer_auth="fake-token")
    token_manager = deps.get_token_manager.return_value
    token_manager.get_security.return_value = security
    collector = AsyncMock(return_value={"status": "ok", "total_count": 0, "groups": []})
    setattr(deps, collector_attr, collector)

    app = _FakeApp()
    register_get_config_objects(app, deps=deps)  # ty: ignore[invalid-argument-type]

    data = await app.tools["get_config_objects"](
        mock_ctx,
        kind=kind,
        product="edge",
    )

    assert data["kind"] == kind
    assert data["returned_count"] == 0
    token_manager.get_security.assert_awaited_once()
    collector.assert_awaited_once()
    assert collector.await_args is not None
    assert len(collector.await_args.args) == 2
    assert collector.await_args.args[1] is security
    assert collector.await_args.kwargs["product"] == ProductsCore.EDGE


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "collector_attr"),
    [
        ("sources", "collect_product_sources"),
        ("variables", "collect_product_variables"),
    ],
)
async def test_get_config_objects_tool_pushes_group_scope_down_to_collectors(
    kind: str,
    collector_attr: str,
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """group_id must scope what is read from Cribl, not only filter the response."""
    collector = AsyncMock(
        return_value={"status": "ok", "total_count": 1, "groups": [{"group_id": "Linux", "items": [{"id": "obj"}]}]}
    )
    setattr(deps, collector_attr, collector)
    app = _FakeApp()
    register_get_config_objects(app, deps=deps)  # ty: ignore[invalid-argument-type]

    data = await app.tools["get_config_objects"](mock_ctx, kind=kind, product="edge", group_id="linux", limit=5)

    collector.assert_awaited_once()
    assert collector.await_args is not None
    assert collector.await_args.kwargs["group_id"] == "linux"
    assert collector.await_args.kwargs["product"] == ProductsCore.EDGE
    # The response filter stays case-insensitive against the id Cribl reports.
    assert data["returned_count"] == 1
    assert data["objects"][0]["group_id"] == "Linux"


@pytest.mark.asyncio
async def test_get_config_objects_tool_omits_group_scope_when_unset_or_product_scoped(
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """Unscoped queries and the product-scoped groups kind must not receive a group scope."""
    sources = AsyncMock(return_value={"status": "ok", "total_count": 0, "groups": []})
    groups = AsyncMock(return_value={"status": "ok", "count": 0, "items": []})
    deps.collect_product_sources = sources
    deps.collect_product_groups = groups
    app = _FakeApp()
    register_get_config_objects(app, deps=deps)  # ty: ignore[invalid-argument-type]

    await app.tools["get_config_objects"](mock_ctx, kind="sources", product="stream")
    await app.tools["get_config_objects"](mock_ctx, kind="groups", product="stream", group_id="default")

    assert sources.await_args is not None
    assert "group_id" not in sources.await_args.kwargs
    assert groups.await_args is not None
    assert "group_id" not in groups.await_args.kwargs


@pytest.mark.asyncio
async def test_get_config_objects_runs_products_concurrently_when_product_omitted(
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """Omitting product must collect STREAM and EDGE concurrently while preserving STREAM-before-EDGE order."""
    barrier = asyncio.Barrier(2)
    edge_finished = asyncio.Event()

    async def concurrent_pipelines(
        _client: object,
        *,
        product: ProductsCore,
        timeout_ms: int,
        ctx: Context,
    ) -> dict[str, Any]:
        _ = (timeout_ms, ctx)
        await asyncio.wait_for(barrier.wait(), timeout=1.0)
        if product == ProductsCore.STREAM:
            await asyncio.wait_for(edge_finished.wait(), timeout=1.0)
            return {
                "status": "ok",
                "total_count": 1,
                "groups": [{"group_id": "default", "items": [{"id": "stream_pipe"}]}],
            }
        edge_finished.set()
        return {
            "status": "ok",
            "total_count": 1,
            "groups": [{"group_id": "default_fleet", "items": [{"id": "edge_pipe"}]}],
        }

    deps.collect_product_pipelines = concurrent_pipelines
    app = _FakeApp()
    register_get_config_objects(app, deps=deps)  # ty: ignore[invalid-argument-type]

    data = await app.tools["get_config_objects"](mock_ctx, kind="pipelines")

    assert data["returned_count"] == 2
    assert {obj["product"] for obj in data["objects"]} == {"stream", "edge"}
    assert {obj["id"] for obj in data["objects"]} == {"stream_pipe", "edge_pipe"}

    barrier = asyncio.Barrier(2)
    edge_finished = asyncio.Event()
    _, product_results = await _collect_product_results(
        deps=deps,
        ctx=mock_ctx,
        kind="pipelines",
        server=None,
        product=None,
    )
    assert list(product_results.keys()) == ["stream", "edge"]
