"""Unit tests for the list_routes MCP tool wrapper.

Validates JSON shape, dependency injection, and error handling through the
tool registration layer (without requiring a running FastMCP app).
"""

from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cribl_control_plane.errors import CriblControlPlaneError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Context

from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.operations.routes import collect_product_routes as _collect_product_routes
from snc_cribl_mcp.tools.list_routes import register as register_list_routes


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
    ) -> Callable[[Callable[[Context], Awaitable[dict[str, Any]]]], Callable[[Context], Awaitable[dict[str, Any]]]]:
        """Register a tool by name and return a decorator that captures the function."""

        def _decorator(
            func: Callable[[Context], Awaitable[dict[str, Any]]],
        ) -> Callable[[Context], Awaitable[dict[str, Any]]]:
            _ = (description, annotations)
            self.tools[name] = func
            return func

        return _decorator


@pytest.fixture
def deps_base() -> SimpleNamespace:
    """Return base dependencies object with config and products set."""
    config = CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
    )
    products = (ProductsCore.STREAM, ProductsCore.EDGE)
    return SimpleNamespace(config=config, products=products)


@pytest.fixture
def mock_ctx() -> Context:
    """Return a Context-like AsyncMock for tool logging."""
    ctx = MagicMock(spec=Context)
    ctx.info = AsyncMock()
    ctx.warning = AsyncMock()
    return cast("Context", ctx)


@pytest.mark.asyncio
async def test_list_routes_tool_success(deps_base: SimpleNamespace, mock_ctx: Context) -> None:
    """The tool should aggregate routes across products and return formatted JSON."""
    token_manager = SimpleNamespace(get_security=AsyncMock(return_value=Security(bearer_auth="fake-token")))

    mock_client = MagicMock()
    groups_resp_stream = MagicMock(items=[MagicMock()])
    groups_resp_stream.items[0].model_dump.return_value = {"id": "g1"}
    groups_resp_edge = MagicMock(items=[MagicMock()])
    groups_resp_edge.items[0].model_dump.return_value = {"id": "e1"}

    async def groups_list_async(product: ProductsCore, timeout_ms: int) -> MagicMock:
        return groups_resp_stream if product == ProductsCore.STREAM else groups_resp_edge

    mock_client.groups.list_async = AsyncMock(side_effect=groups_list_async)

    tables = {
        "/api/v1/m/g1/routes": {"id": "default", "routes": [{"id": "r1"}]},
        "/api/v1/m/e1/routes": {
            "id": "default",
            "groups": {"grp": {"name": "Group", "index": 0, "disabled": True}},
            "routes": [{"id": "r2", "groupId": "grp"}, {"id": "r3"}],
        },
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer fake-token"
        return httpx.Response(200, json={"items": [tables[request.url.path]], "count": 1})

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    mock_client.sdk_configuration = MagicMock(server_url=deps_base.config.base_url_str, async_client=http_client)

    mock_cm = MagicMock()
    mock_cm.__aenter__ = AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = AsyncMock(return_value=None)

    deps = SimpleNamespace(
        resolve_config=MagicMock(return_value=deps_base.config),
        get_token_manager=MagicMock(return_value=token_manager),
        products=deps_base.products,
        create_cp=MagicMock(return_value=mock_cm),
        collect_product_routes=_collect_product_routes,
    )

    app = _FakeApp()
    register_list_routes(app, deps=deps)  # ty: ignore[invalid-argument-type]
    assert "list_routes" in app.tools

    raw = await app.tools["list_routes"](mock_ctx)
    await http_client.aclose()
    data = raw

    routes = cast("dict[str, Any]", data["routes"])

    assert data["base_url"] == deps_base.config.base_url_str
    assert "stream" in routes
    assert "edge" in routes
    stream = cast("dict[str, Any]", routes["stream"])
    edge = cast("dict[str, Any]", routes["edge"])
    assert stream["total_count"] == 1
    assert edge["total_count"] == 1
    assert stream["groups"][0]["items"] == [tables["/api/v1/m/g1/routes"]]
    edge_table = edge["groups"][0]["items"][0]
    assert [route["id"] for route in edge_table["routes"]] == ["r2", "r3"]
    assert edge_table["groups"]["grp"]["disabled"] is True


@pytest.mark.asyncio
async def test_list_routes_tool_handles_unavailable_product(
    deps_base: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """If groups listing is 404 for a product, it should mark that product unavailable."""
    token_manager = SimpleNamespace(get_security=AsyncMock(return_value=Security(bearer_auth="fake-token")))

    mock_client = MagicMock()
    groups_resp_stream = MagicMock(items=[MagicMock()])
    groups_resp_stream.items[0].model_dump.return_value = {"id": "g1"}
    api_error_404 = CriblControlPlaneError(message="Not found", body=None, raw_response=MagicMock(status_code=404))

    async def groups_list_async(product: ProductsCore, timeout_ms: int) -> MagicMock:
        if product == ProductsCore.STREAM:
            return groups_resp_stream
        raise api_error_404

    mock_client.groups.list_async = AsyncMock(side_effect=groups_list_async)
    http_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={"items": [], "count": 0}))
    )
    mock_client.sdk_configuration = MagicMock(server_url=deps_base.config.base_url_str, async_client=http_client)

    mock_cm = MagicMock()
    mock_cm.__aenter__ = AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = AsyncMock(return_value=None)

    deps = SimpleNamespace(
        resolve_config=MagicMock(return_value=deps_base.config),
        get_token_manager=MagicMock(return_value=token_manager),
        products=deps_base.products,
        create_cp=MagicMock(return_value=mock_cm),
        collect_product_routes=_collect_product_routes,
    )

    app = _FakeApp()
    register_list_routes(app, deps=deps)  # ty: ignore[invalid-argument-type]

    raw = await app.tools["list_routes"](mock_ctx)
    await http_client.aclose()
    data = raw

    routes = cast("dict[str, Any]", data["routes"])

    stream = cast("dict[str, Any]", routes["stream"])
    edge = cast("dict[str, Any]", routes["edge"])
    assert stream["status"] == "ok"
    assert edge["status"] == "unavailable"
