"""Unit tests for route collection helpers.

Covers lossless direct-HTTP reads, 404 handling per-group, group scoping, and error propagation.
"""

from collections.abc import Callable
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cribl_control_plane.errors import CriblControlPlaneError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Context

from snc_cribl_mcp.operations.common import serialize_model
from snc_cribl_mcp.operations.routes import collect_product_routes


@pytest.fixture
def mock_ctx() -> Context:
    """Provide a Context-like AsyncMock for tool logging."""
    ctx = MagicMock(spec=Context)
    ctx.info = AsyncMock()
    ctx.warning = AsyncMock()
    return cast("Context", ctx)


@pytest.fixture
def security() -> Security:
    """Provide a Security object with bearer auth."""
    return Security(bearer_auth="test-token")


def _routing_table(*route_ids: str, groups: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a raw routing table the way Cribl returns it."""
    table: dict[str, Any] = {
        "id": "default",
        "routes": [{"id": route_id, "name": route_id, "final": True, "pipeline": "main"} for route_id in route_ids],
    }
    if groups is not None:
        table["groups"] = groups
    return table


def _client_with_groups(http_client: httpx.AsyncClient, *groups: dict[str, Any]) -> MagicMock:
    """Build an SDK client double whose group inventory and HTTP client are controlled by the test."""
    client = MagicMock()
    groups_response = MagicMock(items=[MagicMock() for _ in groups])
    for item, group in zip(groups_response.items, groups, strict=True):
        item.model_dump.return_value = group
    client.groups.list_async = AsyncMock(return_value=groups_response)
    client.sdk_configuration = MagicMock(server_url="https://example/api/v1", async_client=http_client)
    return client


def _transport(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.MockTransport:
    """Wrap a request handler as an httpx transport."""
    return httpx.MockTransport(handler)


class TestSerializeModel:
    """Tests for the serialize_model helper function."""

    def test_serialize_model_with_pydantic_model(self) -> None:
        """Objects with model_dump should be serialized correctly."""
        mock_obj = MagicMock()
        mock_obj.model_dump.return_value = {"id": "test", "name": "route1"}

        result = serialize_model(mock_obj)

        assert result == {"id": "test", "name": "route1"}
        mock_obj.model_dump.assert_called_once_with(mode="json", exclude_none=True)

    def test_serialize_model_without_model_dump(self) -> None:
        """Objects without model_dump should return empty dict."""
        obj = object()

        result = serialize_model(obj)

        assert result == {}

    def test_serialize_model_raises_type_error(self) -> None:
        """Objects where model_dump raises TypeError should return empty dict."""
        mock_obj = MagicMock()
        mock_obj.model_dump.side_effect = TypeError("Invalid type")

        result = serialize_model(mock_obj)

        assert result == {}


@pytest.mark.asyncio
async def test_collect_product_routes_success(mock_ctx: Context, security: Security) -> None:
    """It should read each group's routing table over direct HTTP and aggregate results."""
    requests: list[httpx.Request] = []
    tables = {
        "g1": _routing_table("r1", "r2"),
        "g2": _routing_table("r3"),
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        group_id = request.url.path.split("/m/")[1].split("/")[0]
        return httpx.Response(200, json={"items": [tables[group_id]], "count": 1})

    async with httpx.AsyncClient(transport=_transport(_handler)) as http_client:
        client = _client_with_groups(http_client, {"id": "g1"}, {"id": "g2"})
        result = await collect_product_routes(
            client,
            security,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
        )

    assert result["status"] == "ok"
    assert result["total_count"] == 2
    assert [group["group_id"] for group in result["groups"]] == ["g1", "g2"]
    assert result["groups"][0]["count"] == 1
    assert result["groups"][0]["reported_count"] == 1
    assert result["groups"][0]["items"] == [tables["g1"]]
    assert sorted(str(request.url) for request in requests) == [
        "https://example/api/v1/m/g1/routes",
        "https://example/api/v1/m/g2/routes",
    ]
    assert {request.headers["authorization"] for request in requests} == {"Bearer test-token"}
    client.routes.list_async.assert_not_called()


@pytest.mark.asyncio
async def test_collect_product_routes_preserves_fields_missing_from_sdk_models(
    mock_ctx: Context,
    security: Security,
) -> None:
    """A disabled route group and any other stored field must survive the read unchanged."""
    table = _routing_table(
        "r1",
        groups={"grp": {"name": "Group", "index": 0, "disabled": True}},
    )
    table["comments"] = [{"id": "c1", "comment": "note", "index": 0, "groupId": "grp"}]
    table["routes"][0]["fieldUnknownToTheSdk"] = {"keep": [1, 2]}

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"items": [table], "count": 1})

    async with httpx.AsyncClient(transport=_transport(_handler)) as http_client:
        result = await collect_product_routes(
            _client_with_groups(http_client, {"id": "g1"}),
            security,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
        )

    item = result["groups"][0]["items"][0]
    assert item == table
    assert item["groups"]["grp"]["disabled"] is True


@pytest.mark.asyncio
async def test_collect_product_routes_scopes_to_requested_group(mock_ctx: Context, security: Security) -> None:
    """A group_id should restrict collection to that group's routing table."""
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"items": [_routing_table("r1")], "count": 1})

    async with httpx.AsyncClient(transport=_transport(_handler)) as http_client:
        result = await collect_product_routes(
            _client_with_groups(http_client, {"id": "g1"}, {"id": "g2"}),
            security,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
            group_id="G2",
        )

    assert [group["group_id"] for group in result["groups"]] == ["g2"]
    assert [str(request.url) for request in requests] == ["https://example/api/v1/m/g2/routes"]


@pytest.mark.asyncio
async def test_collect_product_routes_404_per_group(mock_ctx: Context, security: Security) -> None:
    """404 on a group's routes should be treated as empty for that group."""
    transport = _transport(lambda _request: httpx.Response(404, json={"message": "Not found"}))
    async with httpx.AsyncClient(transport=transport) as http_client:
        result = await collect_product_routes(
            _client_with_groups(http_client, {"id": "g404"}),
            security,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
        )

    assert result["status"] == "ok"
    assert result["total_count"] == 0
    assert result["groups"][0]["group_id"] == "g404"
    assert result["groups"][0]["count"] == 0
    assert getattr(mock_ctx.warning, "await_count", 0) >= 1


@pytest.mark.asyncio
async def test_collect_product_routes_api_error_non_404(mock_ctx: Context, security: Security) -> None:
    """Non-404 API errors should be raised as RuntimeError naming the group."""
    transport = _transport(lambda _request: httpx.Response(500, json={"message": "Boom"}))
    async with httpx.AsyncClient(transport=transport) as http_client:
        with pytest.raises(RuntimeError, match="while listing routes for edge group 'g1'"):
            await collect_product_routes(
                _client_with_groups(http_client, {"id": "g1"}),
                security,
                product=ProductsCore.EDGE,
                timeout_ms=10000,
                ctx=mock_ctx,
            )


@pytest.mark.asyncio
async def test_collect_product_routes_network_error(mock_ctx: Context, security: Security) -> None:
    """Network failures should be raised as RuntimeError."""

    def _handler(request: httpx.Request) -> httpx.Response:
        msg = "fail"
        raise httpx.ConnectError(msg, request=request)

    async with httpx.AsyncClient(transport=_transport(_handler)) as http_client:
        with pytest.raises(RuntimeError, match="Network error while listing routes"):
            await collect_product_routes(
                _client_with_groups(http_client, {"id": "g1"}),
                security,
                product=ProductsCore.STREAM,
                timeout_ms=10000,
                ctx=mock_ctx,
            )


@pytest.mark.asyncio
async def test_collect_product_routes_invalid_json(mock_ctx: Context, security: Security) -> None:
    """A non-JSON body should be raised as RuntimeError instead of returning partial data."""
    transport = _transport(lambda _request: httpx.Response(200, text="<html>proxy error</html>"))
    async with httpx.AsyncClient(transport=transport) as http_client:
        with pytest.raises(RuntimeError, match="Invalid JSON response from routes endpoint"):
            await collect_product_routes(
                _client_with_groups(http_client, {"id": "g1"}),
                security,
                product=ProductsCore.STREAM,
                timeout_ms=10000,
                ctx=mock_ctx,
            )


@pytest.mark.asyncio
async def test_collect_product_routes_unavailable_product_returns_unavailable(
    mock_ctx: Context,
    security: Security,
) -> None:
    """If listing groups returns 404, the function should return an 'unavailable' status."""
    mock_client = MagicMock()
    api_error_404 = CriblControlPlaneError(message="Not found", body=None, raw_response=MagicMock(status_code=404))
    mock_client.groups.list_async = AsyncMock(side_effect=api_error_404)

    result = await collect_product_routes(
        mock_client,
        security,
        product=ProductsCore.STREAM,
        timeout_ms=10000,
        ctx=mock_ctx,
    )

    assert result["status"] == "unavailable"
    assert result["total_count"] == 0
    assert result["groups"] == []


@pytest.mark.asyncio
async def test_collect_product_routes_network_error_on_groups(mock_ctx: Context, security: Security) -> None:
    """Network error while listing groups should raise RuntimeError."""
    mock_client = MagicMock()
    mock_client.groups.list_async = AsyncMock(side_effect=httpx.ConnectError("Network failure"))

    with pytest.raises(RuntimeError, match="Network error while listing stream groups"):
        await collect_product_routes(
            mock_client,
            security,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
        )


@pytest.mark.asyncio
async def test_collect_product_routes_api_error_non_404_on_groups(mock_ctx: Context, security: Security) -> None:
    """Non-404 API error while listing groups should raise RuntimeError."""
    mock_client = MagicMock()
    api_error_500 = CriblControlPlaneError(message="Server error", body=None, raw_response=MagicMock(status_code=500))
    mock_client.groups.list_async = AsyncMock(side_effect=api_error_500)

    with pytest.raises(RuntimeError, match="Cribl API error while listing stream groups for routes"):
        await collect_product_routes(
            mock_client,
            security,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
        )


@pytest.mark.asyncio
async def test_collect_product_routes_skips_groups_without_id(mock_ctx: Context, security: Security) -> None:
    """Groups without id or groupId should be skipped."""
    transport = _transport(lambda _request: httpx.Response(200, json={"items": [_routing_table("r1")], "count": 1}))
    async with httpx.AsyncClient(transport=transport) as http_client:
        result = await collect_product_routes(
            _client_with_groups(http_client, {"name": "no_id_group"}, {"id": "g1"}),
            security,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
        )

    # Only one group should be processed (the one with id)
    assert len(result["groups"]) == 1
    assert result["groups"][0]["group_id"] == "g1"
    assert result["total_count"] == 1
