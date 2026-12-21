"""Request-level contracts for the regular input and output APIs."""

import json
from typing import Any, Literal
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Context

from snc_cribl_mcp.operations.destinations import collect_product_destinations
from snc_cribl_mcp.operations.resource_actions import (
    canonicalize_resource_item,
    create_resource,
    get_resource,
    list_resource,
    update_resource,
)
from snc_cribl_mcp.operations.sources import collect_product_sources

BASE = "https://test.invalid/api/v1"


@pytest.mark.parametrize(
    ("kind", "endpoint", "settings"),
    [
        (
            "sources",
            "inputs",
            {"type": "open_telemetry", "captureHeaders": False, "enableProxyHeader": True, "activityLogSampleRate": 0},
        ),
        (
            "destinations",
            "outputs",
            {
                "type": "cribl_lake",
                "rejectUnauthorized": False,
                "reuseConnections": True,
                "objectACL": "private",
                "awsAuthenticationMethod": "auto",
                "durationSeconds": 120,
                "enableAssumeRole": False,
                "signatureVersion": "v4",
                "verifyPermissions": True,
            },
        ),
    ],
)
async def test_connector_inventory_and_crud_preserve_complete_config(
    kind: Literal["sources", "destinations"], endpoint: str, settings: dict[str, Any]
) -> None:
    """Use a real SDK client with a local HTTP transport, including a second page and explicit nulls."""
    path = f"/api/v1/m/default/system/{endpoint}"
    writable = {"id": "demo:1", **settings, "future": {"keep": [None, {"value": None}]}, "optional": None}
    first = {**writable, "status": {"health": "green"}, "notifications": [], "__srcGroup": "parent", "__srcOverridden": False}
    if kind == "sources":
        first.update({"criblSourceProvenance": "managed", "captureHeadersWarning": "", "visibilityTimeoutWarning": ""})
    second = {"id": "other", "type": "future_connector", "settings": {"optional": None}}
    writes: list[tuple[str, str, dict[str, Any]]] = []
    pages: list[int] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        url = request.url
        assert request.headers["authorization"] == "Bearer test"
        if url.path.endswith("/groups"):
            items = [] if url.params.get("offset", "0") != "0" else [{"id": "default"}]
        elif url.path.endswith("/lib/jobs"):
            items = []
        elif request.method in {"POST", "PATCH"}:
            writes.append((request.method, url.path, json.loads(request.content)))
            items = [first]
        elif url.path == path:
            offset = int(url.params.get("offset", "0"))
            pages.append(offset)
            items = [first, second][offset : offset + 1]
        else:
            assert url.path == f"{path}/demo:1"
            items = [first]
        return httpx.Response(200, json={"count": len(items), "items": items})

    ctx = MagicMock(spec=Context, warning=AsyncMock())
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
        CriblControlPlane(server_url=BASE, security=Security(bearer_auth="test"), async_client=http_client) as client,
    ):
        collect = collect_product_sources if kind == "sources" else collect_product_destinations
        inventory = await collect(client, product=ProductsCore.STREAM, group_id="default", timeout_ms=1000, ctx=ctx)
        assert inventory["groups"][0]["items"] == [first, second]
        listed = await list_resource(client, kind, group_id="default", timeout_ms=1000)
        assert listed == [first, second]
        assert pages == [0, 1, 2, 0, 1, 2]
        detail = await get_resource(client, kind, item_id="demo:1", group_id="default", timeout_ms=1000)
        assert detail == first
        assert canonicalize_resource_item(kind, detail) == writable
        await create_resource(client, kind, item=listed[0], group_id="default", timeout_ms=1000)
        await update_resource(client, kind, item_id="demo:1", item=detail, group_id="default", timeout_ms=1000)
        assert writes == [("POST", path, writable), ("PATCH", f"{path}/demo:1", writable)]
        assert detail == first


@pytest.mark.parametrize("kind", ["sources", "destinations"])
async def test_connector_pagination_fails_closed_on_repeated_ids(kind: Literal["sources", "destinations"]) -> None:
    """Do not build a copy plan from an endpoint that ignored the offset."""

    def _handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"count": 1, "items": [{"id": "repeat"}]})

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
        CriblControlPlane(server_url=BASE, async_client=http_client) as client,
    ):
        with pytest.raises(RuntimeError, match="repeated ID"):
            await list_resource(client, kind, group_id="default", timeout_ms=1000, security=Security(bearer_auth="test"))


@pytest.mark.parametrize("items", [[{}], [{"id": "other"}], [{"id": "demo"}, {"id": "other"}]])
async def test_connector_detail_requires_one_matching_id(items: list[dict[str, str]]) -> None:
    """A response missing the requested object cannot supply a copy or target snapshot."""

    def _handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        return httpx.Response(200, json={"count": len(items), "items": items})

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
        CriblControlPlane(server_url=BASE, security=Security(bearer_auth="test"), async_client=http_client) as client,
    ):
        with pytest.raises(RuntimeError, match="exactly one matching"):
            await get_resource(client, "sources", group_id="default", item_id="demo", timeout_ms=1000)


async def test_malformed_connector_response_returns_a_redacted_validation_error() -> None:
    """Malformed input pages must not become successful empty inventories."""

    def _handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/groups"):
            items = [] if request.url.params.get("offset", "0") != "0" else [{"id": "default"}]
            return httpx.Response(200, json={"count": len(items), "items": items})
        return httpx.Response(200, json={"count": 1, "items": ["sensitive-payload"]})

    ctx = MagicMock(spec=Context, error=AsyncMock())
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
        CriblControlPlane(server_url=BASE, security=Security(bearer_auth="test"), async_client=http_client) as client,
    ):
        report = await collect_product_destinations(
            client, product=ProductsCore.STREAM, group_id="default", timeout_ms=1000, ctx=ctx
        )
    assert report["status"] == "validation_error"
    assert "sensitive-payload" not in json.dumps(report)
    ctx.error.assert_awaited_once()
    assert "sensitive-payload" not in str(ctx.error.await_args)
