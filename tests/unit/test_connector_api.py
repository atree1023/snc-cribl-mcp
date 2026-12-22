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

from snc_cribl_mcp.client.cribl_client import ResolvedControlPlane
from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.operations.destinations import collect_product_destinations
from snc_cribl_mcp.operations.lossless_api import DEFAULT_PAGE_LIMIT
from snc_cribl_mcp.operations.resource_actions import (
    canonicalize_resource_item,
    create_resource,
    get_resource,
    list_resource,
    update_resource,
)
from snc_cribl_mcp.operations.sources import collect_product_sources
from snc_cribl_mcp.operations.sync import copy_resource_config, validate_resource_sync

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
            assert not url.params
            writes.append((request.method, url.path, json.loads(request.content)))
            items = [first]
        elif url.path == path:
            assert url.params["limit"] == str(DEFAULT_PAGE_LIMIT)
            offset = int(url.params["offset"])
            pages.append(offset)
            items = [first, second][offset : offset + 1]
        else:
            assert url.path == f"{path}/demo:1"
            assert not url.params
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


@pytest.mark.parametrize("kind", ["sources", "destinations"])
@pytest.mark.parametrize(
    "metadata",
    [
        {"offset": 0, "limit": DEFAULT_PAGE_LIMIT, "totalCount": 1},
        {"totalCount": 1},
        {"limit": DEFAULT_PAGE_LIMIT},
    ],
)
async def test_connector_single_page_stops_after_one_request(
    kind: Literal["sources", "destinations"], metadata: dict[str, int]
) -> None:
    """Single-page connector collections with totalCount or echoed limit issue 1 HTTP request."""
    endpoint = "inputs" if kind == "sources" else "outputs"
    path = f"/api/v1/m/default/system/{endpoint}"
    item = {"id": "demo:1", "type": "http", "optional": None}
    requests: list[httpx.Request] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/groups"):
            items = [] if request.url.params.get("offset", "0") != "0" else [{"id": "default"}]
            return httpx.Response(200, json={"count": len(items), "items": items})
        if request.url.path.endswith("/lib/jobs"):
            return httpx.Response(200, json={"count": 0, "items": []})
        assert request.url.path == path
        requests.append(request)
        return httpx.Response(200, json={"count": 1, "items": [item], **metadata})

    ctx = MagicMock(spec=Context, warning=AsyncMock())
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
        CriblControlPlane(server_url=BASE, security=Security(bearer_auth="test"), async_client=http_client) as client,
    ):
        collect = collect_product_sources if kind == "sources" else collect_product_destinations
        inventory = await collect(client, product=ProductsCore.STREAM, group_id="default", timeout_ms=1000, ctx=ctx)

    assert inventory["groups"][0]["items"] == [item]
    assert len(requests) == 1
    assert dict(requests[0].url.params) == {"offset": "0", "limit": str(DEFAULT_PAGE_LIMIT)}


@pytest.mark.parametrize("kind", ["sources", "destinations"])
async def test_connector_exact_multiple_page_boundary_stops_on_total_count(kind: Literal["sources", "destinations"]) -> None:
    """Exact-multiple page boundaries stop without a trailing empty-page request when totalCount is present."""
    all_items = [{"id": f"item:{idx}", "type": "http"} for idx in range(4)]
    requests: list[dict[str, str]] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        requests.append(dict(request.url.params))
        offset = int(request.url.params["offset"])
        page_items = all_items[offset : offset + 2]
        return httpx.Response(
            200,
            json={"count": len(page_items), "items": page_items, "offset": offset, "limit": 2, "totalCount": 4},
        )

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
        CriblControlPlane(server_url=BASE, security=Security(bearer_auth="test"), async_client=http_client) as client,
    ):
        listed = await list_resource(client, kind, group_id="default", timeout_ms=1000)

    assert listed == all_items
    assert requests == [
        {"offset": "0", "limit": str(DEFAULT_PAGE_LIMIT)},
        {"offset": "2", "limit": str(DEFAULT_PAGE_LIMIT)},
    ]


@pytest.mark.parametrize("kind", ["sources", "destinations"])
async def test_connector_short_pages_follow_the_advertised_total(kind: Literal["sources", "destinations"]) -> None:
    """Keep the first total even when later short pages omit it, and advance by actual page size."""
    offsets: list[int] = []
    rows = [{"id": str(index), "extra": None} for index in range(4)]

    def _handle(request: httpx.Request) -> httpx.Response:
        offset = int(request.url.params["offset"])
        offsets.append(offset)
        items = rows[offset : offset + (2 if offset == 0 else 1)]
        metadata = {"totalCount": len(rows)} if offset == 0 else {}
        return httpx.Response(
            200, json={"count": len(items), "items": items, "offset": offset, "limit": DEFAULT_PAGE_LIMIT, **metadata}
        )

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
        CriblControlPlane(server_url=BASE, security=Security(bearer_auth="test"), async_client=http_client) as client,
    ):
        assert await list_resource(client, kind, group_id="default", timeout_ms=1000) == rows
    assert offsets == [0, 2, 3]


@pytest.mark.parametrize(
    ("first_total", "second_page"),
    [
        (2, {"items": [], "totalCount": 2}),
        (2, {"items": []}),
        (2, {"items": [{"id": "b"}], "totalCount": 3}),
        (3, {"items": [{"id": "b"}], "totalCount": 2}),
        (2, {"items": [{"id": "b"}, {"id": "c"}]}),
        (2, {"items": [{"id": "b"}], "offset": 2}),
    ],
)
async def test_connector_pagination_refuses_inconsistent_collections(first_total: int, second_page: dict[str, Any]) -> None:
    """A stalled page or inconsistent metadata must not turn a partial listing into a copy plan."""
    pages: list[dict[str, Any]] = [{"items": [{"id": "a"}], "totalCount": first_total, "limit": 1}, second_page]

    def _handle(request: httpx.Request) -> httpx.Response:
        page = pages[int(request.url.params["offset"])]
        return httpx.Response(200, json={"count": len(page["items"]), **page})

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
        CriblControlPlane(server_url=BASE, security=Security(bearer_auth="test"), async_client=http_client) as client,
    ):
        with pytest.raises(RuntimeError, match="pagination"):
            await list_resource(client, "destinations", group_id="default", timeout_ms=1000)


async def test_incomplete_target_cannot_authorize_connector_writes() -> None:
    """Both preview and reviewed execution must report a failed inspection instead of a create."""
    rows = [{"id": "a", "type": "devnull"}, {"id": "b", "type": "devnull"}]
    methods: list[str] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        offset = int(request.url.params["offset"])
        items = rows if request.url.host == "source.invalid" else rows[offset:1]
        return httpx.Response(200, json={"items": items, "count": len(items), "totalCount": 2, "limit": DEFAULT_PAGE_LIMIT})

    security = Security(bearer_auth="test")
    source = CriblConfig(url="https://source.invalid", username="test", password="test")
    target = CriblConfig(url="https://target.invalid", username="test", password="test")
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http,
        CriblControlPlane(server_url=source.base_url_str, async_client=http) as left,
        CriblControlPlane(server_url=target.base_url_str, async_client=http) as right,
    ):
        pair = (ResolvedControlPlane("a", source, left, security), ResolvedControlPlane("b", target, right, security))
        with pytest.raises(RuntimeError, match="pagination"):
            await validate_resource_sync("destinations", "a", "b", group_id="default", _server_pair=pair)
        plan = await copy_resource_config("destinations", "a", "b", group_id="default", _server_pair=pair, dry_run=True)
        assert plan["planned_count"] == 0
        assert plan["failed_count"] == len(rows)
        result = await copy_resource_config(
            "destinations",
            "a",
            "b",
            group_id="default",
            _server_pair=pair,
            dry_run=False,
            expected_plan_sha256=plan["plan_sha256"],
        )
    assert result["items"] == plan["items"]
    assert result["copied_count"] == 0
    assert all(row["attempted_action"] == "inspect_target" and row["action"] == "failed" for row in result["items"])
    assert set(methods) == {"GET"}


async def test_malformed_pagination_metadata_returns_redacted_validation_error() -> None:
    """Strict ConfigResponse validation rejects non-integer pagination metadata with redaction."""

    def _handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/groups"):
            items = [] if request.url.params.get("offset", "0") != "0" else [{"id": "default"}]
            return httpx.Response(200, json={"count": len(items), "items": items})
        return httpx.Response(200, json={"count": 1, "items": [{"id": "a"}], "totalCount": "secret-count"})

    ctx = MagicMock(spec=Context, error=AsyncMock())
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(_handle)) as http_client,
        CriblControlPlane(server_url=BASE, security=Security(bearer_auth="test"), async_client=http_client) as client,
    ):
        report = await collect_product_destinations(
            client, product=ProductsCore.STREAM, group_id="default", timeout_ms=1000, ctx=ctx
        )
    assert report["status"] == "validation_error"
    assert "secret-count" not in json.dumps(report)
    ctx.error.assert_awaited_once()
    assert "secret-count" not in str(ctx.error.await_args)
