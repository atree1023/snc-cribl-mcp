"""HTTP contract regressions for lossless pipeline reads and writes."""

import json
from copy import deepcopy
from typing import Any, Literal
from unittest.mock import AsyncMock, MagicMock

import pytest
from cribl_control_plane.errors import CriblControlPlaneError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Context
from pydantic import ValidationError
from pytest_httpx import HTTPXMock

from snc_cribl_mcp.client.cribl_client import create_control_plane
from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.models.json_types import canonical_json_digest
from snc_cribl_mcp.operations import sync
from snc_cribl_mcp.operations.lossless_api import DEFAULT_PAGE_LIMIT
from snc_cribl_mcp.operations.packs import get_pack
from snc_cribl_mcp.operations.pipeline_api import request_pipelines
from snc_cribl_mcp.operations.pipelines import collect_product_pipelines
from snc_cribl_mcp.operations.resource_actions import create_resource, get_resource, list_resource, update_resource

BASE = "https://cribl.test/api/v1"
SCOPED = f"{BASE}/m/fleet/pipelines"


@pytest.fixture
def config() -> CriblConfig:
    """A test-only SDK configuration."""
    return CriblConfig(url=BASE, username="user", password="pass")


@pytest.fixture
def pipeline() -> dict[str, Any]:
    """Exercise the SDK's formerly empty mapper schema and Cribl 4.21's SNMP key selectors."""
    return {
        "id": "schema_mapper",
        "conf": {
            "functions": [
                {
                    "id": "local_search_datatype_schema_mapper",
                    "conf": {"schema": "test-schema", "mappings": [{"field": "source", "enabled": False}], "optional": None},
                },
                {
                    "id": "snmp_trap_serialize",
                    "conf": {
                        "v3User": {
                            "name": "test",
                            "authProtocol": "sha256",
                            "authKeyType": "secret",
                            "authKeySecret": "test-auth-reference",
                            "privProtocol": "aes",
                            "privKeyType": "secret",
                            "privKeySecret": "test-privacy-reference",
                        }
                    },
                },
            ],
            "__template_streamtags": "edge.pipeline_tags",
            "futureOption": {"enabled": False},
        },
    }


@pytest.mark.parametrize("method", ["POST", "PATCH"])
async def test_pipeline_writes_preserve_complete_configuration(
    config: CriblConfig, pipeline: dict[str, Any], httpx_mock: HTTPXMock, method: Literal["POST", "PATCH"]
) -> None:
    """Both writes and their responses preserve fields, false values, and explicit nulls."""
    url = SCOPED if method == "POST" else f"{SCOPED}/schema_mapper"
    httpx_mock.add_response(method=method, url=url, json={"count": 1, "items": [pipeline]})
    security = Security(bearer_auth="test-token")
    async with create_control_plane(config, security=security) as client:
        if method == "POST":
            result = await create_resource(
                client, "pipelines", item=pipeline, group_id="fleet", timeout_ms=1000, security=security
            )
        else:
            result = await update_resource(
                client,
                "pipelines",
                item_id="schema_mapper",
                item=pipeline,
                group_id="fleet",
                timeout_ms=1000,
                security=security,
            )
    assert result == [pipeline]
    request = httpx_mock.get_request()
    assert request is not None
    assert not request.url.params
    assert json.loads(request.content) == pipeline
    assert request.headers["Authorization"] == "Bearer test-token"


async def test_pipeline_resource_reads_exhaust_pages_and_preserve_json(
    config: CriblConfig, pipeline: dict[str, Any], httpx_mock: HTTPXMock
) -> None:
    """The comparison/copy path must see all pages and unmodified function config."""
    second = {**pipeline, "id": "second"}
    for offset, items in [(0, [pipeline]), (1, [second]), (2, [])]:
        httpx_mock.add_response(
            url=f"{SCOPED}?offset={offset}&limit={DEFAULT_PAGE_LIMIT}", json={"count": len(items), "items": items}
        )
    httpx_mock.add_response(url=f"{SCOPED}/schema_mapper", json={"count": 1, "items": [pipeline]})
    security = Security(bearer_auth="test-token")
    async with create_control_plane(config, security=security) as client:
        result = await list_resource(client, "pipelines", group_id="fleet", timeout_ms=1000, security=security)
        single = await get_resource(
            client, "pipelines", item_id="schema_mapper", group_id="fleet", timeout_ms=1000, security=security
        )
    assert result == [pipeline, second]
    assert single == pipeline
    assert not httpx_mock.get_requests()[-1].url.params


@pytest.mark.parametrize("single", [False, True])
async def test_pipeline_collector_preserves_json(
    config: CriblConfig, pipeline: dict[str, Any], httpx_mock: HTTPXMock, *, single: bool
) -> None:
    """List tools, resources, and config-object queries use the same lossless collector."""
    httpx_mock.add_response(url=f"{BASE}/products/edge/groups", json={"count": 1, "items": [{"id": "fleet"}]})
    httpx_mock.add_response(url=f"{BASE}/products/edge/groups?offset=1", json={"count": 0, "items": []})
    page_url = f"{SCOPED}/schema_mapper" if single else f"{SCOPED}?offset=0&limit={DEFAULT_PAGE_LIMIT}"
    httpx_mock.add_response(url=page_url, json={"count": 1, "items": [pipeline]})
    if not single:
        httpx_mock.add_response(url=f"{SCOPED}?offset=1&limit={DEFAULT_PAGE_LIMIT}", json={"count": 0, "items": []})
    ctx = MagicMock(spec=Context)
    ctx.info = AsyncMock()
    ctx.debug = AsyncMock()
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        result = await collect_product_pipelines(
            client, product=ProductsCore.EDGE, timeout_ms=1000, ctx=ctx, pipeline_id="schema_mapper" if single else None
        )
    assert result["groups"][0]["items"] == [pipeline]


@pytest.mark.parametrize("single", [False, True])
async def test_pack_pipeline_reads_preserve_json(
    config: CriblConfig, pipeline: dict[str, Any], httpx_mock: HTTPXMock, *, single: bool
) -> None:
    """Pack inspection preserves SNMP selectors and masks both secret references."""
    url = f"{BASE}/m/fleet/p/test-pack/pipelines"
    page_url = f"{url}/schema_mapper" if single else f"{url}?offset=0&limit={DEFAULT_PAGE_LIMIT}"
    httpx_mock.add_response(url=page_url, json={"count": 1, "items": [pipeline]})
    if not single:
        httpx_mock.add_response(url=f"{url}?offset=1&limit={DEFAULT_PAGE_LIMIT}", json={"count": 0, "items": []})
    async with create_control_plane(config) as client:
        result = await get_pack(
            client,
            pack_id="test-pack",
            timeout_ms=1000,
            server_url=f"{BASE}/m/fleet",
            kind="pipelines",
            detail="full",
            object_id="schema_mapper" if single else None,
            security=Security(bearer_auth="test-token"),
        )
    expected = deepcopy(pipeline)
    expected["conf"]["functions"][1]["conf"]["v3User"].update(authKeySecret="[REDACTED]", privKeySecret="[REDACTED]")
    assert result["objects"]["items"][0]["payload"] == expected
    assert all(request.headers["Authorization"] == "Bearer test-token" for request in httpx_mock.get_requests())


def test_pipeline_drift_digest_distinguishes_explicit_null(pipeline: dict[str, Any]) -> None:
    """Removing a written null must invalidate the reviewed copy plan."""
    original = sync._copy_plan_snapshot("pipelines", pipeline)
    del pipeline["conf"]["functions"][0]["conf"]["optional"]
    changed = sync._copy_plan_snapshot("pipelines", pipeline)
    assert canonical_json_digest(original) != canonical_json_digest(changed)


@pytest.mark.parametrize("payload", [{}, {"count": 0, "items": None}, {"count": 1, "items": ["bad"]}])
async def test_pipeline_reads_reject_malformed_responses(config: CriblConfig, httpx_mock: HTTPXMock, payload: object) -> None:
    """Malformed responses cannot be mistaken for empty configuration."""
    httpx_mock.add_response(url=f"{SCOPED}?offset=0&limit={DEFAULT_PAGE_LIMIT}", json=payload)
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        with pytest.raises(ValidationError):
            await request_pipelines(client, collection_url=SCOPED, timeout_ms=1000)


async def test_pipeline_pagination_rejects_repeated_pages(
    config: CriblConfig, pipeline: dict[str, Any], httpx_mock: HTTPXMock
) -> None:
    """A server ignoring the offset cannot cause an endless loop or duplicate config."""
    for offset in (0, 1):
        httpx_mock.add_response(
            url=f"{SCOPED}?offset={offset}&limit={DEFAULT_PAGE_LIMIT}", json={"count": 1, "items": [pipeline]}
        )
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        with pytest.raises(RuntimeError, match="repeated ID"):
            await request_pipelines(client, collection_url=SCOPED, timeout_ms=1000)


async def test_pipeline_http_failure_preserves_status(config: CriblConfig, httpx_mock: HTTPXMock) -> None:
    """Existing per-group and Pack error handling can still recognize a 404."""
    httpx_mock.add_response(url=f"{SCOPED}?offset=0&limit={DEFAULT_PAGE_LIMIT}", status_code=404)
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        with pytest.raises(CriblControlPlaneError) as error:
            await request_pipelines(client, collection_url=SCOPED, timeout_ms=1000)
    assert error.value.status_code == 404


async def test_pipeline_followup_404_cannot_discard_earlier_pages(
    config: CriblConfig, pipeline: dict[str, Any], httpx_mock: HTTPXMock
) -> None:
    """Collectors can treat an unavailable endpoint as empty only before receiving any rows."""
    httpx_mock.add_response(
        url=f"{SCOPED}?offset=0&limit={DEFAULT_PAGE_LIMIT}", json={"count": 1, "items": [pipeline], "totalCount": 2}
    )
    httpx_mock.add_response(url=f"{SCOPED}?offset=1&limit={DEFAULT_PAGE_LIMIT}", status_code=404)
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        with pytest.raises(RuntimeError, match="pagination failed with HTTP 404"):
            await request_pipelines(client, collection_url=SCOPED, timeout_ms=1000)


async def test_pipeline_item_id_is_url_encoded(config: CriblConfig, httpx_mock: HTTPXMock) -> None:
    """Valid pipeline IDs with reserved characters such as spaces or @ are percent-encoded."""
    httpx_mock.add_response(url=f"{SCOPED}/my%20pipeline%401.0", json={"count": 0, "items": []})
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        await request_pipelines(client, collection_url=SCOPED, item_id="my pipeline@1.0", timeout_ms=1000)
    request = httpx_mock.get_request()
    assert request is not None
    assert not request.url.params


@pytest.mark.parametrize("bad_id", [".", "..", "../x", "a/b?c", "%2e%2e", "%252e%252e"])
async def test_pipeline_item_id_rejects_traversal_and_delimiters(
    config: CriblConfig,
    httpx_mock: HTTPXMock,
    bad_id: str,
) -> None:
    """Dot-segments, path separators, delimiters, and encoded equivalents are rejected before HTTP."""
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        with pytest.raises(ValueError, match="item_id"):
            await request_pipelines(client, collection_url=SCOPED, item_id=bad_id, timeout_ms=1000)
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize(
    "metadata",
    [
        {"offset": 0, "limit": DEFAULT_PAGE_LIMIT, "totalCount": 1},
        {"totalCount": 1},
        {"limit": DEFAULT_PAGE_LIMIT},
    ],
)
async def test_pipeline_single_page_terminates_without_trailing_empty_request(
    config: CriblConfig, pipeline: dict[str, Any], httpx_mock: HTTPXMock, metadata: dict[str, int]
) -> None:
    """Single-page pipeline responses with totalCount or echoed limit stop after 1 HTTP request."""
    httpx_mock.add_response(
        url=f"{SCOPED}?offset=0&limit={DEFAULT_PAGE_LIMIT}",
        json={"count": 1, "items": [pipeline], **metadata},
    )
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        response = await request_pipelines(client, collection_url=SCOPED, timeout_ms=1000)
    assert [entry.root for entry in response.items] == [pipeline]
    assert response.count == 1
    assert len(httpx_mock.get_requests()) == 1


async def test_pipeline_exact_multiple_page_boundary_stops_on_total_count(
    config: CriblConfig, pipeline: dict[str, Any], httpx_mock: HTTPXMock
) -> None:
    """When len(items) == limit == totalCount, pagination stops without an extra trailing request."""
    second = {**pipeline, "id": "second"}
    httpx_mock.add_response(
        url=f"{SCOPED}?offset=0&limit={DEFAULT_PAGE_LIMIT}",
        json={"count": 2, "items": [pipeline, second], "offset": 0, "limit": 2, "totalCount": 2},
    )
    security = Security(bearer_auth="test-token")
    async with create_control_plane(config, security=security) as client:
        result = await list_resource(client, "pipelines", group_id="fleet", timeout_ms=1000, security=security)
    assert result == [pipeline, second]
    assert len(httpx_mock.get_requests()) == 1


async def test_pipeline_pagination_rejects_missing_id_even_with_total_count(config: CriblConfig, httpx_mock: HTTPXMock) -> None:
    """Missing IDs still fail closed before metadata termination runs."""
    httpx_mock.add_response(
        url=f"{SCOPED}?offset=0&limit={DEFAULT_PAGE_LIMIT}",
        json={"count": 1, "items": [{"conf": {}}], "offset": 0, "limit": DEFAULT_PAGE_LIMIT, "totalCount": 1},
    )
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        with pytest.raises(RuntimeError, match="missing or repeated ID"):
            await request_pipelines(client, collection_url=SCOPED, timeout_ms=1000)


@pytest.mark.parametrize("scope", [SCOPED, f"{BASE}/m/fleet/p/example/pipelines"])
async def test_pipeline_total_takes_precedence_over_short_pages(
    config: CriblConfig, pipeline: dict[str, Any], httpx_mock: HTTPXMock, scope: str
) -> None:
    """Regular and Pack pipeline reads must exhaust an advertised total despite a short first page."""
    rows = [pipeline, {**pipeline, "id": "last"}]
    for offset, item in enumerate(rows):
        httpx_mock.add_response(
            url=f"{scope}?offset={offset}&limit={DEFAULT_PAGE_LIMIT}",
            json={"count": 1, "items": [item], "offset": offset, "limit": DEFAULT_PAGE_LIMIT, "totalCount": len(rows)},
        )
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        result = await request_pipelines(client, collection_url=scope, timeout_ms=1000)
    assert [entry.root for entry in result.items] == rows
    assert result.count == len(rows)


@pytest.mark.parametrize("total", [1, -1])
async def test_empty_pipeline_page_must_agree_with_total(config: CriblConfig, httpx_mock: HTTPXMock, total: int) -> None:
    """Only a zero or unknown total is consistent with an empty first page."""
    httpx_mock.add_response(
        url=f"{SCOPED}?offset=0&limit={DEFAULT_PAGE_LIMIT}", json={"count": 0, "items": [], "totalCount": total}
    )
    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        with pytest.raises(RuntimeError, match="pagination"):
            await request_pipelines(client, collection_url=SCOPED, timeout_ms=1000)
