"""Installed SDK contracts for connector types added in SDK 0.14."""

import json
from typing import Any, Literal

import pytest
from cribl_control_plane.models.security import Security
from pytest_httpx import HTTPXMock

from snc_cribl_mcp.client.cribl_client import create_control_plane
from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.operations.lossless_api import DEFAULT_PAGE_LIMIT
from snc_cribl_mcp.operations.resource_actions import create_resource, list_resource, update_resource


@pytest.mark.parametrize(
    ("kind", "endpoint", "item"),
    [
        (
            "sources",
            "inputs",
            {
                "id": "test_litellm",
                "type": "litellm",
                "host": "127.0.0.1",
                "port": 10080,
                "criblAPI": "/cribl/_bulk",
                "disabled": True,
                "captureHeadersWarning": "",
            },
        ),
        (
            "destinations",
            "outputs",
            {
                "id": "test_elastic",
                "type": "elastic_serverless",
                "connectionMode": "manual",
                "index": "'events'",
                "textSecret": "test-reference",
            },
        ),
    ],
)
async def test_sdk_014_connector_round_trip(
    httpx_mock: HTTPXMock, kind: Literal["sources", "destinations"], endpoint: str, item: dict[str, Any]
) -> None:
    """Real SDK parsing, pagination, aliases, and write payloads preserve new connector types."""
    base = "https://cribl.test/api/v1"
    url = f"{base}/m/test-group/system/{endpoint}"
    response = {"count": 1, "items": [item]}
    httpx_mock.add_response(method="GET", url=f"{url}?offset=0&limit={DEFAULT_PAGE_LIMIT}", json=response)
    httpx_mock.add_response(method="GET", url=f"{url}?offset=1&limit={DEFAULT_PAGE_LIMIT}", json={"count": 0, "items": []})
    httpx_mock.add_response(method="POST", url=url, json=response)
    httpx_mock.add_response(method="PATCH", url=f"{url}/{item['id']}", json=response)
    config = CriblConfig(url=base, username="user", password="pass")

    async with create_control_plane(config, security=Security(bearer_auth="test-token")) as client:
        listed = await list_resource(client, kind, group_id="test-group", timeout_ms=1000)
        created = await create_resource(client, kind, item=item, group_id="test-group", timeout_ms=1000)
        updated = await update_resource(client, kind, item_id=item["id"], item=item, group_id="test-group", timeout_ms=1000)

    assert listed == created == updated == [item]
    writes = [request for request in httpx_mock.get_requests() if request.method != "GET"]
    assert len(writes) == 2
    # This display-only warning is present in the SDK response model, not its write model.
    expected_write = {key: value for key, value in item.items() if key != "captureHeadersWarning"}
    for request in writes:
        assert json.loads(request.content) == expected_write
