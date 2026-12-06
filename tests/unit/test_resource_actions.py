"""Unit tests for context-free SDK CRUD helpers."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast
from unittest.mock import AsyncMock, MagicMock, create_autospec

import httpx
import pytest
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security

import snc_cribl_mcp.operations.resource_actions as resource_actions_module
from snc_cribl_mcp.operations.resource_actions import (
    append_resource,
    build_sdk_capability_matrix,
    canonicalize_resource_item,
    create_resource,
    delete_resource,
    deploy_group,
    get_resource,
    list_resource,
    update_resource,
)

if TYPE_CHECKING:
    from cribl_control_plane import CriblControlPlane


def _make_response(*items: dict[str, Any]) -> MagicMock:
    """Build a counted SDK-style response with serialized items."""
    response = MagicMock()
    response.items = []
    for item in items:
        model = MagicMock()
        model.model_dump.return_value = item
        response.items.append(model)
    return response


def _request_json(request: httpx.Request) -> dict[str, Any]:
    """Return a decoded JSON request body for mock transport assertions."""
    return cast("dict[str, Any]", json.loads(request.content))


@pytest.mark.asyncio
async def test_create_resource_sources_uses_group_scope() -> None:
    """Source creates should send the raw request payload to the group-scoped SDK endpoint."""
    client = MagicMock()
    client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1")
    client.sources.create_async = AsyncMock(return_value=_make_response({"id": "in_http"}))

    item: dict[str, Any] = {"id": "in_http", "type": "http", "port": 10080}
    await create_resource(
        client,
        "sources",
        item=item,
        timeout_ms=2000,
        group_id="default",
    )

    client.sources.create_async.assert_awaited_once()
    assert client.sources.create_async.await_args is not None
    kwargs = client.sources.create_async.await_args.kwargs
    assert kwargs["request"] == item
    assert kwargs["timeout_ms"] == 2000
    assert kwargs["server_url"] == "https://cribl.example.com/api/v1/m/default"


@pytest.mark.asyncio
async def test_update_resource_groups_normalizes_aliases() -> None:
    """Group updates should translate serialized camelCase fields into SDK kwargs."""
    client = MagicMock()
    client.groups.update_async = AsyncMock(return_value=_make_response({"id": "default"}))

    item: dict[str, Any] = {
        "id": "default",
        "configVersion": "abc1234",
        "description": "Default Worker Group",
        "lookupDeployments": [],
        "type": "stream",
        "workerRemoteAccess": True,
    }
    await update_resource(
        client,
        "groups",
        item_id="default",
        item=item,
        timeout_ms=3000,
        product=ProductsCore.STREAM,
    )

    client.groups.update_async.assert_awaited_once()
    assert client.groups.update_async.await_args is not None
    kwargs = client.groups.update_async.await_args.kwargs
    assert kwargs["product"] == ProductsCore.STREAM
    assert kwargs["id_param"] == "default"
    assert kwargs["id"] == "default"
    assert kwargs["config_version"] == "abc1234"
    assert kwargs["lookup_deployments"] == []
    assert kwargs["type_"] == "stream"
    assert kwargs["worker_remote_access"] is True


@pytest.mark.asyncio
async def test_append_resource_routes_posts_route_list() -> None:
    """Route appends should POST only the route list to the routing table's append endpoint."""
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"items": [{"id": "default"}], "count": 1})

    item: dict[str, Any] = {
        "id": "default",
        "routes": [{"id": "r1", "name": "route 1", "filter": "true", "description": None}],
        "comments": [],
        "groups": {},
    }
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        client = MagicMock()
        client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1", async_client=http_client)
        appended = await append_resource(
            client,
            "routes",
            item_id="default",
            item=item,
            timeout_ms=1500,
            group_id="default",
            security=Security(bearer_auth="token"),
        )

    assert appended == [{"id": "default"}]
    assert [(request.method, str(request.url)) for request in requests] == [
        ("POST", "https://cribl.example.com/api/v1/m/default/routes/default/append")
    ]
    assert requests[0].headers["authorization"] == "Bearer token"
    assert json.loads(requests[0].content) == [{"id": "r1", "name": "route 1", "filter": "true"}]


@pytest.mark.asyncio
async def test_deploy_group_passes_version_and_lookups() -> None:
    """Group deploy should forward versioned deployment arguments unchanged."""
    client = MagicMock()
    client.groups.deploy_async = AsyncMock(return_value=_make_response({"id": "default"}))

    lookups = [{"filename": "sample.csv"}]
    await deploy_group(
        client,
        product=ProductsCore.STREAM,
        group_id="default",
        version="12345",
        timeout_ms=2500,
        lookups=lookups,
    )

    client.groups.deploy_async.assert_awaited_once()
    assert client.groups.deploy_async.await_args is not None
    kwargs = client.groups.deploy_async.await_args.kwargs
    assert kwargs["product"] == ProductsCore.STREAM
    assert kwargs["id"] == "default"
    assert kwargs["version"] == "12345"
    assert kwargs["lookups"] == lookups


def test_canonicalize_resource_item_routes_keeps_table_shape() -> None:
    """Route canonicalization should keep the routing-table shape reviewed plans were digested with."""
    item: dict[str, Any] = {
        "id": "default",
        "routes": [{"id": "default", "name": "default", "filter": "true"}],
        "comments": [],
        "groups": {},
    }

    canonical = canonicalize_resource_item("routes", item)

    assert canonical == item
    assert list(canonical) == ["id", "routes", "comments", "groups"]


def test_canonicalize_resource_item_routes_defaults_and_preserves_fields() -> None:
    """Absent comments/groups equal empty ones, and no stored field is dropped from comparison."""
    bare: dict[str, Any] = {"id": "default", "routes": [{"id": "default", "final": True, "description": None}]}
    rich: dict[str, Any] = {
        "id": "default",
        "futureTableField": {"keep": True},
        "groups": {"grp": {"name": "Group", "index": 0, "disabled": True}},
        "comments": [{"id": "c1", "comment": "note", "index": 0, "groupId": "grp"}],
        "routes": [{"id": "r1", "final": False, "groupId": "grp", "clones": [{"a": "b"}]}],
    }

    assert canonicalize_resource_item("routes", bare) == {
        "id": "default",
        "routes": [{"id": "default", "final": True}],
        "comments": [],
        "groups": {},
    }
    canonical = canonicalize_resource_item("routes", rich)
    assert canonical == rich
    assert canonical["groups"]["grp"]["disabled"] is True


def test_build_sdk_capability_matrix_reflects_route_and_group_special_cases() -> None:
    """The capability matrix should expose append/deploy support where the SDK provides it."""
    matrix = build_sdk_capability_matrix()

    assert matrix["groups"]["deploy"] is True
    assert matrix["groups"]["create"] is True
    assert matrix["routes"]["transport"] == "http"
    assert matrix["routes"]["append"] is True
    assert matrix["routes"]["get"] is True
    assert matrix["routes"]["update"] is True
    assert matrix["routes"]["create"] is False
    assert matrix["routes"]["delete"] is False
    assert matrix["variables"]["transport"] == "http"
    assert matrix["variables"]["create"] is True


@pytest.mark.asyncio
async def test_list_resource_destinations_uses_group_scope() -> None:
    """List operations should pass group-scoped server URLs to SDK methods."""
    client = MagicMock()
    client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1")
    client.destinations.list_async = AsyncMock(return_value=_make_response({"id": "splunk:hec"}))

    items = await list_resource(
        client,
        "destinations",
        timeout_ms=1200,
        group_id="default",
    )

    assert items == [{"id": "splunk:hec"}]
    client.destinations.list_async.assert_awaited_once()
    assert client.destinations.list_async.await_args is not None
    kwargs = client.destinations.list_async.await_args.kwargs
    assert kwargs["timeout_ms"] == 1200
    assert kwargs["server_url"] == "https://cribl.example.com/api/v1/m/default"


@pytest.mark.asyncio
async def test_list_resource_reads_current_sdk_result_wrapper() -> None:
    """Context-free list helpers should unwrap SDK 0.11 paginated results."""
    client = MagicMock()
    client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1")
    client.sources.list_async = AsyncMock(return_value=SimpleNamespace(result=_make_response({"id": "in_http"})))

    items = await list_resource(client, "sources", timeout_ms=1200, group_id="default")

    assert items == [{"id": "in_http"}]


@pytest.mark.asyncio
async def test_list_resource_requires_scope_arguments() -> None:
    """Resource helpers should reject missing product or group scope arguments."""
    client = MagicMock()

    with pytest.raises(ValueError, match="requires a product"):
        await list_resource(client, "groups", timeout_ms=1000)

    with pytest.raises(ValueError, match="requires a group_id"):
        await list_resource(client, "sources", timeout_ms=1000)


@pytest.mark.asyncio
async def test_get_resource_raises_when_sdk_returns_no_items() -> None:
    """A get response with no items should surface a clear RuntimeError."""
    client = MagicMock()
    response = MagicMock()
    response.items = []
    client.groups.get_async = AsyncMock(return_value=response)

    with pytest.raises(RuntimeError, match="returned no items"):
        await get_resource(
            client,
            "groups",
            item_id="missing",
            timeout_ms=1000,
            product=ProductsCore.STREAM,
        )


@pytest.mark.asyncio
async def test_get_resource_returns_first_serialized_item() -> None:
    """A get response with items should return the first serialized resource."""
    client = MagicMock()
    client.groups.get_async = AsyncMock(return_value=_make_response({"id": "default"}))

    item = await get_resource(
        client,
        "groups",
        item_id="default",
        timeout_ms=1000,
        product=ProductsCore.STREAM,
    )

    assert item == {"id": "default"}


@pytest.mark.asyncio
async def test_update_resource_rejects_specs_without_update_support(monkeypatch: pytest.MonkeyPatch) -> None:
    """Update should fail before touching the SDK when a spec lacks update support."""
    fake_spec = resource_actions_module.ResourceSpec(
        kind="routes",
        client_attr="routes",
        scope="group",
        supported_actions=frozenset(),
    )

    def _get_resource_spec(_kind: resource_actions_module.ResourceKind) -> resource_actions_module.ResourceSpec:
        return fake_spec

    monkeypatch.setattr(resource_actions_module, "get_resource_spec", _get_resource_spec)

    with pytest.raises(ValueError, match="Update is not supported"):
        await update_resource(
            MagicMock(),
            "routes",
            item_id="default",
            item={"id": "default", "routes": []},
            timeout_ms=1000,
            group_id="default",
        )


@pytest.mark.asyncio
async def test_create_resource_rejects_routes() -> None:
    """Routes do not have an SDK create action."""
    with pytest.raises(ValueError, match="Create is not supported"):
        await create_resource(
            MagicMock(),
            "routes",
            item={"id": "default", "routes": []},
            timeout_ms=1000,
            group_id="default",
        )


@pytest.mark.asyncio
async def test_append_resource_rejects_non_route_resources() -> None:
    """Only routes support append semantics."""
    with pytest.raises(ValueError, match="Append is not supported"):
        await append_resource(
            MagicMock(),
            "sources",
            item_id="in_http",
            item={"id": "in_http"},
            timeout_ms=1000,
            group_id="default",
        )


@pytest.mark.asyncio
async def test_delete_resource_rejects_routes() -> None:
    """Routes cannot be deleted through the generic resource helper."""
    with pytest.raises(ValueError, match="Delete is not supported"):
        await delete_resource(
            MagicMock(),
            "routes",
            item_id="default",
            timeout_ms=1000,
            group_id="default",
        )


@pytest.mark.asyncio
async def test_delete_resource_groups_calls_sdk_delete() -> None:
    """Delete should forward product-scoped group deletion arguments."""
    client = MagicMock()
    client.groups.delete_async = AsyncMock(return_value=_make_response({"id": "default"}))

    items = await delete_resource(
        client,
        "groups",
        item_id="default",
        timeout_ms=1800,
        product=ProductsCore.STREAM,
    )

    assert items == [{"id": "default"}]
    client.groups.delete_async.assert_awaited_once()
    assert client.groups.delete_async.await_args is not None
    kwargs = client.groups.delete_async.await_args.kwargs
    assert kwargs["id"] == "default"
    assert kwargs["product"] == ProductsCore.STREAM
    assert kwargs["timeout_ms"] == 1800


@pytest.mark.asyncio
async def test_update_resource_sources_and_destinations() -> None:
    """Update helpers should build SDK-specific payload names for each kind."""
    client = MagicMock()
    client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1")
    client.sources.update_async = AsyncMock(return_value=_make_response({"id": "in_http"}))
    client.destinations.update_async = AsyncMock(return_value=_make_response({"id": "splunk:hec"}))

    source = {"id": "in_http", "type": "http", "port": 10080}
    destination = {"id": "splunk:hec", "type": "splunk_hec", "endpoint": "https://example.com"}

    await update_resource(client, "sources", item_id="in_http", item=source, timeout_ms=1000, group_id="default")
    await update_resource(
        client,
        "destinations",
        item_id="splunk:hec",
        item=destination,
        timeout_ms=1000,
        group_id="default",
    )

    assert client.sources.update_async.await_args is not None
    assert client.destinations.update_async.await_args is not None
    assert client.sources.update_async.await_args.kwargs["input_"] == source
    assert client.destinations.update_async.await_args.kwargs["output"] == destination


def test_canonicalize_resource_item_covers_all_supported_payload_shapes() -> None:
    """Canonicalization should normalize all resource kinds into comparable payloads."""
    source = {
        "id": "in_http",
        "type": "http",
        "pipeline": None,
        "nested": {"keep": [{"value": 1, "drop": None}]},
    }
    destination = {"id": "splunk:hec", "type": "splunk_hec", "url": None, "endpoint": "https://example.com"}
    pipeline: dict[str, Any] = {"id": "parse_firewall", "conf": {"functions": []}}
    group = {"id": "default", "description": "Default", "lookupDeployments": None, "type": "stream"}

    assert canonicalize_resource_item("sources", source) == {
        "id": "in_http",
        "type": "http",
        "nested": {"keep": [{"value": 1}]},
    }
    assert canonicalize_resource_item("destinations", destination) == {
        "id": "splunk:hec",
        "type": "splunk_hec",
        "endpoint": "https://example.com",
    }
    assert canonicalize_resource_item("pipelines", pipeline) == {
        "id": "parse_firewall",
        "conf": {"functions": []},
    }
    assert canonicalize_resource_item("groups", group)["description"] == "Default"
    assert canonicalize_resource_item(
        "lookups",
        {
            "id": "lookup.csv",
            "size": 10,
            "version": "volatile",
            "_content": "a,b\n1,2\n",
        },
    ) == {"id": "lookup.csv", "size": 10, "version": "volatile"}
    assert canonicalize_resource_item("variables", {"id": "var1", "value": "1"}) == {"id": "var1", "value": "1"}


def test_payload_builders_reject_unsupported_shapes() -> None:
    """Private payload builders should still reject impossible action/kind pairs."""
    with pytest.raises(ValueError, match="Create is not supported"):
        resource_actions_module._build_create_kwargs("routes", {"id": "default"})

    with pytest.raises(ValueError, match="Update is not supported"):
        resource_actions_module._build_update_kwargs(cast("Any", "lookups"), "lookup.csv", {"id": "lookup.csv"})

    with pytest.raises(ValueError, match="Update is not supported"):
        resource_actions_module._build_update_kwargs("routes", "default", {"id": "default", "routes": []})


def test_private_resource_helpers_reject_unsupported_shapes() -> None:
    """Private resource helpers should keep SDK and direct-HTTP resource contracts distinct."""
    client = MagicMock()
    client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1")

    with pytest.raises(ValueError, match="not backed by an SDK component"):
        resource_actions_module._allowed_method_params("variables", "create")

    with pytest.raises(ValueError, match="Unsupported resource kind"):
        canonicalize_resource_item(cast("Any", "widgets"), {"id": "widget"})

    with pytest.raises(ValueError, match="not backed by an SDK component"):
        resource_actions_module._component(client, "variables")

    with pytest.raises(ValueError, match="requires direct HTTP security"):
        resource_actions_module._require_security("variables", None)

    with pytest.raises(ValueError, match="not a direct HTTP resource"):
        resource_actions_module._require_http_spec("sources")

    spec = resource_actions_module.get_resource_spec("variables")
    with pytest.raises(ValueError, match="requires a group_id"):
        resource_actions_module._direct_collection_url(client, spec, None)


def test_response_items_ignores_malformed_payload_shapes() -> None:
    """Direct HTTP item extraction should tolerate non-standard response bodies."""
    assert resource_actions_module._response_items([{"id": "not-a-dict-payload"}]) == []
    assert resource_actions_module._response_items({"items": "not-a-list"}) == []


@pytest.mark.asyncio
async def test_direct_http_resource_crud_for_variables() -> None:
    """Direct HTTP resources should use the SDK-owned httpx client and bearer token."""
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        url = str(request.url)
        if request.method == "GET" and url.endswith("/lib/vars"):
            return httpx.Response(200, json={"items": [{"id": "var1", "value": "one"}], "count": 1})
        if request.method == "GET" and url.endswith("/lib/vars/var1"):
            return httpx.Response(200, json={"items": [{"id": "var1", "value": "one"}], "count": 1})
        if request.method == "POST":
            assert url == "https://cribl.example.com/api/v1/m/default/lib/vars"
            assert request.headers["content-type"] == "application/json"
            assert _request_json(request) == {"id": "var1", "value": "one"}
            return httpx.Response(200, json={"items": [{"id": "var1", "value": "one"}], "count": 1})
        if request.method == "PATCH":
            assert url == "https://cribl.example.com/api/v1/m/default/lib/vars/var1"
            assert request.headers["content-type"] == "application/json"
            assert _request_json(request) == {"id": "var1", "value": "two"}
            return httpx.Response(200, json={"items": [{"id": "var1", "value": "two"}], "count": 1})
        if request.method == "DELETE":
            assert url == "https://cribl.example.com/api/v1/m/default/lib/vars/var1"
            assert request.headers["content-type"] == "application/json"
            assert request.content == b""
            return httpx.Response(200, json={"items": [{"id": "var1"}], "count": 1})
        return httpx.Response(405)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        client = MagicMock()
        client.sdk_configuration = MagicMock(
            server_url="https://cribl.example.com/api/v1",
            async_client=http_client,
        )
        security = Security(bearer_auth="token")

        assert await list_resource(client, "variables", timeout_ms=1000, group_id="default", security=security) == [
            {"id": "var1", "value": "one"}
        ]
        assert await get_resource(
            client, "variables", item_id="var1", timeout_ms=1000, group_id="default", security=security
        ) == {
            "id": "var1",
            "value": "one",
        }
        assert await create_resource(
            client,
            "variables",
            item={"id": "var1", "value": "one"},
            timeout_ms=1000,
            group_id="default",
            security=security,
        ) == [{"id": "var1", "value": "one"}]
        assert await update_resource(
            client,
            "variables",
            item_id="var1",
            item={"id": "var1", "value": "two"},
            timeout_ms=1000,
            group_id="default",
            security=security,
        ) == [{"id": "var1", "value": "two"}]
        assert await delete_resource(
            client, "variables", item_id="var1", timeout_ms=1000, group_id="default", security=security
        ) == [{"id": "var1"}]

    assert [request.method for request in requests] == ["GET", "GET", "POST", "PATCH", "DELETE"]
    assert str(requests[0].url) == "https://cribl.example.com/api/v1/m/default/lib/vars"
    assert str(requests[1].url) == "https://cribl.example.com/api/v1/m/default/lib/vars/var1"
    assert requests[0].headers["authorization"] == "Bearer token"


@pytest.mark.asyncio
async def test_direct_http_resource_requires_sdk_owned_httpx_client() -> None:
    """Direct HTTP resources should fail clearly when the SDK client is not httpx-backed."""
    client = MagicMock()
    client.sdk_configuration = MagicMock(
        server_url="https://cribl.example.com/api/v1",
        async_client=None,
    )

    with pytest.raises(TypeError, match=r"does not expose an httpx\.AsyncClient"):
        await list_resource(
            client,
            "variables",
            timeout_ms=1000,
            group_id="default",
            security=Security(bearer_auth="token"),
        )


@pytest.mark.asyncio
async def test_direct_http_lookup_list_skips_content_by_default() -> None:
    """Lookup listing should avoid raw content hydration unless a copy path requests it."""
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"items": [{"id": "sample.csv", "size": 12, "version": "abc"}], "count": 1})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        client = MagicMock()
        client.sdk_configuration = MagicMock(
            server_url="https://cribl.example.com/api/v1",
            async_client=http_client,
        )

        items = await list_resource(
            client,
            "lookups",
            timeout_ms=1000,
            group_id="default",
            security=Security(bearer_auth="token"),
        )

    assert items == [{"id": "sample.csv", "size": 12, "version": "abc"}]
    assert [request.method for request in requests] == ["GET"]


@pytest.mark.asyncio
async def test_direct_http_lookup_writes_upload_content_first() -> None:
    """Lookup replication should download raw content and use the upload+create API workflow."""
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        url = str(request.url)
        if request.method == "GET" and url.endswith("/system/lookups"):
            return httpx.Response(
                200,
                json={"items": [{"id": "sample.csv", "size": 12, "description": "sample lookup"}], "count": 1},
            )
        if request.method == "GET" and url.endswith("/system/lookups/sample.csv/content?raw=1"):
            return httpx.Response(200, text="a,b\n1,2\n", headers={"content-type": "text/csv"})
        if request.method == "PUT":
            assert url == "https://cribl.example.com/api/v1/m/default/system/lookups?filename=sample.csv"
            assert request.headers["content-type"] == "text/csv"
            assert request.content == b"a,b\n1,2\n"
            return httpx.Response(200, json={"filename": "sample.csv.tmp", "rows": 1, "size": 8})
        if request.method == "POST":
            assert url == "https://cribl.example.com/api/v1/m/default/system/lookups"
            assert request.headers["content-type"] == "application/json"
            assert _request_json(request) == {
                "id": "sample.csv",
                "description": "sample lookup",
                "fileInfo": {"filename": "sample.csv.tmp"},
            }
            return httpx.Response(200, json={"items": [{"id": "sample.csv", "version": "new"}], "count": 1})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        client = MagicMock()
        client.sdk_configuration = MagicMock(
            server_url="https://cribl.example.com/api/v1",
            async_client=http_client,
        )
        security = Security(bearer_auth="token")

        items = await list_resource(
            client,
            "lookups",
            timeout_ms=1000,
            group_id="default",
            security=security,
            hydrate_lookup_content=True,
        )
        assert items == [
            {
                "id": "sample.csv",
                "size": 12,
                "description": "sample lookup",
                "_content": "a,b\n1,2\n",
                "_content_type": "text/csv",
            }
        ]
        created = await create_resource(
            client,
            "lookups",
            item=items[0],
            timeout_ms=1000,
            group_id="default",
            security=security,
        )

    assert created == [{"id": "sample.csv", "version": "new"}]
    assert [request.method for request in requests] == ["GET", "GET", "PUT", "POST"]


@pytest.mark.asyncio
async def test_direct_http_lookup_get_can_hydrate_content() -> None:
    """Single lookup reads should hydrate raw content when requested."""
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        url = str(request.url)
        if request.method == "GET" and url.endswith("/system/lookups/sample.csv"):
            return httpx.Response(200, json={"items": [{"id": "sample.csv", "size": 12}], "count": 1})
        if request.method == "GET" and url.endswith("/system/lookups/sample.csv/content?raw=1"):
            return httpx.Response(200, text="a,b\n1,2\n", headers={"content-type": "text/csv"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        client = MagicMock()
        client.sdk_configuration = MagicMock(
            server_url="https://cribl.example.com/api/v1",
            async_client=http_client,
        )

        item = await get_resource(
            client,
            "lookups",
            item_id="sample.csv",
            timeout_ms=1000,
            group_id="default",
            security=Security(bearer_auth="token"),
            hydrate_lookup_content=True,
        )

    assert item["_content"] == "a,b\n1,2\n"
    assert item["_content_type"] == "text/csv"
    assert [request.method for request in requests] == ["GET", "GET"]


@pytest.mark.asyncio
async def test_direct_http_get_resource_raises_when_payload_has_no_items() -> None:
    """Direct single-item reads should reject empty counted responses."""
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={"items": []}))
    ) as http_client:
        client = MagicMock()
        client.sdk_configuration = MagicMock(
            server_url="https://cribl.example.com/api/v1",
            async_client=http_client,
        )

        with pytest.raises(RuntimeError, match="returned no items"):
            await get_resource(
                client,
                "variables",
                item_id="missing",
                timeout_ms=1000,
                group_id="default",
                security=Security(bearer_auth="token"),
            )


@pytest.mark.asyncio
async def test_hydrate_lookup_content_returns_items_without_ids() -> None:
    """Lookup hydration should leave malformed entries untouched instead of calling HTTP."""
    client = MagicMock()

    item = {"name": "missing-id"}
    result = await resource_actions_module._hydrate_lookup_content(
        client,
        group_id="default",
        item=item,
        security=Security(bearer_auth="token"),
        timeout_ms=1000,
    )

    assert result is item


@pytest.mark.asyncio
async def test_lookup_upload_requires_content_and_filename_response() -> None:
    """Lookup writes should require hydrated content and Cribl upload filenames."""
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={"rows": 1}))
    ) as http_client:
        client = MagicMock()
        client.sdk_configuration = MagicMock(
            server_url="https://cribl.example.com/api/v1",
            async_client=http_client,
        )
        security = Security(bearer_auth="token")

        with pytest.raises(TypeError, match="does not include downloadable content"):
            await create_resource(
                client,
                "lookups",
                item={"id": "sample.csv"},
                timeout_ms=1000,
                group_id="default",
                security=security,
            )

        with pytest.raises(RuntimeError, match="did not return a temporary filename"):
            await create_resource(
                client,
                "lookups",
                item={"id": "sample.csv", "_content": "a,b\n1,2\n"},
                timeout_ms=1000,
                group_id="default",
                security=security,
            )


_ROUTES_URL = "https://cribl.example.com/api/v1/m/default/routes"
_ROUTE_TABLE: dict[str, Any] = {
    "id": "default",
    "groups": {"grp": {"name": "Group", "description": "grouped", "disabled": True, "index": 0}},
    "comments": [{"id": "c1", "comment": "note", "index": 0, "groupId": "grp"}],
    "routes": [
        {
            "id": "rich",
            "name": "rich",
            "final": False,
            "disabled": True,
            "pipeline": "main",
            "description": "every field",
            "enableOutputExpression": True,
            "outputExpression": "`default`",
            "filter": "source=='lab'",
            "clones": [{"cloned": "yes"}],
            "output": "default",
            "groupId": "grp",
            "fieldUnknownToTheSdk": {"keep": [1, 2]},
        },
        {"id": "default", "name": "default", "final": True, "pipeline": "main", "filter": "true", "output": "default"},
    ],
}


@pytest.mark.asyncio
async def test_direct_http_routes_round_trip_is_lossless() -> None:
    """Routes should be read and replaced over direct HTTP without dropping any stored field."""
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"items": [_ROUTE_TABLE], "count": 1})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        client = MagicMock()
        client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1", async_client=http_client)
        security = Security(bearer_auth="token")

        listed = await list_resource(client, "routes", timeout_ms=1000, group_id="default", security=security)
        fetched = await get_resource(
            client, "routes", item_id="default", timeout_ms=1000, group_id="default", security=security
        )
        updated = await update_resource(
            client,
            "routes",
            item_id="default",
            item=fetched,
            timeout_ms=1000,
            group_id="default",
            security=security,
        )

    assert listed == [_ROUTE_TABLE]
    assert fetched == _ROUTE_TABLE
    assert updated == [_ROUTE_TABLE]
    assert [(request.method, str(request.url)) for request in requests] == [
        ("GET", _ROUTES_URL),
        ("GET", f"{_ROUTES_URL}/default"),
        ("PATCH", f"{_ROUTES_URL}/default"),
    ]
    assert _request_json(requests[2]) == _ROUTE_TABLE
    client.routes.get_async.assert_not_called()
    client.routes.update_async.assert_not_called()


@pytest.mark.asyncio
async def test_direct_http_routes_missing_table_raises_http_404() -> None:
    """An unknown routing table should surface Cribl's 404 so callers can treat it as missing."""
    transport = httpx.MockTransport(lambda _request: httpx.Response(404, json={"message": "Item not found"}))
    async with httpx.AsyncClient(transport=transport) as http_client:
        client = MagicMock()
        client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1", async_client=http_client)

        with pytest.raises(httpx.HTTPStatusError) as excinfo:
            await get_resource(
                client,
                "routes",
                item_id="other",
                timeout_ms=1000,
                group_id="default",
                security=Security(bearer_auth="token"),
            )

    assert excinfo.value.response.status_code == httpx.codes.NOT_FOUND


@pytest.mark.asyncio
async def test_routes_require_direct_http_security() -> None:
    """Routes should refuse to run without bearer security instead of falling back to the SDK."""
    client = MagicMock()
    client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1")

    with pytest.raises(ValueError, match="requires direct HTTP security"):
        await get_resource(client, "routes", item_id="default", timeout_ms=1000, group_id="default")
    with pytest.raises(ValueError, match="requires direct HTTP security"):
        await append_resource(client, "routes", item_id="default", item=_ROUTE_TABLE, timeout_ms=1000, group_id="default")


_SDK_KINDS: list[resource_actions_module.ResourceKind] = [
    kind for kind, spec in resource_actions_module.RESOURCE_SPECS.items() if spec.transport == "sdk"
]
_SDK_CONTRACT_ITEMS: dict[str, dict[str, Any]] = {
    "groups": {"id": "default", "description": "Default", "isFleet": False, "onPrem": True},
    "sources": {"id": "in_http", "type": "http", "port": 10080},
    "destinations": {"id": "out_hec", "type": "splunk_hec", "url": "https://example.com"},
}


def _autospec_sdk_client() -> SimpleNamespace:
    """Build a client whose components enforce the method signatures of the installed SDK.

    Plain mocks accept any keyword argument, so they cannot notice a generated SDK release renaming or
    removing one. Autospecced components raise ``TypeError`` exactly as the real SDK would.
    """
    components: dict[str, Any] = {}
    for kind in _SDK_KINDS:
        client_attr = resource_actions_module.RESOURCE_SPECS[kind].client_attr
        assert client_attr is not None
        component = create_autospec(getattr(resource_actions_module._DUMMY_CLIENT, client_attr))
        for method_name in resource_actions_module._METHOD_NAME_BY_ACTION.values():
            if hasattr(component, method_name):
                getattr(component, method_name).return_value = _make_response({"id": "item"})
        components[client_attr] = component
    return SimpleNamespace(
        sdk_configuration=SimpleNamespace(server_url="https://cribl.example.com/api/v1"),
        **components,
    )


def test_resource_specs_match_the_installed_sdk_surface() -> None:
    """Every SDK-backed action must exist on the installed SDK; HTTP kinds must not name a component."""
    assert set(_SDK_KINDS) == {"groups", "sources", "destinations"}
    for kind, spec in resource_actions_module.RESOURCE_SPECS.items():
        if spec.transport == "http":
            assert spec.client_attr is None, kind
            assert spec.endpoint_path, kind
            continue
        assert spec.client_attr is not None, kind
        component = getattr(resource_actions_module._DUMMY_CLIENT, spec.client_attr)
        for action in spec.supported_actions:
            assert hasattr(component, resource_actions_module._METHOD_NAME_BY_ACTION[action]), (kind, action)


def test_autospec_sdk_client_rejects_arguments_the_sdk_does_not_accept() -> None:
    """The contract harness itself must fail on a signature mismatch, or it would guard nothing."""
    client = _autospec_sdk_client()

    with pytest.raises(TypeError, match="unexpected keyword argument"):
        client.sources.get_async(id="in_http", id_param="in_http")
    with pytest.raises(TypeError, match="missing a required"):
        client.groups.get_async(id="default")


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", _SDK_KINDS)
async def test_sdk_backed_actions_bind_to_installed_sdk_signatures(kind: resource_actions_module.ResourceKind) -> None:
    """Each generic action must pass only arguments the installed SDK method accepts."""
    client = cast("CriblControlPlane", _autospec_sdk_client())
    spec = resource_actions_module.RESOURCE_SPECS[kind]
    item = _SDK_CONTRACT_ITEMS[kind]
    item_id = str(item["id"])
    scope: Any = {"product": ProductsCore.STREAM} if spec.scope == "product" else {"group_id": "default"}

    assert spec.supported_actions >= {"create", "delete", "get", "list", "update"}
    assert await list_resource(client, kind, timeout_ms=1000, **scope) == [{"id": "item"}]
    assert await get_resource(client, kind, item_id=item_id, timeout_ms=1000, **scope) == {"id": "item"}
    assert await create_resource(client, kind, item=item, timeout_ms=1000, **scope) == [{"id": "item"}]
    assert await update_resource(client, kind, item_id=item_id, item=item, timeout_ms=1000, **scope) == [{"id": "item"}]
    assert await delete_resource(client, kind, item_id=item_id, timeout_ms=1000, **scope) == [{"id": "item"}]
    if spec.supports("deploy"):
        deployed = await deploy_group(
            client,
            product=ProductsCore.STREAM,
            group_id=item_id,
            version="abc1234",
            timeout_ms=1000,
        )
        assert deployed == [{"id": "item"}]
