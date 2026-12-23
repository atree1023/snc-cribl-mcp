"""Unit tests for top-level Pack operations."""

import asyncio
import socket
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cribl_control_plane.errors import CriblControlPlaneError, ResponseValidationError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from pytest_httpx import HTTPXMock

from snc_cribl_mcp.operations import packs
from snc_cribl_mcp.operations.common import (
    DEFAULT_MAX_CONCURRENCY,
    coerce_cursor,
    coerce_limit,
    enabled_state,
    optional_str,
)


def _counted_response(*items: dict[str, Any], count: int | None = None) -> MagicMock:
    """Build a fake SDK counted response with serializable model items."""
    models: list[MagicMock] = []
    for item in items:
        model = MagicMock()
        model.model_dump.return_value = item
        models.append(model)

    response = MagicMock()
    response.items = models
    response.count = len(items) if count is None else count
    return response


def _single_response(payload: dict[str, Any]) -> MagicMock:
    """Build a fake SDK single-object response."""
    response = MagicMock()
    response.model_dump.return_value = payload
    return response


class _Page:
    """Small paginated SDK wrapper for multi-page Pack tests."""

    def __init__(self, *items: dict[str, Any], next_page: object | None = None) -> None:
        self.result = SimpleNamespace(
            items=[_single_response(item) for item in items],
            count=len(items),
        )
        self._next_page = next_page

    async def next(self) -> object | None:
        """Return the configured next page."""
        return self._next_page


def _json_response(url: str, payload: dict[str, Any], status_code: int = 200) -> httpx.Response:
    """Build an httpx JSON response with an attached request."""
    return httpx.Response(
        status_code,
        json=payload,
        request=httpx.Request("GET", url),
    )


def _text_response(url: str, text: str, status_code: int = 200) -> httpx.Response:
    """Build an httpx text response with an attached request."""
    return httpx.Response(
        status_code,
        text=text,
        request=httpx.Request("GET", url),
    )


def test_pack_serializers_and_summary_helpers_cover_edge_shapes() -> None:
    """Small Pack helpers should normalize odd but valid SDK and HTTP response shapes."""
    model = MagicMock()
    model.model_dump.return_value = {"id": "tuple-item"}

    assert packs._serialize_counted_response(SimpleNamespace(items=(model,), count=None)) == {
        "status": "ok",
        "count": 1,
        "items": [{"id": "tuple-item"}],
    }
    assert packs._serialize_http_counted_payload([{"id": "one"}, "skip"]) == {
        "status": "ok",
        "count": 2,
        "items": [{"id": "one"}],
    }
    assert packs._serialize_http_counted_payload("not-json-object") == {
        "status": "error",
        "error": "Unexpected non-JSON-object Pack response.",
        "error_type": "str",
    }
    assert packs._pack_scope_label(None) == "top-level"
    assert coerce_cursor("not-an-int") == 0
    assert coerce_limit(None) == 50
    assert coerce_limit(0) == 50
    assert coerce_limit(500) == 250
    assert optional_str("") is None
    assert optional_str("value") == "value"
    assert packs._pack_item_id({"display": "none"}) is None
    assert enabled_state({"enabled": True}) is True
    assert enabled_state({"disabled": True}) is False

    summary = packs._summarize_pack_item("pipelines", {"id": "pipe", "conf": {"functions": "bad"}}, detail="summary")
    assert summary == {"id": "pipe", "refs": {}}


def test_group_pack_categories_reports_error_and_partial_unavailable_states() -> None:
    """Grouped Pack category status should preserve partial errors and unavailable categories."""
    assert (
        packs._group_pack_categories(
            {
                "ok-without-count": {"status": "ok", "total_count": "unknown"},
                "broken": {"status": "error"},
            },
            detail="summary",
        )["status"]
        == "partial_error"
    )

    partial = packs._group_pack_categories(
        {
            "ok": {"status": "ok", "total_count": 2},
            "missing": {"status": "unavailable"},
        },
        detail="refs",
    )
    assert partial["status"] == "partial_unavailable"
    assert partial["total_count"] == 2
    assert partial["unavailable_count"] == 1


def test_pack_api_error_payload_formats_validation_and_server_errors() -> None:
    """Pack SDK errors should become structured MCP payloads."""
    validation_error = ResponseValidationError(
        "invalid response",
        httpx.Response(200, text="{}"),
        cause=RuntimeError("schema mismatch"),
        body="{}",
    )
    validation_payload = packs._pack_api_error_payload(
        validation_error,
        resource_type="packs.sources",
        server_url="https://cribl.example.com/api/v1/m/default",
    )
    assert validation_payload["status"] == "validation_error"
    assert validation_payload["group_id"] == "group-scoped"

    server_error = CriblControlPlaneError("boom", httpx.Response(500, text="boom"))
    error_payload = packs._pack_api_error_payload(server_error, resource_type="packs", server_url=None)
    assert error_payload["status"] == "error"
    assert error_payload["status_code"] == 500


async def test_run_pack_api_call_reports_network_errors() -> None:
    """Pack SDK network failures should be returned as structured errors."""

    async def _call() -> object:
        msg = "offline"
        raise httpx.ConnectError(msg)

    result = await packs._run_pack_api_call(
        _call,
        serializer=lambda _response: {"status": "ok"},
        resource_type="packs",
        server_url=None,
    )

    assert result["status"] == "error"
    assert result["error_type"] == "ConnectError"


def test_pack_base_url_requires_configured_server_url(mock_client: MagicMock) -> None:
    """Direct Pack URLs should fail clearly when neither explicit nor client URL exists."""
    mock_client.sdk_configuration.server_url = ""

    with pytest.raises(ValueError, match="server_url is not configured"):
        packs._pack_base_url(mock_client, None)


@pytest.fixture
def mock_client(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """Return a fake Cribl client with Pack SDK methods."""
    client = MagicMock()
    client.packs.list_async = AsyncMock(return_value=_counted_response({"id": "cribl-okta", "source": "git+repo"}))
    client.packs.get_async = AsyncMock(return_value=_counted_response({"id": "cribl-okta", "source": "git+repo"}))
    client.packs.sources.list_async = AsyncMock(return_value=_counted_response({"id": "in_http", "type": "http"}))
    client.packs.sources.get_async = AsyncMock(return_value=_counted_response({"id": "in_http", "type": "http"}))
    client.packs.destinations.list_async = AsyncMock(return_value=_counted_response({"id": "devnull", "type": "devnull"}))
    client.packs.destinations.get_async = AsyncMock(return_value=_counted_response({"id": "devnull", "type": "devnull"}))
    client.packs.pipelines.list_async = AsyncMock(
        return_value=_counted_response(
            {
                "id": "main",
                "conf": {
                    "functions": [
                        {"id": "lookup", "conf": {"file": "http_status.csv"}},
                    ],
                },
            }
        )
    )
    client.packs.pipelines.get_async = AsyncMock(
        return_value=_counted_response(
            {
                "id": "main",
                "conf": {
                    "functions": [
                        {"id": "lookup", "conf": {"file": "http_status.csv"}},
                    ],
                },
            }
        )
    )
    client.packs.routes.list_async = AsyncMock(
        return_value=_counted_response(
            {
                "id": "default",
                "routes": [
                    {"name": "main", "pipeline": "main", "output": "devnull"},
                ],
            }
        )
    )
    client.packs.routes.get_async = AsyncMock(
        return_value=_counted_response(
            {
                "id": "default",
                "routes": [
                    {"name": "main", "pipeline": "main", "output": "devnull"},
                ],
            }
        )
    )
    client.packs.install_async = AsyncMock(return_value=_counted_response({"id": "cribl-duo", "source": "git+repo"}))
    client.packs.upload_async = AsyncMock(return_value=_single_response({"source": "cribl-duo-1.0.0.crbl"}))
    client.packs.update_async = AsyncMock(return_value=_counted_response({"id": "cribl-duo", "source": "git+repo"}))
    client.packs.delete_async = AsyncMock(return_value=_counted_response({"id": "cribl-duo", "source": "git+repo"}))
    client.sdk_configuration = MagicMock(
        server_url="https://cribl.example.com/api/v1",
        async_client=MagicMock(spec=httpx.AsyncClient),
    )

    async def pipeline_transport(
        _client: object, *, collection_url: str, timeout_ms: int, item_id: str | None, security: Security | None = None
    ) -> object:
        # The real HTTP boundary is covered in test_pipeline_api.
        base_url, pack_path = collection_url.rsplit("/p/", 1)
        kwargs: dict[str, Any] = {"pack": pack_path.removesuffix("/pipelines"), "timeout_ms": timeout_ms}
        if base_url != client.sdk_configuration.server_url:
            kwargs["server_url"] = base_url
        if item_id is not None:
            return await client.packs.pipelines.get_async(id=item_id, **kwargs)
        return await client.packs.pipelines.list_async(**kwargs)

    monkeypatch.setattr(packs, "request_pipelines", pipeline_transport)

    def _public_getaddrinfo(host: str, port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(packs.socket, "getaddrinfo", _public_getaddrinfo)
    return client


def _install_pack_http_responder(mock_client: MagicMock) -> dict[str, dict[str, Any]]:
    """Install a fake direct-HTTP responder for Pack knowledge/settings sections."""
    base = "https://cribl.example.com/api/v1/m/worker-main/p/cribl-okta"
    payloads: dict[str, dict[str, Any]] = {
        f"{base}/system/lookups": {"count": 1, "items": [{"id": "http_status.csv", "size": 817}]},
        f"{base}/lib/breakers": {"count": 1, "items": [{"id": "Apache Ruleset", "rules": []}]},
        f"{base}/lib/parsers": {"count": 0, "items": []},
        f"{base}/lib/vars": {"count": 1, "items": [{"id": "theAnswer", "value": 42}]},
        f"{base}/system/samples": {"count": 1, "items": [{"id": "apache_common"}]},
        f"{base}/lib/regex": {"count": 0, "items": []},
        f"{base}/lib/grok": {"count": 0, "items": []},
        f"{base}/lib/schemas": {"count": 0, "items": []},
        f"{base}/functions": {"count": 1, "items": [{"id": "eval"}]},
        f"{base}/lib/hmac-functions": {"count": 0, "items": []},
        f"{base}/lib/appscope-configs": {"count": 0, "items": []},
        f"{base}/lib/database-connections": {"count": 0, "items": []},
        f"{base}/system/settings": {"count": 1, "items": [{"id": "settings", "api": {"protocol": "http1.1"}}]},
        f"{base}/system/settings/cribl": {"count": 1, "items": [{"id": "cribl", "intercom": True}]},
        f"{base}/system/settings/conf": {"count": 1, "items": [{"id": "conf", "api": {"retryCount": 120}}]},
        f"{base}/system/settings/auth": {"count": 1, "items": [{"id": "auth", "type": "local"}]},
        f"{base}/system/settings/git-settings": {"count": 0, "items": []},
    }

    async def get(url: str, **_: object) -> httpx.Response:
        payload = payloads.get(url)
        if payload is None:
            return _json_response(url, {"message": "missing"}, status_code=404)
        return _json_response(url, payload)

    mock_client.sdk_configuration.async_client.get = AsyncMock(side_effect=get)
    return payloads


async def test_collect_packs_forwards_with_parameter(mock_client: MagicMock) -> None:
    """Pack listing should forward optional count expansion and serialize items."""
    result = await packs.collect_packs(mock_client, timeout_ms=1234, with_="inputs,outputs")

    mock_client.packs.list_async.assert_awaited_once_with(with_="inputs,outputs", timeout_ms=1234)
    assert result == {
        "status": "ok",
        "count": 1,
        "items": [{"id": "cribl-okta", "source": "git+repo"}],
        "reported_count": 1,
    }


async def test_collect_packs_exhausts_sdk_pages_and_supports_collector_counts(mock_client: MagicMock) -> None:
    """SDK 0.11 Pack wrappers should be exhausted and forward the collector expansion."""
    second = _Page({"id": "second", "collectors": 2})
    mock_client.packs.list_async = AsyncMock(return_value=_Page({"id": "first", "collectors": 1}, next_page=second))

    result = await packs.collect_packs(mock_client, timeout_ms=1234, with_="collectors")

    mock_client.packs.list_async.assert_awaited_once_with(with_="collectors", timeout_ms=1234)
    assert result["count"] == 2
    assert [item["id"] for item in result["items"]] == ["first", "second"]


async def test_get_pack_sdk_section_exhausts_all_pages(mock_client: MagicMock) -> None:
    """SDK-backed Pack sections should not truncate after their first page."""
    second = _Page({"id": "second", "type": "http"})
    mock_client.packs.sources.list_async = AsyncMock(
        return_value=_Page({"id": "first", "type": "system_metrics"}, next_page=second)
    )

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        kind="sources",
        security=Security(bearer_auth="test-token"),
    )

    assert result["objects"]["total_count"] == 2
    assert [item["id"] for item in result["objects"]["items"]] == ["first", "second"]


async def test_resolve_pack_group_scope_matches_group_name(mock_client: MagicMock) -> None:
    """Pack tools should resolve friendly group names before building group-scoped URLs."""
    mock_client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1")
    group_model = MagicMock()
    group_model.model_dump.return_value = {"id": "worker-main", "name": "Main Workers"}
    mock_client.groups.list_async = AsyncMock(return_value=MagicMock(items=[group_model]))

    scope = await packs.resolve_pack_group_scope(
        mock_client,
        product=ProductsCore.STREAM,
        group=" main workers ",
        timeout_ms=1234,
    )

    mock_client.groups.list_async.assert_awaited_once_with(product=ProductsCore.STREAM, timeout_ms=1234)
    assert scope.server_url == "https://cribl.example.com/api/v1/m/worker-main"
    assert scope.as_dict() == {
        "product": "stream",
        "group_selector": "main workers",
        "group_id": "worker-main",
        "matched_by": "name",
        "group_name": "Main Workers",
        "group_description": None,
    }


async def test_collect_packs_forwards_group_server_url(mock_client: MagicMock) -> None:
    """Pack listing should pass group-scoped server_url when provided."""
    result = await packs.collect_packs(
        mock_client,
        timeout_ms=1234,
        with_=None,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )

    mock_client.packs.list_async.assert_awaited_once_with(
        with_=None,
        timeout_ms=1234,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    assert result["items"] == [{"id": "cribl-okta", "source": "git+repo"}]


async def test_collect_packs_returns_unavailable_for_404(mock_client: MagicMock) -> None:
    """Pack listing should return a structured unavailable payload for missing Pack APIs."""
    mock_client.packs.list_async = AsyncMock(
        side_effect=CriblControlPlaneError(
            "Not found",
            httpx.Response(404, text="missing"),
        )
    )

    result = await packs.collect_packs(mock_client, timeout_ms=1234)

    assert result == {
        "status": "unavailable",
        "message": "Endpoint returned HTTP 404 (Not Found).",
        "count": 0,
        "items": [],
    }


async def test_get_pack_returns_pack_contents_summary(mock_client: MagicMock) -> None:
    """Pack lookup should summarize the config content inside the Pack."""
    payloads = _install_pack_http_responder(mock_client)

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        security=Security(bearer_auth="test-token"),
    )

    mock_client.packs.get_async.assert_awaited_once_with(
        id="cribl-okta",
        timeout_ms=1234,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    mock_client.packs.sources.list_async.assert_awaited_once_with(
        pack="cribl-okta",
        timeout_ms=1234,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    assert result["status"] == "ok"
    assert result["pack_id"] == "cribl-okta"
    assert result["metadata"]["items"] == [{"id": "cribl-okta", "source": "git+repo"}]
    assert result["sections"]["sources"]["total_count"] == 1
    assert result["sections"]["destinations"]["items"][0]["id"] == "devnull"
    assert result["sections"]["pipelines"]["items"][0]["refs"] == {"lookups": ["http_status.csv"]}
    assert result["sections"]["routes"]["items"][0]["refs"] == {"destinations": ["devnull"], "pipelines": ["main"]}
    assert result["sections"]["knowledge"]["categories"]["lookups"]["items"][0]["id"] == "http_status.csv"
    assert result["sections"]["knowledge"]["total_count"] == 5
    assert result["sections"]["settings"]["categories"]["conf"]["items"][0]["keys"] == ["api", "id"]
    assert mock_client.sdk_configuration.async_client.get.await_count == len(payloads)


async def test_get_pack_rejects_aggregate_pagination(mock_client: MagicMock) -> None:
    """Cursor and limit should only be accepted for a concrete Pack section."""
    with pytest.raises(ValueError, match="cursor and limit"):
        await packs.get_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-okta",
            security=Security(bearer_auth="test-token"),
            cursor="50",
        )

    mock_client.packs.get_async.assert_not_awaited()


async def test_get_pack_rejects_aggregate_full_detail(mock_client: MagicMock) -> None:
    """Raw payload detail should require selecting one Pack section or category."""
    with pytest.raises(ValueError, match="detail='full'"):
        await packs.get_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-okta",
            kind="knowledge",
            detail="full",
            security=Security(bearer_auth="test-token"),
        )

    mock_client.packs.get_async.assert_not_awaited()


async def test_get_pack_requires_security_for_http_backed_summary(mock_client: MagicMock) -> None:
    """Default Pack summaries should fail clearly when direct HTTP auth is unavailable."""
    with pytest.raises(ValueError, match="security is required"):
        await packs.get_pack(mock_client, timeout_ms=1234, pack_id="cribl-okta")

    mock_client.packs.get_async.assert_not_awaited()


async def test_get_pack_preserves_missing_metadata_status(mock_client: MagicMock) -> None:
    """A missing Pack metadata lookup should not be reported as a successful content summary."""
    mock_client.packs.get_async = AsyncMock(
        side_effect=CriblControlPlaneError(
            "Not found",
            httpx.Response(404, text="missing"),
        )
    )

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="missing-pack",
        security=Security(bearer_auth="test-token"),
    )

    assert result["status"] == "unavailable"
    assert result["metadata"]["status"] == "unavailable"
    assert result["sections"] == {}
    mock_client.sdk_configuration.async_client.get.assert_not_awaited()


async def test_get_pack_returns_single_full_sdk_backed_object(mock_client: MagicMock) -> None:
    """Pack lookup should drill into one object when kind and object_id are provided."""
    mock_client.packs.pipelines.get_async = AsyncMock(
        return_value=_single_response(
            {
                "id": "main",
                "conf": {
                    "functions": [
                        {"id": "lookup", "conf": {"file": "http_status.csv"}},
                    ],
                },
            }
        )
    )

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        kind="pipelines",
        object_id="main",
        detail="full",
    )

    mock_client.packs.pipelines.get_async.assert_awaited_once_with(id="main", pack="cribl-okta", timeout_ms=1234)
    assert result["kind"] == "pipelines"
    assert result["object_id"] == "main"
    assert result["objects"]["items"][0]["payload"]["id"] == "main"
    assert result["objects"]["items"][0]["payload"]["conf"]["functions"][0]["id"] == "lookup"


async def test_get_pack_returns_single_full_http_backed_object(mock_client: MagicMock) -> None:
    """HTTP-backed object drill-down should preserve single-object JSON payloads."""
    base = "https://cribl.example.com/api/v1/m/worker-main/p/cribl-okta/system/lookups/http_status.csv"

    async def get(url: str, **_: object) -> httpx.Response:
        assert url == base
        return _json_response(url, {"id": "http_status.csv", "size": 817})

    mock_client.sdk_configuration.async_client.get = AsyncMock(side_effect=get)

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        security=Security(bearer_auth="test-token"),
        kind="knowledge.lookups",
        object_id="http_status.csv",
        detail="full",
    )

    assert result["status"] == "ok"
    assert result["objects"]["total_count"] == 1
    assert result["objects"]["items"][0]["id"] == "http_status.csv"
    assert result["objects"]["items"][0]["payload"]["size"] == 817


async def test_get_pack_reports_http_error_for_direct_endpoint(mock_client: MagicMock) -> None:
    """Direct HTTP Pack reads should surface non-404 status failures."""
    url = "https://cribl.example.com/api/v1/m/worker-main/p/cribl-okta/system/lookups"
    mock_client.sdk_configuration.async_client.get = AsyncMock(
        return_value=_json_response(url, {"message": "boom"}, status_code=500)
    )

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        security=Security(bearer_auth="test-token"),
        kind="knowledge.lookups",
    )

    assert result["status"] == "error"
    assert result["objects"]["status_code"] == 500


async def test_get_pack_reports_invalid_json_for_direct_endpoint(mock_client: MagicMock) -> None:
    """Direct HTTP Pack reads should surface invalid JSON responses."""
    url = "https://cribl.example.com/api/v1/m/worker-main/p/cribl-okta/system/lookups"
    mock_client.sdk_configuration.async_client.get = AsyncMock(return_value=_text_response(url, "not-json"))

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        security=Security(bearer_auth="test-token"),
        kind="knowledge.lookups",
    )

    assert result["status"] == "error"
    assert result["objects"]["error_type"] == "JSONDecodeError"


async def test_get_pack_marks_all_unavailable_categories(mock_client: MagicMock) -> None:
    """Aggregate category groups should distinguish all-404 categories from empty categories."""

    async def get(url: str, **_: object) -> httpx.Response:
        return _json_response(url, {"message": "missing"}, status_code=404)

    mock_client.sdk_configuration.async_client.get = AsyncMock(side_effect=get)

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        security=Security(bearer_auth="test-token"),
        kind="knowledge",
    )

    assert result["status"] == "unavailable"
    assert result["objects"]["status"] == "unavailable"
    assert result["objects"]["total_count"] == 0
    assert result["objects"]["unavailable_count"] == len(result["objects"]["categories"])


async def test_get_pack_preserves_missing_metadata_for_aggregate_kind(mock_client: MagicMock) -> None:
    """Aggregate Pack lookups should include object metadata when metadata lookup fails."""
    mock_client.packs.get_async = AsyncMock(
        side_effect=CriblControlPlaneError(
            "Not found",
            httpx.Response(404, text="missing"),
        )
    )

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="missing-pack",
        kind="knowledge",
        security=Security(bearer_auth="test-token"),
    )

    assert result["status"] == "unavailable"
    assert result["kind"] == "knowledge"
    assert result["objects"] == packs._group_pack_categories({}, detail="summary")


async def test_get_pack_reports_network_error_for_direct_endpoint(mock_client: MagicMock) -> None:
    """Direct Pack reads should translate transport errors into MCP error payloads."""
    mock_client.sdk_configuration.async_client.get = AsyncMock(side_effect=httpx.ConnectError("offline"))

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        security=Security(bearer_auth="test-token"),
        kind="knowledge.lookups",
    )

    assert result["status"] == "error"
    assert result["objects"]["error_type"] == "ConnectError"


async def test_get_pack_paginates_concrete_sdk_section(mock_client: MagicMock) -> None:
    """Concrete sections should return cursor metadata when the result is truncated."""
    mock_client.packs.sources.list_async = AsyncMock(return_value=_counted_response({"id": "a"}, {"id": "b"}, {"id": "c"}))

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        kind="sources",
        cursor="1",
        limit=1,
    )

    assert result["objects"]["items"] == [{"id": "b", "refs": {}}]
    assert result["objects"]["truncated"] is True
    assert result["objects"]["next_cursor"] == "2"


async def test_get_pack_reads_concrete_settings_category(mock_client: MagicMock) -> None:
    """Settings categories should use direct Pack HTTP endpoints."""
    url = "https://cribl.example.com/api/v1/m/worker-main/p/cribl-okta/system/settings/conf"
    mock_client.sdk_configuration.async_client.get = AsyncMock(
        return_value=_json_response(url, {"count": 1, "items": [{"id": "conf", "api": {"retryCount": 120}}]})
    )

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        security=Security(bearer_auth="test-token"),
        kind="settings.conf",
    )

    assert result["status"] == "ok"
    assert result["objects"]["items"] == [{"id": "conf", "refs": {}, "keys": ["api", "id"]}]


async def test_get_pack_reads_settings_aggregate(mock_client: MagicMock) -> None:
    """The settings aggregate should group all direct settings categories."""
    _install_pack_http_responder(mock_client)

    result = await packs.get_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-okta",
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        security=Security(bearer_auth="test-token"),
        kind="settings",
    )

    assert result["status"] == "ok"
    assert result["objects"]["categories"]["conf"]["items"][0]["id"] == "conf"


async def test_get_pack_requires_concrete_knowledge_kind_for_object_id(mock_client: MagicMock) -> None:
    """Object drill-down under knowledge should require an explicit knowledge category."""
    with pytest.raises(ValueError, match="Use a concrete knowledge kind"):
        await packs.get_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-okta",
            kind="knowledge",
            object_id="http_status.csv",
        )

    mock_client.packs.get_async.assert_not_awaited()


async def test_get_pack_requires_concrete_settings_kind_for_object_id(mock_client: MagicMock) -> None:
    """Object drill-down under settings should require an explicit settings category."""
    with pytest.raises(ValueError, match="Use a concrete settings kind"):
        await packs.get_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-okta",
            kind="settings",
            object_id="conf",
        )

    mock_client.packs.get_async.assert_not_awaited()


async def test_get_pack_rejects_unsupported_kind(mock_client: MagicMock) -> None:
    """Unsupported Pack object kinds should fail before any API calls."""
    with pytest.raises(ValueError, match="Unsupported Pack object kind"):
        await packs.get_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-okta",
            kind=cast("Any", "widgets"),
        )

    mock_client.packs.get_async.assert_not_awaited()


async def test_install_pack_forwards_allowlisted_git_request_body(mock_client: MagicMock) -> None:
    """Pack install should forward an allowlisted git+https request mapping through to the SDK."""
    request = {"source": "git+https://github.com/criblpacks/cribl-duo-rest-io", "allow_custom_functions": False}
    policy = packs.PackSecurityPolicy(allowed_source_hosts=("github.com",))

    result = await packs.install_pack(mock_client, timeout_ms=1234, request=request, policy=policy)

    mock_client.packs.upload_async.assert_not_awaited()
    mock_client.packs.install_async.assert_awaited_once_with(request=request, timeout_ms=1234)
    assert result["items"] == [{"id": "cribl-duo", "source": "git+repo"}]


async def test_install_pack_downloads_and_uploads_allowlisted_https_archive(
    mock_client: MagicMock,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Allowlisted https:// Pack installs must download via pinned IP on the MCP host and upload before install."""
    url = "https://artifacts.internal.local/packs/cribl-duo-1.0.0.crbl"
    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.1.5", port))],
    )
    httpx_mock.add_response(url="https://10.20.1.5/packs/cribl-duo-1.0.0.crbl", content=b"pack-archive-bytes")
    policy = packs.PackSecurityPolicy(allowed_source_hosts=("artifacts.internal.local",))

    result = await packs.install_pack(
        mock_client,
        timeout_ms=1234,
        request={"source": url},
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        policy=policy,
    )

    request = httpx_mock.get_request()
    assert request is not None
    assert str(request.url) == "https://10.20.1.5/packs/cribl-duo-1.0.0.crbl"
    assert request.headers["host"] == "artifacts.internal.local"
    assert request.extensions.get("sni_hostname") == "artifacts.internal.local"
    mock_client.packs.upload_async.assert_awaited_once_with(
        filename="cribl-duo-1.0.0.crbl",
        request_body=b"pack-archive-bytes",
        timeout_ms=1234,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    mock_client.packs.install_async.assert_awaited_once_with(
        request={"source": "cribl-duo-1.0.0.crbl", "allow_custom_functions": False},
        timeout_ms=1234,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    assert result["items"] == [{"id": "cribl-duo", "source": "git+repo"}]


async def test_install_pack_rejects_unknown_request_fields(mock_client: MagicMock) -> None:
    """Pack install should fail fast for typoed top-level request fields."""
    with pytest.raises(ValueError, match="Unsupported Pack install request field"):
        await packs.install_pack(mock_client, timeout_ms=1234, request={"sourse": "git+repo"})

    mock_client.packs.install_async.assert_not_called()


async def test_upload_pack_reads_file_and_forwards_filename(mock_client: MagicMock, tmp_path: Path) -> None:
    """Pack upload should stream the selected local file inside allowed_dir to the SDK."""
    pack_file = tmp_path / "cribl-duo-1.0.0.crbl"
    pack_file.write_bytes(b"pack-bytes")

    async def upload_async(*, filename: str, request_body: bytes, timeout_ms: int) -> MagicMock:
        assert filename == "cribl-duo-1.0.0.crbl"
        assert request_body == b"pack-bytes"
        assert timeout_ms == 1234
        return _single_response({"source": "cribl-duo-1.0.0.crbl"})

    mock_client.packs.upload_async = AsyncMock(side_effect=upload_async)

    result = await packs.upload_pack(mock_client, timeout_ms=1234, file_path=pack_file, allowed_dir=tmp_path)

    assert result == {"status": "ok", "source": "cribl-duo-1.0.0.crbl"}


async def test_upload_pack_supports_relative_path_and_uppercase_extension(mock_client: MagicMock, tmp_path: Path) -> None:
    """Pack upload should accept relative paths inside allowed_dir and case-insensitive .CRBL extensions."""
    nested = tmp_path / "nested"
    nested.mkdir()
    pack_file = nested / "RELEASE.CRBL"
    pack_file.write_bytes(b"uppercase-pack")

    result = await packs.upload_pack(
        mock_client,
        timeout_ms=1234,
        file_path="nested/RELEASE.CRBL",
        allowed_dir=tmp_path,
    )

    mock_client.packs.upload_async.assert_awaited_once_with(
        filename="RELEASE.CRBL",
        request_body=b"uppercase-pack",
        timeout_ms=1234,
    )
    assert result == {"status": "ok", "source": "cribl-duo-1.0.0.crbl"}


async def test_upload_pack_rejects_missing_file(mock_client: MagicMock, tmp_path: Path) -> None:
    """Pack upload should fail clearly before calling the SDK for missing files."""
    missing = tmp_path / "missing.crbl"

    with pytest.raises(ValueError, match="Pack file not found"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path=missing, allowed_dir=tmp_path)

    mock_client.packs.upload_async.assert_not_called()


async def test_upload_pack_rejects_non_crbl_file(mock_client: MagicMock, tmp_path: Path) -> None:
    """Pack upload should reject existing files that are not Pack archives."""
    not_a_pack = tmp_path / "notes.txt"
    not_a_pack.write_text("not a pack")

    with pytest.raises(ValueError, match="Invalid Pack file extension"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path=not_a_pack, allowed_dir=tmp_path)

    mock_client.packs.upload_async.assert_not_called()


async def test_upload_pack_requires_configured_allowed_dir(mock_client: MagicMock, tmp_path: Path) -> None:
    """Pack upload should fail closed when allowed_dir is unset, blank, or missing."""
    pack_file = tmp_path / "valid.crbl"
    pack_file.write_bytes(b"pack")

    with pytest.raises(ValueError, match="pack_upload_dir"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path=pack_file)

    with pytest.raises(ValueError, match="pack_upload_dir"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path=pack_file, allowed_dir="   ")

    with pytest.raises(ValueError, match="does not exist or is not a directory"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path=pack_file, allowed_dir=tmp_path / "missing-dir")

    mock_client.packs.upload_async.assert_not_called()


async def test_upload_pack_rejects_traversal_outside_paths_and_directories(
    mock_client: MagicMock,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pack upload should reject ../ traversal, external paths, ~ expansion, and non-regular files."""
    allowed_dir = tmp_path / "allowed"
    outside_dir = tmp_path / "outside"
    allowed_dir.mkdir()
    outside_dir.mkdir()
    outside_pack = outside_dir / "inert-canary.crbl"
    outside_pack.write_bytes(b"canary-secret")

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / "home-secret.crbl").write_bytes(b"home-secret")
    monkeypatch.setenv("HOME", str(fake_home))

    dir_as_pack = allowed_dir / "folder.crbl"
    dir_as_pack.mkdir()

    with pytest.raises(ValueError, match="within the configured pack_upload_dir") as exc_info:
        await packs.upload_pack(
            mock_client,
            timeout_ms=1234,
            file_path="../outside/inert-canary.crbl",
            allowed_dir=allowed_dir,
        )
    assert str(outside_dir) not in str(exc_info.value)

    with pytest.raises(ValueError, match="within the configured pack_upload_dir"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path=outside_pack, allowed_dir=allowed_dir)

    with pytest.raises(ValueError, match="Pack file not found"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path="~/home-secret.crbl", allowed_dir=allowed_dir)

    with pytest.raises(ValueError, match="must not be blank"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path="   ", allowed_dir=allowed_dir)

    with pytest.raises(ValueError, match="null bytes"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path="bad\x00.crbl", allowed_dir=allowed_dir)

    with pytest.raises(ValueError, match="regular file"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path="folder.crbl", allowed_dir=allowed_dir)

    mock_client.packs.upload_async.assert_not_called()


async def test_upload_pack_rejects_symlinks_and_symlinked_parents(mock_client: MagicMock, tmp_path: Path) -> None:
    """Pack upload should reject symlinks to external or internal files as well as symlinked parent dirs."""
    allowed_dir = tmp_path / "allowed"
    outside_dir = tmp_path / "outside"
    allowed_dir.mkdir()
    outside_dir.mkdir()

    outside_txt = outside_dir / "inert-target.txt"
    outside_txt.write_text("secret-text", encoding="utf-8")
    outside_pack = outside_dir / "external.crbl"
    outside_pack.write_bytes(b"external-pack")
    internal_pack = allowed_dir / "internal.crbl"
    internal_pack.write_bytes(b"internal-pack")

    link_to_txt = allowed_dir / "inert-link.crbl"
    link_to_txt.symlink_to(outside_txt)
    link_to_external_pack = allowed_dir / "external-link.crbl"
    link_to_external_pack.symlink_to(outside_pack)
    link_to_internal_pack = allowed_dir / "internal-link.crbl"
    link_to_internal_pack.symlink_to(internal_pack)
    link_dir = allowed_dir / "linked-dir"
    link_dir.symlink_to(outside_dir)

    for candidate in (
        "inert-link.crbl",
        str(link_to_txt),
        "external-link.crbl",
        "internal-link.crbl",
        "linked-dir/external.crbl",
        str(link_dir / "external.crbl"),
    ):
        with pytest.raises(ValueError, match="Symlinks are not allowed"):
            await packs.upload_pack(mock_client, timeout_ms=1234, file_path=candidate, allowed_dir=allowed_dir)

    mock_client.packs.upload_async.assert_not_called()


async def test_upload_pack_enforces_max_bytes_before_sdk_call(mock_client: MagicMock, tmp_path: Path) -> None:
    """Pack upload should reject oversized files and invalid byte limits before calling the SDK."""
    pack_file = tmp_path / "sized.crbl"
    pack_file.write_bytes(b"12345")

    with pytest.raises(ValueError, match="exceeds maximum allowed size of 4 bytes"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path=pack_file, allowed_dir=tmp_path, max_bytes=4)
    mock_client.packs.upload_async.assert_not_called()

    with pytest.raises(ValueError, match="positive integer"):
        await packs.upload_pack(mock_client, timeout_ms=1234, file_path=pack_file, allowed_dir=tmp_path, max_bytes=0)
    mock_client.packs.upload_async.assert_not_called()

    result = await packs.upload_pack(mock_client, timeout_ms=1234, file_path=pack_file, allowed_dir=tmp_path, max_bytes=5)
    assert result == {"status": "ok", "source": "cribl-duo-1.0.0.crbl"}
    mock_client.packs.upload_async.assert_awaited_once_with(
        filename="sized.crbl",
        request_body=b"12345",
        timeout_ms=1234,
    )


def test_read_pack_file_bytes_rejects_toctou_symlink_and_non_regular_file(tmp_path: Path) -> None:
    """_read_pack_file_bytes should enforce O_NOFOLLOW and S_ISREG at open/fstat time."""
    target = tmp_path / "real.crbl"
    target.write_bytes(b"data")
    symlink = tmp_path / "swapped.crbl"
    symlink.symlink_to(target)

    with pytest.raises(ValueError, match="Symlinks are not allowed"):
        packs._read_pack_file_bytes(symlink, max_bytes=1024)

    subdir = tmp_path / "subdir.crbl"
    subdir.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        packs._read_pack_file_bytes(subdir, max_bytes=1024)

    with pytest.raises(ValueError, match="Pack file not found"):
        packs._read_pack_file_bytes(tmp_path / "gone.crbl", max_bytes=1024)


async def test_update_pack_forwards_upgrade_options(
    mock_client: MagicMock,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pack upgrade should download and upload allowlisted https:// archives and forward SDK upgrade flags."""
    url = "https://example.com/cribl-duo.crbl"
    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.10", port))],
    )
    httpx_mock.add_response(url="https://198.51.100.10/cribl-duo.crbl", content=b"upgraded-pack-bytes")
    result = await packs.update_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-duo",
        server_url="https://cribl.example.com/api/v1/m/worker-main",
        request=packs.PackUpdateRequest(
            source=url,
            options=packs.PackUpgradeOptions(
                allow_custom_functions=True,
                minor=True,
                spec="2.0.0",
            ),
        ),
        policy=packs.PackSecurityPolicy(
            allow_custom_functions=True,
            allowed_source_hosts=("example.com",),
        ),
    )

    request = httpx_mock.get_request()
    assert request is not None
    assert str(request.url) == "https://198.51.100.10/cribl-duo.crbl"
    assert request.headers["host"] == "example.com"
    assert request.extensions.get("sni_hostname") == "example.com"
    mock_client.packs.upload_async.assert_awaited_once_with(
        filename="cribl-duo.crbl",
        request_body=b"upgraded-pack-bytes",
        timeout_ms=1234,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    mock_client.packs.update_async.assert_awaited_once_with(
        id="cribl-duo",
        source="cribl-duo-1.0.0.crbl",
        allow_custom_functions=True,
        minor=True,
        spec="2.0.0",
        timeout_ms=1234,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    assert result["items"] == [{"id": "cribl-duo", "source": "git+repo"}]


async def test_update_pack_omits_unset_upgrade_options(mock_client: MagicMock) -> None:
    """Pack upgrade should default allow_custom_functions to False and omit other unset options."""
    result = await packs.update_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-duo",
        request=packs.PackUpdateRequest(source="uploaded.crbl"),
    )

    mock_client.packs.upload_async.assert_not_awaited()
    mock_client.packs.update_async.assert_awaited_once_with(
        id="cribl-duo",
        source="uploaded.crbl",
        allow_custom_functions=False,
        timeout_ms=1234,
    )
    assert result["items"] == [{"id": "cribl-duo", "source": "git+repo"}]


async def test_delete_pack_forwards_pack_id(mock_client: MagicMock) -> None:
    """Pack uninstall should forward the SDK id parameter."""
    result = await packs.delete_pack(mock_client, timeout_ms=1234, pack_id="cribl-duo")

    mock_client.packs.delete_async.assert_awaited_once_with(id="cribl-duo", timeout_ms=1234)
    assert result["items"] == [{"id": "cribl-duo", "source": "git+repo"}]


async def test_resolve_pack_group_scope_rejects_ambiguous_group_selector(mock_client: MagicMock) -> None:
    """Pack group resolution should fail clearly when a selector matches multiple groups."""
    first = MagicMock()
    first.model_dump.return_value = {"id": "worker-a", "name": "Main Workers"}
    second = MagicMock()
    second.model_dump.return_value = {"id": "worker-b", "name": "Main Workers"}
    mock_client.groups.list_async = AsyncMock(return_value=MagicMock(items=[first, second]))

    with pytest.raises(ValueError, match="matched multiple stream groups by name"):
        await packs.resolve_pack_group_scope(
            mock_client,
            product=ProductsCore.STREAM,
            group="Main Workers",
            timeout_ms=1234,
        )


async def test_resolve_pack_group_scope_rejects_blank_missing_and_idless_matches(mock_client: MagicMock) -> None:
    """Pack group resolution should fail clearly for invalid selectors and malformed group payloads."""
    with pytest.raises(ValueError, match="must not be blank"):
        await packs.resolve_pack_group_scope(mock_client, product=ProductsCore.STREAM, group="  ", timeout_ms=1234)

    mock_client.groups.list_async = AsyncMock(return_value=MagicMock(items=[]))
    with pytest.raises(ValueError, match="Could not resolve group selector"):
        await packs.resolve_pack_group_scope(mock_client, product=ProductsCore.STREAM, group="missing", timeout_ms=1234)

    group_model = MagicMock()
    group_model.model_dump.return_value = {"name": "Nameless"}
    mock_client.groups.list_async = AsyncMock(return_value=MagicMock(items=[group_model]))
    with pytest.raises(ValueError, match="did not include an id"):
        await packs.resolve_pack_group_scope(mock_client, product=ProductsCore.STREAM, group="Nameless", timeout_ms=1234)


@pytest.mark.parametrize(
    "source",
    [
        "cribl-duo-1.0.0.crbl",
        "uploaded.crbl",
        "pack_name-1.2.3+build1.crbl",
    ],
)
async def test_validate_pack_source_allows_uploaded_ids_without_allowlist(source: str) -> None:
    """Safe uploaded Pack identifiers should pass validation without any remote host allowlist."""
    assert await packs.validate_pack_source_async(source) == source


@pytest.mark.parametrize(
    ("source", "match"),
    [
        ("file:///tmp/inert-pack.crbl", "Unsupported Pack source URL scheme"),
        ("http://example.com/pack.crbl", "Unsupported Pack source URL scheme"),
        ("http://169.254.169.254/latest/meta-data/inert-pack.crbl", "Unsupported Pack source URL scheme"),
        ("ftp://example.com/pack.crbl", "Unsupported Pack source URL scheme"),
        ("git+ssh://git@github.com/org/repo.git", "Unsupported Pack source URL scheme"),
        ("git+repo", "Unsupported Pack source URL scheme"),
        ("https://user:pass@example.com/pack.crbl", "embedded credentials"),
        ("git+https://token@github.com/org/repo", "embedded credentials"),
        ("https:///missing-host/pack.crbl", "hostname is required"),
        ("https://example.com/packs/cribl-duo.crbl", "allowed_pack_source_hosts"),
        ("git+https://github.com/criblpacks/cribl-duo-rest-io", "allowed_pack_source_hosts"),
        ("https://rebind.example.test/redirect-to-internal.crbl", "allowed_pack_source_hosts"),
        ("https://localhost/pack.crbl", "not allowed"),
        ("https://sub.localhost/pack.crbl", "not allowed"),
        ("https://127.0.0.1/pack.crbl", "not allowed"),
        ("https://[::1]/pack.crbl", "not allowed"),
        ("https://10.0.0.5/pack.crbl", "not allowed"),
        ("https://172.16.0.1/pack.crbl", "not allowed"),
        ("https://192.168.1.10/pack.crbl", "not allowed"),
        ("https://169.254.169.254/latest/meta-data/", "not allowed"),
        ("https://[fe80::1]/pack.crbl", "not allowed"),
        ("https://[::ffff:169.254.169.254]/pack.crbl", "not allowed"),
        ("https://224.0.0.1/pack.crbl", "not allowed"),
        ("https://0.0.0.0/pack.crbl", "not allowed"),
        ("https://100.64.0.1/pack.crbl", "not allowed"),
        ("../escape.crbl", "Invalid Pack source"),
        ("dir/pack.crbl", "Invalid Pack source"),
        (r"dir\pack.crbl", "Invalid Pack source"),
        ("-flag.crbl", "Invalid Pack source"),
        ("   ", "must not be blank"),
        ("pack.crbl\n", "whitespace or control"),
    ],
)
async def test_validate_pack_source_rejects_disallowed_sources(source: str, match: str) -> None:
    """Disallowed schemes, credentials, unallowlisted remote URLs, and path traversal must be rejected."""
    with pytest.raises(ValueError, match=match):
        await packs.validate_pack_source_async(source)


async def test_validate_pack_source_rejects_non_string_and_dns_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-string sources, DNS resolution failures, and unallowlisted DNS answers must fail cleanly."""
    with pytest.raises(TypeError, match="must be a string"):
        await packs.validate_pack_source_async(123)

    cidr_policy = packs.PackSecurityPolicy(allowed_source_hosts=("10.20.0.0/16",))

    def _raise_gaierror(_host: str, _port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        msg = "Name or service not known"
        raise socket.gaierror(msg)

    monkeypatch.setattr(packs.socket, "getaddrinfo", _raise_gaierror)
    with pytest.raises(ValueError, match="Could not resolve Pack source host"):
        await packs.validate_pack_source_async("https://missing.example.invalid/pack.crbl", policy=cidr_policy)

    monkeypatch.setattr(packs.socket, "getaddrinfo", lambda _host, _port, **_kwargs: [])
    with pytest.raises(ValueError, match="did not resolve to any IP address"):
        await packs.validate_pack_source_async("https://empty.example.invalid/pack.crbl", policy=cidr_policy)

    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))],
    )
    with pytest.raises(ValueError, match="not in allowed_pack_source_hosts"):
        await packs.validate_pack_source_async("https://rebind.example.com/pack.crbl", policy=cidr_policy)

    with pytest.raises(ValueError, match="not allowed"):
        await packs.validate_pack_source_async("https://localhost/pack.crbl", policy=cidr_policy)


async def test_validate_pack_source_respects_operator_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    """Operator-configured allowed_source_hosts should permit explicit hosts and CIDRs and deny others."""
    policy = packs.PackSecurityPolicy(
        allowed_source_hosts=("artifacts.internal.local", "*.corp.internal", "10.20.0.0/16"),
    )

    assert await packs.validate_pack_source_async("https://artifacts.internal.local/pack.crbl", policy=policy) == (
        "https://artifacts.internal.local/pack.crbl"
    )
    assert await packs.validate_pack_source_async("git+https://packs.corp.internal/org/repo", policy=policy) == (
        "git+https://packs.corp.internal/org/repo"
    )
    assert await packs.validate_pack_source_async("https://10.20.1.5/pack.crbl", policy=policy) == (
        "https://10.20.1.5/pack.crbl"
    )
    assert await packs.validate_pack_source_async("git+https://10.20.1.5/org/repo", policy=policy) == (
        "git+https://10.20.1.5/org/repo"
    )

    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.9.9", port))],
    )
    assert await packs.validate_pack_source_async("https://internal-alias.example/pack.crbl", policy=policy) == (
        "https://internal-alias.example/pack.crbl"
    )

    # git+https must explicitly match an allowlisted host/IP rather than MCP-local DNS resolution.
    with pytest.raises(ValueError, match="must explicitly match allowed_pack_source_hosts"):
        await packs.validate_pack_source_async("git+https://internal-alias.example/org/repo", policy=policy)

    # Host-only allowlist rejects unallowlisted hosts without DNS resolution.
    host_only_policy = packs.PackSecurityPolicy(allowed_source_hosts=("artifacts.internal.local",))
    with pytest.raises(ValueError, match="not in allowed_pack_source_hosts"):
        await packs.validate_pack_source_async("https://other.example.com/pack.crbl", policy=host_only_policy)
    with pytest.raises(ValueError, match="not in allowed_pack_source_hosts"):
        await packs.validate_pack_source_async("https://10.20.1.5/pack.crbl", policy=host_only_policy)

    with pytest.raises(ValueError, match="Unsupported Pack source URL scheme"):
        await packs.validate_pack_source_async("http://artifacts.internal.local/pack.crbl", policy=policy)
    with pytest.raises(ValueError, match="embedded credentials"):
        await packs.validate_pack_source_async("https://user:pass@artifacts.internal.local/pack.crbl", policy=policy)


async def test_install_pack_enforces_allow_custom_functions_and_empty_pack(mock_client: MagicMock) -> None:
    """install_pack should default allow_custom_functions to False, normalize camelCase, and reject True by default."""
    await packs.install_pack(mock_client, timeout_ms=1234, request={"id": "empty-pack"})
    mock_client.packs.install_async.assert_awaited_once_with(
        request={"id": "empty-pack", "allow_custom_functions": False},
        timeout_ms=1234,
    )

    mock_client.packs.install_async.reset_mock()
    await packs.install_pack(
        mock_client,
        timeout_ms=1234,
        request={"source": "uploaded.crbl", "allowCustomFunctions": False},
    )
    mock_client.packs.install_async.assert_awaited_once_with(
        request={"source": "uploaded.crbl", "allow_custom_functions": False},
        timeout_ms=1234,
    )

    mock_client.packs.install_async.reset_mock()
    with pytest.raises(ValueError, match="Custom JavaScript functions in Packs are disabled by default"):
        await packs.install_pack(
            mock_client,
            timeout_ms=1234,
            request={"source": "uploaded.crbl", "allowCustomFunctions": True},
        )
    with pytest.raises(ValueError, match="Conflicting values"):
        await packs.install_pack(
            mock_client,
            timeout_ms=1234,
            request={"source": "uploaded.crbl", "allowCustomFunctions": True, "allow_custom_functions": False},
        )
    with pytest.raises(TypeError, match="allowCustomFunctions must be a boolean"):
        await packs.install_pack(
            mock_client,
            timeout_ms=1234,
            request={"source": "uploaded.crbl", "allowCustomFunctions": "true"},
        )
    mock_client.packs.install_async.assert_not_awaited()

    await packs.install_pack(
        mock_client,
        timeout_ms=1234,
        request={"source": "uploaded.crbl", "allowCustomFunctions": True},
        policy=packs.PackSecurityPolicy(allow_custom_functions=True),
    )
    mock_client.packs.install_async.assert_awaited_once_with(
        request={"source": "uploaded.crbl", "allow_custom_functions": True},
        timeout_ms=1234,
    )


async def test_update_pack_rejects_disallowed_source_and_custom_functions(mock_client: MagicMock) -> None:
    """update_pack should reject disallowed sources and unauthorized custom functions before SDK calls."""
    with pytest.raises(ValueError, match="Unsupported Pack source URL scheme"):
        await packs.update_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-duo",
            request=packs.PackUpdateRequest(source="file:///tmp/inert-pack.crbl"),
        )
    with pytest.raises(ValueError, match="allowed_pack_source_hosts"):
        await packs.update_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-duo",
            request=packs.PackUpdateRequest(source="https://rebind.example.test/redirect-to-internal.crbl"),
        )
    with pytest.raises(ValueError, match="Custom JavaScript functions in Packs are disabled by default"):
        await packs.update_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-duo",
            request=packs.PackUpdateRequest(
                source="uploaded.crbl",
                options=packs.PackUpgradeOptions(allow_custom_functions=True),
            ),
        )
    mock_client.packs.update_async.assert_not_awaited()


async def test_remote_https_pack_blocks_redirects_size_overflow_and_empty_body(
    mock_client: MagicMock,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MCP-side HTTPS Pack downloads must reject 30x redirects, oversized archives, and empty bodies."""
    policy = packs.PackSecurityPolicy(allowed_source_hosts=("artifacts.internal.local",))
    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.1.5", port))],
    )

    redirect_url = "https://artifacts.internal.local/redirect.crbl"
    httpx_mock.add_response(
        url="https://10.20.1.5/redirect.crbl",
        status_code=302,
        headers={"Location": "http://169.254.169.254/latest/meta-data/"},
    )
    with pytest.raises(ValueError, match="HTTP 302 redirect"):
        await packs.install_pack(mock_client, timeout_ms=1234, request={"source": redirect_url}, policy=policy)

    httpx_mock.add_response(
        url="https://10.20.1.5/redirect.crbl",
        status_code=301,
        headers={"Location": "https://evil.example.test/pack.crbl"},
    )
    with pytest.raises(ValueError, match="HTTP 301 redirect"):
        await packs.update_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-duo",
            request=packs.PackUpdateRequest(source=redirect_url),
            policy=policy,
        )

    monkeypatch.setattr(packs, "_MAX_REMOTE_PACK_BYTES", 8)
    oversized_header_url = "https://artifacts.internal.local/huge-header.crbl"
    httpx_mock.add_response(url="https://10.20.1.5/huge-header.crbl", content=b"123456789", headers={"Content-Length": "9"})
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        await packs.install_pack(mock_client, timeout_ms=1234, request={"source": oversized_header_url}, policy=policy)

    oversized_stream_url = "https://artifacts.internal.local/huge-stream.crbl"
    httpx_mock.add_response(
        url="https://10.20.1.5/huge-stream.crbl",
        content=b"123456789",
        headers={"Content-Length": "invalid"},
    )
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        await packs.install_pack(mock_client, timeout_ms=1234, request={"source": oversized_stream_url}, policy=policy)

    empty_url = "https://artifacts.internal.local/empty.crbl"
    httpx_mock.add_response(url="https://10.20.1.5/empty.crbl", content=b"")
    with pytest.raises(ValueError, match="empty response body"):
        await packs.install_pack(mock_client, timeout_ms=1234, request={"source": empty_url}, policy=policy)

    mock_client.packs.upload_async.assert_not_awaited()
    mock_client.packs.install_async.assert_not_awaited()
    mock_client.packs.update_async.assert_not_awaited()


async def test_remote_https_pack_handles_http_errors_and_upload_failures(
    mock_client: MagicMock,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HTTP failures, upload failures, and malformed upload sources must abort before install/update."""
    policy = packs.PackSecurityPolicy(allowed_source_hosts=("artifacts.internal.local",))
    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.1.5", port))],
    )

    not_found_url = "https://artifacts.internal.local/missing.crbl"
    httpx_mock.add_response(url="https://10.20.1.5/missing.crbl", status_code=404, text="not found")
    http_error = await packs.install_pack(mock_client, timeout_ms=1234, request={"source": not_found_url}, policy=policy)
    assert http_error["status"] == "error"
    assert http_error["status_code"] == 404
    assert http_error["error_type"] == "HTTPStatusError"

    fallback_name_url = "https://artifacts.internal.local/download?id=1"
    httpx_mock.add_response(url="https://10.20.1.5/download?id=1", content=b"pack-bytes")
    mock_client.packs.upload_async = AsyncMock(
        side_effect=CriblControlPlaneError("upload failed", httpx.Response(500, text="boom"))
    )
    upload_error = await packs.update_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-duo",
        request=packs.PackUpdateRequest(source=fallback_name_url),
        policy=policy,
    )
    assert upload_error["status"] == "error"
    assert upload_error["status_code"] == 500
    assert mock_client.packs.upload_async.await_args is not None
    assert mock_client.packs.upload_async.await_args.kwargs["filename"] == "pack.crbl"

    httpx_mock.add_response(url="https://10.20.1.5/download?id=1", content=b"pack-bytes")
    mock_client.packs.upload_async = AsyncMock(return_value=_single_response({"source": "https://evil.example/bad.crbl"}))
    bad_source_error = await packs.install_pack(
        mock_client,
        timeout_ms=1234,
        request={"source": fallback_name_url},
        policy=policy,
    )
    assert bad_source_error["status"] == "error"
    assert "valid uploaded source identifier" in bad_source_error["error"]

    mock_client.packs.install_async.assert_not_awaited()
    mock_client.packs.update_async.assert_not_awaited()


@pytest.mark.parametrize(
    ("family", "resolved_ip"),
    [
        (socket.AF_INET, "127.0.0.1"),
        (socket.AF_INET, "169.254.169.254"),
        (socket.AF_INET, "0.0.0.0"),  # ruff: ignore[hardcoded-bind-all-interfaces]
        (socket.AF_INET, "224.0.0.1"),
        (socket.AF_INET, "240.0.0.1"),
        (socket.AF_INET6, "::1"),
        (socket.AF_INET6, "fe80::1"),
        (socket.AF_INET6, "::ffff:127.0.0.1"),
        (socket.AF_INET6, "::ffff:169.254.169.254"),
    ],
)
async def test_remote_https_pack_blocks_unsafe_resolved_ips_for_wildcard_allowlist(
    mock_client: MagicMock,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
    family: socket.AddressFamily,
    resolved_ip: str,
) -> None:
    """Wildcard/hostname allowlist matches must reject unsafe resolved IPs before any HTTP connection."""
    policy = packs.PackSecurityPolicy(allowed_source_hosts=("*.example.test",))
    url = "https://target.example.test/pack.crbl"
    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (resolved_ip, port))],
    )

    with pytest.raises(ValueError, match="disallowed IP address"):
        await packs.install_pack(mock_client, timeout_ms=1234, request={"source": url}, policy=policy)
    with pytest.raises(ValueError, match="disallowed IP address"):
        await packs.update_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-duo",
            request=packs.PackUpdateRequest(source=url),
            policy=policy,
        )

    assert httpx_mock.get_requests() == []
    mock_client.packs.upload_async.assert_not_awaited()
    mock_client.packs.install_async.assert_not_awaited()
    mock_client.packs.update_async.assert_not_awaited()


async def test_remote_https_pack_rejects_mixed_safe_and_unsafe_dns_answers(
    mock_client: MagicMock,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If any resolved IP is unsafe, remote pack download must reject the host."""
    policy = packs.PackSecurityPolicy(allowed_source_hosts=("*.example.test",))
    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("198.51.100.10", port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port)),
        ],
    )

    with pytest.raises(ValueError, match="disallowed IP address"):
        await packs.install_pack(
            mock_client,
            timeout_ms=1234,
            request={"source": "https://dual.example.test/pack.crbl"},
            policy=policy,
        )
    assert httpx_mock.get_requests() == []


async def test_remote_https_pack_pins_ip_against_dns_rebinding(
    mock_client: MagicMock,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_download_remote_pack must resolve once, pin the validated IP, and never connect to a rebound IP."""
    policy = packs.PackSecurityPolicy(allowed_source_hosts=("198.51.100.0/24",))
    url = "https://rebind.example.test:8443/packs/demo.crbl?v=2"

    # Case 1: validation passes on call 1 (198.51.100.10), then DNS rebinds to 127.0.0.1 before download connects.
    rebind_calls = {"count": 0}

    def _rebind_before_download(_host: str, port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        rebind_calls["count"] += 1
        ip = "198.51.100.10" if rebind_calls["count"] == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]

    monkeypatch.setattr(packs.socket, "getaddrinfo", _rebind_before_download)
    with pytest.raises(ValueError, match="not in allowed_pack_source_hosts"):
        await packs.install_pack(mock_client, timeout_ms=1234, request={"source": url}, policy=policy)
    assert httpx_mock.get_requests() == []

    # Case 2: _download_remote_pack resolves once to 198.51.100.10; any subsequent lookup would return 127.0.0.1.
    download_calls = {"count": 0}

    def _rebind_after_first(_host: str, port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        download_calls["count"] += 1
        ip = "198.51.100.10" if download_calls["count"] == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]

    monkeypatch.setattr(packs.socket, "getaddrinfo", _rebind_after_first)
    httpx_mock.add_response(url="https://198.51.100.10:8443/packs/demo.crbl?v=2", content=b"pinned-bytes")

    filename, payload = await packs._download_remote_pack(url, timeout_ms=1234, policy=policy)
    assert filename == "demo.crbl"
    assert payload == b"pinned-bytes"
    assert download_calls["count"] == 1
    request = httpx_mock.get_request()
    assert request is not None
    assert str(request.url) == "https://198.51.100.10:8443/packs/demo.crbl?v=2"
    assert request.headers["host"] == "rebind.example.test:8443"
    assert request.extensions.get("sni_hostname") == "rebind.example.test"


async def test_remote_https_pack_brackets_ipv6_and_allows_explicit_ip_override(
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IPv6 targets must be bracketed in pinned URLs, and explicitly allowlisted IPs remain permitted."""
    ipv6_policy = packs.PackSecurityPolicy(allowed_source_hosts=("v6.example.test",))
    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::1", port))],
    )
    httpx_mock.add_response(url="https://[2001:db8::1]/packs/v6.crbl", content=b"v6-bytes")

    filename, payload = await packs._download_remote_pack(
        "https://v6.example.test/packs/v6.crbl",
        timeout_ms=1234,
        policy=ipv6_policy,
    )
    assert filename == "v6.crbl"
    assert payload == b"v6-bytes"
    ipv6_request = httpx_mock.get_request()
    assert ipv6_request is not None
    assert str(ipv6_request.url) == "https://[2001:db8::1]/packs/v6.crbl"
    assert ipv6_request.headers["host"] == "v6.example.test"
    assert ipv6_request.extensions.get("sni_hostname") == "v6.example.test"

    explicit_loopback_policy = packs.PackSecurityPolicy(allowed_source_hosts=("127.0.0.1",))
    httpx_mock.add_response(url="https://127.0.0.1:8443/local.crbl", content=b"local-bytes")
    local_filename, local_payload = await packs._download_remote_pack(
        "https://127.0.0.1:8443/local.crbl",
        timeout_ms=1234,
        policy=explicit_loopback_policy,
    )
    assert local_filename == "local.crbl"
    assert local_payload == b"local-bytes"


async def test_get_pack_full_bounds_concurrent_sdk_and_http_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_pack(kind=None) shares one concurrency cap across all 21 SDK and HTTP requests."""

    async def _run_with_limit(limit: int) -> tuple[dict[str, Any], int, int]:
        monkeypatch.setattr(packs, "DEFAULT_MAX_CONCURRENCY", limit)
        in_flight = 0
        peak_in_flight = 0
        total_requests = 0

        async def _sdk_call(**_kwargs: object) -> MagicMock:
            nonlocal in_flight, peak_in_flight, total_requests
            in_flight += 1
            total_requests += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                await asyncio.sleep(0.004)
                return _counted_response({"id": "sdk-item"})
            finally:
                in_flight -= 1

        async def _http_handler(request: httpx.Request) -> httpx.Response:
            nonlocal in_flight, peak_in_flight, total_requests
            in_flight += 1
            total_requests += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                await asyncio.sleep(0.004)
                if request.url.path.endswith("/pipelines"):
                    return httpx.Response(200, json={"items": [], "count": 0})
                return httpx.Response(200, json={"items": [{"id": request.url.path.rsplit("/", maxsplit=1)[-1]}], "count": 1})
            finally:
                in_flight -= 1

        async with httpx.AsyncClient(transport=httpx.MockTransport(_http_handler)) as http_client:
            client = MagicMock()
            client.sdk_configuration = SimpleNamespace(
                server_url="https://cribl.example.com/api/v1",
                async_client=http_client,
            )
            client.packs.get_async = AsyncMock(return_value=_counted_response({"id": "cribl-pack", "version": "1.0.0"}))
            client.packs.sources.list_async = AsyncMock(side_effect=_sdk_call)
            client.packs.destinations.list_async = AsyncMock(side_effect=_sdk_call)
            client.packs.routes.list_async = AsyncMock(side_effect=_sdk_call)

            result = await packs.get_pack(
                client,
                timeout_ms=5000,
                pack_id="cribl-pack",
                security=Security(bearer_auth="test-token"),
                kind=None,
            )
        return result, peak_in_flight, total_requests

    default_result, default_peak, default_total = await _run_with_limit(DEFAULT_MAX_CONCURRENCY)
    assert default_result["status"] == "ok"
    assert set(default_result["sections"]) == {"sources", "destinations", "pipelines", "routes", "knowledge", "settings"}
    assert default_total == 21
    assert 1 < default_peak <= DEFAULT_MAX_CONCURRENCY

    serial_result, serial_peak, serial_total = await _run_with_limit(1)
    assert serial_result["status"] == "ok"
    assert serial_total == 21
    assert serial_peak == 1


async def test_validate_pack_source_async_offloads_slow_dns_off_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_pack_source_async must offload CIDR-allowlist DNS so concurrent heartbeats keep ticking."""
    policy = packs.PackSecurityPolicy(allowed_source_hosts=("10.20.0.0/16",))
    url = "https://artifacts.example/pack.crbl"

    def _slow_getaddrinfo(_host: str, port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        time.sleep(0.12)
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.20.1.5", port))]

    monkeypatch.setattr(packs.socket, "getaddrinfo", _slow_getaddrinfo)

    ticks = 0
    stop = asyncio.Event()

    async def _heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    hb_task = asyncio.create_task(_heartbeat())
    try:
        validated = await packs.validate_pack_source_async(url, policy=policy)
    finally:
        stop.set()
        await hb_task

    assert validated == url
    assert ticks >= 5


async def test_validate_pack_source_async_fails_closed_on_dns_errors_and_mixed_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_pack_source_async must fail closed on OSError, empty results, and mixed allowlisted/disallowed IPs."""
    cidr_policy = packs.PackSecurityPolicy(allowed_source_hosts=("10.20.0.0/16",))

    def _raise_gaierror(_host: str, _port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        msg = "Name or service not known"
        raise socket.gaierror(msg)

    monkeypatch.setattr(packs.socket, "getaddrinfo", _raise_gaierror)
    with pytest.raises(ValueError, match="Could not resolve Pack source host"):
        await packs.validate_pack_source_async("https://missing.example.invalid/pack.crbl", policy=cidr_policy)

    monkeypatch.setattr(packs.socket, "getaddrinfo", lambda _host, _port, **_kwargs: [])
    with pytest.raises(ValueError, match="did not resolve to any IP address"):
        await packs.validate_pack_source_async("https://empty.example.invalid/pack.crbl", policy=cidr_policy)

    monkeypatch.setattr(
        packs.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.20.1.5", port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("169.254.169.254", port)),
        ],
    )
    with pytest.raises(ValueError, match="not in allowed_pack_source_hosts"):
        await packs.validate_pack_source_async("https://mixed.example.invalid/pack.crbl", policy=cidr_policy)


async def test_direct_install_and_update_pack_validate_async_and_skip_revalidation_for_wrappers(
    mock_client: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Direct callers validate asynchronously; pre-validated wrappers skip duplicate validation."""
    policy = packs.PackSecurityPolicy(allowed_source_hosts=("10.20.0.0/16",))
    url = "https://artifacts.example/pack.crbl"
    dns_calls = 0

    def _slow_getaddrinfo(_host: str, port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        nonlocal dns_calls
        dns_calls += 1
        time.sleep(0.08)
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.20.1.5", port))]

    async def _fake_stage(*_args: object, **_kwargs: object) -> tuple[str, None]:
        return "staged-pack.crbl", None

    monkeypatch.setattr(packs.socket, "getaddrinfo", _slow_getaddrinfo)
    monkeypatch.setattr(packs, "_stage_remote_https_pack", _fake_stage)

    # Direct raw calls enforce async validation without preflight.
    ticks = 0
    stop = asyncio.Event()

    async def _heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    hb_task = asyncio.create_task(_heartbeat())
    try:
        await packs.install_pack(mock_client, timeout_ms=1234, request={"source": url}, policy=policy)
        await packs.update_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="cribl-duo",
            request=packs.PackUpdateRequest(source=url),
            policy=policy,
        )
    finally:
        stop.set()
        await hb_task

    assert dns_calls == 2
    assert ticks >= 6

    # Pre-validated wrappers skip duplicate validation and DNS.
    validated_install = await packs.validate_pack_install_request_async({"source": url}, policy=policy)
    validated_update = await packs.validate_pack_update_request_async(
        pack_id="cribl-duo",
        request=packs.PackUpdateRequest(source=url),
        policy=policy,
    )
    assert dns_calls == 4

    await packs.install_pack(mock_client, timeout_ms=1234, request=validated_install, policy=policy)
    await packs.update_pack(
        mock_client,
        timeout_ms=1234,
        pack_id="cribl-duo",
        request=validated_update,
        policy=policy,
    )
    assert dns_calls == 4

    # Mismatched pack_id on ValidatedPackUpdateRequest is rejected.
    with pytest.raises(ValueError, match="does not match"):
        await packs.update_pack(
            mock_client,
            timeout_ms=1234,
            pack_id="other-pack",
            request=validated_update,
            policy=policy,
        )
