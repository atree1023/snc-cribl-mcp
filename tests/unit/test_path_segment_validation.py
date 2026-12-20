"""Unit and regression tests for URL path-segment validation and encoding."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Client, Context
from pytest_httpx import HTTPXMock

import snc_cribl_mcp.config as config_mod
import snc_cribl_mcp.server as server_mod
from snc_cribl_mcp.operations.common import (
    CollectionContext,
    HttpCollectionContext,
    _collect_group_items_http,
    collect_items_via_http,
    encode_path_segment,
    get_group_url,
    validate_path_segment,
)
from snc_cribl_mcp.operations.packs import (
    PackUpdateRequest,
    _collect_pack_sdk_objects,
    _pack_direct_url,
    delete_pack,
    get_pack,
    update_pack,
)
from snc_cribl_mcp.operations.pipelines import collect_product_pipelines
from snc_cribl_mcp.operations.resource_actions import (
    _direct_collection_url,
    _direct_item_url,
    get_resource,
    get_resource_spec,
    update_resource,
)
from snc_cribl_mcp.operations.users import _users_url, sync_user
from snc_cribl_mcp.operations.version_control import _group_server_url

_INVALID_SEGMENTS = [
    "",
    "   ",
    "\t\n",
    ".",
    "..",
    " . ",
    " .. ",
    "../x",
    "a/b",
    "a\\b",
    "a?b",
    "a#b",
    "a\x00b",
    "a\nb",
    "a\rb",
    "a\x7fb",
    "%2e",
    "%2e%2e",
    "%2E%2E",
    "%252e%252e",
    "%2e.",
    ".%2e",
    "foo%2fbar",
    "foo%5cbar",
    "foo%3fbar",
    "foo%23bar",
    "foo%00bar",
    "%20",
]

_TRAVERSAL_SAMPLES = [".", "..", "../x", "%2e%2e", "%252e%252e"]


class TestPathSegmentHelpers:
    """Tests for shared validate_path_segment and encode_path_segment helpers."""

    @pytest.mark.parametrize(
        ("raw", "expected_encoded"),
        [
            ("my-pack", "my-pack"),
            ("cribl-syslog-1.0", "cribl-syslog-1.0"),
            ("lookup.csv", "lookup.csv"),
            ("user@example.com", "user%40example.com"),
            ("my pack", "my%20pack"),
            ("default", "default"),
            ("rate_100%", "rate_100%25"),
            ("..hidden", "..hidden"),
            ("file..v2", "file..v2"),
        ],
    )
    def test_accepts_and_encodes_legitimate_identifiers(self, raw: str, expected_encoded: str) -> None:
        """Legitimate Cribl identifiers with dots, hyphens, underscores, @, and spaces are preserved."""
        assert validate_path_segment(raw, field_name="pack_id") == raw
        assert encode_path_segment(raw, field_name="pack_id") == expected_encoded

    @pytest.mark.parametrize("bad_value", _INVALID_SEGMENTS)
    def test_rejects_traversal_delimiters_control_chars_and_encoded_bypasses(self, bad_value: str) -> None:
        """Dot-segments, empty strings, separators, control chars, and encoded equivalents raise ValueError."""
        with pytest.raises(ValueError, match="pack_id"):
            validate_path_segment(bad_value, field_name="pack_id")
        with pytest.raises(ValueError, match="pack_id"):
            encode_path_segment(bad_value, field_name="pack_id")


class TestDirectHttpUrlBuilders:
    """Regression tests for direct HTTP URL builders across operations modules."""

    @staticmethod
    def _mock_client(server_url: str = "https://cribl.example.com/api/v1") -> CriblControlPlane:
        client = MagicMock(spec=CriblControlPlane)
        client.sdk_configuration = MagicMock(server_url=server_url, async_client=MagicMock(spec=httpx.AsyncClient))
        return cast("CriblControlPlane", client)

    def test_get_group_url_encodes_valid_group_id(self) -> None:
        """get_group_url percent-encodes valid group IDs."""
        client = self._mock_client()
        assert get_group_url(client, "worker group@1") == "https://cribl.example.com/api/v1/m/worker%20group%401"

    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    def test_get_group_url_rejects_traversal(self, bad_id: str) -> None:
        """get_group_url rejects dot-segments and path traversal."""
        client = self._mock_client()
        with pytest.raises(ValueError, match="group_id"):
            get_group_url(client, bad_id)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    async def test_collect_group_items_http_rejects_bad_group_and_item_id(self, bad_id: str) -> None:
        """_collect_group_items_http raises ValueError before sending any HTTP request."""
        http_client = MagicMock(spec=httpx.AsyncClient)
        http_client.get = AsyncMock()
        ctx = MagicMock(spec=Context)
        coll_ctx = CollectionContext(
            client=self._mock_client(),
            product=ProductsCore.STREAM,
            timeout_ms=1000,
            ctx=cast("Context", ctx),
            resource_type="breakers",
        )

        with pytest.raises(ValueError, match="group_id"):
            await _collect_group_items_http(
                http_client=http_client,
                base_url="https://cribl.example.com/api/v1",
                headers={},
                group_id=bad_id,
                coll_ctx=coll_ctx,
                endpoint_path="lib/breakers",
                item_id=None,
            )

        with pytest.raises(ValueError, match="item_id"):
            await _collect_group_items_http(
                http_client=http_client,
                base_url="https://cribl.example.com/api/v1",
                headers={},
                group_id="default",
                coll_ctx=coll_ctx,
                endpoint_path="lib/breakers",
                item_id=bad_id,
            )

        http_client.get.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_collect_items_via_http_rejects_bad_item_id_before_listing_groups(self) -> None:
        """collect_items_via_http rejects invalid item_id before calling groups.list_async."""
        client = self._mock_client()
        client.groups = MagicMock()
        client.groups.list_async = AsyncMock()
        ctx = MagicMock(spec=Context)
        coll_ctx = CollectionContext(
            client=client,
            product=ProductsCore.STREAM,
            timeout_ms=1000,
            ctx=cast("Context", ctx),
            resource_type="lookups",
        )
        http_ctx = HttpCollectionContext(
            coll_ctx=coll_ctx,
            security=Security(bearer_auth="token"),
            endpoint_path="system/lookups",
            item_id="..",
        )

        with pytest.raises(ValueError, match="item_id"):
            await collect_items_via_http(http_ctx)

        client.groups.list_async.assert_not_awaited()

    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    def test_pack_direct_url_rejects_bad_pack_and_object_id(self, bad_id: str) -> None:
        """_pack_direct_url rejects invalid pack_id and object_id."""
        client = self._mock_client()
        with pytest.raises(ValueError, match="pack_id"):
            _pack_direct_url(client, pack_id=bad_id, endpoint_path="system/settings/auth", server_url=None)
        with pytest.raises(ValueError, match="object_id"):
            _pack_direct_url(client, pack_id="my-pack", endpoint_path="lib/breakers", server_url=None, object_id=bad_id)

    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    def test_users_url_rejects_bad_username(self, bad_id: str) -> None:
        """_users_url rejects dot-segments and path traversal."""
        resolved = SimpleNamespace(config=SimpleNamespace(base_url_str="https://cribl.example.com/api/v1"))
        with pytest.raises(ValueError, match="username"):
            _users_url(cast("Any", resolved), bad_id)

    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    def test_resource_action_direct_urls_reject_bad_ids(self, bad_id: str) -> None:
        """_direct_collection_url and _direct_item_url reject dot-segments and path traversal."""
        client = self._mock_client()
        spec = get_resource_spec("lookups")
        with pytest.raises(ValueError, match="group_id"):
            _direct_collection_url(client, spec, bad_id)
        with pytest.raises(ValueError, match="item_id"):
            _direct_item_url(client, spec, "default", bad_id)

    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    def test_version_control_group_server_url_rejects_bad_group_id(self, bad_id: str) -> None:
        """_group_server_url rejects dot-segments and path traversal."""
        with pytest.raises(ValueError, match="group_id"):
            _group_server_url("https://cribl.example.com/api/v1", bad_id)


class TestSdkAndWorkflowCallers:
    """Regression tests for SDK callers and top-level operations."""

    @staticmethod
    def _mock_client() -> MagicMock:
        client = MagicMock()
        client.sdk_configuration = MagicMock(
            server_url="https://cribl.example.com/api/v1",
            async_client=MagicMock(spec=httpx.AsyncClient),
        )
        client.sdk_configuration.async_client.get = AsyncMock()
        client.sdk_configuration.async_client.request = AsyncMock()
        client.packs.get_async = AsyncMock()
        client.packs.update_async = AsyncMock()
        client.packs.delete_async = AsyncMock()
        client.packs.sources.list_async = AsyncMock()
        client.packs.sources.get_async = AsyncMock()
        client.groups.list_async = AsyncMock()
        client.sources.get_async = AsyncMock()
        client.sources.update_async = AsyncMock()
        return client

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    async def test_pack_operations_reject_bad_ids_before_any_call(self, bad_id: str) -> None:
        """get_pack, _collect_pack_sdk_objects, update_pack, and delete_pack reject bad IDs."""
        client = self._mock_client()
        security = Security(bearer_auth="token")

        with pytest.raises(ValueError, match="pack_id"):
            await get_pack(client, timeout_ms=1000, pack_id=bad_id, security=security, kind="settings.auth", detail="full")
        with pytest.raises(ValueError, match="object_id"):
            await get_pack(client, timeout_ms=1000, pack_id="valid-pack", security=security, kind="sources", object_id=bad_id)
        with pytest.raises(ValueError, match="pack_id"):
            await _collect_pack_sdk_objects(
                client,
                security=security,
                section_kind="sources",
                timeout_ms=1000,
                pack_id=bad_id,
                server_url=None,
            )
        with pytest.raises(ValueError, match="object_id"):
            await _collect_pack_sdk_objects(
                client,
                security=security,
                section_kind="sources",
                timeout_ms=1000,
                pack_id="valid-pack",
                server_url=None,
                object_id=bad_id,
            )
        with pytest.raises(ValueError, match="pack_id"):
            await update_pack(
                client,
                timeout_ms=1000,
                pack_id=bad_id,
                request=PackUpdateRequest(source="https://example.com/pack.crbl"),
            )
        with pytest.raises(ValueError, match="pack_id"):
            await delete_pack(client, timeout_ms=1000, pack_id=bad_id)

        client.packs.get_async.assert_not_awaited()
        client.packs.update_async.assert_not_awaited()
        client.packs.delete_async.assert_not_awaited()
        client.packs.sources.list_async.assert_not_awaited()
        client.packs.sources.get_async.assert_not_awaited()
        client.sdk_configuration.async_client.get.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    async def test_collect_product_pipelines_rejects_bad_pipeline_id(self, bad_id: str) -> None:
        """collect_product_pipelines raises ValueError before listing groups or fetching pipelines."""
        client = self._mock_client()
        ctx = MagicMock(spec=Context)

        with pytest.raises(ValueError, match="pipeline_id"):
            await collect_product_pipelines(
                client,
                product=ProductsCore.STREAM,
                timeout_ms=1000,
                ctx=cast("Context", ctx),
                pipeline_id=bad_id,
            )

        client.groups.list_async.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    async def test_sync_user_rejects_bad_username_before_connecting(
        self,
        monkeypatch: pytest.MonkeyPatch,
        bad_id: str,
    ) -> None:
        """sync_user raises ValueError before opening any server connection or HTTP request."""
        connect_mock = MagicMock(side_effect=AssertionError("Should not connect on invalid username"))
        monkeypatch.setattr("snc_cribl_mcp.operations.users.connect_to_server", connect_mock)

        with pytest.raises(ValueError, match="username"):
            await sync_user(target_server="mock_leader", username=bad_id, overwrite=True, validate_after=False)

        connect_mock.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_id", _TRAVERSAL_SAMPLES)
    async def test_sdk_resource_actions_reject_bad_item_id(self, bad_id: str) -> None:
        """get_resource and update_resource reject bad item_id before invoking SDK methods."""
        client = self._mock_client()

        with pytest.raises(ValueError, match="item_id"):
            await get_resource(client, "sources", item_id=bad_id, timeout_ms=1000, group_id="default")
        with pytest.raises(ValueError, match="item_id"):
            await update_resource(
                client,
                "sources",
                item_id=bad_id,
                item={"id": bad_id, "type": "syslog"},
                timeout_ms=1000,
                group_id="default",
            )

        client.sources.get_async.assert_not_awaited()
        client.sources.update_async.assert_not_awaited()


@pytest.mark.asyncio
async def test_mcp_get_pack_and_sync_user_reject_dot_segments_without_traversed_http(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    httpx_mock: HTTPXMock,
) -> None:
    """End-to-end MCP regression test matching the mock-leader reproduction scenario."""
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        '[mock_leader]\nurl = "https://mock-leader.test/api/v1"\nusername = "admin"\npassword = "secret"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(config_mod, "CONFIG_PATH", config_path)
    config_mod._load_config_sections.cache_clear()

    # Allow auth token acquisition if get_pack acquires security before entering get_pack operation,
    # but assert ZERO requests ever touch /api/v1/system/settings/auth or /api/v1/system.
    httpx_mock.add_response(
        url="https://mock-leader.test/api/v1/auth/login",
        method="POST",
        json={"token": "mock-jwt", "forcePasswordChange": False},
        is_optional=True,
    )

    try:
        async with Client(server_mod.app) as mcp_client:
            pack_result = await mcp_client.call_tool(
                "get_pack",
                {"pack_id": "..", "server": "mock_leader", "kind": "settings.auth", "detail": "full"},
                raise_on_error=False,
            )
            user_result = await mcp_client.call_tool(
                "sync_user",
                {"target_server": "mock_leader", "username": "..", "overwrite": True, "validate_after": False},
                raise_on_error=False,
            )
    finally:
        config_mod._load_config_sections.cache_clear()

    # get_pack returns a structured validation_error payload
    assert pack_result.content
    pack_payload = json.loads(cast("Any", pack_result.content[0]).text)
    assert pack_payload["pack"]["status"] == "validation_error"
    assert pack_payload["pack"]["error_type"] == "ValueError"
    assert "pack_id" in pack_payload["pack"]["message"]

    # sync_user raises ValueError which FastMCP surfaces as a tool error
    assert user_result.is_error is True
    assert "username" in cast("Any", user_result.content[0]).text

    # No traversed requests hit the mock leader
    non_auth_requests = [
        (req.method, req.url.path) for req in httpx_mock.get_requests() if req.url.path != "/api/v1/auth/login"
    ]
    assert non_auth_requests == []
