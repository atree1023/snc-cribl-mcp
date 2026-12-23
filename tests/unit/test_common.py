"""Unit tests for operations.common module.

Covers utility functions for building API responses, serialization helpers,
and shared HTTP/SDK collection logic.
"""

import asyncio
import json
import warnings
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.errors import CriblControlPlaneError, ResponseValidationError
from cribl_control_plane.models import Security
from cribl_control_plane.models.productscore import ProductsCore
from fastmcp import Context
from pydantic import BaseModel, ValidationError

from snc_cribl_mcp.client.cribl_client import ResolvedControlPlane
from snc_cribl_mcp.operations.common import (
    DEFAULT_MAX_CONCURRENCY,
    HTTP_NOT_FOUND,
    CollectionContext,
    HttpCollectionContext,
    as_dict,
    build_group_entry,
    build_success_result,
    build_unavailable_result,
    collect_items_via_http,
    collect_items_via_sdk,
    collect_paginated_sdk_response_items,
    direct_request_json,
    extract_group_id,
    extract_item_id,
    gather_bounded,
    get_auth_headers,
    get_group_url,
    handle_product_unavailable,
    join_path,
    list_groups_minimal,
    match_groups,
    normalize_group_text,
    request_resolved_json,
    require_security,
    select_group_ids,
    select_group_match,
    serialize_model,
)


async def test_sdk_pagination_holds_shared_permit_only_during_requests() -> None:
    """A sequential SDK chain releases the request permit between pages."""
    permits = asyncio.Semaphore(1)

    class _Page:
        def __init__(self, number: int) -> None:
            self.number = number

        @property
        def items(self) -> list[int]:
            assert not permits.locked()
            return [self.number]

        async def next(self) -> object | None:
            assert permits.locked()
            return _Page(self.number + 1) if self.number < 3 else None

    items, count = await collect_paginated_sdk_response_items(_Page(1), page_semaphore=permits)
    assert items == [1, 2, 3]
    assert count == 3
    assert not permits.locked()


class TestCollectPaginatedSdkResponseItems:
    """Tests for metadata-aware termination in collect_paginated_sdk_response_items."""

    async def test_stops_before_next_on_empty_page(self) -> None:
        """An empty page terminates pagination without calling next()."""
        next_mock = AsyncMock(side_effect=AssertionError("next() should not be called on an empty page"))
        page = SimpleNamespace(result=SimpleNamespace(items=[], count=0), next=next_mock)

        items, count = await collect_paginated_sdk_response_items(page)

        assert items == []
        assert count == 0
        next_mock.assert_not_called()

    async def test_stops_before_next_when_total_count_met_with_offset(self) -> None:
        """Wrapped responses with offset + page size >= total_count stop before next()."""
        next_mock = AsyncMock(side_effect=AssertionError("next() should not be called on completed page"))
        page = SimpleNamespace(
            result=SimpleNamespace(items=["a", "b"], count=2, offset=0, total_count=2),
            next=next_mock,
        )

        items, count = await collect_paginated_sdk_response_items(page)

        assert items == ["a", "b"]
        assert count == 2
        next_mock.assert_not_called()

    async def test_stops_before_next_when_total_count_met_without_offset(self) -> None:
        """Direct responses with collected items >= total_count stop before next()."""
        next_mock = AsyncMock(side_effect=AssertionError("next() should not be called on completed page"))
        page = SimpleNamespace(items=["a", "b"], total_count=2, next=next_mock)

        items, count = await collect_paginated_sdk_response_items(page)

        assert items == ["a", "b"]
        assert count == 2
        next_mock.assert_not_called()

    async def test_follows_next_until_total_count_met_across_pages(self) -> None:
        """Multi-page responses follow next() until total_count is reached, then stop."""
        page2_next = AsyncMock(side_effect=AssertionError("next() should not be called after final page"))
        page2 = SimpleNamespace(
            result=SimpleNamespace(items=list(range(50, 70)), count=20, offset=50, limit=50, total_count=70),
            next=page2_next,
        )
        page1_next = AsyncMock(return_value=page2)
        page1 = SimpleNamespace(
            result=SimpleNamespace(items=list(range(50)), count=50, offset=0, limit=50, total_count=70),
            next=page1_next,
        )

        items, count = await collect_paginated_sdk_response_items(page1)

        assert items == list(range(70))
        assert count == 70
        page1_next.assert_awaited_once()
        page2_next.assert_not_called()

    async def test_stops_before_next_on_partial_page_limit(self) -> None:
        """A page shorter than a positive limit stops before next()."""
        next_mock = AsyncMock(side_effect=AssertionError("next() should not be called on partial page"))
        page = SimpleNamespace(result=SimpleNamespace(items=["a", "b"], limit=10), next=next_mock)

        items, count = await collect_paginated_sdk_response_items(page)

        assert items == ["a", "b"]
        assert count is None
        next_mock.assert_not_called()

    async def test_continues_when_page_equals_limit_or_limit_non_positive(self) -> None:
        """Full pages (len == limit) and non-positive limits continue calling next()."""
        page2_next = AsyncMock(side_effect=AssertionError("next() should not be called on partial final page"))
        page2 = SimpleNamespace(items=["c"], limit=2, next=page2_next)
        page1_next = AsyncMock(return_value=page2)
        page1 = SimpleNamespace(items=["a", "b"], limit=2, next=page1_next)

        items, count = await collect_paginated_sdk_response_items(page1)
        assert items == ["a", "b", "c"]
        assert count == 3
        page1_next.assert_awaited_once()
        page2_next.assert_not_called()

        zero_limit_next = AsyncMock(return_value=None)
        zero_limit_page = SimpleNamespace(items=["only"], limit=0, next=zero_limit_next)
        zero_items, zero_count = await collect_paginated_sdk_response_items(zero_limit_page)
        assert zero_items == ["only"]
        assert zero_count == 1
        zero_limit_next.assert_awaited_once()

    async def test_does_not_stop_early_on_per_page_count_without_total_count(self) -> None:
        """Per-page count never terminates pagination when total_count and limit are absent."""
        page2_next = AsyncMock(return_value=None)
        page2 = SimpleNamespace(result=SimpleNamespace(items=["c"], count=1), next=page2_next)
        page1_next = AsyncMock(return_value=page2)
        page1 = SimpleNamespace(result=SimpleNamespace(items=["a", "b"], count=2), next=page1_next)

        items, count = await collect_paginated_sdk_response_items(page1)

        assert items == ["a", "b", "c"]
        assert count == 3
        page1_next.assert_awaited_once()
        page2_next.assert_awaited_once()

    async def test_ignores_boolean_metadata_and_dynamic_magicmock_attributes(self) -> None:
        """Booleans and dynamic MagicMock attributes never trigger early termination."""
        bool_next = AsyncMock(return_value=None)
        bool_page = SimpleNamespace(
            items=["a"],
            total_count=True,
            offset=False,
            limit=True,
            next=bool_next,
        )
        items, count = await collect_paginated_sdk_response_items(bool_page)
        assert items == ["a"]
        assert count == 1
        bool_next.assert_awaited_once()

        mock_page2 = MagicMock()
        mock_page2.items = ["b"]
        mock_page2.next = AsyncMock(return_value=None)
        mock_page1 = MagicMock()
        mock_page1.items = ["a"]
        mock_page1.next = AsyncMock(return_value=mock_page2)

        mock_items, mock_count = await collect_paginated_sdk_response_items(mock_page1)
        assert mock_items == ["a", "b"]
        assert mock_count == 2
        mock_page1.next.assert_awaited_once()
        mock_page2.next.assert_awaited_once()

    async def test_real_sdk_list_groups_avoids_trailing_http_request(self) -> None:
        """Real cribl-control-plane pagination stops without an extra ?offset=N HTTP request."""
        single_page_requests: list[str] = []

        def _single_page_handler(request: httpx.Request) -> httpx.Response:
            single_page_requests.append(str(request.url))
            groups = [{"id": f"group-{idx}", "name": f"Group {idx}"} for idx in range(5)]
            return httpx.Response(
                200,
                json={"items": groups, "count": 5, "offset": 0, "totalCount": 5},
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(_single_page_handler)) as http_client:
            sdk_client = CriblControlPlane(
                server_url="https://cribl.example.com/api/v1",
                security=Security(bearer_auth="test-token"),
                async_client=http_client,
            )
            groups = await list_groups_minimal(sdk_client, product=ProductsCore.STREAM, timeout_ms=5000)

        assert len(groups) == 5
        assert len(single_page_requests) == 1

        two_page_requests: list[str] = []

        def _two_page_handler(request: httpx.Request) -> httpx.Response:
            two_page_requests.append(str(request.url))
            offset = int(request.url.params.get("offset", "0"))
            all_groups = [{"id": f"group-{idx}", "name": f"Group {idx}"} for idx in range(70)]
            page_slice = all_groups[offset : offset + 50]
            return httpx.Response(
                200,
                json={
                    "items": page_slice,
                    "count": len(page_slice),
                    "offset": offset,
                    "limit": 50,
                    "totalCount": 70,
                },
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(_two_page_handler)) as http_client:
            sdk_client = CriblControlPlane(
                server_url="https://cribl.example.com/api/v1",
                security=Security(bearer_auth="test-token"),
                async_client=http_client,
            )
            groups = await list_groups_minimal(sdk_client, product=ProductsCore.STREAM, timeout_ms=5000)

        assert len(groups) == 70
        assert len(two_page_requests) == 2


class TestSerializeModel:
    """Tests for the serialize_model helper function."""

    def test_serialize_pydantic_model(self) -> None:
        """Pydantic-like objects should serialize via model_dump."""
        mock_obj = MagicMock()
        mock_obj.model_dump.return_value = {"id": "test", "value": 42}

        result = serialize_model(mock_obj)

        assert result == {"id": "test", "value": 42}
        mock_obj.model_dump.assert_called_once_with(mode="json", exclude_none=True)

    def test_serialize_plain_object(self) -> None:
        """Objects without model_dump return empty dict."""
        obj = object()
        result = serialize_model(obj)
        assert result == {}

    def test_serialize_model_dump_raises_type_error(self, caplog: pytest.LogCaptureFixture) -> None:
        """model_dump raising TypeError returns empty dict and logs warning."""
        mock_obj = MagicMock()
        mock_obj.model_dump.side_effect = TypeError("Invalid type")

        result = serialize_model(mock_obj)

        assert result == {}
        assert "Failed to serialize model" in caplog.text
        assert "Invalid type" in caplog.text

    def test_serialize_model_dump_raises_value_error(self, caplog: pytest.LogCaptureFixture) -> None:
        """model_dump raising ValueError returns empty dict and logs warning."""
        mock_obj = MagicMock()
        mock_obj.model_dump.side_effect = ValueError("Invalid value")

        result = serialize_model(mock_obj)

        assert result == {}
        assert "Failed to serialize model" in caplog.text
        assert "Invalid value" in caplog.text


class TestBuildUnavailableResult:
    """Tests for build_unavailable_result helper."""

    def test_unavailable_grouped(self) -> None:
        """Default (is_grouped=True) returns total_count and groups."""
        result = build_unavailable_result()

        assert result["status"] == "unavailable"
        assert result["message"] == "Endpoint returned HTTP 404 (Not Found)."
        assert result["total_count"] == 0
        assert result["groups"] == []
        assert "count" not in result
        assert "items" not in result

    def test_unavailable_non_grouped(self) -> None:
        """is_grouped=False returns count and items."""
        result = build_unavailable_result(is_grouped=False)

        assert result["status"] == "unavailable"
        assert result["message"] == "Endpoint returned HTTP 404 (Not Found)."
        assert result["count"] == 0
        assert result["items"] == []
        assert "total_count" not in result
        assert "groups" not in result


class TestBuildSuccessResult:
    """Tests for build_success_result helper."""

    def test_success_grouped_with_groups(self) -> None:
        """Aggregates counts across provided groups."""
        groups: list[dict[str, Any]] = [
            {"group_id": "g1", "count": 3, "items": []},
            {"group_id": "g2", "count": 2, "items": []},
        ]
        result = build_success_result(groups)

        assert result["status"] == "ok"
        assert result["total_count"] == 5
        assert result["groups"] == groups
        assert "count" not in result
        assert "items" not in result

    def test_success_empty_groups(self) -> None:
        """Empty groups list returns zero total_count and empty groups."""
        result = build_success_result([])

        assert result == {"status": "ok", "total_count": 0, "groups": []}
        assert "count" not in result
        assert "items" not in result

    def test_success_groups_missing_count_key(self) -> None:
        """Group entries without a count key default to zero when totaling."""
        groups: list[dict[str, Any]] = [
            {"group_id": "g1", "items": []},
            {"group_id": "g2", "count": 4, "items": []},
        ]
        result = build_success_result(groups)

        assert result["status"] == "ok"
        assert result["total_count"] == 4
        assert result["groups"] == groups


class TestBuildGroupEntry:
    """Tests for build_group_entry helper."""

    def test_group_entry_basic(self) -> None:
        """Basic group entry with items."""
        items = [{"name": "s1"}, {"name": "s2"}]
        entry = build_group_entry("g1", items)

        assert entry["group_id"] == "g1"
        assert entry["count"] == 2
        assert entry["items"] == items
        assert "reported_count" not in entry

    def test_group_entry_with_reported_count(self) -> None:
        """Group entry includes reported_count when provided."""
        items = [{"name": "s1"}]
        entry = build_group_entry("g1", items, reported_count=5)

        assert entry["group_id"] == "g1"
        assert entry["count"] == 1
        assert entry["items"] == items
        assert entry["reported_count"] == 5

    def test_group_entry_empty_items(self) -> None:
        """Group entry with no items."""
        entry = build_group_entry("empty_group", [])

        assert entry["group_id"] == "empty_group"
        assert entry["count"] == 0
        assert entry["items"] == []


class TestExtractGroupId:
    """Tests for extract_group_id helper."""

    def test_extract_id_field(self) -> None:
        """Extracts id when present."""
        group = {"id": "my-group", "name": "My Group"}
        assert extract_group_id(group) == "my-group"

    def test_extract_groupid_field(self) -> None:
        """Extracts groupId when id is not present."""
        group = {"groupId": "alt-group", "name": "Alt Group"}
        assert extract_group_id(group) == "alt-group"

    def test_extract_prefers_id_over_groupid(self) -> None:
        """The id field takes precedence over groupId."""
        group = {"id": "primary", "groupId": "secondary"}
        assert extract_group_id(group) == "primary"

    def test_extract_missing_id(self) -> None:
        """Returns None when neither id nor groupId present."""
        group = {"name": "No ID"}
        assert extract_group_id(group) is None

    def test_extract_empty_id(self) -> None:
        """Returns groupId when id is empty string."""
        group = {"id": "", "groupId": "fallback"}
        assert extract_group_id(group) == "fallback"

    @pytest.mark.parametrize("invalid_id", [True, 123, ["group"], {"id": "group"}])
    def test_extract_rejects_non_string_ids(self, invalid_id: object) -> None:
        """Malformed IDs must not become group scope URL components."""
        assert extract_group_id({"id": invalid_id, "groupId": invalid_id}) is None
        assert extract_group_id({"id": invalid_id, "groupId": "fallback"}) == "fallback"


class TestGroupSelectorMatching:
    """Tests for shared group selector normalization and two-pass matching."""

    def test_normalize_group_text_strips_and_handles_empty(self) -> None:
        """normalize_group_text strips whitespace and collapses blank/None to None."""
        assert normalize_group_text(None) is None
        assert normalize_group_text("") is None
        assert normalize_group_text("   ") is None
        assert normalize_group_text("  Default  ") == "Default"
        assert normalize_group_text(42) == "42"

    def test_match_groups_respects_case_sensitivity_and_skips_missing(self) -> None:
        """match_groups filters by normalized field value with optional case folding."""
        groups: list[dict[str, Any]] = [
            {"id": "one", "name": None},
            {"id": "two", "name": "   "},
            {"id": "three", "name": "Default"},
            {"id": "four", "name": "default"},
        ]

        assert match_groups(groups, selector="Default", field="name", case_sensitive=True) == [groups[2]]
        assert match_groups(groups, selector="DEFAULT", field="name", case_sensitive=False) == [groups[2], groups[3]]

    def test_select_group_match_prefers_case_sensitive_over_case_insensitive(self) -> None:
        """Exact case-sensitive matches win before case-insensitive fallback."""
        groups: list[dict[str, Any]] = [
            {"id": "default", "name": "Lowercase"},
            {"id": "Default", "name": "Mixed Case"},
        ]

        matched = select_group_match(groups, selector="Default", product=ProductsCore.STREAM)
        assert matched == (groups[1], "id")

    def test_select_group_match_prefers_id_then_name_then_description(self) -> None:
        """Field precedence is id > name > description within each case-sensitivity pass."""
        by_id = {"id": "prod", "name": "Other", "description": "Other"}
        by_name = {"id": "g-name", "name": "prod", "description": "Other"}
        by_desc = {"id": "g-desc", "name": "Other", "description": "prod"}

        assert select_group_match([by_desc, by_name, by_id], selector="prod", product=ProductsCore.STREAM) == (by_id, "id")
        assert select_group_match([by_desc, by_name], selector="prod", product=ProductsCore.STREAM) == (by_name, "name")
        assert select_group_match([by_desc], selector="prod", product=ProductsCore.STREAM) == (by_desc, "description")

        # Case-sensitive description beats case-insensitive id
        exact_desc = {"id": "g-exact", "name": "Other", "description": "Prod"}
        folded_id = {"id": "prod", "name": "Other", "description": "Other"}
        assert select_group_match([folded_id, exact_desc], selector="Prod", product=ProductsCore.STREAM) == (
            exact_desc,
            "description",
        )

    def test_select_group_match_returns_none_on_miss(self) -> None:
        """Returns None when no group matches in either pass."""
        groups: list[dict[str, Any]] = [{"id": "default", "name": "Default", "description": "Primary"}]
        assert select_group_match(groups, selector="nonexistent", product=ProductsCore.EDGE) is None

    def test_select_group_match_raises_exact_ambiguity_messages(self) -> None:
        """Ambiguity ValueError matches packs.py when server_name is None and sync.py when provided."""
        duplicate_groups: list[dict[str, Any]] = [
            {"id": "one", "description": "Shared"},
            {"id": "two", "description": "Shared"},
        ]

        with pytest.raises(
            ValueError,
            match=r"^Group selector 'Shared' matched multiple edge groups by description\.$",
        ):
            select_group_match(duplicate_groups, selector="Shared", product=ProductsCore.EDGE)

        with pytest.raises(
            ValueError,
            match=r"^Group selector 'Shared' matched multiple groups by description on server 'leader-a' for product 'edge'\.$",
        ):
            select_group_match(
                duplicate_groups,
                selector="Shared",
                product=ProductsCore.EDGE,
                server_name="leader-a",
            )


class TestGetGroupUrl:
    """Tests for get_group_url helper."""

    def test_build_group_url(self) -> None:
        """Builds correct group-scoped URL."""
        mock_client = MagicMock(spec=CriblControlPlane)
        mock_client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1")

        url = get_group_url(mock_client, "my-group")

        assert url == "https://cribl.example.com/api/v1/m/my-group"

    def test_build_group_url_trailing_slash(self) -> None:
        """Strips trailing slash from base URL to avoid double slashes."""
        mock_client = MagicMock(spec=CriblControlPlane)
        mock_client.sdk_configuration = MagicMock(server_url="https://cribl.example.com/api/v1/")

        url = get_group_url(mock_client, "workers")

        assert url == "https://cribl.example.com/api/v1/m/workers"

    def test_build_group_url_raises_on_none_server_url(self) -> None:
        """Raises ValueError when server_url is None."""
        mock_client = MagicMock(spec=CriblControlPlane)
        mock_client.sdk_configuration = MagicMock(server_url=None)

        with pytest.raises(ValueError, match="server_url is not configured"):
            get_group_url(mock_client, "my-group")

    def test_build_group_url_raises_on_empty_server_url(self) -> None:
        """Raises ValueError when server_url is empty string."""
        mock_client = MagicMock(spec=CriblControlPlane)
        mock_client.sdk_configuration = MagicMock(server_url="")

        with pytest.raises(ValueError, match="server_url is not configured"):
            get_group_url(mock_client, "my-group")


class TestGetAuthHeaders:
    """Tests for get_auth_headers helper."""

    def test_with_bearer_token(self) -> None:
        """Returns Authorization header when token present."""
        security = Security(bearer_auth="test-token-123")

        headers = get_auth_headers(security)

        assert headers == {"Authorization": "Bearer test-token-123"}

    def test_without_bearer_token(self) -> None:
        """Returns empty dict when no token."""
        security = Security()

        headers = get_auth_headers(security)

        assert headers == {}


class TestCollectionContext:
    """Tests for CollectionContext dataclass."""

    def test_collection_context_creation(self) -> None:
        """CollectionContext is created with correct attributes."""
        mock_client = MagicMock(spec=CriblControlPlane)
        mock_ctx = MagicMock(spec=Context)

        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
            resource_type="sources",
        )

        assert coll_ctx.client is mock_client
        assert coll_ctx.product == ProductsCore.STREAM
        assert coll_ctx.timeout_ms == 10000
        assert coll_ctx.ctx is mock_ctx
        assert coll_ctx.resource_type == "sources"

    def test_collection_context_immutable(self) -> None:
        """CollectionContext is frozen/immutable."""
        mock_client = MagicMock(spec=CriblControlPlane)
        mock_ctx = MagicMock(spec=Context)

        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.EDGE,
            timeout_ms=5000,
            ctx=mock_ctx,
            resource_type="destinations",
        )

        with pytest.raises(AttributeError):
            coll_ctx.timeout_ms = 20000  # ty: ignore[invalid-assignment]


class TestHttpCollectionContext:
    """Tests for HttpCollectionContext dataclass."""

    def test_http_context_creation(self) -> None:
        """HttpCollectionContext wraps CollectionContext with HTTP params."""
        mock_client = MagicMock(spec=CriblControlPlane)
        mock_ctx = MagicMock(spec=Context)
        security = Security(bearer_auth="token")

        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
            resource_type="breakers",
        )

        http_ctx = HttpCollectionContext(
            coll_ctx=coll_ctx,
            security=security,
            endpoint_path="lib/breakers",
        )

        assert http_ctx.coll_ctx is coll_ctx
        assert http_ctx.security is security
        assert http_ctx.endpoint_path == "lib/breakers"

    def test_http_context_immutable(self) -> None:
        """HttpCollectionContext is frozen/immutable."""
        mock_client = MagicMock(spec=CriblControlPlane)
        mock_ctx = MagicMock(spec=Context)
        security = Security()

        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.EDGE,
            timeout_ms=5000,
            ctx=mock_ctx,
            resource_type="lookups",
        )

        http_ctx = HttpCollectionContext(
            coll_ctx=coll_ctx,
            security=security,
            endpoint_path="system/lookups",
        )

        with pytest.raises(AttributeError):
            http_ctx.endpoint_path = "new/path"  # ty: ignore[invalid-assignment]


class TestListGroupsMinimal:
    """Tests for list_groups_minimal async function."""

    async def test_returns_serialized_groups(self) -> None:
        """Returns list of serialized group dictionaries."""
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_item1 = MagicMock()
        mock_item1.model_dump.return_value = {"id": "group1", "name": "Group 1"}
        mock_item2 = MagicMock()
        mock_item2.model_dump.return_value = {"id": "group2", "name": "Group 2"}
        mock_response.items = [mock_item1, mock_item2]
        mock_client.groups.list_async = AsyncMock(return_value=mock_response)

        result = await list_groups_minimal(
            mock_client,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
        )

        assert len(result) == 2
        assert result[0] == {"id": "group1", "name": "Group 1"}
        assert result[1] == {"id": "group2", "name": "Group 2"}
        mock_client.groups.list_async.assert_called_once_with(
            product=ProductsCore.STREAM,
            timeout_ms=10000,
        )

    async def test_handles_none_items(self) -> None:
        """Returns empty list when items is None."""
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.items = None
        mock_client.groups.list_async = AsyncMock(return_value=mock_response)

        result = await list_groups_minimal(
            mock_client,
            product=ProductsCore.EDGE,
            timeout_ms=5000,
        )

        assert result == []

    async def test_handles_current_sdk_result_wrapper(self) -> None:
        """Reads group items from the current SDK's counted result wrapper."""
        mock_client = MagicMock()
        mock_item = MagicMock()
        mock_item.model_dump.return_value = {"id": "wrapped"}
        mock_response = MagicMock()
        mock_response.result.items = [mock_item]
        mock_client.groups.list_async = AsyncMock(return_value=mock_response)

        result = await list_groups_minimal(
            mock_client,
            product=ProductsCore.STREAM,
            timeout_ms=5000,
        )

        assert result == [{"id": "wrapped"}]


class TestHandleProductUnavailable:
    """Tests for handle_product_unavailable async function."""

    async def test_logs_warning_and_returns_unavailable(self) -> None:
        """Logs warning and returns unavailable result."""
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.warning = AsyncMock()

        result = await handle_product_unavailable(
            mock_ctx,
            ProductsCore.STREAM,
            "sources",
        )

        assert result["status"] == "unavailable"
        assert result["total_count"] == 0
        assert result["groups"] == []
        mock_ctx.warning.assert_called_once()
        call_args = mock_ctx.warning.call_args[0][0]
        assert "stream" in call_args
        assert "sources" in call_args


class TestCollectItemsViaSdk:
    """Tests for collect_items_via_sdk async function."""

    def _create_collection_context(self) -> tuple[CollectionContext, MagicMock, MagicMock]:
        """Helper to create a CollectionContext with mocks."""
        mock_client = MagicMock()
        mock_client.sdk_configuration = MagicMock(server_url="https://cribl.example.com")
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.warning = AsyncMock()

        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
            resource_type="sources",
        )
        return coll_ctx, mock_client, mock_ctx

    async def test_collects_items_from_multiple_groups(self) -> None:
        """Collects items from multiple groups in parallel."""
        coll_ctx, mock_client, _ = self._create_collection_context()

        # Mock list_groups_minimal
        mock_group_response = MagicMock()
        mock_group1 = MagicMock()
        mock_group1.model_dump.return_value = {"id": "group1"}
        mock_group2 = MagicMock()
        mock_group2.model_dump.return_value = {"id": "group2"}
        mock_group_response.items = [mock_group1, mock_group2]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        # Mock list_method for each group
        mock_item1 = MagicMock()
        mock_item1.model_dump.return_value = {"id": "src1", "type": "http"}
        mock_item2 = MagicMock()
        mock_item2.model_dump.return_value = {"id": "src2", "type": "syslog"}

        mock_list_method = AsyncMock()
        mock_response1 = MagicMock()
        mock_response1.items = [mock_item1]
        mock_response1.count = 1
        mock_response2 = MagicMock()
        mock_response2.items = [mock_item2]
        mock_response2.count = 1
        mock_list_method.side_effect = [mock_response1, mock_response2]

        result = await collect_items_via_sdk(coll_ctx, mock_list_method)

        assert result["status"] == "ok"
        assert result["total_count"] == 2
        assert len(result["groups"]) == 2

    async def test_collects_items_from_current_sdk_result_wrappers(self) -> None:
        """SDK 0.11 wrappers should expose both groups and per-group objects."""
        coll_ctx, mock_client, _ = self._create_collection_context()
        group = MagicMock()
        group.model_dump.return_value = {"id": "group1"}
        group_page = MagicMock(items=[group], count=1)
        mock_client.groups.list_async = AsyncMock(return_value=MagicMock(result=group_page))

        source = MagicMock()
        source.model_dump.return_value = {"id": "src1", "type": "http"}
        source_page = MagicMock(items=[source], count=1)
        mock_list_method = AsyncMock(return_value=MagicMock(result=source_page))

        result = await collect_items_via_sdk(coll_ctx, mock_list_method)

        assert result["status"] == "ok"
        assert result["total_count"] == 1
        assert result["groups"] == [
            {
                "group_id": "group1",
                "count": 1,
                "items": [{"id": "src1", "type": "http"}],
                "reported_count": 1,
            }
        ]

    async def test_handles_404_from_groups_endpoint(self) -> None:
        """Returns unavailable when groups endpoint returns 404."""
        coll_ctx, mock_client, mock_ctx = self._create_collection_context()

        exc = CriblControlPlaneError(
            message="Not Found",
            raw_response=MagicMock(status_code=HTTP_NOT_FOUND),
            body=None,
        )
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        mock_list_method = AsyncMock()
        result = await collect_items_via_sdk(coll_ctx, mock_list_method)

        assert result["status"] == "unavailable"
        mock_ctx.warning.assert_called_once()

    async def test_raises_runtime_error_on_api_error(self) -> None:
        """Raises RuntimeError on non-404 API errors."""
        coll_ctx, mock_client, _ = self._create_collection_context()

        exc = CriblControlPlaneError(
            message="Server Error",
            raw_response=MagicMock(status_code=500),
            body=None,
        )
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        mock_list_method = AsyncMock()
        with pytest.raises(RuntimeError, match="Cribl API error"):
            await collect_items_via_sdk(coll_ctx, mock_list_method)

    async def test_raises_runtime_error_on_network_error(self) -> None:
        """Raises an informative RuntimeError when the SDK error message is empty."""
        coll_ctx, mock_client, _ = self._create_collection_context()

        mock_client.groups.list_async = AsyncMock(side_effect=httpx.ConnectError(""))

        mock_list_method = AsyncMock()
        with pytest.raises(RuntimeError, match=r"Network error.*ConnectError"):
            await collect_items_via_sdk(coll_ctx, mock_list_method)

    async def test_returns_empty_when_no_valid_groups(self) -> None:
        """Returns empty result when all groups have invalid IDs."""
        coll_ctx, mock_client, _ = self._create_collection_context()

        mock_group_response = MagicMock()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"name": "no-id-group"}  # No id field
        mock_group_response.items = [mock_group]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        mock_list_method = AsyncMock()
        result = await collect_items_via_sdk(coll_ctx, mock_list_method)

        assert result["status"] == "ok"
        assert result["total_count"] == 0
        assert result["groups"] == []
        mock_list_method.assert_not_called()

    async def test_handles_response_validation_error_on_groups(self) -> None:
        """Returns validation error response when listing groups fails validation."""
        coll_ctx, mock_client, mock_ctx = self._create_collection_context()
        mock_ctx.error = AsyncMock()

        # Create a mock ValidationError as the cause
        mock_validation_error = MagicMock(spec=ValidationError)
        mock_validation_error.errors.return_value = [
            {
                "loc": ("body", "items", 0, "id"),
                "msg": "Field required",
                "type": "missing",
                "input": None,
            }
        ]

        exc = ResponseValidationError(
            message="Validation failed",
            raw_response=MagicMock(status_code=200),
            cause=mock_validation_error,
            body='{"items": [{}]}',
        )
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        mock_list_method = AsyncMock()
        result = await collect_items_via_sdk(coll_ctx, mock_list_method)

        assert result["status"] == "validation_error"
        assert "groups" in result["resource_type"]
        mock_ctx.error.assert_called_once()
        mock_list_method.assert_not_called()

    async def test_redacts_secrets_in_ctx_error_for_sdk_group_validation_error(self) -> None:
        """Group-listing SDK validation errors must emit redacted ctx.error notifications."""
        secret = "CANARY-COMMON-SDK-GROUP-SECRET-999"
        body = f'{{"items": [{{"apiKey": "{secret}"}}]}}'

        class _Item(BaseModel):
            id: str

        class _Body(BaseModel):
            items: list[_Item]

        class _Envelope(BaseModel):
            body: _Body

        with pytest.raises(ValidationError) as exc_info:
            _Envelope.model_validate({"body": {"items": [{"apiKey": secret}]}})

        exc = ResponseValidationError(
            message="Validation failed",
            raw_response=MagicMock(status_code=200),
            cause=exc_info.value,
            body=body,
        )
        exc.__cause__ = exc_info.value
        assert secret in str(exc)

        coll_ctx, mock_client, mock_ctx = self._create_collection_context()
        mock_ctx.error = AsyncMock()
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        group_result = await collect_items_via_sdk(coll_ctx, AsyncMock())

        assert group_result["status"] == "validation_error"
        assert "[REDACTED]" in group_result["errors"][0]["actual_value"]
        mock_ctx.error.assert_awaited_once()
        group_log = mock_ctx.error.call_args.args[0]
        assert secret not in group_log
        assert "groups" in group_log

    async def test_redacts_secrets_in_ctx_error_for_sdk_item_validation_error(self) -> None:
        """Per-group SDK item validation errors must emit redacted ctx.error notifications."""
        secret = "CANARY-COMMON-SDK-ITEM-SECRET-999"
        body = f'{{"items": [{{"apiKey": "{secret}"}}]}}'

        class _Item(BaseModel):
            id: str

        class _Body(BaseModel):
            items: list[_Item]

        class _Envelope(BaseModel):
            body: _Body

        with pytest.raises(ValidationError) as exc_info:
            _Envelope.model_validate({"body": {"items": [{"apiKey": secret}]}})

        exc = ResponseValidationError(
            message="Validation failed",
            raw_response=MagicMock(status_code=200),
            cause=exc_info.value,
            body=body,
        )
        exc.__cause__ = exc_info.value
        assert secret in str(exc)

        coll_ctx, mock_client, mock_ctx = self._create_collection_context()
        mock_ctx.error = AsyncMock()
        mock_group_response = MagicMock()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"id": "group1"}
        mock_group_response.items = [mock_group]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        item_result = await collect_items_via_sdk(coll_ctx, AsyncMock(side_effect=exc))

        assert item_result["status"] == "validation_error"
        assert "[REDACTED]" in item_result["errors"][0]["actual_value"]
        mock_ctx.error.assert_awaited_once()
        item_log = mock_ctx.error.call_args.args[0]
        assert secret not in item_log
        assert "group1" in item_log

    async def test_handles_response_validation_error_on_items(self) -> None:
        """Returns validation error when fetching group items fails validation."""
        coll_ctx, mock_client, mock_ctx = self._create_collection_context()
        mock_ctx.error = AsyncMock()

        # Mock successful group listing
        mock_group_response = MagicMock()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"id": "group1"}
        mock_group_response.items = [mock_group]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        # Create a mock ValidationError for the list_method
        mock_validation_error = MagicMock(spec=ValidationError)
        mock_validation_error.errors.return_value = [
            {
                "loc": ("body", "items", 0, "tcpjson", "connections"),
                "msg": "Field required",
                "type": "missing",
                "input": None,
            }
        ]

        exc = ResponseValidationError(
            message="Validation failed",
            raw_response=MagicMock(status_code=200),
            cause=mock_validation_error,
            body='{"items": [{"id": "src1"}]}',
        )

        mock_list_method = AsyncMock(side_effect=exc)
        result = await collect_items_via_sdk(coll_ctx, mock_list_method)

        assert result["status"] == "validation_error"
        assert result["group_id"] == "group1"
        mock_ctx.error.assert_called_once()

    async def test_handles_response_validation_error_without_validation_cause(self) -> None:
        """Returns validation error even when cause is not ValidationError."""
        coll_ctx, mock_client, mock_ctx = self._create_collection_context()
        mock_ctx.error = AsyncMock()

        # ResponseValidationError with non-ValidationError cause
        exc = ResponseValidationError(
            message="Unexpected error",
            raw_response=MagicMock(status_code=200),
            cause=Exception("Some other error"),
            body='{"items": []}',
        )
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        mock_list_method = AsyncMock()
        result = await collect_items_via_sdk(coll_ctx, mock_list_method)

        assert result["status"] == "validation_error"
        # When cause is not ValidationError, errors list should be empty
        assert result["errors"] == []

    async def test_single_response_serializes_model_with_items_attribute_without_count(self) -> None:
        """Single-model responses should not be mistaken for counted responses by an items field alone."""

        class SingleModelWithItems:
            def __init__(self) -> None:
                self.items: list[dict[str, str]] = [{"related": "object"}]

            def model_dump(self, *, mode: str, exclude_none: bool) -> dict[str, object]:
                assert mode == "json"
                assert exclude_none is True
                return {"id": "single-model", "items": self.items}

        coll_ctx, mock_client, _ = self._create_collection_context()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"id": "group1"}
        mock_client.groups.list_async = AsyncMock(return_value=MagicMock(items=[mock_group]))
        mock_list_method = AsyncMock(return_value=SingleModelWithItems())

        result = await collect_items_via_sdk(coll_ctx, mock_list_method, single_response=True)

        assert result["status"] == "ok"
        assert result["groups"] == [
            {
                "group_id": "group1",
                "count": 1,
                "items": [{"id": "single-model", "items": [{"related": "object"}]}],
            }
        ]

    async def test_counted_response_with_malformed_items_raises(self) -> None:
        """Malformed counted responses must not masquerade as empty groups."""

        class MalformedCountedResponse:
            items = "not-a-list"
            count = 1

        coll_ctx, mock_client, _ = self._create_collection_context()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"id": "group1"}
        mock_client.groups.list_async = AsyncMock(return_value=MagicMock(items=[mock_group]))
        mock_list_method = AsyncMock(return_value=MalformedCountedResponse())

        with pytest.raises(RuntimeError, match="unsupported shape"):
            await collect_items_via_sdk(coll_ctx, mock_list_method)


class TestCollectItemsViaHttp:
    """Tests for collect_items_via_http async function."""

    def _create_http_context(self) -> tuple[HttpCollectionContext, MagicMock, MagicMock]:
        """Helper to create an HttpCollectionContext with mocks."""
        mock_client = MagicMock()
        mock_client.sdk_configuration = MagicMock(
            server_url="https://cribl.example.com",
            async_client=MagicMock(spec=httpx.AsyncClient),
        )
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.warning = AsyncMock()
        security = Security(bearer_auth="test-token")

        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
            resource_type="breakers",
        )

        http_ctx = HttpCollectionContext(
            coll_ctx=coll_ctx,
            security=security,
            endpoint_path="lib/breakers",
        )
        return http_ctx, mock_client, mock_ctx

    async def test_collects_items_from_multiple_groups(self) -> None:
        """Collects items from multiple groups via HTTP in parallel."""
        http_ctx, mock_client, _ = self._create_http_context()

        # Mock list_groups_minimal
        mock_group_response = MagicMock()
        mock_group1 = MagicMock()
        mock_group1.model_dump.return_value = {"id": "group1"}
        mock_group2 = MagicMock()
        mock_group2.model_dump.return_value = {"id": "group2"}
        mock_group_response.items = [mock_group1, mock_group2]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        # Mock HTTP responses
        mock_http_client = mock_client.sdk_configuration.async_client
        mock_resp1 = MagicMock()
        mock_resp1.status_code = 200
        mock_resp1.json.return_value = {"items": [{"id": "b1"}], "count": 1}
        mock_resp1.raise_for_status = MagicMock()

        mock_resp2 = MagicMock()
        mock_resp2.status_code = 200
        mock_resp2.json.return_value = {"items": [{"id": "b2"}], "count": 1}
        mock_resp2.raise_for_status = MagicMock()

        mock_http_client.get = AsyncMock(side_effect=[mock_resp1, mock_resp2])

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "ok"
        assert result["total_count"] == 2
        assert len(result["groups"]) == 2

    async def test_handles_404_from_groups_endpoint(self) -> None:
        """Returns unavailable when groups endpoint returns 404."""
        http_ctx, mock_client, mock_ctx = self._create_http_context()

        exc = CriblControlPlaneError(
            message="Not Found",
            raw_response=MagicMock(status_code=HTTP_NOT_FOUND),
            body=None,
        )
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "unavailable"
        mock_ctx.warning.assert_called_once()

    async def test_raises_runtime_error_on_api_error(self) -> None:
        """Raises RuntimeError on non-404 API errors."""
        http_ctx, mock_client, _ = self._create_http_context()

        exc = CriblControlPlaneError(
            message="Server Error",
            raw_response=MagicMock(status_code=500),
            body=None,
        )
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        with pytest.raises(RuntimeError, match="Cribl API error"):
            await collect_items_via_http(http_ctx)

    async def test_raises_runtime_error_on_network_error(self) -> None:
        """Raises RuntimeError on network errors during group listing."""
        http_ctx, mock_client, _ = self._create_http_context()

        mock_client.groups.list_async = AsyncMock(side_effect=httpx.ConnectError("Connection refused"))

        with pytest.raises(RuntimeError, match="Network error"):
            await collect_items_via_http(http_ctx)

    async def test_returns_empty_when_no_valid_groups(self) -> None:
        """Returns empty result when all groups have invalid IDs."""
        http_ctx, mock_client, _ = self._create_http_context()

        mock_group_response = MagicMock()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"name": "no-id-group"}
        mock_group_response.items = [mock_group]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "ok"
        assert result["total_count"] == 0
        assert result["groups"] == []

    async def test_handles_404_from_item_endpoint(self) -> None:
        """Handles 404 from individual group item endpoint gracefully."""
        http_ctx, mock_client, mock_ctx = self._create_http_context()

        # Mock list_groups_minimal
        mock_group_response = MagicMock()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"id": "group1"}
        mock_group_response.items = [mock_group]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        # Mock HTTP 404 response
        mock_http_client = mock_client.sdk_configuration.async_client
        mock_resp = MagicMock()
        mock_resp.status_code = HTTP_NOT_FOUND
        mock_http_client.get = AsyncMock(return_value=mock_resp)

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "ok"
        assert result["total_count"] == 0
        assert len(result["groups"]) == 1
        assert result["groups"][0]["count"] == 0
        mock_ctx.warning.assert_called_once()

    async def test_handles_404_from_item_endpoint_with_item_id(self) -> None:
        """Handles 404 from an item-specific endpoint and logs item ID."""
        http_ctx, mock_client, mock_ctx = self._create_http_context()
        http_ctx = HttpCollectionContext(
            coll_ctx=http_ctx.coll_ctx,
            security=http_ctx.security,
            endpoint_path=http_ctx.endpoint_path,
            item_id="breaker-1",
        )

        mock_group_response = MagicMock()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"id": "group1"}
        mock_group_response.items = [mock_group]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        mock_http_client = mock_client.sdk_configuration.async_client
        mock_resp = MagicMock()
        mock_resp.status_code = HTTP_NOT_FOUND
        mock_http_client.get = AsyncMock(return_value=mock_resp)

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "ok"
        assert result["total_count"] == 0
        assert len(result["groups"]) == 1
        assert result["groups"][0]["count"] == 0
        mock_ctx.warning.assert_called_once()

        warning_message = mock_ctx.warning.call_args[0][0]
        assert "breaker-1" in warning_message

        request_url = mock_http_client.get.call_args[0][0]
        assert request_url.endswith("/m/group1/lib/breakers/breaker-1")

    async def test_raises_on_http_error_during_item_fetch(self) -> None:
        """Raises RuntimeError on HTTP errors during item fetch."""
        http_ctx, mock_client, _ = self._create_http_context()

        # Mock list_groups_minimal
        mock_group_response = MagicMock()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"id": "group1"}
        mock_group_response.items = [mock_group]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        # Mock HTTP error
        mock_http_client = mock_client.sdk_configuration.async_client
        mock_http_client.get = AsyncMock(side_effect=httpx.ConnectError("Connection refused"))

        with pytest.raises(RuntimeError, match="Network error"):
            await collect_items_via_http(http_ctx)

    async def test_raises_on_invalid_json_response(self) -> None:
        """Raises RuntimeError on invalid JSON response."""
        http_ctx, mock_client, _ = self._create_http_context()

        # Mock list_groups_minimal
        mock_group_response = MagicMock()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"id": "group1"}
        mock_group_response.items = [mock_group]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        # Mock HTTP response with invalid JSON
        mock_http_client = mock_client.sdk_configuration.async_client
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.side_effect = ValueError("Invalid JSON")
        mock_http_client.get = AsyncMock(return_value=mock_resp)

        with pytest.raises(RuntimeError, match="Invalid JSON response"):
            await collect_items_via_http(http_ctx)

    async def test_raises_on_none_server_url(self) -> None:
        """Raises ValueError when server_url is None."""
        mock_client = MagicMock()
        mock_client.sdk_configuration = MagicMock(
            server_url=None,
            async_client=MagicMock(spec=httpx.AsyncClient),
        )
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.warning = AsyncMock()
        security = Security(bearer_auth="test-token")

        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.STREAM,
            timeout_ms=10000,
            ctx=mock_ctx,
            resource_type="breakers",
        )

        http_ctx = HttpCollectionContext(
            coll_ctx=coll_ctx,
            security=security,
            endpoint_path="lib/breakers",
        )

        # Mock list_groups_minimal to return groups
        mock_group_response = MagicMock()
        mock_group = MagicMock()
        mock_group.model_dump.return_value = {"id": "group1"}
        mock_group_response.items = [mock_group]
        mock_client.groups.list_async = AsyncMock(return_value=mock_group_response)

        with pytest.raises(ValueError, match="server_url is not configured"):
            await collect_items_via_http(http_ctx)

    async def test_handles_response_validation_error_on_groups(self) -> None:
        """Returns validation error response when listing groups fails validation."""
        http_ctx, mock_client, mock_ctx = self._create_http_context()
        mock_ctx.error = AsyncMock()

        # Create a mock ValidationError as the cause
        mock_validation_error = MagicMock(spec=ValidationError)
        mock_validation_error.errors.return_value = [
            {
                "loc": ("body", "items", 0, "id"),
                "msg": "Field required",
                "type": "missing",
                "input": None,
            }
        ]

        exc = ResponseValidationError(
            message="Validation failed",
            raw_response=MagicMock(status_code=200),
            cause=mock_validation_error,
            body='{"items": [{}]}',
        )
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "validation_error"
        assert "groups" in result["resource_type"]
        mock_ctx.error.assert_called_once()

    async def test_handles_response_validation_error_without_body_attr(self) -> None:
        """Handles ResponseValidationError when body attribute is missing."""
        http_ctx, mock_client, mock_ctx = self._create_http_context()
        mock_ctx.error = AsyncMock()

        # Create a mock ValidationError as the cause
        mock_validation_error = MagicMock(spec=ValidationError)
        mock_validation_error.errors.return_value = []

        # Create exception with body=None
        exc = ResponseValidationError(
            message="Validation failed",
            raw_response=MagicMock(status_code=200),
            cause=mock_validation_error,
            body=None,
        )
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "validation_error"
        mock_ctx.error.assert_called_once()

    async def test_handles_response_validation_error_with_non_validation_cause(self) -> None:
        """Returns validation error even when cause is not ValidationError."""
        http_ctx, mock_client, mock_ctx = self._create_http_context()
        mock_ctx.error = AsyncMock()

        # ResponseValidationError with non-ValidationError cause
        exc = ResponseValidationError(
            message="Unexpected error",
            raw_response=MagicMock(status_code=200),
            cause=Exception("Some other error"),
            body='{"items": []}',
        )
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "validation_error"
        # When cause is not ValidationError, errors list should be empty
        assert result["errors"] == []

    async def test_redacts_secrets_in_ctx_error_for_http_group_validation_error(self) -> None:
        """HTTP collector group listing validation errors must emit redacted ctx.error notifications."""
        secret = "CANARY-COMMON-HTTP-SECRET-888"
        body = f'{{"items": [{{"password": "{secret}"}}]}}'

        class _Item(BaseModel):
            id: str

        class _Body(BaseModel):
            items: list[_Item]

        class _Envelope(BaseModel):
            body: _Body

        with pytest.raises(ValidationError) as exc_info:
            _Envelope.model_validate({"body": {"items": [{"password": secret}]}})

        exc = ResponseValidationError(
            message="Validation failed",
            raw_response=MagicMock(status_code=200),
            cause=exc_info.value,
            body=body,
        )
        exc.__cause__ = exc_info.value
        assert secret in str(exc)

        http_ctx, mock_client, mock_ctx = self._create_http_context()
        mock_ctx.error = AsyncMock()
        mock_client.groups.list_async = AsyncMock(side_effect=exc)

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "validation_error"
        assert "[REDACTED]" in result["errors"][0]["actual_value"]
        mock_ctx.error.assert_awaited_once()
        logged = mock_ctx.error.call_args.args[0]
        assert secret not in logged
        assert "groups" in logged


class TestGroupScope:
    """A group scope must restrict which groups are read, not just which rows are returned."""

    @staticmethod
    def _groups_response(*group_ids: str) -> MagicMock:
        groups = []
        for group_id in group_ids:
            group = MagicMock()
            group.model_dump.return_value = {"id": group_id}
            groups.append(group)
        return MagicMock(items=groups, count=len(groups), spec=["items", "count"])

    @staticmethod
    def _context(group_id: str | None, *, resource_type: str = "sources") -> tuple[CollectionContext, MagicMock]:
        mock_client = MagicMock()
        mock_client.sdk_configuration = MagicMock(
            server_url="https://cribl.example.com",
            async_client=MagicMock(spec=httpx.AsyncClient),
        )
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.warning = AsyncMock()
        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.EDGE,
            timeout_ms=10000,
            ctx=mock_ctx,
            resource_type=resource_type,
            group_id=group_id,
        )
        return coll_ctx, mock_client

    def test_select_group_ids_defaults_to_every_valid_group(self) -> None:
        """Without a scope, every group with a usable id is kept in inventory order."""
        groups: list[dict[str, Any]] = [{"id": "linux"}, {"name": "no id"}, {"groupId": "windows"}]
        assert select_group_ids(groups, None) == ["linux", "windows"]

    def test_select_group_ids_matches_exact_id_case_insensitively(self) -> None:
        """A scope keeps only the exact id, preserving Cribl's spelling for the request URL."""
        groups: list[dict[str, Any]] = [{"id": "linux"}, {"id": "Linux-Prod"}, {"id": "windows"}]
        assert select_group_ids(groups, "LINUX-prod") == ["Linux-Prod"]
        # Exact id only: a prefix or substring must not widen the scope.
        assert select_group_ids(groups, "lin") == []

    async def test_sdk_collection_reads_only_the_scoped_group(self) -> None:
        """One scoped SDK query must issue exactly one per-group request, for that group."""
        coll_ctx, mock_client = self._context("Windows")
        mock_client.groups.list_async = AsyncMock(return_value=self._groups_response("linux", "windows", "macos"))
        item = MagicMock()
        item.model_dump.return_value = {"id": "in_winlog"}
        list_method = AsyncMock(return_value=MagicMock(items=[item], count=1, spec=["items", "count"]))

        result = await collect_items_via_sdk(coll_ctx, list_method)

        assert [call.kwargs["server_url"] for call in list_method.await_args_list] == ["https://cribl.example.com/m/windows"]
        assert [group["group_id"] for group in result["groups"]] == ["windows"]
        assert result["total_count"] == 1

    async def test_http_collection_reads_only_the_scoped_group(self) -> None:
        """One scoped HTTP query must issue exactly one per-group request, for that group."""
        coll_ctx, mock_client = self._context("windows", resource_type="variables")
        mock_client.groups.list_async = AsyncMock(return_value=self._groups_response("linux", "windows", "macos"))
        response = MagicMock(status_code=200)
        response.json.return_value = {"items": [{"id": "var1"}], "count": 1}
        http_get = AsyncMock(return_value=response)
        mock_client.sdk_configuration.async_client.get = http_get
        http_ctx = HttpCollectionContext(coll_ctx=coll_ctx, security=Security(bearer_auth="token"), endpoint_path="lib/vars")

        result = await collect_items_via_http(http_ctx)

        assert [call.args[0] for call in http_get.await_args_list] == ["https://cribl.example.com/m/windows/lib/vars"]
        assert [group["group_id"] for group in result["groups"]] == ["windows"]

    async def test_scope_matching_no_group_reads_nothing(self) -> None:
        """An unknown scope returns an empty ok result without touching any group."""
        coll_ctx, mock_client = self._context("absent")
        mock_client.groups.list_async = AsyncMock(return_value=self._groups_response("linux", "windows"))
        list_method = AsyncMock()

        result = await collect_items_via_sdk(coll_ctx, list_method)

        list_method.assert_not_awaited()
        assert result == {"status": "ok", "total_count": 0, "groups": []}

    async def test_sdk_collection_reuses_prefetched_group_ids_without_listing_groups(self) -> None:
        """Passing pre-fetched group_ids skips list_groups_minimal completely."""
        coll_ctx, mock_client = self._context(None)
        mock_client.groups.list_async = AsyncMock()
        item = MagicMock()
        item.model_dump.return_value = {"id": "src1"}
        list_method = AsyncMock(return_value=MagicMock(items=[item], count=1, spec=["items", "count"]))

        result = await collect_items_via_sdk(coll_ctx, list_method, group_ids=["g1", "g2"])

        mock_client.groups.list_async.assert_not_awaited()
        assert [call.kwargs["server_url"] for call in list_method.await_args_list] == [
            "https://cribl.example.com/m/g1",
            "https://cribl.example.com/m/g2",
        ]
        assert result["status"] == "ok"
        assert result["total_count"] == 2

    async def test_sdk_collection_with_empty_prefetched_group_ids_returns_empty(self) -> None:
        """Passing empty group_ids returns an empty ok result without issuing any API calls."""
        coll_ctx, mock_client = self._context(None)
        mock_client.groups.list_async = AsyncMock()
        list_method = AsyncMock()

        result = await collect_items_via_sdk(coll_ctx, list_method, group_ids=[])

        mock_client.groups.list_async.assert_not_awaited()
        list_method.assert_not_awaited()
        assert result == {"status": "ok", "total_count": 0, "groups": []}


class TestGatherBounded:
    """Tests for the shared gather_bounded concurrency helper."""

    async def test_empty_awaitables_returns_empty_list(self) -> None:
        """Empty iterables return an empty list immediately."""
        assert await gather_bounded([]) == []

    async def test_invalid_max_concurrency_raises_and_closes_coroutines(self) -> None:
        """Non-positive max_concurrency raises ValueError without leaking unawaited coroutines."""

        async def _noop() -> int:
            return 1

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", RuntimeWarning)
            with pytest.raises(ValueError, match="max_concurrency must be at least 1"):
                await gather_bounded([_noop()], max_concurrency=0)
        assert not [w for w in caught if "was never awaited" in str(w.message)]

    async def test_caps_concurrency_and_preserves_input_order(self) -> None:
        """gather_bounded caps peak in-flight coroutines and returns results in input order."""
        in_flight = 0
        peak_in_flight = 0
        limit = 4

        async def _work(index: int) -> int:
            nonlocal in_flight, peak_in_flight
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                await asyncio.sleep(0.005 if index % 2 == 0 else 0.001)
                return index
            finally:
                in_flight -= 1

        results = await gather_bounded((_work(i) for i in range(16)), max_concurrency=limit)

        assert results == list(range(16))
        assert 1 < peak_in_flight <= limit

    async def test_shared_semaphore_across_nested_coordinators_never_deadlocks(self) -> None:
        """Nested coordinators sharing one Semaphore(1) never deadlock when permits wrap only leaf I/O."""
        in_flight = 0
        peak_in_flight = 0
        shared = asyncio.Semaphore(1)

        async def _leaf(value: str) -> str:
            nonlocal in_flight, peak_in_flight
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                await asyncio.sleep(0.001)
                return value
            finally:
                in_flight -= 1

        async def _coordinator(prefix: str) -> list[str]:
            return await gather_bounded((_leaf(f"{prefix}-{i}") for i in range(3)), semaphore=shared)

        first, second = await asyncio.gather(_coordinator("a"), _coordinator("b"))

        assert first == ["a-0", "a-1", "a-2"]
        assert second == ["b-0", "b-1", "b-2"]
        assert peak_in_flight == 1

    async def test_exception_cancels_queued_tasks_without_unawaited_warnings(self) -> None:
        """Raising in one bounded task cancels queued tasks cleanly."""
        started: list[int] = []

        async def _task(index: int) -> int:
            started.append(index)
            await asyncio.sleep(0.002)
            if index == 0:
                msg = "boom"
                raise RuntimeError(msg)
            return index

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", RuntimeWarning)
            with pytest.raises(RuntimeError, match="boom"):
                await gather_bounded([_task(i) for i in range(10)], max_concurrency=2)

        assert not [w for w in caught if "was never awaited" in str(w.message)]
        assert len(started) < 10


class TestBoundedCollectionConcurrency:
    """Concurrency regression tests for collect_items_via_sdk and collect_items_via_http."""

    async def test_collect_items_via_sdk_bounds_30_groups_and_preserves_order(self) -> None:
        """collect_items_via_sdk caps in-flight SDK requests across 30 groups and preserves order."""
        group_ids = [f"group-{i:02d}" for i in range(30)]
        in_flight = 0
        peak_in_flight = 0

        mock_client = MagicMock(spec=CriblControlPlane)
        mock_client.sdk_configuration = MagicMock()
        mock_client.sdk_configuration.server_url = "https://cribl.example.com"
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.warning = AsyncMock()
        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.STREAM,
            timeout_ms=5000,
            ctx=mock_ctx,
            resource_type="sources",
        )

        async def _list_method(*, server_url: str, timeout_ms: int) -> MagicMock:
            nonlocal in_flight, peak_in_flight
            _ = timeout_ms
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                group_id = server_url.rsplit("/", maxsplit=1)[-1]
                delay = 0.006 if int(group_id.split("-")[1]) % 3 == 0 else 0.001
                await asyncio.sleep(delay)
                item = MagicMock()
                item.model_dump.return_value = {"id": f"src-{group_id}"}
                return MagicMock(items=[item], count=1, spec=["items", "count"])
            finally:
                in_flight -= 1

        result = await collect_items_via_sdk(coll_ctx, _list_method, group_ids=group_ids)

        assert result["status"] == "ok"
        assert result["total_count"] == 30
        assert [entry["group_id"] for entry in result["groups"]] == group_ids
        assert 1 < peak_in_flight <= DEFAULT_MAX_CONCURRENCY

    async def test_collect_items_via_http_bounds_30_groups_and_preserves_order(self) -> None:
        """collect_items_via_http caps in-flight HTTP requests across 30 groups and preserves order."""
        group_ids = [f"group-{i:02d}" for i in range(30)]
        in_flight = 0
        peak_in_flight = 0

        group_models = []
        for group_id in group_ids:
            model = MagicMock()
            model.model_dump.return_value = {"id": group_id}
            group_models.append(model)

        mock_client = MagicMock(spec=CriblControlPlane)
        mock_client.sdk_configuration = MagicMock()
        mock_client.sdk_configuration.server_url = "https://cribl.example.com"
        mock_client.groups = MagicMock()
        mock_client.groups.list_async = AsyncMock(
            return_value=MagicMock(items=group_models, count=len(group_models), spec=["items", "count"])
        )

        async def _http_get(url: str, **_kwargs: object) -> MagicMock:
            nonlocal in_flight, peak_in_flight
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                group_id = url.split("/m/", maxsplit=1)[1].split("/", maxsplit=1)[0]
                delay = 0.006 if int(group_id.split("-")[1]) % 3 == 0 else 0.001
                await asyncio.sleep(delay)
                resp = MagicMock(status_code=200)
                resp.json.return_value = {"items": [{"id": f"var-{group_id}"}], "count": 1}
                return resp
            finally:
                in_flight -= 1

        mock_client.sdk_configuration.async_client.get = AsyncMock(side_effect=_http_get)
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.warning = AsyncMock()
        coll_ctx = CollectionContext(
            client=mock_client,
            product=ProductsCore.STREAM,
            timeout_ms=5000,
            ctx=mock_ctx,
            resource_type="variables",
        )
        http_ctx = HttpCollectionContext(
            coll_ctx=coll_ctx,
            security=Security(bearer_auth="token"),
            endpoint_path="lib/vars",
        )

        result = await collect_items_via_http(http_ctx)

        assert result["status"] == "ok"
        assert result["total_count"] == 30
        assert [entry["group_id"] for entry in result["groups"]] == group_ids
        assert 1 < peak_in_flight <= DEFAULT_MAX_CONCURRENCY


class TestSharedOperationHelpers:
    """Focused unit tests for as_dict, join_path, extract_item_id, and require_security."""

    def test_as_dict_returns_dict_or_none(self) -> None:
        """as_dict should narrow dict values and return None for non-dicts."""
        payload = {"id": "item-1"}
        assert as_dict(payload) is payload
        assert as_dict({}) == {}
        assert as_dict(None) is None
        assert as_dict(["not", "a", "dict"]) is None
        assert as_dict("string") is None

    @pytest.mark.parametrize(
        ("prefix", "suffix", "expected"),
        [
            ("", "length", "length"),
            ("conf", "functions", "conf.functions"),
            ("conf.functions[0]", "id", "conf.functions[0].id"),
        ],
    )
    def test_join_path(self, prefix: str, suffix: str, expected: str) -> None:
        """join_path should omit leading dots when prefix is empty."""
        assert join_path(prefix, suffix) == expected

    @pytest.mark.parametrize(
        ("item", "expected"),
        [
            ({"id": "route-1"}, "route-1"),
            ({"id": 123}, "123"),
            ({"groupId": "fleet-a"}, "fleet-a"),
            ({"id": "", "groupId": "fleet-a"}, "fleet-a"),
            ({"id": None, "groupId": "fleet-a"}, "fleet-a"),
            ({"id": 0, "groupId": "fleet-a"}, "fleet-a"),
            ({"id": "", "groupId": None}, None),
            ({}, None),
        ],
    )
    def test_extract_item_id(self, item: dict[str, Any], expected: str | None) -> None:
        """extract_item_id should prefer truthy id, fall back to groupId, and stringify non-None values."""
        assert extract_item_id(item) == expected

    def test_require_security_returns_security_or_raises_value_error(self) -> None:
        """require_security should return the Security instance or raise ValueError with the exact message."""
        security = Security(bearer_auth="token")
        assert require_security(security, message="missing security") is security

        with pytest.raises(ValueError, match=r"^custom security message$"):
            require_security(None, message="custom security message")


class TestDirectJsonHttpHelpers:
    """Unit tests for direct_request_json and request_resolved_json."""

    async def test_direct_request_json_sends_headers_and_returns_dict(self) -> None:
        """direct_request_json sends auth/JSON headers and returns dict payloads."""
        captured: list[httpx.Request] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(200, json={"items": [{"id": "item-1"}], "count": 1})

        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
            client = cast(
                "CriblControlPlane",
                SimpleNamespace(sdk_configuration=SimpleNamespace(async_client=http_client)),
            )
            result = await direct_request_json(
                client,
                method="POST",
                url="https://cribl.example/api/v1/system/users",
                security=Security(bearer_auth="token-123"),
                timeout_ms=2500,
                json_body={"id": "user-1"},
            )

        assert result == {"items": [{"id": "item-1"}], "count": 1}
        assert len(captured) == 1
        assert captured[0].method == "POST"
        assert str(captured[0].url) == "https://cribl.example/api/v1/system/users"
        assert captured[0].headers["Authorization"] == "Bearer token-123"
        assert captured[0].headers["Content-Type"] == "application/json"
        assert json.loads(captured[0].content) == {"id": "user-1"}

    @pytest.mark.parametrize("response_json", [["a", "b"], "plain-string", 42, None])
    async def test_direct_request_json_coerces_non_dict_json_to_empty_dict(self, response_json: object) -> None:
        """Non-dict JSON responses should coerce to an empty dict."""
        body = json.dumps(response_json)
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _request: httpx.Response(200, content=body, headers={"Content-Type": "application/json"})
            )
        ) as http_client:
            client = cast(
                "CriblControlPlane",
                SimpleNamespace(sdk_configuration=SimpleNamespace(async_client=http_client)),
            )
            result = await direct_request_json(
                client,
                method="GET",
                url="https://cribl.example/api/v1/system/settings/conf",
                security=Security(bearer_auth="token-123"),
                timeout_ms=1000,
            )

        assert result == {}

    async def test_direct_request_json_propagates_http_status_error(self) -> None:
        """Non-2xx responses should raise httpx.HTTPStatusError."""
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _request: httpx.Response(403, text="forbidden"))
        ) as http_client:
            client = cast(
                "CriblControlPlane",
                SimpleNamespace(sdk_configuration=SimpleNamespace(async_client=http_client)),
            )
            with pytest.raises(httpx.HTTPStatusError) as exc_info:
                await direct_request_json(
                    client,
                    method="GET",
                    url="https://cribl.example/api/v1/fleet-mappings/default",
                    security=Security(bearer_auth="token-123"),
                    timeout_ms=1000,
                )

        assert exc_info.value.response.status_code == 403

    async def test_direct_request_json_accepts_list_request_body(self) -> None:
        """direct_request_json should accept list[dict[str, Any]] request bodies (e.g. route append)."""
        captured: list[httpx.Request] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(200, json={"items": [{"id": "default"}]})

        body: list[dict[str, Any]] = [{"id": "r1", "filter": "true"}, {"id": "r2", "filter": "false"}]
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
            client = cast(
                "CriblControlPlane",
                SimpleNamespace(sdk_configuration=SimpleNamespace(async_client=http_client)),
            )
            result = await direct_request_json(
                client,
                method="POST",
                url="https://cribl.example/api/v1/m/default/routes/default/append",
                security=Security(bearer_auth="token-123"),
                timeout_ms=1500,
                json_body=body,
            )

        assert result == {"items": [{"id": "default"}]}
        assert json.loads(captured[0].content) == body

    async def test_request_resolved_json_validates_client_before_resolving_security(self) -> None:
        """Invalid SDK clients should raise TypeError without triggering a token refresh."""
        get_security = AsyncMock(return_value=Security(bearer_auth="should-not-be-fetched"))
        bad_resolved = SimpleNamespace(
            config=SimpleNamespace(timeout_ms=1000),
            client=SimpleNamespace(sdk_configuration=SimpleNamespace(async_client=object())),
            security=Security(bearer_auth="stale"),
            get_security=get_security,
        )

        with pytest.raises(TypeError, match=r"does not expose an httpx\.AsyncClient"):
            await request_resolved_json(
                cast("ResolvedControlPlane", bad_resolved),
                method="GET",
                url="https://cribl.example/api/v1/system/users/alice",
            )

        get_security.assert_not_awaited()

    async def test_request_resolved_json_uses_fresh_security_and_forwards_body(self) -> None:
        """request_resolved_json should resolve fresh security and forward method, URL, and body."""
        captured: list[httpx.Request] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(200, json={"items": [{"updated": True}]})

        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
            get_security = AsyncMock(return_value=Security(bearer_auth="fresh-token"))
            resolved = SimpleNamespace(
                config=SimpleNamespace(timeout_ms=3000),
                client=SimpleNamespace(sdk_configuration=SimpleNamespace(async_client=http_client)),
                security=Security(bearer_auth="stale-token"),
                get_security=get_security,
            )
            result = await request_resolved_json(
                cast("ResolvedControlPlane", resolved),
                method="PATCH",
                url="https://cribl.example/api/v1/system/settings/conf",
                json_body={"api": {"ssl": {"disabled": True}}},
            )

        assert result == {"items": [{"updated": True}]}
        get_security.assert_awaited_once()
        assert captured[0].method == "PATCH"
        assert captured[0].headers["Authorization"] == "Bearer fresh-token"
        assert captured[0].headers["Content-Type"] == "application/json"
        assert json.loads(captured[0].content) == {"api": {"ssl": {"disabled": True}}}
