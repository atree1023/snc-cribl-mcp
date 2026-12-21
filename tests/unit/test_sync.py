"""Unit tests for cross-leader copy and sync validation helpers."""

import asyncio
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

import httpx
import pytest
from cribl_control_plane.errors import CriblControlPlaneError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security

import snc_cribl_mcp.operations.resource_actions as resource_actions_module
import snc_cribl_mcp.operations.sync as sync_module
from snc_cribl_mcp.client.cribl_client import ResolvedControlPlane, resolve_optional_security
from snc_cribl_mcp.operations.common import match_groups, normalize_group_text, select_group_match


def _resolved(name: str) -> SimpleNamespace:
    """Return a minimal resolved-server stand-in for sync tests."""
    return SimpleNamespace(
        server_name=name,
        config=SimpleNamespace(timeout_ms=1000),
        client=object(),
    )


def test_sync_diff_and_group_text_helpers_cover_edge_cases() -> None:
    """Private sync helpers should handle root/list diffs and group text matching."""
    assert sync_module._diff_paths([1, 2], [1]) == ["length"]
    assert sync_module._diff_paths([1, 2], [1, 3]) == ["[1]"]
    assert len(sync_module._diff_paths(list(range(30)), list(range(30, 60)))) == 25
    assert sync_module._diff_paths("left", "right") == ["$"]
    assert len(sync_module._diff_paths({f"key_{index:03d}": index for index in range(30)}, {})) == 25
    assert len(sync_module._diff_paths({"nested": {f"key_{index:03d}": index for index in range(30)}}, {"nested": {}})) == 25

    assert normalize_group_text(None) is None
    assert normalize_group_text("  ") is None
    assert normalize_group_text("  Default  ") == "Default"

    groups = [
        {"id": "one", "name": None},
        {"id": "two", "name": "Default"},
        {"id": "three", "name": "default"},
    ]
    assert match_groups(groups, selector="DEFAULT", field="name", case_sensitive=False) == groups[1:]
    duplicate_groups = [
        {"id": "one", "description": "duplicate"},
        {"id": "two", "description": "duplicate"},
    ]
    with pytest.raises(
        ValueError,
        match=r"Group selector 'duplicate' matched multiple groups by description on server 'leader' for product 'stream'\.",
    ):
        select_group_match(
            duplicate_groups,
            selector="duplicate",
            server_name="leader",
            product=ProductsCore.STREAM,
        )
    with pytest.raises(
        ValueError,
        match=r"Group selector 'duplicate' matched multiple stream groups by description\.",
    ):
        select_group_match(
            duplicate_groups,
            selector="duplicate",
            product=ProductsCore.STREAM,
        )


@pytest.mark.asyncio
async def test_resolve_group_selector_handles_validation_errors_and_passthrough(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Group selector resolution should validate selectors before API lookup."""
    resolved = cast("sync_module.ResolvedControlPlane", _resolved("source"))

    with pytest.raises(ValueError, match="selector is required"):
        await sync_module._resolve_group_selector(resolved, selector=None, product=ProductsCore.STREAM)

    with pytest.raises(ValueError, match="must not be blank"):
        await sync_module._resolve_group_selector(resolved, selector="  ", product=ProductsCore.STREAM)

    passthrough = await sync_module._resolve_group_selector(resolved, selector=" default ", product=None)
    assert passthrough.as_dict() == {
        "selector": " default ",
        "id": "default",
        "matched_by": "passthrough",
        "name": None,
        "description": None,
    }

    list_resource = AsyncMock(return_value=[{"id": "Default", "name": "Default Group"}])
    monkeypatch.setattr(sync_module, "list_resource", list_resource)

    case_insensitive = await sync_module._resolve_group_selector(
        resolved,
        selector="default",
        product=ProductsCore.STREAM,
    )

    assert case_insensitive.group_id == "Default"
    assert case_insensitive.matched_by == "id"
    assert case_insensitive.name == "Default Group"

    list_resource.return_value = []
    with pytest.raises(ValueError, match="Could not resolve group selector"):
        await sync_module._resolve_group_selector(resolved, selector="missing", product=ProductsCore.STREAM)

    list_resource.return_value = [{"name": "nameless"}]
    with pytest.raises(ValueError, match="did not include an id"):
        await sync_module._resolve_group_selector(resolved, selector="nameless", product=ProductsCore.STREAM)


def test_apply_validate_response_limit_handles_each_reduction_phase(monkeypatch: pytest.MonkeyPatch) -> None:
    """Response limiting should strip payloads, summarize extras, then truncate items."""
    assert sync_module._apply_validate_response_limit({"items": []}) == {"items": []}

    monkeypatch.setattr(sync_module, "_MAX_VALIDATE_RESPONSE_BYTES", 250)
    payload_limited = sync_module._apply_validate_response_limit(
        {
            "items": [
                {
                    "item_id": "pipe1",
                    "status": "different",
                    "differing_paths": ["conf"],
                    "source": {"blob": "x" * 1000},
                    "target": {"blob": "y" * 1000},
                }
            ]
        }
    )

    assert "source" not in payload_limited["items"][0]
    assert "target" not in payload_limited["items"][0]
    assert payload_limited["warnings"] == ["Omitted per-item source and target payloads to stay within MCP response limits."]

    summarized = sync_module._apply_validate_response_limit(
        {
            "items": [
                {
                    "item_id": "pipe2",
                    "status": "different",
                    "differing_paths": ["conf"],
                    "extra": "x" * 1000,
                }
            ]
        }
    )

    assert summarized["items"] == [{"item_id": "pipe2", "status": "different", "differing_paths": ["conf"]}]
    assert summarized["warnings"] == ["Reduced validation item details to summary fields to stay within MCP response limits."]

    monkeypatch.setattr(sync_module, "_MAX_VALIDATE_RESPONSE_BYTES", 500)
    truncated = sync_module._apply_validate_response_limit(
        {"items": [{"item_id": f"item-{index}", "status": "different", "differing_paths": ["x" * 150]} for index in range(3)]}
    )

    assert truncated["response_truncated"] is True
    assert truncated["returned_item_count"] == 1
    assert truncated["omitted_item_count"] == 2
    assert truncated["warnings"] == ["Returned 1 of 3 validation item results to stay within MCP response limits."]

    monkeypatch.setattr(sync_module, "_MAX_VALIDATE_RESPONSE_BYTES", 1)
    fully_reduced = sync_module._apply_validate_response_limit(
        {
            "items": [
                {
                    "item_id": "pipe3",
                    "status": "different",
                    "differing_paths": ["conf"],
                    "source": {"blob": "x" * 1000},
                    "target": {"blob": "y" * 1000},
                    "extra": "z" * 1000,
                }
            ]
        }
    )

    assert fully_reduced["response_truncated"] is True
    assert fully_reduced["returned_item_count"] == 0
    assert fully_reduced["omitted_item_count"] == 1


def test_apply_validate_response_limit_can_exhaust_truncation_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    """The final truncation loop should also support keeping every summary item."""
    estimates = iter([2, 0, 0])
    monkeypatch.setattr(sync_module, "_MAX_VALIDATE_RESPONSE_BYTES", 1)

    def _estimate_json_size_bytes(_payload: dict[str, Any]) -> int:
        return next(estimates)

    monkeypatch.setattr(sync_module, "_estimate_json_size_bytes", _estimate_json_size_bytes)

    result = sync_module._apply_validate_response_limit(
        {
            "items": [
                {"item_id": "one", "status": "different", "differing_paths": []},
                {"item_id": "two", "status": "different", "differing_paths": []},
            ]
        }
    )

    assert result["response_truncated"] is False
    assert result["returned_item_count"] == 2
    assert result["omitted_item_count"] == 0
    assert result["warnings"] == []


def test_index_items_skips_entries_without_ids() -> None:
    """Indexing should ignore resources that do not include id or groupId."""
    assert sync_module._index_items([{"id": "one"}, {"name": "skip"}, {"groupId": "three"}]) == {
        "one": {"id": "one"},
        "three": {"groupId": "three"},
    }


def test_item_filter_supports_boolean_wildcards_regex_and_exclusions() -> None:
    """Item filters should support wildcard boolean expressions plus regex selectors."""
    predicate, details = sync_module._build_item_filter(
        item_id=None,
        item_pattern="oodp-* but not oodp-source-*",
        item_regex=r"^oodp-",
        exclude_item_pattern=None,
        exclude_item_regex=r"-tmp$",
        case_sensitive=False,
    )

    assert details == {
        "mode": "filtered",
        "case_sensitive": False,
        "item_pattern": "oodp-* but not oodp-source-*",
        "item_regex": r"^oodp-",
        "exclude_item_regex": r"-tmp$",
    }
    assert predicate("oodp-main")
    assert predicate("OODP-MAIN")
    assert not predicate("oodp-source-main")
    assert not predicate("oodp-main-tmp")
    assert not predicate("other-main")

    with pytest.raises(ValueError, match="cannot be combined"):
        sync_module._build_item_filter(
            item_id="one",
            item_pattern="two*",
            item_regex=None,
            exclude_item_pattern=None,
            exclude_item_regex=None,
            case_sensitive=False,
        )
    with pytest.raises(ValueError, match="unmatched"):
        sync_module._build_item_filter(
            item_id=None,
            item_pattern="(oodp-*",
            item_regex=None,
            exclude_item_pattern=None,
            exclude_item_regex=None,
            case_sensitive=False,
        )
    with pytest.raises(ValueError, match="Invalid item_regex"):
        sync_module._build_item_filter(
            item_id=None,
            item_pattern=None,
            item_regex="[",
            exclude_item_pattern=None,
            exclude_item_regex=None,
            case_sensitive=False,
        )


def test_compare_items_raw_bypasses_resource_canonicalization() -> None:
    """Raw comparisons should not depend on one resource kind's canonicalizer."""
    result = sync_module._compare_items(
        "raw",
        "user1",
        {"id": "user1", "size": 1},
        {"id": "user1", "size": 2},
    )

    assert result["status"] == "different"
    assert result["differing_paths"] == ["size"]


def test_compare_items_ignores_runtime_status_but_not_config_drift() -> None:
    """Config validation should exclude volatile runtime status metadata."""
    source = {"id": "in_tcp", "port": 10060, "status": {"timestamp": 1}}
    target = {"id": "in_tcp", "port": 10060, "status": {"timestamp": 2}}

    assert sync_module._compare_items("sources", "in_tcp", source, target)["status"] == "in_sync"

    target["port"] = 10061
    result = sync_module._compare_items("sources", "in_tcp", source, target)
    assert result["status"] == "different"
    assert result["differing_paths"] == ["port"]


def test_compare_items_include_payloads_modes() -> None:
    """include_payloads='different' should attach payloads only to differing items."""
    source = {"id": "in_tcp", "port": 10060}
    target_same = {"id": "in_tcp", "port": 10060}
    target_diff = {"id": "in_tcp", "port": 10061}

    in_sync_diff_only = sync_module._compare_items(
        "sources",
        "in_tcp",
        source,
        target_same,
        include_payloads="different",
    )
    assert in_sync_diff_only["status"] == "in_sync"
    assert "source" not in in_sync_diff_only
    assert "target" not in in_sync_diff_only

    diff_only = sync_module._compare_items(
        "sources",
        "in_tcp",
        source,
        target_diff,
        include_payloads="different",
    )
    assert diff_only["status"] == "different"
    assert diff_only["source"] == source
    assert diff_only["target"] == target_diff

    in_sync_all = sync_module._compare_items(
        "sources",
        "in_tcp",
        source,
        target_same,
        include_payloads=True,
    )
    assert in_sync_all["status"] == "in_sync"
    assert in_sync_all["source"] == source
    assert in_sync_all["target"] == target_same


def test_semantic_change_summary_classifies_config_paths_and_ignores_key_order() -> None:
    """Copy review summaries should separate true field changes from key-order churn."""
    source = {
        "id": "in_test",
        "type": "tcp",
        "enabled": True,
        "nested": {"added": "yes", "changed": 2},
    }
    target = {
        "nested": {"changed": 1, "removed": "yes"},
        "enabled": True,
        "type": "tcp",
        "id": "in_test",
    }

    summary = sync_module._semantic_change_summary("sources", source, target)

    assert summary == {
        "added_count": 1,
        "added_paths": ["nested.added"],
        "changed_count": 1,
        "changed_paths": ["nested.changed"],
        "removed_count": 1,
        "removed_paths": ["nested.removed"],
        "total_count": 3,
        "paths_truncated": False,
    }
    assert sync_module._semantic_change_summary("sources", source, dict(reversed(list(source.items()))))["total_count"] == 0


@pytest.mark.asyncio
async def test_maybe_get_item_returns_none_only_for_http_404(monkeypatch: pytest.MonkeyPatch) -> None:
    """Single-item lookup should translate HTTP 404 to None and re-raise other errors."""
    not_found = CriblControlPlaneError("missing", httpx.Response(404, text="missing"))
    direct_not_found = httpx.HTTPStatusError(
        "missing",
        request=httpx.Request("GET", "https://cribl.example/api/v1/m/default/lib/vars/missing"),
        response=httpx.Response(404, text="missing"),
    )
    server_error = CriblControlPlaneError("boom", httpx.Response(500, text="boom"))
    direct_server_error = httpx.HTTPStatusError(
        "boom",
        request=httpx.Request("GET", "https://cribl.example/api/v1/m/default/lib/vars/broken"),
        response=httpx.Response(500, text="boom"),
    )
    get_resource = AsyncMock(side_effect=[not_found, direct_not_found, server_error, direct_server_error])
    monkeypatch.setattr(sync_module, "get_resource", get_resource)

    resolved = cast("sync_module.ResolvedControlPlane", _resolved("target"))

    assert await sync_module._maybe_get_item(resolved, "groups", item_id="missing") is None
    assert await sync_module._maybe_get_item(resolved, "variables", item_id="missing") is None

    with pytest.raises(CriblControlPlaneError, match="boom"):
        await sync_module._maybe_get_item(resolved, "groups", item_id="broken")
    with pytest.raises(httpx.HTTPStatusError, match="boom"):
        await sync_module._maybe_get_item(resolved, "variables", item_id="broken")


def test_copy_error_helpers_include_status_codes_and_validate_target_group() -> None:
    """Copy error serialization should preserve HTTP status details when available."""
    error = CriblControlPlaneError("missing", httpx.Response(404, text="missing"))

    assert sync_module._serialize_copy_error(error) == {
        "type": "CriblControlPlaneError",
        "message": "missing",
        "status_code": 404,
    }
    assert sync_module._require_resolved_target_group_id("default") == "default"
    with pytest.raises(ValueError, match="resolved target group id is missing"):
        sync_module._require_resolved_target_group_id(None)


@pytest.mark.asyncio
async def test_resolved_security_uses_fresh_provider_when_available() -> None:
    """Direct-HTTP sync helpers should prefer a resolved client's fresh security provider."""
    fresh_security = Security(bearer_auth="fresh-token")
    resolved = SimpleNamespace(get_security=AsyncMock(return_value=fresh_security), security=Security(bearer_auth="old"))

    assert await resolve_optional_security(cast("ResolvedControlPlane", resolved)) is fresh_security
    resolved.get_security.assert_awaited_once()
    assert await resolve_optional_security(cast("ResolvedControlPlane", SimpleNamespace(security=None))) is None


@pytest.mark.asyncio
async def test_validate_resource_sync_collection_reports_differences(monkeypatch: pytest.MonkeyPatch) -> None:
    """Collection validation should classify in-sync, missing, and changed items."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    list_resource = AsyncMock(
        side_effect=[
            [
                {"id": "one", "type": "http"},
                {"id": "two", "type": "syslog"},
            ],
            [
                {"id": "one", "type": "syslog"},
                {"id": "three", "type": "http"},
            ],
        ]
    )
    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)

    result = await sync_module.validate_resource_sync(
        "sources",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
    )

    assert result["in_sync"] is False
    assert result["config_scope"] == "effective"
    assert result["counts"] == {
        "source": 2,
        "target": 2,
        "in_sync": 0,
        "different": 1,
        "missing_on_source": 1,
        "missing_on_target": 1,
    }
    statuses = {item["item_id"]: item["status"] for item in result["items"]}
    assert statuses == {
        "one": "different",
        "three": "missing_on_source",
        "two": "missing_on_target",
    }
    assert "source" not in result["items"][0]
    assert "target" not in result["items"][0]


@pytest.mark.asyncio
async def test_validate_resource_sync_filters_collection_with_boolean_pattern(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Collection validation should compare only IDs matched by item filters."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    list_resource = AsyncMock(
        side_effect=[
            [
                {"id": "sdpe-rest-main", "type": "http"},
                {"id": "sdpe-rest-test", "type": "http"},
                {"id": "other-rest-main", "type": "http"},
            ],
            [
                {"id": "sdpe-rest-main", "type": "http"},
                {"id": "sdpe-rest-extra", "type": "http"},
                {"id": "sdpe-rest-test", "type": "http"},
            ],
        ]
    )
    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)

    result = await sync_module.validate_resource_sync(
        "sources",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_pattern="sdpe-rest-* but not sdpe-rest-test",
    )

    assert result["item_selection"]["item_pattern"] == "sdpe-rest-* but not sdpe-rest-test"
    assert result["matched_count"] == 2
    assert result["counts"] == {
        "source": 1,
        "target": 2,
        "in_sync": 1,
        "different": 0,
        "missing_on_source": 1,
        "missing_on_target": 0,
    }
    assert {item["item_id"]: item["status"] for item in result["items"]} == {
        "sdpe-rest-extra": "missing_on_source",
        "sdpe-rest-main": "in_sync",
    }


@pytest.mark.asyncio
async def test_copy_resource_config_creates_missing_target_item(monkeypatch: pytest.MonkeyPatch) -> None:
    """Copy should create a missing target item and validate it afterward."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_item = {"id": "in_http", "type": "http", "port": 10080}
    get_resource = AsyncMock(return_value=source_item)
    create_resource = AsyncMock(return_value=[source_item])
    maybe_get_item = AsyncMock(side_effect=[None, source_item])

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "get_resource", get_resource)
    monkeypatch.setattr(sync_module, "create_resource", create_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)

    result = await sync_module.copy_resource_config(
        "sources",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_id="in_http",
    )

    assert result["created_count"] == 1
    assert result["updated_count"] == 0
    assert result["copied_count"] == 1
    assert result["items"][0]["action"] == "created"
    assert result["items"][0]["validation"]["status"] == "in_sync"
    create_resource.assert_awaited_once()


@pytest.mark.asyncio
async def test_copy_resource_config_appends_routes_when_requested(monkeypatch: pytest.MonkeyPatch) -> None:
    """Route copies can use append mode instead of replace mode."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    route_set: dict[str, object] = {
        "id": "default",
        "routes": [{"id": "r1", "name": "Route 1", "filter": "true"}],
        "comments": [],
        "groups": {},
    }
    get_resource = AsyncMock(return_value=route_set)
    maybe_get_item = AsyncMock(side_effect=[{"id": "default"}, route_set])
    append_resource = AsyncMock(return_value=[route_set])
    update_resource = AsyncMock()

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "get_resource", get_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "append_resource", append_resource)
    monkeypatch.setattr(sync_module, "update_resource", update_resource)

    result = await sync_module.copy_resource_config(
        "routes",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_id="default",
        append_routes=True,
    )

    assert result["appended_count"] == 1
    assert result["items"][0]["action"] == "appended"
    append_resource.assert_awaited_once()
    update_resource.assert_not_awaited()


@pytest.mark.asyncio
async def test_copy_resource_config_skips_existing_item_when_overwrite_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Existing targets should be skipped when overwrite is disabled."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_item = {"id": "pipe1", "conf": {"output": "default"}}
    get_resource = AsyncMock(return_value=source_item)
    maybe_get_item = AsyncMock(return_value={"id": "pipe1", "conf": {"output": "other"}})
    update_resource = AsyncMock()

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "get_resource", get_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "update_resource", update_resource)

    result = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_id="pipe1",
        overwrite=False,
        validate_after=False,
    )

    assert result["skipped_count"] == 1
    assert result["items"][0]["action"] == "skipped"
    update_resource.assert_not_awaited()


@pytest.mark.asyncio
async def test_copy_resource_config_continues_after_per_item_write_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed write for one item should not abort the rest of the copy batch."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_items = [
        {"id": "pipe1", "conf": {"output": "default"}},
        {"id": "pipe2", "conf": {"output": "default"}},
    ]
    list_resource = AsyncMock(side_effect=[source_items, []])
    maybe_get_item = AsyncMock()
    create_resource = AsyncMock(side_effect=[RuntimeError("target rejected pipe1"), [source_items[1]]])

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "create_resource", create_resource)

    result = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        validate_after=False,
    )

    assert result["copied_count"] == 1
    assert result["created_count"] == 1
    assert result["failed_count"] == 1
    assert result["items"] == [
        {
            "item_id": "pipe1",
            "action": "failed",
            "attempted_action": "create",
            "error": {
                "type": "RuntimeError",
                "message": "target rejected pipe1",
            },
        },
        {
            "item_id": "pipe2",
            "action": "created",
        },
    ]
    assert create_resource.await_count == 2
    maybe_get_item.assert_not_awaited()


@pytest.mark.asyncio
async def test_copy_resource_config_dry_run_filters_and_reports_planned_actions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dry-run copy should inspect targets and report planned actions without writes."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_items = [
        {"id": "oodp-main", "conf": {"output": "default"}},
        {"id": "oodp-extra", "conf": {"output": "default"}},
        {"id": "oodp-source-main", "conf": {"output": "default"}},
        {"id": "other-main", "conf": {"output": "default"}},
    ]
    list_resource = AsyncMock(side_effect=[source_items, [{"id": "oodp-extra", "conf": {"output": "old"}}]])
    maybe_get_item = AsyncMock()
    create_resource = AsyncMock()
    update_resource = AsyncMock()

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "create_resource", create_resource)
    monkeypatch.setattr(sync_module, "update_resource", update_resource)

    result = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_pattern="oodp-* but not oodp-source-*",
        dry_run=True,
    )

    assert result["dry_run"] is True
    assert result["matched_count"] == 2
    assert result["copied_count"] == 0
    assert result["planned_count"] == 2
    assert result["planned_created_count"] == 1
    assert result["planned_updated_count"] == 1
    assert result["items"] == [
        {"item_id": "oodp-main", "action": "would_create"},
        {
            "item_id": "oodp-extra",
            "action": "would_update",
            "semantic_changes": {
                "added_count": 0,
                "added_paths": [],
                "changed_count": 1,
                "changed_paths": ["conf.output"],
                "removed_count": 0,
                "removed_paths": [],
                "total_count": 1,
                "paths_truncated": False,
            },
        },
    ]
    create_resource.assert_not_awaited()
    update_resource.assert_not_awaited()
    maybe_get_item.assert_not_awaited()


@pytest.mark.asyncio
async def test_copy_resource_config_skips_semantically_identical_reordered_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An identical target with different dictionary order must not be rewritten."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_item = {"id": "in_test", "type": "tcp", "port": 10060}
    target_item = {"port": 10060, "type": "tcp", "id": "in_test"}
    list_resource = AsyncMock(side_effect=[[source_item], [target_item], [source_item], [target_item]])
    maybe_get_item = AsyncMock()
    update_resource = AsyncMock()
    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "update_resource", update_resource)

    planned = await sync_module.copy_resource_config(
        "sources",
        "source",
        "target",
        group_id="default",
        dry_run=True,
    )
    executed = await sync_module.copy_resource_config(
        "sources",
        "source",
        "target",
        group_id="default",
        expected_plan_sha256=planned["plan_sha256"],
    )

    assert planned["planned_count"] == 0
    assert planned["items"] == [
        {
            "item_id": "in_test",
            "action": "would_skip",
            "reason": "Target item is already semantically in sync.",
        }
    ]
    assert executed["copied_count"] == 0
    assert executed["items"][0]["action"] == "skipped"
    update_resource.assert_not_awaited()
    maybe_get_item.assert_not_awaited()


@pytest.mark.asyncio
async def test_copy_resource_config_executes_only_exact_reviewed_plan(monkeypatch: pytest.MonkeyPatch) -> None:
    """Copy execution should reject stale state and accept the exact dry-run digest."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_item = {"id": "pipe1", "conf": {"output": "default"}}
    list_resource = AsyncMock(side_effect=[[source_item], [], [source_item], [], [source_item], []])
    maybe_get_item = AsyncMock()
    create_resource = AsyncMock(return_value=[source_item])
    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "create_resource", create_resource)

    plan = await sync_module.copy_resource_config(
        "pipelines",
        "source",
        "target",
        group_id="default",
        dry_run=True,
        validate_after=False,
    )
    assert len(plan["plan_sha256"]) == 64

    with pytest.raises(ValueError, match="reviewed copy plan is stale"):
        await sync_module.copy_resource_config(
            "pipelines",
            "source",
            "target",
            group_id="default",
            dry_run=False,
            validate_after=False,
            expected_plan_sha256="stale",
        )
    create_resource.assert_not_awaited()

    result = await sync_module.copy_resource_config(
        "pipelines",
        "source",
        "target",
        group_id="default",
        dry_run=False,
        validate_after=False,
        expected_plan_sha256=plan["plan_sha256"],
    )
    assert result["executed_plan_sha256"] == plan["plan_sha256"]
    assert result["items"] == [{"item_id": "pipe1", "action": "created"}]
    create_resource.assert_awaited_once()
    maybe_get_item.assert_not_awaited()


@pytest.mark.asyncio
async def test_copy_resource_config_preserves_success_when_validation_lookup_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validation lookup failures should be reported per item without discarding a successful write."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_items = [
        {"id": "pipe1", "conf": {"output": "default"}},
        {"id": "pipe2", "conf": {"output": "default"}},
    ]
    list_resource = AsyncMock(side_effect=[source_items, [], RuntimeError("validation lookup failed")])
    create_resource = AsyncMock(side_effect=[[source_items[0]], [source_items[1]]])
    maybe_get_item = AsyncMock()

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)
    monkeypatch.setattr(sync_module, "create_resource", create_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)

    result = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
    )

    assert result["copied_count"] == 2
    assert result["failed_count"] == 0
    assert result["items"][0] == {
        "item_id": "pipe1",
        "action": "created",
        "validation_error": {
            "type": "RuntimeError",
            "message": "validation lookup failed",
        },
    }
    assert result["items"][1] == {
        "item_id": "pipe2",
        "action": "created",
        "validation_error": {
            "type": "RuntimeError",
            "message": "validation lookup failed",
        },
    }
    maybe_get_item.assert_not_awaited()


@pytest.mark.asyncio
async def test_copy_resource_config_validates_batch_with_same_list_shape_as_sync_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Batch validate_after should compare list-to-list shapes, not a source list to a target get."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_item = {
        "id": "source-sysinfo-one",
        "type": "system_metrics",
        "notifications": [{"id": "runtime-only-list-shape"}],
    }
    persisted_list_item = dict(source_item)
    list_resource = AsyncMock(side_effect=[[source_item], [], [persisted_list_item]])
    maybe_get_item = AsyncMock()
    create_resource = AsyncMock(return_value=[source_item])

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "create_resource", create_resource)

    result = await sync_module.copy_resource_config(
        "sources",
        "golden.oak",
        "golden.oak.new",
        group_id="linux",
        item_pattern="source-sysinfo-*",
    )

    assert result["items"] == [
        {
            "item_id": "source-sysinfo-one",
            "action": "created",
            "validation": {
                "item_id": "source-sysinfo-one",
                "status": "in_sync",
                "differing_paths": [],
            },
        }
    ]
    assert list_resource.await_count == 3
    maybe_get_item.assert_not_awaited()


@pytest.mark.asyncio
async def test_validate_resource_sync_resolves_distinct_group_selectors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validation should resolve source and target group selectors independently."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    list_resource = AsyncMock(
        side_effect=[
            [{"id": "source-group-id", "description": "sandbox_appnode"}],
            [{"id": "default", "name": "default", "description": "Default Worker Group"}],
            [{"id": "cisco_asa", "conf": {"functions": []}}],
            [{"id": "cisco_asa", "conf": {"functions": []}}],
        ]
    )
    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)

    result = await sync_module.validate_resource_sync(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        group_id="sandbox_appnode",
        target_group_id="default",
    )

    assert result["in_sync"] is True
    assert result["group_id"] == "source-group-id"
    assert result["target_group_id"] == "default"
    assert result["source_group"] == {
        "selector": "sandbox_appnode",
        "id": "source-group-id",
        "matched_by": "description",
        "name": None,
        "description": "sandbox_appnode",
    }
    assert result["target_group"] == {
        "selector": "default",
        "id": "default",
        "matched_by": "id",
        "name": "default",
        "description": "Default Worker Group",
    }

    assert list_resource.await_args_list[2].kwargs["group_id"] == "source-group-id"
    assert list_resource.await_args_list[3].kwargs["group_id"] == "default"


@pytest.mark.asyncio
async def test_validate_resource_sync_single_item_reports_missing_on_both(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single-item validation should explicitly report when neither leader has the item."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    maybe_get_item = AsyncMock(side_effect=[None, None])

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)

    result = await sync_module.validate_resource_sync(
        "groups",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        item_id="missing-group",
    )

    assert result["in_sync"] is False
    assert result["items"] == [
        {
            "item_id": "missing-group",
            "status": "missing_on_both",
            "differing_paths": [],
        }
    ]


@pytest.mark.asyncio
async def test_validate_resource_sync_single_item_can_include_payloads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single-item validation can include canonicalized payloads when requested."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_item: dict[str, object] = {
        "id": "default",
        "description": "Source Group",
        "lookupDeployments": [],
        "type": "stream",
    }
    target_item: dict[str, object] = {
        "id": "default",
        "description": "Target Group",
        "lookupDeployments": [],
        "type": "stream",
    }
    maybe_get_item = AsyncMock(side_effect=[source_item, target_item])

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)

    result = await sync_module.validate_resource_sync(
        "groups",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        item_id="default",
        include_payloads=True,
    )

    assert result["items"][0]["status"] == "different"
    assert result["items"][0]["source"]["description"] == "Source Group"
    assert result["items"][0]["target"]["description"] == "Target Group"


@pytest.mark.asyncio
async def test_validate_resource_sync_diff_only_payloads_survive_large_in_sync_items(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """include_payloads='different' should omit in_sync payloads and preserve differing payloads past the limit."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    large_description = "x" * 2000
    source_items = [
        {"id": "same-1", "description": large_description, "lookupDeployments": [], "type": "stream"},
        {"id": "same-2", "description": large_description, "lookupDeployments": [], "type": "stream"},
        {"id": "changed-1", "description": "Source Group", "lookupDeployments": [], "type": "stream"},
    ]
    target_items = [
        {"id": "same-1", "description": large_description, "lookupDeployments": [], "type": "stream"},
        {"id": "same-2", "description": large_description, "lookupDeployments": [], "type": "stream"},
        {"id": "changed-1", "description": "Target Group", "lookupDeployments": [], "type": "stream"},
    ]

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", AsyncMock(side_effect=[source_items, target_items]))
    monkeypatch.setattr(sync_module, "_MAX_VALIDATE_RESPONSE_BYTES", 3000)

    diff_only_result = await sync_module.validate_resource_sync(
        "groups",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        include_payloads="different",
    )

    items_by_id = {item["item_id"]: item for item in diff_only_result["items"]}
    assert "warnings" not in diff_only_result
    assert "source" not in items_by_id["same-1"]
    assert "target" not in items_by_id["same-1"]
    assert "source" not in items_by_id["same-2"]
    assert "target" not in items_by_id["same-2"]
    assert items_by_id["changed-1"]["source"]["description"] == "Source Group"
    assert items_by_id["changed-1"]["target"]["description"] == "Target Group"

    monkeypatch.setattr(sync_module, "list_resource", AsyncMock(side_effect=[source_items, target_items]))
    monkeypatch.setattr(sync_module, "_MAX_VALIDATE_RESPONSE_BYTES", 100_000)

    full_payload_result = await sync_module.validate_resource_sync(
        "groups",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        include_payloads=True,
    )

    full_items_by_id = {item["item_id"]: item for item in full_payload_result["items"]}
    assert full_items_by_id["same-1"]["source"]["description"] == large_description
    assert full_items_by_id["same-1"]["target"]["description"] == large_description
    assert full_items_by_id["changed-1"]["source"]["description"] == "Source Group"
    assert full_items_by_id["changed-1"]["target"]["description"] == "Target Group"


@pytest.mark.asyncio
async def test_validate_resource_sync_truncates_large_collection_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Collection validation should trim oversized responses and report the truncation."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    list_resource = AsyncMock(
        side_effect=[
            [
                {"id": "group1", "description": "left", "lookupDeployments": [], "type": "stream"},
                {"id": "group2", "description": "left", "lookupDeployments": [], "type": "stream"},
                {"id": "group3", "description": "left", "lookupDeployments": [], "type": "stream"},
            ],
            [
                {"id": "group1", "description": "right", "lookupDeployments": [], "type": "stream"},
                {"id": "group2", "description": "right", "lookupDeployments": [], "type": "stream"},
                {"id": "group3", "description": "right", "lookupDeployments": [], "type": "stream"},
            ],
        ]
    )

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)
    monkeypatch.setattr(sync_module, "_MAX_VALIDATE_RESPONSE_BYTES", 450)

    result = await sync_module.validate_resource_sync(
        "groups",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
    )

    assert result["response_truncated"] is True
    assert result["returned_item_count"] < 3
    assert result["omitted_item_count"] > 0
    assert result["warnings"]
    assert all("source" not in item and "target" not in item for item in result["items"])


@pytest.mark.asyncio
async def test_copy_resource_config_resolves_target_group_selector_before_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Copy should resolve group selectors before reading and writing resources."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_item = {"id": "cisco_asa", "conf": {"output": "default"}}
    list_resource = AsyncMock(
        side_effect=[
            [{"id": "source-group-id", "description": "sandbox_appnode"}],
            [{"id": "default", "description": "Default Worker Group"}],
        ]
    )
    get_resource = AsyncMock(return_value=source_item)
    maybe_get_item = AsyncMock(side_effect=[None, source_item])
    create_resource = AsyncMock(return_value=[source_item])

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)
    monkeypatch.setattr(sync_module, "get_resource", get_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "create_resource", create_resource)

    result = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        group_id="sandbox_appnode",
        target_group_id="default",
        item_id="cisco_asa",
    )

    assert result["created_count"] == 1
    assert result["group_id"] == "source-group-id"
    assert result["target_group_id"] == "default"
    assert get_resource.await_args is not None
    assert create_resource.await_args is not None
    assert get_resource.await_args.kwargs["group_id"] == "source-group-id"
    assert create_resource.await_args.kwargs["group_id"] == "default"


@pytest.mark.asyncio
async def test_copy_resource_config_updates_existing_target_item(monkeypatch: pytest.MonkeyPatch) -> None:
    """Existing targets should be updated when overwrite is enabled."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_item: dict[str, Any] = {"id": "pipe1", "conf": {"functions": []}}
    get_resource = AsyncMock(return_value=source_item)
    maybe_get_item = AsyncMock(return_value={"id": "pipe1", "conf": {"functions": [{"id": "eval"}]}})
    update_resource = AsyncMock(return_value=[source_item])

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "get_resource", get_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "update_resource", update_resource)

    result = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_id="pipe1",
        validate_after=False,
    )

    assert result["updated_count"] == 1
    assert result["items"] == [
        {
            "item_id": "pipe1",
            "action": "updated",
            "semantic_changes": {
                "added_count": 0,
                "added_paths": [],
                "changed_count": 1,
                "changed_paths": ["conf.functions.length"],
                "removed_count": 0,
                "removed_paths": [],
                "total_count": 1,
                "paths_truncated": False,
            },
        }
    ]
    update_resource.assert_awaited_once()


@pytest.mark.asyncio
async def test_copy_resource_config_updates_product_scoped_group(monkeypatch: pytest.MonkeyPatch) -> None:
    """Product-scoped group copies should not attempt group selector resolution."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    source_group: dict[str, Any] = {"id": "default", "description": "Default", "lookupDeployments": [], "type": "stream"}
    get_resource = AsyncMock(return_value=source_group)
    maybe_get_item = AsyncMock(return_value={"id": "default", "description": "Old", "lookupDeployments": [], "type": "stream"})
    update_resource = AsyncMock(return_value=[source_group])

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "get_resource", get_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "update_resource", update_resource)

    result = await sync_module.copy_resource_config(
        "groups",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        item_id="default",
        validate_after=False,
    )

    assert result["updated_count"] == 1
    assert result["group_id"] is None
    assert result["target_group_id"] is None
    assert update_resource.await_args is not None
    assert update_resource.await_args.kwargs["product"] == ProductsCore.STREAM
    assert update_resource.await_args.kwargs["group_id"] is None


@pytest.mark.asyncio
async def test_copy_resource_config_reports_missing_route_target_as_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Routes require a target route set before copy can update or append them."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    route_set: dict[str, Any] = {"id": "default", "routes": [], "comments": [], "groups": {}}
    get_resource = AsyncMock(return_value=route_set)
    maybe_get_item = AsyncMock(return_value=None)

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "get_resource", get_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)

    result = await sync_module.copy_resource_config(
        "routes",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_id="default",
        validate_after=False,
    )

    assert result["unsupported_count"] == 1
    assert result["items"] == [
        {
            "item_id": "default",
            "action": "unsupported",
            "reason": "Routes require an existing target route set before they can be updated or appended.",
        }
    ]


@pytest.mark.asyncio
async def test_copy_resource_config_reports_generic_unsupported_create(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The generic unsupported-create path should remain stable for future specs."""

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield _resolved("source"), _resolved("target")

    def _supports(_action: object) -> bool:
        return False

    fake_spec = SimpleNamespace(scope="group", supports=_supports)
    route_set: dict[str, Any] = {"id": "default", "routes": [], "comments": [], "groups": {}}

    def _get_resource_spec(_kind: object) -> SimpleNamespace:
        return fake_spec

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "get_resource_spec", _get_resource_spec)
    monkeypatch.setattr(sync_module, "get_resource", AsyncMock(return_value=route_set))
    monkeypatch.setattr(sync_module, "_maybe_get_item", AsyncMock(return_value=None))

    result = await sync_module.copy_resource_config(
        "routes",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_id="default",
        validate_after=False,
    )

    assert result["unsupported_count"] == 1
    assert result["items"] == [
        {
            "item_id": "default",
            "action": "unsupported",
            "reason": "Create is not supported for resource kind 'routes'.",
        }
    ]


class _InFlightTracker:
    """Track current and peak concurrency for async operations in tests."""

    def __init__(self) -> None:
        self.current = 0
        self.peak = 0

    @asynccontextmanager
    async def track(self) -> AsyncGenerator[None]:
        self.current += 1
        self.peak = max(self.peak, self.current)
        try:
            yield
        finally:
            self.current -= 1


@pytest.mark.asyncio
async def test_copy_resource_config_batch_snapshot_and_bounded_parallel_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Batch copy should snapshot the target once, bound parallel writes, and preserve order."""
    source_resolved = _resolved("source")
    target_resolved = _resolved("target")

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield source_resolved, target_resolved

    item_count = 20
    delay_seconds = 0.025
    source_items = [{"id": f"pipe-{index:02d}", "conf": {"output": "default"}} for index in range(item_count)]
    persisted_items: list[dict[str, Any]] = []
    groups_tracker = _InFlightTracker()
    plan_lists_tracker = _InFlightTracker()
    writes_tracker = _InFlightTracker()
    target_plan_hydrate_flags: list[bool] = []

    async def _list_resource(
        client: object,
        kind: str,
        *,
        timeout_ms: int,
        product: ProductsCore | None = None,
        group_id: str | None = None,
        security: Security | None = None,
        hydrate_lookup_content: bool = False,
    ) -> list[dict[str, Any]]:
        if kind == "groups":
            async with groups_tracker.track():
                await asyncio.sleep(delay_seconds)
                return [{"id": "src-group" if client is source_resolved.client else "dst-group", "description": "Group"}]

        if client is target_resolved.client:
            if not target_plan_hydrate_flags:
                target_plan_hydrate_flags.append(hydrate_lookup_content)
                async with plan_lists_tracker.track():
                    await asyncio.sleep(delay_seconds)
                    return []
            await asyncio.sleep(delay_seconds)
            return list(persisted_items)

        async with plan_lists_tracker.track():
            await asyncio.sleep(delay_seconds)
            return list(source_items)

    async def _create_resource(
        _client: object,
        _kind: str,
        *,
        item: dict[str, Any],
        timeout_ms: int,
        product: ProductsCore | None = None,
        group_id: str | None = None,
        security: Security | None = None,
    ) -> list[dict[str, Any]]:
        async with writes_tracker.track():
            index = int(str(item["id"]).split("-")[1])
            await asyncio.sleep(delay_seconds * (1.0 + (item_count - index) * 0.005))
            persisted_items.append(item)
            return [item]

    maybe_get_item = AsyncMock()
    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", _list_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(sync_module, "create_resource", _create_resource)

    started = time.perf_counter()
    result = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        group_id="Group",
        target_group_id="Group",
    )
    elapsed = time.perf_counter() - started

    maybe_get_item.assert_not_awaited()
    assert target_plan_hydrate_flags == [False]
    assert groups_tracker.peak == 2
    assert plan_lists_tracker.peak == 2
    assert 1 < writes_tracker.peak <= sync_module._DEFAULT_COPY_CONCURRENCY
    assert writes_tracker.peak == sync_module._DEFAULT_COPY_CONCURRENCY
    assert result["created_count"] == item_count
    assert [item["item_id"] for item in result["items"]] == [item["id"] for item in source_items]
    assert all(item["validation"]["status"] == "in_sync" for item in result["items"])
    # Expected ~7 waves (1 group + 1 plan list + ceil(20/5)=4 write waves + 1 validation wave)
    # vs ~44 waves sequentially.
    assert elapsed < 15 * delay_seconds


@pytest.mark.asyncio
async def test_copy_resource_config_batch_lookups_overlaps_upload_and_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Batch lookup copies should overlap per-item upload PUT + write without changing _direct_write_resource."""
    source_resolved = SimpleNamespace(
        server_name="source",
        config=SimpleNamespace(timeout_ms=1000),
        client=object(),
        security=Security(bearer_auth="source-token"),
    )
    target_resolved = SimpleNamespace(
        server_name="target",
        config=SimpleNamespace(timeout_ms=1000),
        client=object(),
        security=Security(bearer_auth="target-token"),
    )

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield source_resolved, target_resolved

    source_lookups = [
        {"id": f"lookup-{index:02d}.csv", "_content": f"k,v\n{index},val\n", "_content_type": "text/csv"} for index in range(10)
    ]
    list_calls: list[tuple[str, bool]] = []
    uploads_tracker = _InFlightTracker()
    writes_tracker = _InFlightTracker()
    events: list[tuple[str, str]] = []

    async def _list_resource(
        client: object,
        _kind: str,
        *,
        timeout_ms: int,
        product: ProductsCore | None = None,
        group_id: str | None = None,
        security: Security | None = None,
        hydrate_lookup_content: bool = False,
    ) -> list[dict[str, Any]]:
        role = "source" if client is source_resolved.client else "target"
        list_calls.append((role, hydrate_lookup_content))
        return list(source_lookups) if role == "source" else []

    async def _upload_lookup_content(
        _client: object,
        *,
        item: dict[str, Any],
        timeout_ms: int,
        security: Security,
        group_id: str | None,
    ) -> str:
        async with uploads_tracker.track():
            events.append(("upload", str(item["id"])))
            await asyncio.sleep(0.02)
            return f"tmp-{item['id']}"

    async def _direct_request_json(
        _client: object,
        *,
        method: str,
        url: str,
        security: Security,
        timeout_ms: int,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        async with writes_tracker.track():
            assert method == "POST"
            assert json_body is not None
            events.append(("write", str(json_body["id"])))
            await asyncio.sleep(0.02)
            return {"items": [json_body]}

    maybe_get_item = AsyncMock()
    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", _list_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", maybe_get_item)
    monkeypatch.setattr(resource_actions_module, "_upload_lookup_content", _upload_lookup_content)
    monkeypatch.setattr(resource_actions_module, "_direct_request_json", _direct_request_json)
    monkeypatch.setattr(
        resource_actions_module,
        "_direct_collection_url",
        lambda _client, _spec, _group_id: "https://cribl.example/api/v1/m/default/system/lookups",
    )

    result = await sync_module.copy_resource_config(
        "lookups",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        validate_after=False,
    )

    maybe_get_item.assert_not_awaited()
    assert ("source", True) in list_calls
    assert ("target", False) in list_calls
    assert 1 < uploads_tracker.peak <= sync_module._DEFAULT_COPY_CONCURRENCY
    assert 1 < writes_tracker.peak <= sync_module._DEFAULT_COPY_CONCURRENCY
    assert result["created_count"] == 10
    assert [item["item_id"] for item in result["items"]] == [item["id"] for item in source_lookups]
    for lookup in source_lookups:
        lookup_id = str(lookup["id"])
        assert events.index(("upload", lookup_id)) < events.index(("write", lookup_id))


@pytest.mark.asyncio
async def test_validate_resource_sync_parallelizes_group_resolution_and_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_resource_sync should overlap group resolution and source/target reads."""
    source_resolved = _resolved("source")
    target_resolved = _resolved("target")

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield source_resolved, target_resolved

    in_flight_groups = 0
    peak_groups = 0
    in_flight_lists = 0
    peak_lists = 0
    in_flight_gets = 0
    peak_gets = 0

    async def _list_resource(
        client: object,
        kind: str,
        *,
        timeout_ms: int,
        product: ProductsCore | None = None,
        group_id: str | None = None,
        security: Security | None = None,
        hydrate_lookup_content: bool = False,
    ) -> list[dict[str, Any]]:
        nonlocal in_flight_groups, peak_groups, in_flight_lists, peak_lists
        if kind == "groups":
            in_flight_groups += 1
            peak_groups = max(peak_groups, in_flight_groups)
            try:
                await asyncio.sleep(0.02)
                if client is source_resolved.client:
                    return [{"id": "src-group", "description": "Source Group"}]
                return [{"id": "dst-group", "description": "Target Group"}]
            finally:
                in_flight_groups -= 1

        in_flight_lists += 1
        peak_lists = max(peak_lists, in_flight_lists)
        try:
            await asyncio.sleep(0.02)
            return [{"id": "pipe1", "conf": {"output": "default"}}]
        finally:
            in_flight_lists -= 1

    async def _maybe_get_item(
        resolved: SimpleNamespace,
        kind: str,
        *,
        item_id: str,
        product: ProductsCore | None = None,
        group_id: str | None = None,
        hydrate_lookup_content: bool = False,
    ) -> dict[str, Any]:
        nonlocal in_flight_gets, peak_gets
        in_flight_gets += 1
        peak_gets = max(peak_gets, in_flight_gets)
        try:
            await asyncio.sleep(0.02)
            return {"id": item_id, "conf": {"output": "default"}}
        finally:
            in_flight_gets -= 1

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", _list_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", _maybe_get_item)

    collection_result = await sync_module.validate_resource_sync(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        group_id="Source Group",
        target_group_id="Target Group",
    )
    single_result = await sync_module.validate_resource_sync(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        product=ProductsCore.STREAM,
        group_id="Source Group",
        target_group_id="Target Group",
        item_id="pipe1",
    )

    assert collection_result["in_sync"] is True
    assert single_result["in_sync"] is True
    assert peak_groups == 2
    assert peak_lists == 2
    assert peak_gets == 2


@pytest.mark.asyncio
async def test_copy_resource_config_single_item_parallel_read_and_target_error_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single-item copy should overlap source get and target inspect, isolating target errors."""
    source_resolved = _resolved("source")
    target_resolved = _resolved("target")

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield source_resolved, target_resolved

    in_flight_reads = 0
    peak_reads = 0
    source_item = {"id": "pipe1", "conf": {"output": "default"}}

    async def _get_resource(*_args: object, **_kwargs: object) -> dict[str, Any]:
        nonlocal in_flight_reads, peak_reads
        in_flight_reads += 1
        peak_reads = max(peak_reads, in_flight_reads)
        try:
            await asyncio.sleep(0.02)
            return source_item
        finally:
            in_flight_reads -= 1

    async def _maybe_get_item(*_args: object, **_kwargs: object) -> dict[str, Any] | None:
        nonlocal in_flight_reads, peak_reads
        in_flight_reads += 1
        peak_reads = max(peak_reads, in_flight_reads)
        try:
            await asyncio.sleep(0.02)
            return None
        finally:
            in_flight_reads -= 1

    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "get_resource", _get_resource)
    monkeypatch.setattr(sync_module, "_maybe_get_item", _maybe_get_item)

    dry_run_result = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_id="pipe1",
        dry_run=True,
    )
    assert peak_reads == 2
    assert dry_run_result["items"] == [{"item_id": "pipe1", "action": "would_create"}]

    monkeypatch.setattr(sync_module, "_maybe_get_item", AsyncMock(side_effect=RuntimeError("target read failed")))
    failed_plan = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        item_id="pipe1",
        dry_run=True,
    )
    assert failed_plan["failed_count"] == 1
    assert failed_plan["items"] == [
        {
            "item_id": "pipe1",
            "action": "failed",
            "attempted_action": "inspect_target",
            "error": {"type": "RuntimeError", "message": "target read failed"},
        }
    ]


@pytest.mark.asyncio
async def test_copy_resource_config_batch_target_list_failure_records_inspect_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Batch target list failures during planning should surface as per-item inspect errors."""
    source_resolved = _resolved("source")
    target_resolved = _resolved("target")

    @asynccontextmanager
    async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
        yield source_resolved, target_resolved

    source_items = [
        {"id": "pipe1", "conf": {"output": "default"}},
        {"id": "pipe2", "conf": {"output": "default"}},
    ]

    async def _list_resource(client: object, *_args: object, **_kwargs: object) -> list[dict[str, Any]]:
        if client is source_resolved.client:
            return source_items
        msg = "target collection unavailable"
        raise RuntimeError(msg)

    create_resource = AsyncMock()
    monkeypatch.setattr(sync_module, "connect_server_pair", _pair)
    monkeypatch.setattr(sync_module, "list_resource", _list_resource)
    monkeypatch.setattr(sync_module, "create_resource", create_resource)

    result = await sync_module.copy_resource_config(
        "pipelines",
        "golden.oak",
        "cribl.cloud",
        group_id="default",
        dry_run=False,
        validate_after=False,
    )

    assert result["failed_count"] == 2
    assert result["copied_count"] == 0
    assert result["items"] == [
        {
            "item_id": "pipe1",
            "action": "failed",
            "attempted_action": "inspect_target",
            "error": {"type": "RuntimeError", "message": "target collection unavailable"},
        },
        {
            "item_id": "pipe2",
            "action": "failed",
            "attempted_action": "inspect_target",
            "error": {"type": "RuntimeError", "message": "target collection unavailable"},
        },
    ]
    create_resource.assert_not_awaited()


@pytest.mark.asyncio
async def test_validate_resource_sync_reuses_shared_server_pair_and_resolved_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_resource_sync should skip reconnects and group lookups when shared inputs are provided."""
    source_resolved = cast("ResolvedControlPlane", _resolved("source"))
    target_resolved = cast("ResolvedControlPlane", _resolved("target"))
    resolved_source_group = sync_module.ResolvedGroupSelector(
        selector="Default Worker Group",
        group_id="default",
        matched_by="name",
        name="Default Worker Group",
        description="Primary stream workers",
    )
    resolved_target_group = sync_module.ResolvedGroupSelector(
        selector="Target Workers",
        group_id="target_default",
        matched_by="name",
        name="Target Workers",
        description="Secondary stream workers",
    )

    @asynccontextmanager
    async def _fail_pair(_source: str, _target: str) -> AsyncGenerator[tuple[ResolvedControlPlane, ResolvedControlPlane]]:
        msg = "connect_server_pair should not be called when server_pair is provided"
        raise AssertionError(msg)
        yield source_resolved, target_resolved

    resolve_calls: list[tuple[str, str | None]] = []

    async def _resolve_group(
        resolved: ResolvedControlPlane,
        *,
        selector: str | None,
        product: ProductsCore | None,
    ) -> sync_module.ResolvedGroupSelector:
        resolve_calls.append((resolved.server_name, selector))
        if resolved is source_resolved:
            return resolved_source_group
        return resolved_target_group

    list_resource = AsyncMock(return_value=[{"id": "pipe1", "conf": {"output": "default"}}])
    monkeypatch.setattr(sync_module, "connect_server_pair", _fail_pair)
    monkeypatch.setattr(sync_module, "_resolve_group_selector", _resolve_group)
    monkeypatch.setattr(sync_module, "list_resource", list_resource)

    result = await sync_module.validate_resource_sync(
        "pipelines",
        "source",
        "target",
        product=ProductsCore.STREAM,
        group_id="Default Worker Group",
        target_group_id="Target Workers",
        server_pair=(source_resolved, target_resolved),
        resolved_source_group=resolved_source_group,
        resolved_target_group=resolved_target_group,
    )

    assert resolve_calls == []
    assert result["in_sync"] is True
    assert result["group_id"] == "default"
    assert result["target_group_id"] == "target_default"
    assert result["source_group"] == resolved_source_group.as_dict()
    assert result["target_group"] == resolved_target_group.as_dict()

    # Partial pre-resolution should only look up the missing side.
    await sync_module.validate_resource_sync(
        "pipelines",
        "source",
        "target",
        product=ProductsCore.STREAM,
        group_id="Default Worker Group",
        target_group_id="Target Workers",
        server_pair=(source_resolved, target_resolved),
        resolved_source_group=resolved_source_group,
    )
    assert resolve_calls == [("target", "Target Workers")]

    resolve_calls.clear()
    await sync_module.validate_resource_sync(
        "pipelines",
        "source",
        "target",
        product=ProductsCore.STREAM,
        group_id="Default Worker Group",
        target_group_id="Target Workers",
        server_pair=(source_resolved, target_resolved),
        resolved_target_group=resolved_target_group,
    )
    assert resolve_calls == [("source", "Default Worker Group")]


@pytest.mark.asyncio
async def test_copy_resource_config_reuses_shared_server_pair_and_resolved_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """copy_resource_config should reuse shared clients and pre-resolved group selectors."""
    source_resolved = cast("ResolvedControlPlane", _resolved("source"))
    target_resolved = cast("ResolvedControlPlane", _resolved("target"))
    resolved_source_group = sync_module.ResolvedGroupSelector(
        selector="default",
        group_id="default",
        matched_by="id",
        name="Default Worker Group",
    )
    resolved_target_group = sync_module.ResolvedGroupSelector(
        selector="target_default",
        group_id="target_default",
        matched_by="id",
        name="Target Worker Group",
    )

    @asynccontextmanager
    async def _fail_pair(_source: str, _target: str) -> AsyncGenerator[tuple[ResolvedControlPlane, ResolvedControlPlane]]:
        msg = "connect_server_pair should not be called when server_pair is provided"
        raise AssertionError(msg)
        yield source_resolved, target_resolved

    resolve_group = AsyncMock(side_effect=AssertionError("_resolve_group_selector should not be called"))

    async def _list_resource(client: object, *_args: object, **_kwargs: object) -> list[dict[str, Any]]:
        if client is source_resolved.client:
            return [{"id": "pipe1", "conf": {"output": "default"}}]
        return []

    create_resource = AsyncMock()
    monkeypatch.setattr(sync_module, "connect_server_pair", _fail_pair)
    monkeypatch.setattr(sync_module, "_resolve_group_selector", resolve_group)
    monkeypatch.setattr(sync_module, "list_resource", _list_resource)
    monkeypatch.setattr(sync_module, "create_resource", create_resource)

    result = await sync_module.copy_resource_config(
        "pipelines",
        "source",
        "target",
        product=ProductsCore.STREAM,
        group_id="default",
        target_group_id="target_default",
        validate_after=False,
        server_pair=(source_resolved, target_resolved),
        resolved_source_group=resolved_source_group,
        resolved_target_group=resolved_target_group,
    )

    assert result["copied_count"] == 1
    assert result["group_id"] == "default"
    assert result["target_group_id"] == "target_default"
    assert result["source_group"] == resolved_source_group.as_dict()
    assert result["target_group"] == resolved_target_group.as_dict()
    resolve_group.assert_not_awaited()
    create_resource.assert_awaited_once()
