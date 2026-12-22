"""Unit tests for cross-leader copy and sync validation helpers."""

import asyncio
import math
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
from fastmcp import Client
from fastmcp.exceptions import ToolError
from pydantic import TypeAdapter, ValidationError

import snc_cribl_mcp.operations.resource_actions as resource_actions_module
import snc_cribl_mcp.operations.sync as sync_module
from snc_cribl_mcp.client.cribl_client import ResolvedControlPlane, resolve_optional_security
from snc_cribl_mcp.operations.common import match_groups, normalize_group_text, select_group_match
from snc_cribl_mcp.server import app as mcp_app
from snc_cribl_mcp.tools.params import ExcludeItemPattern, ExcludeItemRegex, ItemPattern, ItemRegex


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


def test_apply_validate_response_limit_matches_linear_scan_across_boundaries(monkeypatch: pytest.MonkeyPatch) -> None:
    """Binary search truncation should match linear prefix scanning across boundary sizes."""
    total_items = 25
    items = [
        {
            "item_id": f"item-{index:02d}",
            "status": "different",
            "differing_paths": [f"conf.field_{index}", "conf.shared"],
        }
        for index in range(total_items)
    ]
    response: dict[str, Any] = {
        "resource": "pipelines",
        "warnings": ["Existing warning."],
        "items": items,
    }

    def _linear_reference(payload: dict[str, Any], max_bytes: int) -> dict[str, Any]:
        adjusted = dict(payload)
        adjusted_items = [dict(item) for item in payload["items"]]
        adjusted["items"] = adjusted_items
        warnings = list(payload.get("warnings", []))
        if sync_module._estimate_json_size_bytes(adjusted) <= max_bytes:
            return adjusted
        base_response = {key: value for key, value in adjusted.items() if key != "items"}
        kept: list[dict[str, Any]] = []
        for item in adjusted_items:
            candidate_items = [*kept, item]
            candidate_count = len(candidate_items)
            candidate = {
                **base_response,
                "items": candidate_items,
                "response_truncated": True,
                "returned_item_count": candidate_count,
                "omitted_item_count": total_items - candidate_count,
                "warnings": [
                    *warnings,
                    f"Returned {candidate_count} of {total_items} validation item results to stay within MCP response limits.",
                ],
            }
            if sync_module._estimate_json_size_bytes(candidate) > max_bytes:
                break
            kept = candidate_items
        omitted = total_items - len(kept)
        adjusted["items"] = kept
        adjusted["response_truncated"] = omitted > 0
        adjusted["returned_item_count"] = len(kept)
        adjusted["omitted_item_count"] = omitted
        if omitted > 0:
            warnings.append(
                f"Returned {len(kept)} of {total_items} validation item results to stay within MCP response limits."
            )
        adjusted["warnings"] = warnings
        return adjusted

    def _candidate_size(count: int) -> int:
        return sync_module._estimate_json_size_bytes(
            {
                "resource": "pipelines",
                "items": items[:count],
                "response_truncated": True,
                "returned_item_count": count,
                "omitted_item_count": total_items - count,
                "warnings": [
                    "Existing warning.",
                    f"Returned {count} of {total_items} validation item results to stay within MCP response limits.",
                ],
            }
        )

    boundary_limits = [1, sync_module._estimate_json_size_bytes(response)]
    for count in (1, 9, 10, 11, 24):
        exact = _candidate_size(count)
        boundary_limits.extend([exact - 1, exact, exact + 1])

    for limit in boundary_limits:
        monkeypatch.setattr(sync_module, "_MAX_VALIDATE_RESPONSE_BYTES", limit)
        assert sync_module._apply_validate_response_limit(response) == _linear_reference(response, limit)


def test_apply_validate_response_limit_uses_logarithmic_probes_and_single_summarization_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Large truncation should probe O(log N) sizes and summarize each item at most once."""
    item_count = 1000
    response: dict[str, Any] = {
        "resource": "pipelines",
        "items": [
            {
                "item_id": f"item-{index:04d}",
                "status": "different",
                "differing_paths": ["conf.functions[0].conf.expression"],
                "extra": "drop-me",
            }
            for index in range(item_count)
        ],
    }

    limit = 60_000
    monkeypatch.setattr(sync_module, "_MAX_VALIDATE_RESPONSE_BYTES", limit)

    real_estimate = sync_module._estimate_json_size_bytes
    real_summarize = sync_module._summarize_validation_item
    estimate_calls = 0
    summarize_calls = 0

    def _counting_estimate(payload: dict[str, Any]) -> int:
        nonlocal estimate_calls
        estimate_calls += 1
        return real_estimate(payload)

    def _counting_summarize(item: dict[str, Any]) -> dict[str, Any]:
        nonlocal summarize_calls
        summarize_calls += 1
        return real_summarize(item)

    monkeypatch.setattr(sync_module, "_estimate_json_size_bytes", _counting_estimate)
    monkeypatch.setattr(sync_module, "_summarize_validation_item", _counting_summarize)

    result = sync_module._apply_validate_response_limit(response)

    assert result["response_truncated"] is True
    assert 0 < result["returned_item_count"] < item_count
    assert result["omitted_item_count"] == item_count - result["returned_item_count"]
    assert real_estimate(result) <= limit
    # 1 initial check + 1 post-summarization check + at most ceil(log2(N + 1)) binary search probes.
    assert estimate_calls <= math.ceil(math.log2(item_count + 1)) + 2
    assert summarize_calls == item_count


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
    """Copy error serialization should preserve HTTP status details while sanitizing raw bodies."""
    error = CriblControlPlaneError("missing", httpx.Response(404, text="missing"))

    assert sync_module._serialize_copy_error(error) == {
        "type": "CriblControlPlaneError",
        "message": "Cribl API error (HTTP 404 Not Found)",
        "status_code": 404,
    }
    assert sync_module._require_resolved_target_group_id("default") == "default"
    with pytest.raises(ValueError, match="resolved target group id is missing"):
        sync_module._require_resolved_target_group_id(None)


async def test_resolved_security_uses_fresh_provider_when_available() -> None:
    """Direct-HTTP sync helpers should prefer a resolved client's fresh security provider."""
    fresh_security = Security(bearer_auth="fresh-token")
    resolved = SimpleNamespace(get_security=AsyncMock(return_value=fresh_security), security=Security(bearer_auth="old"))

    assert await resolve_optional_security(cast("ResolvedControlPlane", resolved)) is fresh_security
    resolved.get_security.assert_awaited_once()
    assert await resolve_optional_security(cast("ResolvedControlPlane", SimpleNamespace(security=None))) is None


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
    target_plan_listed = False

    async def _list_resource(
        client: object,
        kind: str,
        *,
        timeout_ms: int,
        product: ProductsCore | None = None,
        group_id: str | None = None,
        security: Security | None = None,
    ) -> list[dict[str, Any]]:
        nonlocal target_plan_listed
        if kind == "groups":
            async with groups_tracker.track():
                await asyncio.sleep(delay_seconds)
                return [{"id": "src-group" if client is source_resolved.client else "dst-group", "description": "Group"}]

        if client is target_resolved.client:
            if not target_plan_listed:
                target_plan_listed = True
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
    assert target_plan_listed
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
    list_calls: list[str] = []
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
    ) -> list[dict[str, Any]]:
        role = "source" if client is source_resolved.client else "target"
        list_calls.append(role)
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

    async def _hydrate(_client: object, *, item: dict[str, Any], **_kwargs: object) -> dict[str, Any]:
        return item

    monkeypatch.setattr(sync_module, "_hydrate_lookup_content", _hydrate)
    monkeypatch.setattr(resource_actions_module, "_upload_lookup_content", _upload_lookup_content)
    monkeypatch.setattr(resource_actions_module, "direct_request_json", _direct_request_json)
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
    assert "source" in list_calls
    assert "target" in list_calls
    assert 1 < uploads_tracker.peak <= sync_module._DEFAULT_COPY_CONCURRENCY
    assert 1 < writes_tracker.peak <= sync_module._DEFAULT_COPY_CONCURRENCY
    assert result["created_count"] == 10
    assert [item["item_id"] for item in result["items"]] == [item["id"] for item in source_lookups]
    for lookup in source_lookups:
        lookup_id = str(lookup["id"])
        assert events.index(("upload", lookup_id)) < events.index(("write", lookup_id))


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


@pytest.mark.parametrize(
    ("pattern", "matching_id", "non_matching_id", "case_sensitive"),
    [
        (r"^oodp-[a-z0-9_-]+$", "oodp-stream_01", "other-stream_01", True),
        (r"^(prod|prod-edge|stage)-(stream|edge)-[0-9]{1,3}$", "prod-edge-stream-12", "dev-stream-12", True),
        (r"^(prod-)?[a-z0-9_-]+$", "prod-app_1", "PROD-APP_1", True),
        (r"^(foo|bar)+$", "foobarfoo", "foobaz", True),
        (r"^(?:[a-z]x|[0-9]y)+$", "ax9y", "9x", True),
        (r"^(?:\da|\sb)+$", "1a b", "ab", True),
        (r"^(?i:oodp)-[a-z]+$", "OODP-main", "other-main", True),
        (r"^(?-i:(foo|FOO))+$", "fooFOO", "Foo", False),
        (r"^a{2}$", "aa", "aaa", True),
        (
            r"^" + ("a" * (sync_module.MAX_ITEM_REGEX_LENGTH - 2)) + r"$",
            "a" * (sync_module.MAX_ITEM_REGEX_LENGTH - 2),
            "b",
            True,
        ),
    ],
)
def test_regex_predicate_allows_safe_cribl_item_patterns(
    pattern: str,
    matching_id: str,
    non_matching_id: str,
    *,
    case_sensitive: bool,
) -> None:
    """Standard anchored, alternation, optional, and character-class regexes should continue working."""
    predicate = sync_module._regex_predicate(pattern, case_sensitive=case_sensitive, field_name="item_regex")

    assert predicate(matching_id)
    assert not predicate(non_matching_id)


@pytest.mark.parametrize(
    ("pattern", "expected_error", "case_sensitive"),
    [
        ("a" * (sync_module.MAX_ITEM_REGEX_LENGTH + 1), "at most 256 characters", True),
        (r"(a+)+$", "nested quantifiers", True),
        (r"(a*)*$", "nested quantifiers", True),
        (r"(a+){2,}$", "nested quantifiers", True),
        (r"([a-z]+)+$", "nested quantifiers", True),
        (r"(a?a)+$", "nested quantifiers", True),
        (r"(a{2,3})+$", "nested quantifiers", True),
        (r"(?>a+)+$", "nested quantifiers", True),
        (r"(a|a)+$", "empty or nullable alternation branches", True),
        (r"(a|aa)+$", "empty or nullable alternation branches", True),
        (r"(a|b|ab)+$", "overlapping alternation branches", True),
        (r"(.|a)+$", "overlapping alternation branches", True),
        (r"(foo|FOO)+$", "overlapping alternation branches", False),
        (r"([a-c]x|[b-d]y)+$", "overlapping alternation branches", True),
        (r"([A-C]x|[b-d]y)+$", "overlapping alternation branches", False),
        (r"([^x]a|ba)+$", "overlapping alternation branches", True),
        (r"(\da|5b)+$", "overlapping alternation branches", True),
        (r"(\Da|xb)+$", "overlapping alternation branches", True),
        (r"(^foo|foo)+$", "overlapping alternation branches", True),
        (r"((foo|bar)|baz)+$", "overlapping alternation branches", True),
        (r"(?i:(foo|FOO))+$", "overlapping alternation branches", True),
        (r"(a)\1", "backreferences", True),
        (r"(?P<x>a)(?P=x)", "backreferences", True),
        (r"(a)(?(1)b|c)", "backreferences", True),
        (r"(?=a)b", "lookaround assertions", True),
        (r"(?!a)b", "lookaround assertions", True),
        (r"(?<=a)b", "lookaround assertions", True),
        (r"(?<!a)b", "lookaround assertions", True),
    ],
)
def test_regex_predicate_rejects_backtracking_and_oversized_patterns(
    pattern: str,
    expected_error: str,
    *,
    case_sensitive: bool,
) -> None:
    """Oversized patterns and backtracking constructs should fail fast with guidance."""
    with pytest.raises(ValueError, match=expected_error) as exc_info:
        sync_module._regex_predicate(pattern, case_sensitive=case_sensitive, field_name="item_regex")

    assert "item_pattern" in str(exc_info.value)


def test_regex_tool_param_types_enforce_max_length() -> None:
    """ItemRegex and ExcludeItemRegex should enforce MAX_ITEM_REGEX_LENGTH and safety at schema validation."""
    max_len = sync_module.MAX_ITEM_REGEX_LENGTH
    for param_type in (ItemRegex, ExcludeItemRegex):
        adapter = TypeAdapter(param_type)
        assert adapter.validate_python(None) is None
        assert adapter.validate_python("a" * max_len) == "a" * max_len
        with pytest.raises(ValidationError, match="at most 256 characters"):
            adapter.validate_python("a" * (max_len + 1))
        with pytest.raises(ValidationError, match="must not be blank"):
            adapter.validate_python("   ")
        with pytest.raises(ValidationError, match="nested quantifiers"):
            adapter.validate_python("(a+)+$")


@pytest.mark.parametrize(
    ("item_regex", "exclude_item_regex"),
    [
        (r"(a+)+$", None),
        (None, r"(a+)+$"),
    ],
)
async def test_validate_resource_sync_rejects_backtracking_regex_without_stalling(
    monkeypatch: pytest.MonkeyPatch,
    item_regex: str | None,
    exclude_item_regex: str | None,
) -> None:
    """validate_resource_sync should fail fast on nested-quantifier regex filters before connecting."""
    connect_mock = AsyncMock(side_effect=AssertionError("connect_server_pair should not be called"))
    monkeypatch.setattr(sync_module, "connect_server_pair", connect_mock)

    started = time.perf_counter()
    with pytest.raises(ValueError, match="nested quantifiers"):
        await sync_module.validate_resource_sync(
            "groups",
            "leader_a",
            "leader_b",
            item_regex=item_regex,
            exclude_item_regex=exclude_item_regex,
        )
    elapsed = time.perf_counter() - started

    assert elapsed < 0.2


def test_wildcard_expression_valid_nested_precedence_and_negation_parity() -> None:
    """Valid nested wildcard expressions should preserve precedence, parity, and case sensitivity."""
    predicate, _ = sync_module._build_item_filter(
        item_id=None,
        item_pattern="(oodp-* or edge-*) and not (oodp-test-* or edge-tmp-*) and not not *prod*",
        item_regex=None,
        exclude_item_pattern="not not *-legacy",
        exclude_item_regex=None,
        case_sensitive=False,
    )

    assert predicate("OODP-prod-1")
    assert predicate("edge-prod-2")
    assert not predicate("oodp-test-prod-1")
    assert not predicate("edge-tmp-prod-2")
    assert not predicate("oodp-stage-1")
    assert not predicate("oodp-prod-legacy")

    # Precedence: not > and > or, plus triple negation parity and case sensitivity.
    case_pred, _ = sync_module._build_item_filter(
        item_id=None,
        item_pattern="alpha-* or beta-* and not not not beta-drop-*",
        item_regex=None,
        exclude_item_pattern=None,
        exclude_item_regex=None,
        case_sensitive=True,
    )
    assert case_pred("alpha-1")
    assert not case_pred("ALPHA-1")
    assert case_pred("beta-keep")
    assert not case_pred("beta-drop-1")

    # Boundary: exact MAX_ITEM_PATTERN_DEPTH parentheses and chained not operators are accepted.
    max_depth = sync_module.MAX_ITEM_PATTERN_DEPTH
    deep_parens = "(" * max_depth + "a*" + ")" * max_depth
    deep_parens_pred = sync_module._wildcard_expression_predicate(deep_parens, case_sensitive=False)
    assert deep_parens_pred("alpha")
    assert not deep_parens_pred("beta")

    even_nots = "not " * max_depth + "a*"
    even_nots_pred = sync_module._wildcard_expression_predicate(even_nots, case_sensitive=False)
    assert even_nots_pred("alpha")
    assert not even_nots_pred("beta")

    odd_nots = "not " * (max_depth - 1) + "a*"
    odd_nots_pred = sync_module._wildcard_expression_predicate(odd_nots, case_sensitive=False)
    assert not odd_nots_pred("alpha")
    assert odd_nots_pred("beta")


@pytest.mark.parametrize("field_name", ["item_pattern", "exclude_item_pattern"])
def test_wildcard_expression_rejects_oversized_length_tokens_and_depth(field_name: str) -> None:
    """Both item_pattern and exclude_item_pattern must enforce length, token, and nesting bounds."""
    max_len = sync_module.MAX_ITEM_PATTERN_LENGTH
    max_tokens = sync_module.MAX_ITEM_PATTERN_TOKENS
    max_depth = sync_module.MAX_ITEM_PATTERN_DEPTH

    def _call(expr: str) -> None:
        sync_module._build_item_filter(
            item_id=None,
            item_pattern=expr if field_name == "item_pattern" else None,
            item_regex=None,
            exclude_item_pattern=expr if field_name == "exclude_item_pattern" else None,
            exclude_item_regex=None,
            case_sensitive=False,
        )

    # Exact max length succeeds; max_len + 1 fails without echoing the huge expression.
    _call("a" * max_len)
    oversized = "a" * (max_len + 1)
    with pytest.raises(ValueError, match=rf"{field_name} must be at most {max_len} characters\.") as len_exc:
        _call(oversized)
    assert oversized not in str(len_exc.value)

    # Exact max tokens succeeds; max_tokens + 1 fails.
    exact_tokens_expr = " ".join(["a"] * max_tokens)
    _call(exact_tokens_expr)
    too_many_tokens = " ".join(["a"] * (max_tokens + 1))
    with pytest.raises(ValueError, match=rf"{field_name} must contain at most {max_tokens} tokens\.") as tok_exc:
        _call(too_many_tokens)
    assert too_many_tokens not in str(tok_exc.value)

    # Nesting depth > max_depth via parentheses (within token limit) fails with depth error.
    too_deep_parens = "(" * (max_depth + 1) + "a" + ")" * (max_depth + 1)
    with pytest.raises(ValueError, match=rf"{field_name} exceeds maximum nesting depth of {max_depth}\."):
        _call(too_deep_parens)

    # 350 nested parentheses rejects cleanly without RecursionError.
    with pytest.raises(ValueError, match=field_name):
        _call("(" * 350 + "a" + ")" * 350)

    # Nesting depth > max_depth via chained `not` (within token limit) fails with depth error.
    too_many_nots = "not " * (max_depth + 1) + "a"
    with pytest.raises(ValueError, match=rf"{field_name} exceeds maximum nesting depth of {max_depth}\."):
        _call(too_many_nots)

    # 1,000 chained `not` operators rejects cleanly without RecursionError.
    with pytest.raises(ValueError, match=field_name):
        _call("not " * 1000 + "a")

    # 1,000 flat `and` terms rejects cleanly without RecursionError.
    with pytest.raises(ValueError, match=field_name):
        _call(" and ".join(["a"] * 1000))


def test_wildcard_parser_flattens_long_and_or_chains_and_iterates_not_without_recursion_error() -> None:
    """Flattened combinators should evaluate 1,000 flat and/or terms in O(1) stack depth."""
    and_tokens = ["a"]
    for _ in range(999):
        and_tokens.extend(["and", "a"])
    and_predicate = sync_module._WildcardExpressionParser(and_tokens, case_sensitive=False).parse()
    assert and_predicate("a")
    assert not and_predicate("b")

    or_tokens = ["b"]
    for _ in range(998):
        or_tokens.extend(["or", "b"])
    or_tokens.extend(["or", "a"])
    or_predicate = sync_module._WildcardExpressionParser(or_tokens, case_sensitive=False).parse()
    assert or_predicate("a")
    assert not or_predicate("c")

    # Even when invoked directly with 1,000 `not` tokens, parser fails fast on depth without recursing.
    not_tokens = ["not"] * 1000 + ["a"]
    with pytest.raises(ValueError, match="maximum nesting depth"):
        sync_module._WildcardExpressionParser(not_tokens, case_sensitive=False).parse()


def test_wildcard_tool_param_types_enforce_max_length() -> None:
    """ItemPattern and ExcludeItemPattern should enforce MAX_ITEM_PATTERN_LENGTH at schema validation."""
    max_len = sync_module.MAX_ITEM_PATTERN_LENGTH
    for param_type in (ItemPattern, ExcludeItemPattern):
        adapter = TypeAdapter(param_type)
        assert adapter.validate_python(None) is None
        assert adapter.validate_python("a" * max_len) == "a" * max_len
        with pytest.raises(ValidationError, match=f"at most {max_len} characters"):
            adapter.validate_python("a" * (max_len + 1))


async def test_mcp_validate_resource_sync_rejects_deeply_nested_item_pattern_without_recursion_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FastMCP validate_resource_sync should reject 350 nested parentheses cleanly before connecting."""
    connect_mock = AsyncMock(side_effect=AssertionError("connect_server_pair should not be called"))
    monkeypatch.setattr(sync_module, "connect_server_pair", connect_mock)

    async with Client(mcp_app) as client:
        with pytest.raises(ToolError, match="item_pattern"):
            await client.call_tool(
                "validate_resource_sync",
                {
                    "resource_kind": "groups",
                    "source_server": "src-dummy",
                    "target_server": "dst-dummy",
                    "item_pattern": "(" * 350 + "a" + ")" * 350,
                },
            )

    connect_mock.assert_not_called()


async def test_validate_and_copy_reuse_supplied_server_pair_and_resolved_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Passing _server_pair and _resolved_groups should bypass connect_server_pair and group discovery."""
    source_resolved = SimpleNamespace(server_name="source", config=SimpleNamespace(timeout_ms=1000), client="src-client")
    target_resolved = SimpleNamespace(server_name="target", config=SimpleNamespace(timeout_ms=1000), client="dst-client")
    server_pair = (source_resolved, target_resolved)
    resolved_groups = (
        sync_module.ResolvedGroupSelector(selector="src-group", group_id="default", matched_by="name"),
        sync_module.ResolvedGroupSelector(selector="dst-group", group_id="default", matched_by="name"),
    )

    connect_mock = AsyncMock(side_effect=AssertionError("connect_server_pair should not be called"))
    resolve_mock = AsyncMock(side_effect=AssertionError("_resolve_group_selector should not be called"))
    list_mock = AsyncMock(return_value=[])
    monkeypatch.setattr(sync_module, "connect_server_pair", connect_mock)
    monkeypatch.setattr(sync_module, "_resolve_group_selector", resolve_mock)
    monkeypatch.setattr(sync_module, "list_resource", list_mock)

    val_result = await sync_module.validate_resource_sync(
        "sources",
        "source",
        "target",
        product=ProductsCore.STREAM,
        group_id="src-group",
        target_group_id="dst-group",
        _resolved_groups=resolved_groups,
        _server_pair=server_pair,  # ty: ignore[invalid-argument-type]
    )
    copy_result = await sync_module.copy_resource_config(
        "sources",
        "source",
        "target",
        product=ProductsCore.STREAM,
        group_id="src-group",
        target_group_id="dst-group",
        _resolved_groups=resolved_groups,
        _server_pair=server_pair,  # ty: ignore[invalid-argument-type]
    )

    assert val_result["in_sync"] is True
    assert val_result["source_group"]["matched_by"] == "name"
    assert copy_result["copied_count"] == 0
    assert copy_result["target_group"]["matched_by"] == "name"
    connect_mock.assert_not_called()
    resolve_mock.assert_not_called()
    assert list_mock.await_count == 4
