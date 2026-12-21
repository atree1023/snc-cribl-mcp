"""Helpers for listing configured sources across products and groups.

This module handles two types of sources:
1. Regular sources from `/api/v1/m/{group_id}/system/inputs` (via the SDK-owned HTTP client)
2. Collector sources from `/api/v1/m/{group_id}/lib/jobs` (via the SDK collectors API)

Collector sources are saved jobs of type ``collection`` that pull data from
external systems like S3, REST APIs, databases, and other upstreams.
"""

import asyncio
import contextlib
from collections.abc import Awaitable, Callable, Sequence
from functools import partial
from typing import Any, cast

from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.productscore import ProductsCore
from fastmcp import Context

from .common import (
    CollectionContext,
    ProductResult,
    build_group_entry,
    build_success_result,
    collect_items_via_sdk,
    discover_product_group_ids,
)
from .lossless_api import collect_connectors

type CollectorListMethod = Callable[..., Awaitable[Any]]


class UnsupportedCollectorsSdkError(RuntimeError):
    """Raised when the installed SDK lacks collector listing support."""


async def collect_product_sources(
    client: CriblControlPlane,
    *,
    product: ProductsCore,
    timeout_ms: int,
    ctx: Context,
    group_id: str | None = None,
) -> ProductResult:
    """Fetch all configured sources for all groups of a product.

    This function discovers product groups once, short-circuits immediately when
    the product is unavailable, fails validation, or has no matching groups, and
    otherwise collects both regular sources (from /system/inputs) and collector
    sources (from /lib/jobs) concurrently before merging them.

    Args:
        client: The Cribl Control Plane client.
        product: The product type (Stream or Edge).
        timeout_ms: Request timeout in milliseconds.
        ctx: FastMCP context for logging.
        group_id: Optional exact group/fleet id (case-insensitive) to collect from; None collects every group.

    Returns:
        Standard result dictionary with grouped source items. Each group contains
        both regular sources and collector sources.

    """
    coll_ctx = CollectionContext(
        client=client,
        product=product,
        timeout_ms=timeout_ms,
        ctx=ctx,
        resource_type="sources",
        group_id=group_id,
    )

    discovery = await discover_product_group_ids(coll_ctx)
    if discovery.early_result is not None:
        return discovery.early_result

    collector_list_method = _require_collectors_list_method(client)
    group_ids = discovery.group_ids or []

    regular_task = asyncio.create_task(
        collect_items_via_sdk(
            coll_ctx,
            partial(collect_connectors, client, kind="sources"),
            group_ids=group_ids,
        )
    )
    collector_task = asyncio.create_task(
        _collect_collector_sources(
            coll_ctx,
            collector_list_method=collector_list_method,
            group_ids=group_ids,
        )
    )

    try:
        regular_result = await regular_task
    except BaseException:
        if not collector_task.done():
            collector_task.cancel()
        with contextlib.suppress(BaseException):
            await collector_task
        raise

    try:
        collector_result = await collector_task
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - graceful degradation on collector failure
        await ctx.warning(f"Failed to fetch collector sources: {exc}; returning regular sources only.")
        return regular_result

    return _merge_source_results(regular_result, collector_result)


async def _collect_collector_sources(
    coll_ctx: CollectionContext,
    *,
    collector_list_method: CollectorListMethod,
    group_ids: Sequence[str],
) -> ProductResult:
    """Collect collector sources for all groups of a product via the SDK.

    Args:
        coll_ctx: Collection context with client, product, timeout, ctx.
        collector_list_method: Group-scoped SDK method used to list collector jobs.
        group_ids: Pre-discovered group IDs for the product.

    Returns:
        Standard result dictionary with grouped collector items.

    """
    collector_ctx = CollectionContext(
        client=coll_ctx.client,
        product=coll_ctx.product,
        timeout_ms=coll_ctx.timeout_ms,
        ctx=coll_ctx.ctx,
        resource_type="collector_sources",
        group_id=coll_ctx.group_id,
    )

    result = await collect_items_via_sdk(
        collector_ctx,
        collector_list_method,
        group_ids=group_ids,
    )

    # Keep only collector jobs in case the upstream endpoint includes non-collector saved jobs.
    if result.get("status") == "ok" and "groups" in result:
        filtered_groups: list[dict[str, Any]] = []
        for group in result["groups"]:
            items = group.get("items", [])
            collector_items = filter_collector_jobs(items)
            filtered_groups.append(
                build_group_entry(
                    group["group_id"],
                    collector_items,
                    reported_count=len(collector_items),
                )
            )
        result["groups"] = filtered_groups
        result["total_count"] = sum(g.get("count", 0) for g in filtered_groups)

    return result


def filter_collector_jobs(jobs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter a list of jobs to include only collector sources.

    Args:
        jobs: List of raw job dictionaries from the API.

    Returns:
        List of jobs where type is 'collection'.

    """
    return [job for job in jobs if job.get("type") == "collection"]


def _require_collectors_list_method(client: CriblControlPlane) -> CollectorListMethod:
    """Return the collector list method or fail fast on unsupported SDK versions."""
    collectors = getattr(client, "collectors", None)
    list_async = getattr(collectors, "list_async", None)
    if not callable(list_async):
        msg = (
            "Installed cribl-control-plane SDK does not expose client.collectors.list_async. "
            "snc_cribl_mcp requires cribl-control-plane>=0.11.0."
        )
        raise UnsupportedCollectorsSdkError(msg)
    return cast("CollectorListMethod", list_async)


def _merge_source_results(
    regular_result: ProductResult,
    collector_result: ProductResult,
) -> ProductResult:
    """Merge regular sources and collector sources into a single result.

    Args:
        regular_result: Result from regular sources collection.
        collector_result: Result from collector sources collection.

    Returns:
        Merged result with both regular and collector sources per group.

    """
    if regular_result.get("status") != "ok":
        # Regular source failures must remain visible; collectors are only supplementary.
        return regular_result

    if collector_result.get("status") != "ok":
        return regular_result

    collector_by_group: dict[str, list[dict[str, Any]]] = {}
    for group in collector_result.get("groups", []):
        group_id = group.get("group_id")
        if group_id:
            collector_by_group[group_id] = group.get("items", [])

    merged_groups: list[dict[str, Any]] = []
    seen_group_ids: set[str] = set()

    for group in regular_result.get("groups", []):
        group_id = group.get("group_id")
        seen_group_ids.add(group_id)

        regular_items = group.get("items", [])
        collector_items = collector_by_group.get(group_id, [])

        combined_items = regular_items + collector_items
        merged_groups.append(
            build_group_entry(
                group_id,
                combined_items,
                reported_count=len(combined_items),
            )
        )

    for group_id, items in collector_by_group.items():
        if group_id not in seen_group_ids:
            merged_groups.append(build_group_entry(group_id, items, reported_count=len(items)))

    return build_success_result(merged_groups)


__all__ = ["collect_product_sources"]
