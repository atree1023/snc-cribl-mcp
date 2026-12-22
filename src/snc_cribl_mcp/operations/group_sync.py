"""Workflow helpers for replicating whole worker groups and Edge fleets."""

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Any, Literal, cast

from cribl_control_plane.models.productscore import ProductsCore

from ..client.cribl_client import ResolvedControlPlane, connect_server_pair
from .common import gather_bounded
from .resource_actions import ResourceKind
from .sync import ResolvedGroupSelector, _resolve_group_selector, copy_resource_config, validate_resource_sync
from .validation_errors import sanitize_exception_message

type GroupContentKind = Literal[
    "breakers",
    "destinations",
    "lookups",
    "pipelines",
    "routes",
    "sources",
    "variables",
]

DEFAULT_GROUP_CONTENT_KINDS: tuple[GroupContentKind, ...] = (
    "variables",
    "breakers",
    "lookups",
    "destinations",
    "pipelines",
    "sources",
    "routes",
)

_GROUP_VALIDATION_CONCURRENCY = 4


def _coerce_content_kinds(kinds: Iterable[str] | None) -> tuple[GroupContentKind, ...]:
    """Validate requested group content kinds."""
    if kinds is None:
        return DEFAULT_GROUP_CONTENT_KINDS
    supported = set(DEFAULT_GROUP_CONTENT_KINDS)
    coerced: list[GroupContentKind] = []
    for kind in kinds:
        normalized = kind.strip()
        if normalized not in supported:
            msg = f"Unsupported group content kind '{kind}'. Supported kinds: {', '.join(DEFAULT_GROUP_CONTENT_KINDS)}."
            raise ValueError(msg)
        coerced.append(normalized)
    return tuple(dict.fromkeys(coerced))


def _group_level_target_supported(source_group_id: str, target_group_id: str) -> bool:
    """Return whether group-level copy can use the existing resource helper."""
    return target_group_id == source_group_id


@dataclass(frozen=True, slots=True)
class _GroupSyncContext:
    """Resolved group selectors, IDs, and content kinds for group sync workflows."""

    source_server: str
    target_server: str
    product: ProductsCore
    source_group_selector: str
    target_group_selector: str
    source: ResolvedGroupSelector
    target: ResolvedGroupSelector | None
    include_group_settings: bool
    kinds: tuple[GroupContentKind, ...]

    @property
    def source_group_id(self) -> str:
        return self.source.group_id

    @property
    def target_group_id(self) -> str:
        return self.target.group_id if self.target else self.target_group_selector


async def _prepare_group_sync(
    source_server: str,
    target_server: str,
    *,
    server_pair: tuple[ResolvedControlPlane, ResolvedControlPlane],
    product: ProductsCore,
    source_group: str,
    target_group: str | None,
    content_kinds: Iterable[str] | None,
    include_group_settings: bool,
) -> _GroupSyncContext:
    """Resolve source/target group identifiers and validate requested content kinds."""
    kinds = _coerce_content_kinds(content_kinds)
    source_client, target_client = server_pair
    # Replication can create a missing target, so avoid requiring its existence
    # unless a separate selector needs checking for group-level compatibility.
    if target_group is not None and include_group_settings:
        source, target = await asyncio.gather(
            _resolve_group_selector(source_client, selector=source_group, product=product),
            _resolve_group_selector(target_client, selector=target_group, product=product),
        )
    else:
        source = await _resolve_group_selector(source_client, selector=source_group, product=product)
        target = None
    effective_target_group = target_group or source.group_id
    return _GroupSyncContext(
        source_server=source_server,
        target_server=target_server,
        product=product,
        source_group_selector=source_group,
        target_group_selector=effective_target_group,
        source=source,
        target=target,
        include_group_settings=include_group_settings,
        kinds=kinds,
    )


def _build_group_sync_response_header(context: _GroupSyncContext) -> dict[str, Any]:
    """Build shared metadata fields for group config replication and validation responses."""
    return {
        "resource_kind": "group_config",
        "source_server": context.source_server,
        "target_server": context.target_server,
        "product": context.product.value,
        "source_group_selector": context.source_group_selector,
        "target_group_selector": context.target_group_selector,
        "group_id": context.source_group_id,
        "target_group_id": context.target_group_id,
        "include_group_settings": context.include_group_settings,
        "content_kinds": list(context.kinds),
    }


async def replicate_group_config(
    source_server: str,
    target_server: str,
    *,
    product: ProductsCore,
    source_group: str,
    target_group: str | None = None,
    content_kinds: Iterable[str] | None = None,
    include_group_settings: bool = True,
    overwrite: bool = True,
    validate_after: bool = True,
    append_routes: bool = False,
) -> dict[str, Any]:
    """Replicate a worker group or Edge fleet plus its group-scoped content."""
    async with connect_server_pair(source_server, target_server) as server_pair:
        _source_client, target_client = server_pair
        context = await _prepare_group_sync(
            source_server,
            target_server,
            server_pair=server_pair,
            product=product,
            source_group=source_group,
            target_group=target_group,
            content_kinds=content_kinds,
            include_group_settings=include_group_settings,
        )

        group_result: dict[str, Any] | None = None
        if context.include_group_settings:
            if not _group_level_target_supported(context.source_group_id, context.target_group_id):
                msg = (
                    "Copying group-level settings to a different target group id is not supported yet. "
                    "Use the same group id or set include_group_settings=false."
                )
                raise ValueError(msg)
            group_result = await copy_resource_config(
                "groups",
                source_server,
                target_server,
                product=product,
                item_id=context.source_group_id,
                overwrite=overwrite,
                validate_after=validate_after,
                _server_pair=server_pair,
            )

        content_results: dict[str, dict[str, Any]] = {}
        if context.kinds:
            target = context.target or await _resolve_group_selector(
                target_client,
                selector=context.target_group_selector,
                product=product,
            )
            context = replace(context, target=target)
            resolved_groups = (context.source, target)
            for kind in context.kinds:
                content_results[kind] = await copy_resource_config(
                    cast("ResourceKind", kind),
                    source_server,
                    target_server,
                    product=product,
                    group_id=context.source_group_id,
                    target_group_id=context.target_group_selector,
                    overwrite=overwrite,
                    validate_after=validate_after,
                    append_routes=append_routes if kind == "routes" else False,
                    _resolved_groups=resolved_groups,
                    _server_pair=server_pair,
                )

    return {
        **_build_group_sync_response_header(context),
        "group_result": group_result,
        "content_results": content_results,
        "copied_count": (group_result or {}).get("copied_count", 0)
        + sum(result.get("copied_count", 0) for result in content_results.values()),
        "failed_count": (group_result or {}).get("failed_count", 0)
        + sum(result.get("failed_count", 0) for result in content_results.values()),
        "skipped_count": (group_result or {}).get("skipped_count", 0)
        + sum(result.get("skipped_count", 0) for result in content_results.values()),
        "unsupported_count": (group_result or {}).get("unsupported_count", 0)
        + sum(result.get("unsupported_count", 0) for result in content_results.values()),
    }


def _validation_error(context: _GroupSyncContext, kind: GroupContentKind, exc: Exception) -> dict[str, Any]:
    """Report failed sections without discarding the rest of the validation."""
    return {
        "resource_kind": kind,
        "scope": "group",
        "source_server": context.source_server,
        "target_server": context.target_server,
        "product": context.product.value,
        "group_id": context.source_group_id,
        "target_group_id": context.target_group_id,
        "in_sync": False,
        "error": {"type": type(exc).__name__, "message": sanitize_exception_message(exc)},
    }


async def _validate_group_settings_section(
    context: _GroupSyncContext,
    *,
    server_pair: tuple[ResolvedControlPlane, ResolvedControlPlane],
    include_payloads: bool,
) -> dict[str, Any] | None:
    """Validate group-level settings when enabled and supported."""
    if not context.include_group_settings:
        return None
    if not _group_level_target_supported(context.source_group_id, context.target_group_id):
        return {
            "in_sync": False,
            "error": "Group-level validation to a different target group id is not supported yet.",
        }
    return await validate_resource_sync(
        "groups",
        context.source_server,
        context.target_server,
        product=context.product,
        item_id=context.source_group_id,
        include_payloads=include_payloads,
        _server_pair=server_pair,
    )


async def _validate_content_sections(
    context: _GroupSyncContext,
    *,
    server_pair: tuple[ResolvedControlPlane, ResolvedControlPlane],
    include_payloads: bool,
) -> tuple[_GroupSyncContext, dict[str, dict[str, Any]]]:
    """Resolve the target group once if needed and validate requested content kinds concurrently."""
    if not context.kinds:
        return context, {}
    _source_client, target_client = server_pair
    try:
        target = context.target or await _resolve_group_selector(
            target_client,
            selector=context.target_group_selector,
            product=context.product,
        )
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - one failed lookup affects every section
        return context, {kind: _validation_error(context, kind, exc) for kind in context.kinds}

    resolved_context = replace(context, target=target)
    resolved_groups = (resolved_context.source, target)

    async def _validate_one(kind: GroupContentKind) -> dict[str, Any]:
        try:
            return await validate_resource_sync(
                cast("ResourceKind", kind),
                resolved_context.source_server,
                resolved_context.target_server,
                product=resolved_context.product,
                group_id=resolved_context.source_group_selector,
                target_group_id=resolved_context.target_group_selector,
                include_payloads=include_payloads,
                _resolved_groups=resolved_groups,
                _server_pair=server_pair,
            )
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - preserve successful sections
            return _validation_error(resolved_context, kind, exc)

    results = await gather_bounded(
        (_validate_one(kind) for kind in resolved_context.kinds),
        max_concurrency=_GROUP_VALIDATION_CONCURRENCY,
    )
    return resolved_context, dict(zip(resolved_context.kinds, results, strict=True))


async def validate_group_config_sync(
    source_server: str,
    target_server: str,
    *,
    product: ProductsCore,
    source_group: str,
    target_group: str | None = None,
    content_kinds: Iterable[str] | None = None,
    include_group_settings: bool = True,
    include_payloads: bool = False,
) -> dict[str, Any]:
    """Validate a whole worker group or Edge fleet across leaders."""
    async with connect_server_pair(source_server, target_server) as server_pair:
        context = await _prepare_group_sync(
            source_server,
            target_server,
            server_pair=server_pair,
            product=product,
            source_group=source_group,
            target_group=target_group,
            content_kinds=content_kinds,
            include_group_settings=include_group_settings,
        )
        group_result, (context, content_results) = await asyncio.gather(
            _validate_group_settings_section(
                context,
                server_pair=server_pair,
                include_payloads=include_payloads,
            ),
            _validate_content_sections(
                context,
                server_pair=server_pair,
                include_payloads=include_payloads,
            ),
        )

    sections = list(([group_result] if group_result is not None else []) + list(content_results.values()))
    return {
        **_build_group_sync_response_header(context),
        "in_sync": all(result.get("in_sync") is True for result in sections),
        "group_result": group_result,
        "content_results": content_results,
    }


__all__ = [
    "DEFAULT_GROUP_CONTENT_KINDS",
    "GroupContentKind",
    "replicate_group_config",
    "validate_group_config_sync",
]
