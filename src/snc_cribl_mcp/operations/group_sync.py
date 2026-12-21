"""Workflow helpers for replicating whole worker groups and Edge fleets."""

import asyncio
from collections.abc import AsyncGenerator, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Literal, cast

from cribl_control_plane.models.productscore import ProductsCore

from ..client.cribl_client import ResolvedControlPlane, connect_to_server
from .resource_actions import ResourceKind
from .sync import ResolvedGroupSelector, _resolve_group_selector, copy_resource_config, validate_resource_sync

_DEFAULT_VALIDATE_CONCURRENCY = 4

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


async def _resolve_group_id(server: str, selector: str, product: ProductsCore) -> str:
    """Resolve a group selector on one configured leader."""
    async with connect_to_server(server) as resolved_server:
        resolved = await _resolve_group_selector(resolved_server, selector=selector, product=product)
        return resolved.group_id


async def _resolve_target_group_id(
    target_server: str,
    *,
    target_group: str | None,
    source_group_id: str,
    product: ProductsCore,
) -> str:
    """Resolve the target group id used for group-level compatibility checks."""
    if target_group is None:
        return source_group_id
    return await _resolve_group_id(target_server, target_group, product)


_DEFAULT_RESOLVE_GROUP_ID = _resolve_group_id
_DEFAULT_RESOLVE_TARGET_GROUP_ID = _resolve_target_group_id


def _uses_custom_group_resolvers() -> bool:
    """Return whether unit tests replaced the legacy group-id resolution seams."""
    return (
        _resolve_group_id is not _DEFAULT_RESOLVE_GROUP_ID or _resolve_target_group_id is not _DEFAULT_RESOLVE_TARGET_GROUP_ID
    )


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
    source_group_id: str
    target_group_id: str
    include_group_settings: bool
    kinds: tuple[GroupContentKind, ...]
    server_pair: tuple[ResolvedControlPlane, ResolvedControlPlane] | None = None
    resolved_source_group: ResolvedGroupSelector | None = None
    resolved_target_group: ResolvedGroupSelector | None = None
    target_group_error: Exception | None = None


@asynccontextmanager
async def _open_group_sync_context(
    source_server: str,
    target_server: str,
    *,
    product: ProductsCore,
    source_group: str,
    target_group: str | None,
    content_kinds: Iterable[str] | None,
    include_group_settings: bool,
    resolve_target_eagerly: bool,
) -> AsyncGenerator[_GroupSyncContext]:
    """Open shared leader clients and resolve group selectors for a workflow."""
    kinds = _coerce_content_kinds(content_kinds)
    if _uses_custom_group_resolvers():
        yield await _prepare_group_sync(
            source_server,
            target_server,
            product=product,
            source_group=source_group,
            target_group=target_group,
            content_kinds=kinds,
            include_group_settings=include_group_settings,
        )
        return

    async with connect_to_server(source_server) as source, connect_to_server(target_server) as target:
        resolved_source_group, resolved_target_group, target_group_error = await _resolve_shared_groups(
            source,
            target,
            product=product,
            source_group=source_group,
            target_group=target_group,
            include_group_settings=include_group_settings,
            has_content_kinds=bool(kinds),
            resolve_target_eagerly=resolve_target_eagerly,
        )
        source_group_id = resolved_source_group.group_id
        effective_target_group = target_group or source_group_id
        resolved_target_group_id = (
            resolved_target_group.group_id
            if include_group_settings and target_group is not None and resolved_target_group is not None
            else effective_target_group
        )
        yield _GroupSyncContext(
            source_server=source_server,
            target_server=target_server,
            product=product,
            source_group_selector=source_group,
            target_group_selector=effective_target_group,
            source_group_id=source_group_id,
            target_group_id=resolved_target_group_id,
            include_group_settings=include_group_settings,
            kinds=kinds,
            server_pair=(source, target),
            resolved_source_group=resolved_source_group,
            resolved_target_group=resolved_target_group,
            target_group_error=target_group_error,
        )


async def _resolve_shared_groups(
    source: ResolvedControlPlane,
    target: ResolvedControlPlane,
    *,
    product: ProductsCore,
    source_group: str,
    target_group: str | None,
    include_group_settings: bool,
    has_content_kinds: bool,
    resolve_target_eagerly: bool,
) -> tuple[ResolvedGroupSelector, ResolvedGroupSelector | None, Exception | None]:
    """Resolve source and optional target group selectors once per leader."""
    require_explicit_target = include_group_settings and target_group is not None
    if require_explicit_target:
        resolved_source, resolved_target = await asyncio.gather(
            _resolve_group_selector(source, selector=source_group, product=product),
            _resolve_group_selector(target, selector=target_group, product=product),
        )
        return resolved_source, resolved_target, None

    resolved_source = await _resolve_group_selector(source, selector=source_group, product=product)
    if not resolve_target_eagerly or not has_content_kinds:
        return resolved_source, None, None

    effective_target_group = target_group or resolved_source.group_id
    try:
        resolved_target = await _resolve_group_selector(target, selector=effective_target_group, product=product)
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - preserve per-section error isolation when target group is missing
        return resolved_source, None, exc
    return resolved_source, resolved_target, None


async def _prepare_group_sync(
    source_server: str,
    target_server: str,
    *,
    product: ProductsCore,
    source_group: str,
    target_group: str | None,
    content_kinds: Iterable[str] | None,
    include_group_settings: bool,
) -> _GroupSyncContext:
    """Resolve source/target group identifiers and validate requested content kinds."""
    source_group_id = await _resolve_group_id(source_server, source_group, product)
    effective_target_group = target_group or source_group_id
    resolved_target_group_id = (
        await _resolve_target_group_id(
            target_server,
            target_group=target_group,
            source_group_id=source_group_id,
            product=product,
        )
        if include_group_settings
        else effective_target_group
    )
    kinds = _coerce_content_kinds(content_kinds)
    return _GroupSyncContext(
        source_server=source_server,
        target_server=target_server,
        product=product,
        source_group_selector=source_group,
        target_group_selector=effective_target_group,
        source_group_id=source_group_id,
        target_group_id=resolved_target_group_id,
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


def _build_section_error(context: _GroupSyncContext, kind: GroupContentKind, exc: Exception) -> dict[str, Any]:
    """Build the standardized per-section validation error payload."""
    return {
        "resource_kind": kind,
        "scope": "group",
        "source_server": context.source_server,
        "target_server": context.target_server,
        "product": context.product.value,
        "group_id": context.source_group_id,
        "target_group_id": context.target_group_selector,
        "in_sync": False,
        "error": {
            "type": type(exc).__name__,
            "message": str(exc),
        },
    }


def _shared_sync_kwargs(
    context: _GroupSyncContext,
    *,
    include_groups: bool,
    resolved_target_group: ResolvedGroupSelector | None = None,
) -> dict[str, Any]:
    """Return optional shared client/group kwargs when running on a shared connection pair."""
    if context.server_pair is None:
        return {}
    kwargs: dict[str, Any] = {"server_pair": context.server_pair}
    if include_groups:
        kwargs["resolved_source_group"] = context.resolved_source_group
        kwargs["resolved_target_group"] = (
            resolved_target_group if resolved_target_group is not None else context.resolved_target_group
        )
    return kwargs


async def _validate_content_section(
    context: _GroupSyncContext,
    kind: GroupContentKind,
    *,
    include_payloads: bool,
    semaphore: asyncio.Semaphore,
) -> dict[str, Any]:
    """Validate one group-scoped content kind under a concurrency semaphore."""
    if context.target_group_error is not None:
        return _build_section_error(context, kind, context.target_group_error)
    async with semaphore:
        try:
            return await validate_resource_sync(
                cast("ResourceKind", kind),
                context.source_server,
                context.target_server,
                product=context.product,
                group_id=context.source_group_id,
                target_group_id=context.target_group_selector,
                include_payloads=include_payloads,
                **_shared_sync_kwargs(context, include_groups=True),
            )
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - report per-section validation failures
            return _build_section_error(context, kind, exc)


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
    async with _open_group_sync_context(
        source_server,
        target_server,
        product=product,
        source_group=source_group,
        target_group=target_group,
        content_kinds=content_kinds,
        include_group_settings=include_group_settings,
        resolve_target_eagerly=False,
    ) as context:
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
                **_shared_sync_kwargs(context, include_groups=False),
            )

        resolved_target_group = context.resolved_target_group
        if context.server_pair is not None and context.kinds and resolved_target_group is None:
            resolved_target_group = await _resolve_group_selector(
                context.server_pair[1],
                selector=context.target_group_selector,
                product=product,
            )

        content_results: dict[str, dict[str, Any]] = {}
        content_kwargs = _shared_sync_kwargs(context, include_groups=True, resolved_target_group=resolved_target_group)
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
                **content_kwargs,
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
    async with _open_group_sync_context(
        source_server,
        target_server,
        product=product,
        source_group=source_group,
        target_group=target_group,
        content_kinds=content_kinds,
        include_group_settings=include_group_settings,
        resolve_target_eagerly=True,
    ) as context:
        semaphore = asyncio.Semaphore(_DEFAULT_VALIDATE_CONCURRENCY)
        group_result: dict[str, Any] | None = None
        validate_group_settings = False
        if context.include_group_settings:
            if not _group_level_target_supported(context.source_group_id, context.target_group_id):
                group_result = {
                    "in_sync": False,
                    "error": "Group-level validation to a different target group id is not supported yet.",
                }
            else:
                validate_group_settings = True

        async def _validate_group_section() -> dict[str, Any]:
            async with semaphore:
                return await validate_resource_sync(
                    "groups",
                    source_server,
                    target_server,
                    product=product,
                    item_id=context.source_group_id,
                    include_payloads=include_payloads,
                    **_shared_sync_kwargs(context, include_groups=False),
                )

        content_coros = [
            _validate_content_section(
                context,
                kind,
                include_payloads=include_payloads,
                semaphore=semaphore,
            )
            for kind in context.kinds
        ]
        if validate_group_settings:
            gathered = await asyncio.gather(_validate_group_section(), *content_coros)
            group_result = gathered[0]
            content_list = gathered[1:]
        else:
            content_list = list(await asyncio.gather(*content_coros))

        content_results = dict(zip(context.kinds, content_list, strict=True))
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
