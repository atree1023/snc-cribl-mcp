"""Common utilities for Cribl operations modules.

This module contains shared collection, serialization, pagination, and error
handling helpers used across the Cribl operations modules.

Collection Strategies:
    - SDK / Adapter Collection (collect_items_via_sdk): Accepts either a native
      Cribl Control Plane SDK list method (when it returns complete, lossless
      resource data, such as ``client.collectors.list_async``) or a lossless
      HTTP adapter (such as ``collect_connectors`` or ``collect_pipelines``)
      matching the ``server_url`` and ``timeout_ms`` keyword signature.
    - HTTP Collection (collect_items_via_http): Use when no SDK list method
      exists for a resource endpoint or when generated SDK models/validation
      omit or alter stored fields and no shared adapter is used. Uses direct
      HTTP calls with explicit authentication header management.
"""

import asyncio
import inspect
import logging
import unicodedata
from collections.abc import Awaitable, Callable, Iterable, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any, Literal, cast
from urllib.parse import quote, unquote

import httpx
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.errors import CriblControlPlaneError, ResponseValidationError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Context
from pydantic import ValidationError

from ..client.cribl_client import ResolvedControlPlane, resolve_security, sdk_http_client
from .redaction import redact_sensitive_text
from .redaction import sanitize_exception_message as sanitize_persisted_exception_message
from .validation_errors import (
    SDKValidationError,
    report_response_validation_error,
    sanitize_exception_message,
)

logger = logging.getLogger("snc_cribl_mcp.operations.common")

DEFAULT_MAX_CONCURRENCY = 8
HTTP_NOT_FOUND = 404
MAX_ERROR_MESSAGE_CHARS = 2000
_DEFAULT_PAGE_LIMIT = 50
_MAX_PAGE_LIMIT = 250
_MISSING = object()
_FORBIDDEN_PATH_SEGMENT_CHARS = frozenset("/\\?#")

type GroupEntry = dict[str, Any]
type GroupMatchField = Literal["description", "id", "name"]
type ProductResult = dict[str, Any]
# CollectorFunc is used by tools/common.py for collector function signatures
type CollectorFunc = Callable[..., Awaitable[dict[str, Any]]]


@dataclass(frozen=True, slots=True)
class CollectionContext:
    """Context for collecting items from Cribl API.

    Groups related parameters to reduce function argument counts.
    """

    client: CriblControlPlane
    product: ProductsCore
    timeout_ms: int
    ctx: Context
    resource_type: str
    # Exact group/fleet id (case-insensitive) to collect from; None collects every group.
    group_id: str | None = None


def _close_unstarted_coroutine(awaitable: object) -> None:
    """Close a coroutine that has not started so cancellation avoids warnings."""
    if inspect.iscoroutine(awaitable) and inspect.getcoroutinestate(awaitable) == inspect.CORO_CREATED:
        awaitable.close()


async def gather_bounded[T](
    awaitables: Iterable[Awaitable[T]],
    *,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    semaphore: asyncio.Semaphore | None = None,
) -> list[T]:
    """Run awaitables concurrently under a shared or default semaphore cap.

    Preserves the input order of ``awaitables``. Pass a pre-created ``semaphore``
    so nested fan-outs share one permit pool rather than multiplying concurrency.
    Acquire permits only around leaf I/O coroutines, never around outer
    coordinator coroutines that await nested bounded calls.
    """
    pending = list(awaitables)
    if semaphore is None and max_concurrency < 1:
        for awaitable in pending:
            _close_unstarted_coroutine(awaitable)
        msg = "max_concurrency must be at least 1."
        raise ValueError(msg)
    if not pending:
        return []

    effective_semaphore = semaphore if semaphore is not None else asyncio.Semaphore(max_concurrency)

    async def _run_bounded(awaitable: Awaitable[T]) -> T:
        try:
            async with effective_semaphore:
                return await awaitable
        except BaseException:
            _close_unstarted_coroutine(awaitable)
            raise

    tasks = [asyncio.create_task(_run_bounded(awaitable)) for awaitable in pending]
    try:
        return list(await asyncio.gather(*tasks))
    except BaseException:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


def serialize_model(obj: object) -> dict[str, Any]:
    """Serialize a Pydantic model to JSON-compatible dict, excluding Nones.

    Args:
        obj: A Pydantic model instance with a `model_dump` method.

    Returns:
        JSON-serializable dictionary representation of the model.
        Returns empty dict if serialization fails.

    """
    model_dump = getattr(obj, "model_dump", None)
    if callable(model_dump):
        try:
            return model_dump(mode="json", exclude_none=True)
        except (TypeError, ValueError) as exc:
            logger.warning(
                "Failed to serialize model %s: %s",
                type(obj).__name__,
                exc,
            )
            return {}
    return {}


def exception_detail(exc: BaseException) -> str:
    """Return a non-empty, sanitized, operator-facing exception description.

    Delegates to ``sanitize_exception_message`` so SDK validation errors,
    upstream HTTP bodies, and transport exceptions never expose raw secrets
    or collapse into a blank MCP error.
    """
    return sanitize_exception_message(exc)


def build_bounded_error_payload(exc: Exception) -> dict[str, Any]:
    """Return a bounded, sanitized structured error payload with optional status code."""
    if isinstance(exc, (ResponseValidationError, ValidationError)):
        # Request 4 extra characters so the ellipsis added by sanitize_exception_message
        # falls past MAX_ERROR_MESSAGE_CHARS when slicing the bounded message.
        sanitized = redact_sensitive_text(sanitize_exception_message(exc, max_length=MAX_ERROR_MESSAGE_CHARS + 4))
    else:
        sanitized = sanitize_persisted_exception_message(exc)
    truncated = len(sanitized) > MAX_ERROR_MESSAGE_CHARS
    message = sanitized[:MAX_ERROR_MESSAGE_CHARS] if truncated else sanitized
    payload: dict[str, Any] = {
        "type": type(exc).__name__,
        "message": message,
    }
    if truncated:
        payload["message_truncated"] = True
    for status_code in (
        getattr(exc, "status_code", None),
        getattr(getattr(exc, "raw_response", None), "status_code", None),
        getattr(getattr(exc, "response", None), "status_code", None),
    ):
        if isinstance(status_code, int) and not isinstance(status_code, bool):
            payload["status_code"] = status_code
            break
    return payload


def coerce_limit(limit: int | None) -> int:
    """Return a bounded page limit (default 50, max 250)."""
    if limit is None or limit < 1:
        return _DEFAULT_PAGE_LIMIT
    return min(limit, _MAX_PAGE_LIMIT)


def coerce_cursor(cursor: str | None) -> int:
    """Return a non-negative integer cursor offset."""
    if cursor is None:
        return 0
    try:
        parsed = int(cursor)
    except ValueError:
        return 0
    return max(parsed, 0)


def as_dict(value: object) -> dict[str, Any] | None:
    """Return a string-keyed dictionary when the value is a dict."""
    if isinstance(value, dict):
        return cast("dict[str, Any]", value)
    return None


def join_path(prefix: str, suffix: str) -> str:
    """Join nested diff segments into a dotted path."""
    return suffix if not prefix else f"{prefix}.{suffix}"


def extract_item_id(item: dict[str, Any]) -> str | None:
    """Return the canonical item id from a serialized resource."""
    value = item.get("id") or item.get("groupId")
    return str(value) if value is not None else None


def require_security(security: Security | None, *, message: str) -> Security:
    """Return direct-HTTP security or raise ValueError with the given message."""
    if security is None:
        raise ValueError(message)
    return security


def optional_str(value: object) -> str | None:
    """Return a non-empty string representation when available."""
    if value is None:
        return None
    text = str(value)
    return text or None


def enabled_state(item: dict[str, Any]) -> bool | None:
    """Return enabled/disabled state when the item exposes a boolean flag."""
    enabled = item.get("enabled")
    if isinstance(enabled, bool):
        return enabled
    disabled = item.get("disabled")
    if isinstance(disabled, bool):
        return not disabled
    return None


def _has_explicit_attribute(value: object, name: str) -> bool:
    """Return whether an attribute exists without triggering dynamic mocks/proxies."""
    try:
        inspect.getattr_static(value, name)
    except AttributeError:
        return False
    return True


def unwrap_sdk_response(response: object) -> object:
    """Return the payload carried by a generated SDK response wrapper.

    Generated SDK list responses may wrap counted payloads under ``result`` or
    return counted collections directly. This helper accepts both shapes while
    avoiding dynamic ``result`` attributes exposed by mocks or proxy objects.
    """
    result = getattr(response, "result", _MISSING)
    if result is _MISSING or result is None:
        return response
    result_items = getattr(result, "items", _MISSING)
    if _has_explicit_attribute(response, "result") or isinstance(result_items, list | tuple):
        return result
    return response


def counted_sdk_response_items(response: object | None, *, context: str = "SDK response") -> list[object]:
    """Extract items from direct and ``result``-wrapped counted responses.

    A missing counted-list shape is an error rather than an empty collection.
    This prevents SDK response drift and failed reads from being reported as a
    successful zero-item result.
    """
    if response is None:
        msg = f"{context} was empty; expected a counted items response."
        raise RuntimeError(msg)

    payload = unwrap_sdk_response(response)
    raw_items = getattr(payload, "items", _MISSING)
    if isinstance(raw_items, list | tuple):
        return list(cast("list[object] | tuple[object, ...]", raw_items))
    if raw_items is None and _has_explicit_attribute(payload, "items"):
        return []

    msg = (
        f"{context} had unsupported shape '{type(response).__name__}' "
        f"with payload '{type(payload).__name__}'; expected an items collection."
    )
    raise RuntimeError(msg)


def counted_sdk_response_count(response: object | None) -> int | None:
    """Return the count reported by a direct or wrapped SDK response."""
    if response is None:
        return None
    payload = unwrap_sdk_response(response)
    for name in ("total_count", "count"):
        value = getattr(payload, name, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def is_counted_sdk_response(response: object | None) -> bool:
    """Return whether a response exposes a recognized counted-list shape."""
    if response is None:
        return False
    try:
        counted_sdk_response_items(response)
    except RuntimeError:
        return False
    payload = unwrap_sdk_response(response)
    return _has_explicit_attribute(payload, "count")


def _explicit_int_attribute(value: object, name: str) -> int | None:
    """Return an explicit non-boolean integer attribute without triggering dynamic mocks."""
    if not _has_explicit_attribute(value, name):
        return None
    raw = getattr(value, name, None)
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    return None


def _sdk_page_is_complete(response: object, *, page_item_count: int, collected_count: int) -> bool:
    """Return whether SDK pagination metadata proves no further pages exist."""
    if page_item_count == 0:
        return True

    payload = unwrap_sdk_response(response)
    total_count = _explicit_int_attribute(payload, "total_count")
    if total_count is not None:
        offset = _explicit_int_attribute(payload, "offset")
        if (offset is not None and offset + page_item_count >= total_count) or collected_count >= total_count:
            return True

    limit = _explicit_int_attribute(payload, "limit")
    return limit is not None and limit > 0 and page_item_count < limit


async def collect_paginated_sdk_response_items(
    response: object | None,
    *,
    context: str = "SDK response",
    page_semaphore: asyncio.Semaphore | None = None,
) -> tuple[list[object], int | None]:
    """Collect every page, optionally limiting each SDK next() request separately."""
    if response is None:
        counted_sdk_response_items(response, context=context)

    items: list[object] = []
    reported_count: int | None = None
    current = response
    page = 1
    while current is not None:
        page_items = counted_sdk_response_items(current, context=f"{context} page {page}")
        items.extend(page_items)
        current_count = counted_sdk_response_count(current)
        if reported_count is None:
            reported_count = current_count

        if _sdk_page_is_complete(current, page_item_count=len(page_items), collected_count=len(items)):
            break
        if not _has_explicit_attribute(current, "next"):
            break
        next_func = getattr(current, "next", None)
        if not callable(next_func):
            break
        async with page_semaphore or nullcontext():
            maybe_next = next_func()
            if inspect.isawaitable(maybe_next):
                current = await cast("Awaitable[object | None]", maybe_next)
            else:
                current = cast("object | None", maybe_next)
        page += 1

    if page > 1 and (reported_count is None or reported_count < len(items)):
        reported_count = len(items)
    return items, reported_count


async def list_groups_minimal(
    client: CriblControlPlane,
    *,
    product: ProductsCore,
    timeout_ms: int,
) -> list[dict[str, Any]]:
    """Return minimal group info for a given product.

    Args:
        client: The Cribl Control Plane client.
        product: The product type (Stream or Edge).
        timeout_ms: Request timeout in milliseconds.

    Returns:
        List of serialized group dictionaries with minimal info.

    """
    resp = await client.groups.list_async(product=product, timeout_ms=timeout_ms)
    items, _reported_count = await collect_paginated_sdk_response_items(
        resp,
        context=f"{product.value} groups response",
    )
    return [serialize_model(item) for item in items]


def build_unavailable_result(*, is_grouped: bool = True) -> ProductResult:
    """Build a standard unavailable result response.

    Args:
        is_grouped: Whether the result contains per-group items.

    Returns:
        Standard unavailable result dictionary.

    """
    result: ProductResult = {
        "status": "unavailable",
        "message": "Endpoint returned HTTP 404 (Not Found).",
    }
    if is_grouped:
        result["total_count"] = 0
        result["groups"] = []
    else:
        result["count"] = 0
        result["items"] = []
    return result


def build_success_result(groups: list[GroupEntry]) -> ProductResult:
    """Build a standard grouped success result response.

    Args:
        groups: List of group entries with per-group items and counts.

    Returns:
        Standard grouped success result dictionary containing ``status``,
        ``total_count``, and ``groups``.

    """
    total = sum(g.get("count", 0) for g in groups)
    return {
        "status": "ok",
        "total_count": total,
        "groups": groups,
    }


def build_group_entry(
    group_id: str,
    items: list[dict[str, Any]],
    *,
    reported_count: int | None = None,
) -> GroupEntry:
    """Build a standard group entry for grouped results.

    Args:
        group_id: The group identifier.
        items: List of serialized items for this group.
        reported_count: The count reported by the API, if any.

    Returns:
        Standard group entry dictionary.

    """
    entry: GroupEntry = {
        "group_id": group_id,
        "count": len(items),
        "items": items,
    }
    if reported_count is not None:
        entry["reported_count"] = reported_count
    return entry


def extract_group_id(group: dict[str, Any]) -> str | None:
    """Extract group ID from a group dictionary.

    Args:
        group: A serialized group dictionary.

    Returns:
        The group ID or None if not found.

    """
    for key in ("id", "groupId"):
        value = group.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def select_group_ids(groups: list[dict[str, Any]], group_id: str | None) -> list[str]:
    """Return the group ids to collect from, honoring an optional exact-id scope.

    Scoping here, before any per-group request is issued, is what keeps a query for
    one group from reading every group and fleet of the product.

    Args:
        groups: Serialized group dictionaries for one product.
        group_id: Exact group/fleet id to keep (case-insensitive), or None for all.

    Returns:
        Valid group ids in inventory order, restricted to the requested scope.

    """
    group_ids = [candidate for candidate in map(extract_group_id, groups) if candidate]
    if group_id is None:
        return group_ids
    wanted = group_id.casefold()
    return [candidate for candidate in group_ids if candidate.casefold() == wanted]


def normalize_group_text(value: object) -> str | None:
    """Normalize group metadata values into comparable strings."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def match_groups(
    groups: Iterable[dict[str, Any]],
    *,
    selector: str,
    field: GroupMatchField,
    case_sensitive: bool,
) -> list[dict[str, Any]]:
    """Return all groups whose selected field matches the selector."""
    expected = selector if case_sensitive else selector.casefold()
    matches: list[dict[str, Any]] = []
    for group in groups:
        actual = normalize_group_text(group.get(field))
        if actual is None:
            continue
        candidate = actual if case_sensitive else actual.casefold()
        if candidate == expected:
            matches.append(group)
    return matches


def select_group_match(
    groups: Sequence[dict[str, Any]],
    *,
    selector: str,
    product: ProductsCore,
    server_name: str | None = None,
) -> tuple[dict[str, Any], GroupMatchField] | None:
    """Find the best matching group by id, name, or description."""
    # Prefer exact/case-sensitive matches before broader case-insensitive matches.
    # Within each pass, stable identifiers intentionally win over display metadata.
    for case_sensitive in (True, False):
        for match_field in ("id", "name", "description"):
            matches = match_groups(
                groups,
                selector=selector,
                field=match_field,
                case_sensitive=case_sensitive,
            )
            if len(matches) == 1:
                return matches[0], match_field
            if len(matches) > 1:
                if server_name is None:
                    msg = f"Group selector '{selector}' matched multiple {product.value} groups by {match_field}."
                else:
                    msg = (
                        f"Group selector '{selector}' matched multiple groups by {match_field} "
                        f"on server '{server_name}' for product '{product.value}'."
                    )
                raise ValueError(msg)
    return None


async def handle_product_unavailable(
    ctx: Context,
    product: ProductsCore,
    resource_type: str,
) -> ProductResult:
    """Handle HTTP 404 for unavailable products.

    Args:
        ctx: FastMCP context for logging.
        product: The product type that was unavailable.
        resource_type: Human-readable name of the resource type.

    Returns:
        Standard unavailable result dictionary.

    """
    message = f"Cribl product '{product.value}' is unavailable; returning empty {resource_type}."
    await ctx.warning(message)
    logger.info(message)
    return build_unavailable_result()


def _validate_single_path_segment_form(candidate: str, *, field_name: str) -> None:
    """Validate one raw or percent-decoded URL path-segment candidate."""
    stripped = candidate.strip()
    if not stripped:
        msg = f"{field_name} must be a non-empty URL path segment."
        raise ValueError(msg)
    if stripped in {".", ".."}:
        msg = f"{field_name} must not be a dot path segment ('.' or '..')."
        raise ValueError(msg)
    if any(ch in _FORBIDDEN_PATH_SEGMENT_CHARS for ch in candidate):
        msg = f"{field_name} must not contain path separators or URL delimiters ('/', '\\\\', '?', '#')."
        raise ValueError(msg)
    if any(unicodedata.category(ch) == "Cc" for ch in candidate):
        msg = f"{field_name} must not contain control characters."
        raise ValueError(msg)


def validate_path_segment(value: str, *, field_name: str) -> str:
    """Validate that an identifier is a safe single URL path segment.

    Rejects empty or whitespace-only values, dot-segments (``"."`` and ``".."``),
    path separators, query/fragment delimiters, control characters, and any
    percent-encoded or multi-encoded form that decodes to a forbidden value.
    """
    current = value
    while True:
        _validate_single_path_segment_form(current, field_name=field_name)
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return value


def encode_path_segment(value: str, *, field_name: str) -> str:
    """Validate and percent-encode a single URL path segment."""
    validated = validate_path_segment(value, field_name=field_name)
    return quote(validated, safe="")


def get_group_url(client: CriblControlPlane, group_id: str) -> str:
    """Build the group-scoped URL for API requests.

    Trailing slashes are stripped from the base URL to prevent double slashes
    in the resulting URL (e.g., "https://host/api/v1//m/group").

    Args:
        client: The Cribl Control Plane client.
        group_id: The group identifier.

    Returns:
        The group-scoped URL.

    Raises:
        ValueError: If the client's server_url is not configured.

    """
    server_url = client.sdk_configuration.server_url
    if not server_url:
        msg = "Client server_url is not configured"
        raise ValueError(msg)
    base_url: str = server_url.rstrip("/")
    encoded_group_id = encode_path_segment(group_id, field_name="group_id")
    return f"{base_url}/m/{encoded_group_id}"


def get_auth_headers(security: Security) -> dict[str, str]:
    """Build authorization headers from security configuration.

    Args:
        security: The security configuration with bearer token.

    Returns:
        Headers dictionary with Authorization if token present.

    """
    headers: dict[str, str] = {}
    if security.bearer_auth:
        headers["Authorization"] = f"Bearer {security.bearer_auth}"
    return headers


async def direct_request_json(
    client: CriblControlPlane,
    *,
    method: str,
    url: str,
    security: Security,
    timeout_ms: int,
    json_body: dict[str, Any] | list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Perform a direct JSON request through the SDK-owned HTTP client."""
    response = await sdk_http_client(client).request(
        method,
        url,
        headers={**get_auth_headers(security), "Content-Type": "application/json"},
        json=json_body,
        timeout=timeout_ms / 1000,
    )
    response.raise_for_status()
    payload = cast("object", response.json())
    return cast("dict[str, Any]", payload) if isinstance(payload, dict) else {}


async def request_resolved_json(
    resolved: ResolvedControlPlane,
    *,
    method: str,
    url: str,
    json_body: dict[str, Any] | list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Perform a direct JSON request using a resolved control plane client."""
    sdk_http_client(resolved.client)
    security = await resolve_security(resolved)
    return await direct_request_json(
        resolved.client,
        method=method,
        url=url,
        security=security,
        timeout_ms=resolved.config.timeout_ms,
        json_body=json_body,
    )


@dataclass(frozen=True, slots=True)
class GroupDiscoveryResult:
    """Result of discovering target group IDs for a product."""

    group_ids: list[str] | None = None
    early_result: ProductResult | None = None


async def discover_product_group_ids(coll_ctx: CollectionContext) -> GroupDiscoveryResult:
    """Discover and scope group IDs for a product, returning early results on 404/validation/empty.

    Args:
        coll_ctx: Collection context with client, product, timeout, ctx, resource_type, and optional group_id.

    Returns:
        GroupDiscoveryResult containing either ``group_ids`` to query or an ``early_result``
        payload when the product is unavailable, failed SDK validation, or has no matching groups.

    """
    try:
        groups = await list_groups_minimal(
            coll_ctx.client,
            product=coll_ctx.product,
            timeout_ms=coll_ctx.timeout_ms,
        )
    except ResponseValidationError as exc:
        return GroupDiscoveryResult(
            early_result=await report_response_validation_error(
                coll_ctx.ctx,
                exc=exc,
                resource_type="groups",
                product=coll_ctx.product.value,
                group_id="(listing groups)",
            )
        )
    except CriblControlPlaneError as exc:
        if exc.status_code == HTTP_NOT_FOUND:
            return GroupDiscoveryResult(
                early_result=await handle_product_unavailable(
                    coll_ctx.ctx,
                    coll_ctx.product,
                    coll_ctx.resource_type,
                )
            )
        msg = (
            f"Cribl API error while listing {coll_ctx.product.value} groups for {coll_ctx.resource_type}: "
            f"{exception_detail(exc)}"
        )
        raise RuntimeError(msg) from exc
    except httpx.HTTPError as exc:
        msg = f"Network error while listing {coll_ctx.product.value} groups: {exception_detail(exc)}"
        raise RuntimeError(msg) from exc

    group_ids = select_group_ids(groups, coll_ctx.group_id)
    if not group_ids:
        return GroupDiscoveryResult(early_result=build_success_result([]))
    return GroupDiscoveryResult(group_ids=group_ids)


async def collect_items_via_sdk(
    coll_ctx: CollectionContext,
    list_method: Callable[..., Awaitable[Any]],
    *,
    single_response: bool = False,
    group_ids: Sequence[str] | None = None,
) -> ProductResult:
    """Generic collector for resources fetched via SDK methods or lossless HTTP adapters.

    This function handles the common pattern of:
    1. Listing groups for a product (unless pre-fetched ``group_ids`` are supplied)
    2. Iterating over groups and invoking ``list_method`` for each (in parallel)
    3. Building the result with proper error handling

    Args:
        coll_ctx: Collection context with client, product, timeout, ctx, and resource_type.
        list_method: Async callable invoked per group with ``server_url`` and ``timeout_ms``
            keyword arguments—either a native SDK list method (e.g.,
            ``client.collectors.list_async``) or a lossless HTTP adapter (e.g.,
            ``collect_connectors`` or ``collect_pipelines``). It should return an object
            with optional ``items`` and ``count`` attributes (or a single serializable model
            when ``single_response=True``).
        single_response: Whether the callable may return one serializable model instead of a counted response.
        group_ids: Optional pre-discovered group IDs to reuse instead of calling ``list_groups_minimal``.

    Returns:
        Standard result dictionary with grouped items.

    """
    if group_ids is None:
        discovery = await discover_product_group_ids(coll_ctx)
        if discovery.early_result is not None:
            return discovery.early_result
        target_group_ids = discovery.group_ids or []
    else:
        target_group_ids = list(group_ids)
        if not target_group_ids:
            return build_success_result([])

    tasks = [
        _collect_group_items_sdk(
            coll_ctx=coll_ctx,
            group_id=group_id,
            list_method=list_method,
            single_response=single_response,
        )
        for group_id in target_group_ids
    ]

    try:
        group_results: list[GroupEntry] = await gather_bounded(tasks)
    except SDKValidationError as exc:
        return exc.error_response

    return build_success_result(group_results)


async def _collect_group_items_sdk(
    *,
    coll_ctx: CollectionContext,
    group_id: str,
    list_method: Callable[..., Awaitable[Any]],
    single_response: bool = False,
) -> GroupEntry:
    """Collect items for a single group via an SDK method or lossless HTTP adapter.

    Args:
        coll_ctx: Collection context with client, product, timeout, ctx, and resource_type.
        group_id: The group identifier to collect items for.
        list_method: Async callable accepting ``server_url`` and ``timeout_ms`` keyword
            arguments, such as ``client.collectors.list_async``, ``collect_connectors``,
            or ``collect_pipelines``.
        single_response: Whether the callable may return one serializable model.

    Returns:
        Group entry dictionary with group_id, count, and items.

    Raises:
        SDKValidationError: When the SDK or a lossless HTTP adapter raises
            ``ResponseValidationError`` because the API response cannot be validated.
        RuntimeError: On ``CriblControlPlaneError`` (from either the SDK or a lossless
            HTTP adapter, except 404 which returns empty) or network errors.

    """
    try:
        group_url = get_group_url(coll_ctx.client, group_id)
        resp = await list_method(
            server_url=group_url,
            timeout_ms=coll_ctx.timeout_ms,
        )
    except ResponseValidationError as exc:
        error_response = await report_response_validation_error(
            coll_ctx.ctx,
            exc=exc,
            resource_type=coll_ctx.resource_type,
            product=coll_ctx.product.value,
            group_id=group_id,
        )
        raise SDKValidationError(error_response) from exc
    except CriblControlPlaneError as exc:
        if exc.status_code == HTTP_NOT_FOUND:
            await coll_ctx.ctx.warning(
                f"{coll_ctx.resource_type.capitalize()} endpoint 404 for "
                f"{coll_ctx.product.value} group '{group_id}'; skipping.",
            )
            return build_group_entry(group_id, [])
        msg = (
            f"Cribl API error while listing {coll_ctx.resource_type} for {coll_ctx.product.value} group '{group_id}': "
            f"{exception_detail(exc)}"
        )
        raise RuntimeError(msg) from exc
    except httpx.HTTPError as exc:
        msg = (
            f"Network error while listing {coll_ctx.resource_type} for {coll_ctx.product.value} group '{group_id}': "
            f"{exception_detail(exc)}"
        )
        raise RuntimeError(msg) from exc

    if single_response and not is_counted_sdk_response(resp):
        item = serialize_model(unwrap_sdk_response(resp))
        return build_group_entry(group_id, [item] if item else [])

    raw_items, reported = await collect_paginated_sdk_response_items(
        resp,
        context=f"{coll_ctx.resource_type} response for {coll_ctx.product.value} group '{group_id}'",
    )
    items = [serialize_model(item) for item in raw_items]
    return build_group_entry(group_id, items, reported_count=reported)


@dataclass(frozen=True, slots=True)
class HttpCollectionContext:
    """Context for collecting items via direct HTTP requests.

    Extends CollectionContext with HTTP-specific parameters.
    """

    coll_ctx: CollectionContext
    security: Security
    endpoint_path: str
    item_id: str | None = None


async def collect_items_via_http(http_ctx: HttpCollectionContext) -> ProductResult:
    """Generic collector for resources requiring direct HTTP calls.

    This function handles resources like breakers and lookups that don't have
    SDK methods and require direct HTTP requests. Groups are fetched in parallel.

    Note: Trailing slashes are stripped from the base URL to prevent double
    slashes in endpoint URLs.

    Args:
        http_ctx: HTTP collection context with security and endpoint path.

    Returns:
        Standard result dictionary with grouped items.

    Raises:
        ValueError: If the client's server_url is not configured.

    """
    if http_ctx.item_id is not None:
        validate_path_segment(http_ctx.item_id, field_name="item_id")
    coll_ctx = http_ctx.coll_ctx
    discovery = await discover_product_group_ids(coll_ctx)
    if discovery.early_result is not None:
        return discovery.early_result

    # The SDK types async_client as AsyncHttpClient (Protocol) | None, but at runtime
    # it's always an httpx.AsyncClient instance. We need the concrete type to use .get().
    http_client = cast("httpx.AsyncClient", coll_ctx.client.sdk_configuration.async_client)
    server_url = coll_ctx.client.sdk_configuration.server_url
    if not server_url:
        msg = "Client server_url is not configured"
        raise ValueError(msg)
    base_url = server_url.rstrip("/")
    headers = get_auth_headers(http_ctx.security)

    group_ids = discovery.group_ids or []

    tasks = [
        _collect_group_items_http(
            http_client=http_client,
            base_url=base_url,
            headers=headers,
            group_id=group_id,
            coll_ctx=coll_ctx,
            endpoint_path=http_ctx.endpoint_path,
            item_id=http_ctx.item_id,
        )
        for group_id in group_ids
    ]
    group_results: list[GroupEntry] = await gather_bounded(tasks)

    return build_success_result(group_results)


async def _collect_group_items_http(
    *,
    http_client: httpx.AsyncClient,
    base_url: str,
    headers: dict[str, str],
    group_id: str,
    coll_ctx: CollectionContext,
    endpoint_path: str,
    item_id: str | None,
) -> GroupEntry:
    """Collect items for a single group via direct HTTP request.

    Args:
        http_client: The httpx async client for making requests.
        base_url: Base URL of the Cribl API (trailing slashes should be stripped).
        headers: Authorization headers.
        group_id: The group identifier to collect items for.
        coll_ctx: Collection context with product, timeout, ctx, and resource_type.
        endpoint_path: API endpoint path (e.g., "lib/breakers").
        item_id: Optional item identifier to fetch a single item per group.

    Returns:
        Group entry dictionary with group_id, count, and items.

    Raises:
        RuntimeError: On network errors or invalid JSON response (except 404, which returns empty).

    """
    encoded_group_id = encode_path_segment(group_id, field_name="group_id")
    endpoint_suffix = (
        f"{endpoint_path}/{encode_path_segment(item_id, field_name='item_id')}" if item_id is not None else endpoint_path
    )
    url = f"{base_url}/m/{encoded_group_id}/{endpoint_suffix}"

    try:
        resp = await http_client.get(
            url,
            headers=headers,
            timeout=coll_ctx.timeout_ms / 1000,
        )

        if resp.status_code == HTTP_NOT_FOUND:
            if item_id:
                await coll_ctx.ctx.warning(
                    f"{coll_ctx.resource_type.capitalize()} '{item_id}' not found for "
                    f"{coll_ctx.product.value} group '{group_id}'; skipping.",
                )
            else:
                await coll_ctx.ctx.warning(
                    f"{coll_ctx.resource_type.capitalize()} endpoint 404 for "
                    f"{coll_ctx.product.value} group '{group_id}'; skipping.",
                )
            return build_group_entry(group_id, [])

        resp.raise_for_status()

    except httpx.HTTPError as exc:
        msg = (
            f"Network error while listing {coll_ctx.resource_type} for {coll_ctx.product.value} group '{group_id}': "
            f"{exception_detail(exc)}"
        )
        raise RuntimeError(msg) from exc

    try:
        data = resp.json()
    except ValueError as exc:
        msg = f"Invalid JSON response from {coll_ctx.resource_type} endpoint for group '{group_id}': {exc}"
        raise RuntimeError(msg) from exc

    items: list[dict[str, Any]] = data.get("items", [])
    reported = data.get("count")
    return build_group_entry(group_id, items, reported_count=reported)


__all__ = [
    "DEFAULT_MAX_CONCURRENCY",
    "HTTP_NOT_FOUND",
    "MAX_ERROR_MESSAGE_CHARS",
    "CollectionContext",
    "CollectorFunc",
    "GroupDiscoveryResult",
    "GroupEntry",
    "HttpCollectionContext",
    "ProductResult",
    "as_dict",
    "build_bounded_error_payload",
    "build_group_entry",
    "build_success_result",
    "build_unavailable_result",
    "coerce_cursor",
    "coerce_limit",
    "collect_items_via_http",
    "collect_items_via_sdk",
    "collect_paginated_sdk_response_items",
    "counted_sdk_response_count",
    "counted_sdk_response_items",
    "direct_request_json",
    "discover_product_group_ids",
    "enabled_state",
    "encode_path_segment",
    "exception_detail",
    "extract_group_id",
    "extract_item_id",
    "gather_bounded",
    "get_auth_headers",
    "get_group_url",
    "handle_product_unavailable",
    "is_counted_sdk_response",
    "join_path",
    "list_groups_minimal",
    "optional_str",
    "request_resolved_json",
    "require_security",
    "select_group_ids",
    "serialize_model",
    "unwrap_sdk_response",
    "validate_path_segment",
]
