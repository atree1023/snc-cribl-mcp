"""Helpers for managing top-level and distributed worker-group or Edge-fleet Cribl Packs."""

import asyncio
import ipaddress
import re
import socket
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlsplit

import httpx
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.errors import CriblControlPlaneError, ResponseValidationError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from pydantic import ValidationError

from .common import (
    HTTP_NOT_FOUND,
    build_unavailable_result,
    collect_paginated_sdk_response_items,
    counted_sdk_response_count,
    counted_sdk_response_items,
    encode_path_segment,
    extract_group_id,
    get_auth_headers,
    get_group_url,
    is_counted_sdk_response,
    list_groups_minimal,
    serialize_model,
    unwrap_sdk_response,
    validate_path_segment,
)
from .config_objects import ConfigObjectKind, extract_config_object_refs
from .pipeline_api import request_pipelines
from .validation_errors import format_validation_error_response, parse_validation_error

type GroupMatchField = Literal["description", "id", "name"]
type PackObjectDetail = Literal["summary", "refs", "full"]
type PackObjectKind = Literal[
    "destinations",
    "knowledge",
    "knowledge.appscope_configs",
    "knowledge.breakers",
    "knowledge.database_connections",
    "knowledge.functions",
    "knowledge.grok",
    "knowledge.hmac_functions",
    "knowledge.lookups",
    "knowledge.parsers",
    "knowledge.regexes",
    "knowledge.samples",
    "knowledge.schemas",
    "knowledge.variables",
    "pipelines",
    "routes",
    "settings",
    "settings.auth",
    "settings.conf",
    "settings.cribl",
    "settings.git",
    "settings.system",
    "sources",
]
type PackApiCall = Callable[[], Awaitable[object]]
type PackSerializer = Callable[[object], dict[str, Any] | Awaitable[dict[str, Any]]]

_DEFAULT_OBJECT_LIMIT = 50
_MAX_OBJECT_LIMIT = 250
_DEFAULT_HTTPS_PORT = 443
_ASCII_CONTROL_LIMIT = 32
_ALLOWED_PACK_SOURCE_SCHEMES = frozenset({"https", "git+https"})
_UPLOADED_PACK_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")

_INSTALL_REQUEST_FIELDS = frozenset(
    {
        "allowCustomFunctions",
        "allow_custom_functions",
        "author",
        "description",
        "displayName",
        "display_name",
        "force",
        "id",
        "minLogStreamVersion",
        "min_log_stream_version",
        "source",
        "spec",
        "tags",
        "version",
    }
)

_SDK_SECTION_TO_CONFIG_KIND: dict[str, ConfigObjectKind] = {
    "sources": "sources",
    "destinations": "destinations",
    "pipelines": "pipelines",
    "routes": "routes",
}

_KNOWLEDGE_ENDPOINTS: dict[str, str] = {
    "knowledge.appscope_configs": "lib/appscope-configs",
    "knowledge.breakers": "lib/breakers",
    "knowledge.database_connections": "lib/database-connections",
    "knowledge.functions": "functions",
    "knowledge.grok": "lib/grok",
    "knowledge.hmac_functions": "lib/hmac-functions",
    "knowledge.lookups": "system/lookups",
    "knowledge.parsers": "lib/parsers",
    "knowledge.regexes": "lib/regex",
    "knowledge.samples": "system/samples",
    "knowledge.schemas": "lib/schemas",
    "knowledge.variables": "lib/vars",
}

_SETTINGS_ENDPOINTS: dict[str, str] = {
    "settings.auth": "system/settings/auth",
    "settings.conf": "system/settings/conf",
    "settings.cribl": "system/settings/cribl",
    "settings.git": "system/settings/git-settings",
    "settings.system": "system/settings",
}

_KNOWLEDGE_CATEGORY_NAMES: dict[str, str] = {
    "knowledge.appscope_configs": "appscope_configs",
    "knowledge.breakers": "breakers",
    "knowledge.database_connections": "database_connections",
    "knowledge.functions": "functions",
    "knowledge.grok": "grok",
    "knowledge.hmac_functions": "hmac_functions",
    "knowledge.lookups": "lookups",
    "knowledge.parsers": "parsers",
    "knowledge.regexes": "regexes",
    "knowledge.samples": "samples",
    "knowledge.schemas": "schemas",
    "knowledge.variables": "variables",
}

_SETTINGS_CATEGORY_NAMES: dict[str, str] = {
    "settings.auth": "auth",
    "settings.conf": "conf",
    "settings.cribl": "cribl",
    "settings.git": "git",
    "settings.system": "system",
}


@dataclass(frozen=True, slots=True)
class PackSecurityPolicy:
    """Server-side policy controlling Pack source hosts and custom JavaScript functions."""

    allow_custom_functions: bool = False
    allowed_source_hosts: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PackUpgradeOptions:
    """Optional fields accepted by the SDK Pack upgrade endpoint."""

    allow_custom_functions: bool | None = None
    minor: bool | None = None
    spec: str | None = None


@dataclass(frozen=True, slots=True)
class PackUpdateRequest:
    """Pack upgrade request fields accepted by the SDK."""

    source: str
    options: PackUpgradeOptions = field(default_factory=PackUpgradeOptions)


@dataclass(frozen=True, slots=True)
class ResolvedPackGroupScope:
    """Resolved distributed Pack API scope."""

    product: ProductsCore
    group_selector: str
    group_id: str
    matched_by: GroupMatchField
    server_url: str
    group_name: str | None = None
    group_description: str | None = None

    def as_dict(self) -> dict[str, str | None]:
        """Return a JSON-friendly scope description."""
        return {
            "product": self.product.value,
            "group_selector": self.group_selector,
            "group_id": self.group_id,
            "matched_by": self.matched_by,
            "group_name": self.group_name,
            "group_description": self.group_description,
        }


def _serialize_counted_response(response: object) -> dict[str, Any]:
    """Serialize an SDK counted or single-object response into the MCP response shape."""
    if not is_counted_sdk_response(response):
        item = serialize_model(unwrap_sdk_response(response))
        return {
            "status": "ok",
            "count": 1 if item else 0,
            "items": [item] if item else [],
        }

    raw_items = counted_sdk_response_items(response, context="Pack SDK response")
    items = [serialize_model(item) for item in raw_items]
    reported_count = counted_sdk_response_count(response)

    result: dict[str, Any] = {
        "status": "ok",
        "count": len(items),
        "items": items,
    }
    if reported_count is not None:
        result["reported_count"] = reported_count
    return result


async def _serialize_paginated_counted_response(response: object) -> dict[str, Any]:
    """Serialize every page from a counted Pack list response."""
    if not is_counted_sdk_response(response):
        return _serialize_counted_response(response)

    raw_items, reported_count = await collect_paginated_sdk_response_items(
        response,
        context="Pack SDK response",
    )
    items = [serialize_model(item) for item in raw_items]
    result: dict[str, Any] = {
        "status": "ok",
        "count": len(items),
        "items": items,
    }
    if reported_count is not None:
        result["reported_count"] = reported_count
    return result


def _serialize_single_response(response: object) -> dict[str, Any]:
    """Serialize an SDK single-object response into the MCP response shape."""
    return {"status": "ok", **serialize_model(unwrap_sdk_response(response))}


def _serialize_http_counted_payload(payload: object) -> dict[str, Any]:
    """Serialize a direct HTTP Pack response into the counted response shape."""
    if isinstance(payload, dict):
        payload_dict = cast("dict[str, Any]", payload)
        if "items" in payload_dict:
            items_value: object = payload_dict.get("items", [])
            items = cast("list[object]", items_value) if isinstance(items_value, list) else []
        else:
            items = [payload_dict] if payload_dict else []
        result: dict[str, Any] = {
            "status": "ok",
            "count": len(items),
            "items": [cast("dict[str, Any]", item) for item in items if isinstance(item, dict)],
        }
        reported_count: object = payload_dict.get("count")
        if isinstance(reported_count, int):
            result["reported_count"] = reported_count
        return result
    if isinstance(payload, list):
        payload_list = cast("list[object]", payload)
        return {
            "status": "ok",
            "count": len(payload_list),
            "items": [cast("dict[str, Any]", item) for item in payload_list if isinstance(item, dict)],
        }
    return {
        "status": "error",
        "error": "Unexpected non-JSON-object Pack response.",
        "error_type": type(payload).__name__,
    }


def _pack_call_kwargs(*, timeout_ms: int, server_url: str | None) -> dict[str, Any]:
    """Build SDK call kwargs, preserving existing top-level behavior when unscoped."""
    kwargs: dict[str, Any] = {"timeout_ms": timeout_ms}
    if server_url is not None:
        kwargs["server_url"] = server_url
    return kwargs


def _pack_scope_label(server_url: str | None) -> str:
    """Return a short label for top-level versus group-scoped Pack API calls."""
    return "group-scoped" if server_url is not None else "top-level"


def _coerce_limit(limit: int | None) -> int:
    """Return a bounded Pack object limit."""
    if limit is None or limit < 1:
        return _DEFAULT_OBJECT_LIMIT
    return min(limit, _MAX_OBJECT_LIMIT)


def _coerce_cursor(cursor: str | None) -> int:
    """Return a non-negative integer cursor offset."""
    if cursor is None:
        return 0
    try:
        parsed = int(cursor)
    except ValueError:
        # MCP callers may retry stale or typoed cursors; fall back to the first page instead of failing the read.
        return 0
    return max(parsed, 0)


def _optional_str(value: object) -> str | None:
    """Return a non-empty string value when available."""
    if value is None:
        return None
    text = str(value)
    return text or None


def _pack_item_id(item: dict[str, Any]) -> str | None:
    """Return the most useful identifier for a Pack object."""
    for key in ("id", "name", "fileName", "filename", "path"):
        value = item.get(key)
        if value is not None:
            return str(value)
    return None


def _enabled_state(item: dict[str, Any]) -> bool | None:
    """Return enabled/disabled state when the item has a familiar flag."""
    enabled = item.get("enabled")
    if isinstance(enabled, bool):
        return enabled
    disabled = item.get("disabled")
    if isinstance(disabled, bool):
        return not disabled
    return None


def _include_if_present(summary: dict[str, Any], target_key: str, item: dict[str, Any], *source_keys: str) -> None:
    """Copy the first present item value into the summary."""
    for source_key in source_keys:
        value = item.get(source_key)
        if value is not None:
            summary[target_key] = value
            return


def _summarize_pack_item(
    section_kind: str,
    item: dict[str, Any],
    *,
    detail: PackObjectDetail,
) -> dict[str, Any]:
    """Return a compact Pack object summary, optionally including the full payload."""
    summary: dict[str, Any] = {
        "id": _pack_item_id(item),
        "name": _optional_str(item.get("name")),
        "type": _optional_str(item.get("type")),
        "enabled": _enabled_state(item),
        "description": _optional_str(item.get("description")),
    }
    if section_kind in _SDK_SECTION_TO_CONFIG_KIND:
        config_kind = _SDK_SECTION_TO_CONFIG_KIND[section_kind]
        summary["refs"] = extract_config_object_refs(config_kind, item)
    else:
        summary["refs"] = {}

    if section_kind == "routes" and isinstance(item.get("routes"), list):
        summary["route_count"] = len(cast("list[object]", item["routes"]))
    if section_kind == "pipelines":
        conf = item.get("conf")
        if isinstance(conf, dict):
            conf_dict = cast("dict[str, Any]", conf)
            functions_value: object = conf_dict.get("functions")
            if isinstance(functions_value, list):
                summary["function_count"] = len(cast("list[object]", functions_value))
    if section_kind.startswith("settings"):
        summary["keys"] = sorted(str(key) for key in item)
    for key in ("size", "status", "rowCount", "referenced", "tags", "version", "author", "source"):
        _include_if_present(summary, key, item, key)

    if detail == "full":
        summary["payload"] = item
    return {key: value for key, value in summary.items() if value is not None}


def _shape_pack_objects(
    raw_result: dict[str, Any],
    *,
    section_kind: str,
    detail: PackObjectDetail,
    cursor: str | None,
    limit: int | None,
) -> dict[str, Any]:
    """Shape a counted Pack section into a bounded summary/full response."""
    if raw_result.get("status") != "ok":
        return raw_result

    items_value = raw_result.get("items", [])
    items = cast("list[object]", items_value) if isinstance(items_value, list) else []
    dict_items = [cast("dict[str, Any]", item) for item in items if isinstance(item, dict)]
    start = _coerce_cursor(cursor)
    bounded_limit = _coerce_limit(limit)
    end = start + bounded_limit
    selected_items = dict_items[start:end]
    next_cursor = str(end) if end < len(dict_items) else None

    shaped: dict[str, Any] = {
        "status": "ok",
        "detail": detail,
        "total_count": len(dict_items),
        "returned_count": len(selected_items),
        "items": [
            _summarize_pack_item(
                section_kind,
                item,
                detail=detail,
            )
            for item in selected_items
        ],
        "truncated": next_cursor is not None,
        "next_cursor": next_cursor,
    }
    reported_count = raw_result.get("reported_count")
    if isinstance(reported_count, int):
        shaped["reported_count"] = reported_count
    return shaped


def _group_pack_categories(categories: dict[str, dict[str, Any]], *, detail: PackObjectDetail) -> dict[str, Any]:
    """Return a grouped response for Pack knowledge or settings categories."""
    total_count = 0
    has_error = False
    unavailable_count = 0
    for category in categories.values():
        if category.get("status") == "ok":
            total = category.get("total_count")
            if isinstance(total, int):
                total_count += total
        elif category.get("status") == "unavailable":
            unavailable_count += 1
        else:
            has_error = True
    if has_error:
        status = "partial_error"
    elif categories and unavailable_count == len(categories):
        status = "unavailable"
    elif unavailable_count > 0:
        status = "partial_unavailable"
    else:
        status = "ok"
    return {
        "status": status,
        "detail": detail,
        "total_count": total_count,
        "unavailable_count": unavailable_count,
        "categories": categories,
    }


def _pack_api_error_payload(
    exc: CriblControlPlaneError,
    *,
    resource_type: str,
    server_url: str | None,
) -> dict[str, Any]:
    """Convert SDK errors into structured Pack operation payloads."""
    if isinstance(exc, ResponseValidationError):
        cause = exc.cause
        validation_errors = parse_validation_error(cause) if isinstance(cause, ValidationError) else []
        return format_validation_error_response(
            resource_type=resource_type,
            product="packs",
            group_id=_pack_scope_label(server_url),
            body=exc.body,
            validation_errors=validation_errors,
        )

    if exc.status_code == HTTP_NOT_FOUND:
        return build_unavailable_result(is_grouped=False)

    return {
        "status": "error",
        "error": str(exc),
        "error_type": exc.__class__.__name__,
        "status_code": exc.status_code,
    }


async def _run_pack_api_call(
    call: PackApiCall,
    *,
    serializer: PackSerializer,
    resource_type: str,
    server_url: str | None,
) -> dict[str, Any]:
    """Run a Pack SDK call and return either serialized data or a structured error."""
    try:
        response = await call()
    except CriblControlPlaneError as exc:
        return _pack_api_error_payload(exc, resource_type=resource_type, server_url=server_url)
    except httpx.HTTPError as exc:
        return {
            "status": "error",
            "error": f"Network error while managing Cribl Packs: {exc}",
            "error_type": exc.__class__.__name__,
        }

    serialized = serializer(response)
    if isinstance(serialized, dict):
        return serialized
    return await serialized


def _pack_base_url(client: CriblControlPlane, server_url: str | None) -> str:
    """Return the base URL for Pack-scoped direct HTTP calls."""
    selected_url = server_url or client.sdk_configuration.server_url
    if not selected_url:
        msg = "Client server_url is not configured"
        raise ValueError(msg)
    return str(selected_url).rstrip("/")


def _validate_pack_identifiers(pack_id: str, object_id: str | None = None) -> None:
    """Validate Pack and optional Pack-object URL path-segment identifiers."""
    validate_path_segment(pack_id, field_name="pack_id")
    if object_id is not None:
        validate_path_segment(object_id, field_name="object_id")


def _pack_direct_url(
    client: CriblControlPlane,
    *,
    pack_id: str,
    endpoint_path: str,
    server_url: str | None,
    object_id: str | None = None,
) -> str:
    """Build a Pack-scoped direct HTTP endpoint URL."""
    base_url = _pack_base_url(client, server_url)
    encoded_pack_id = encode_path_segment(pack_id, field_name="pack_id")
    path = f"{base_url}/p/{encoded_pack_id}/{endpoint_path.strip('/')}"
    if object_id is not None:
        path = f"{path}/{encode_path_segment(object_id, field_name='object_id')}"
    return path


async def _collect_pack_http_objects(
    client: CriblControlPlane,
    *,
    security: Security,
    timeout_ms: int,
    pack_id: str,
    endpoint_path: str,
    server_url: str | None,
    object_id: str | None = None,
) -> dict[str, Any]:
    """Collect Pack objects from a Pack-prefixed direct HTTP endpoint."""
    http_client = cast("httpx.AsyncClient", client.sdk_configuration.async_client)
    url = _pack_direct_url(
        client,
        pack_id=pack_id,
        endpoint_path=endpoint_path,
        server_url=server_url,
        object_id=object_id,
    )
    try:
        response = await http_client.get(
            url,
            headers=get_auth_headers(security),
            timeout=timeout_ms / 1000,
        )
        if response.status_code == HTTP_NOT_FOUND:
            return build_unavailable_result(is_grouped=False)
        response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        return {
            "status": "error",
            "error": str(exc),
            "error_type": exc.__class__.__name__,
            "status_code": exc.response.status_code,
        }
    except httpx.HTTPError as exc:
        return {
            "status": "error",
            "error": f"Network error while reading Pack contents: {exc}",
            "error_type": exc.__class__.__name__,
        }

    try:
        payload = response.json()
    except ValueError as exc:
        return {
            "status": "error",
            "error": f"Invalid JSON response while reading Pack contents: {exc}",
            "error_type": exc.__class__.__name__,
        }
    return _serialize_http_counted_payload(payload)


async def _collect_pack_sdk_objects(
    client: CriblControlPlane,
    *,
    security: Security | None = None,
    section_kind: Literal["sources", "destinations", "pipelines", "routes"],
    timeout_ms: int,
    pack_id: str,
    server_url: str | None,
    object_id: str | None = None,
) -> dict[str, Any]:
    """Collect Pack objects, preserving pipeline JSON outside generated schemas."""
    _validate_pack_identifiers(pack_id, object_id)
    if section_kind == "pipelines":
        return await _run_pack_api_call(
            lambda: request_pipelines(
                client,
                collection_url=_pack_direct_url(client, pack_id=pack_id, endpoint_path="pipelines", server_url=server_url),
                timeout_ms=timeout_ms,
                security=security,
                item_id=object_id,
            ),
            serializer=_serialize_counted_response,
            resource_type="packs.pipelines",
            server_url=server_url,
        )
    sdk = getattr(client.packs, section_kind)
    kwargs = {
        "pack": pack_id,
        **_pack_call_kwargs(timeout_ms=timeout_ms, server_url=server_url),
    }
    if object_id is None:
        return await _run_pack_api_call(
            lambda: sdk.list_async(**kwargs),
            serializer=_serialize_paginated_counted_response,
            resource_type=f"packs.{section_kind}",
            server_url=server_url,
        )
    return await _run_pack_api_call(
        lambda: sdk.get_async(id=object_id, **kwargs),
        serializer=_serialize_counted_response,
        resource_type=f"packs.{section_kind}",
        server_url=server_url,
    )


async def _collect_shaped_sdk_section(
    client: CriblControlPlane,
    *,
    security: Security | None = None,
    section_kind: Literal["sources", "destinations", "pipelines", "routes"],
    timeout_ms: int,
    pack_id: str,
    server_url: str | None,
    object_id: str | None,
    detail: PackObjectDetail,
    cursor: str | None,
    limit: int | None,
) -> dict[str, Any]:
    """Collect and shape an SDK-backed Pack section."""
    raw = await _collect_pack_sdk_objects(
        client,
        security=security,
        section_kind=section_kind,
        timeout_ms=timeout_ms,
        pack_id=pack_id,
        server_url=server_url,
        object_id=object_id,
    )
    return _shape_pack_objects(
        raw,
        section_kind=section_kind,
        detail=detail,
        cursor=cursor,
        limit=limit,
    )


async def _collect_shaped_http_section(
    client: CriblControlPlane,
    *,
    security: Security,
    section_kind: str,
    endpoint_path: str,
    timeout_ms: int,
    pack_id: str,
    server_url: str | None,
    object_id: str | None,
    detail: PackObjectDetail,
    cursor: str | None,
    limit: int | None,
) -> dict[str, Any]:
    """Collect and shape a direct-HTTP Pack section."""
    raw = await _collect_pack_http_objects(
        client,
        security=security,
        timeout_ms=timeout_ms,
        pack_id=pack_id,
        endpoint_path=endpoint_path,
        server_url=server_url,
        object_id=object_id,
    )
    return _shape_pack_objects(
        raw,
        section_kind=section_kind,
        detail=detail,
        cursor=cursor,
        limit=limit,
    )


async def _gather_pack_http_categories(
    client: CriblControlPlane,
    *,
    security: Security,
    endpoints: Mapping[str, str],
    category_names: Mapping[str, str],
    timeout_ms: int,
    pack_id: str,
    server_url: str | None,
    detail: PackObjectDetail,
    cursor: str | None,
    limit: int | None,
) -> dict[str, dict[str, Any]]:
    """Collect direct-HTTP Pack categories and return them keyed by friendly category name."""
    results = await asyncio.gather(
        *[
            _collect_shaped_http_section(
                client,
                security=security,
                section_kind=endpoint_kind,
                endpoint_path=endpoint_path,
                timeout_ms=timeout_ms,
                pack_id=pack_id,
                server_url=server_url,
                object_id=None,
                detail=detail,
                cursor=cursor,
                limit=limit,
            )
            for endpoint_kind, endpoint_path in endpoints.items()
        ]
    )
    return {category_names[endpoint_kind]: category for endpoint_kind, category in zip(endpoints, results, strict=True)}


def _require_security(security: Security | None) -> Security:
    """Return direct-HTTP security or fail with a clear validation error."""
    if security is not None:
        return security
    msg = "security is required for HTTP-backed Pack kinds"
    raise ValueError(msg)


def _aggregate_kind(kind: PackObjectKind | None) -> bool:
    """Return whether a Pack kind targets a multi-section aggregate."""
    return kind in {None, "knowledge", "settings"}


def _validate_pack_detail_request(
    *,
    kind: PackObjectKind | None,
    detail: PackObjectDetail,
    cursor: str | None,
    limit: int | None,
) -> None:
    """Validate options that only make sense for one concrete Pack section."""
    if _aggregate_kind(kind) and (cursor is not None or limit is not None):
        msg = "cursor and limit are only supported when kind names one Pack section or category."
        raise ValueError(msg)
    if _aggregate_kind(kind) and detail == "full":
        msg = "detail='full' is only supported when kind names one Pack section or category."
        raise ValueError(msg)


def _metadata_failure_response(
    metadata: dict[str, Any],
    *,
    pack_id: str,
    detail: PackObjectDetail,
    kind: PackObjectKind | None,
) -> dict[str, Any] | None:
    """Return a short-circuit payload when Pack metadata lookup failed."""
    status = metadata.get("status")
    if status == "ok":
        return None
    response: dict[str, Any] = {
        "status": status if isinstance(status, str) else "error",
        "pack_id": pack_id,
        "detail": detail,
        "metadata": metadata,
    }
    if kind is not None:
        response["kind"] = kind
        response["objects"] = _group_pack_categories({}, detail=detail)
    else:
        response["sections"] = {}
    return response


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True when an IP address is non-public or targets a restricted range."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_disallowed_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None and _is_disallowed_ip(ip.sixtofour):
            return True
        if ip.teredo is not None and any(_is_disallowed_ip(addr) for addr in ip.teredo):
            return True
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


def _host_matches_allowlist(hostname: str, allowed_hosts: tuple[str, ...]) -> bool:
    """Return True when a normalized hostname matches an allowlisted host or *.domain pattern."""
    for entry in allowed_hosts:
        if entry.startswith("*."):
            suffix = entry[2:]
            if suffix and hostname.endswith(f".{suffix}") and len(hostname) > len(suffix) + 1:
                return True
        elif hostname == entry:
            return True
    return False


def _ip_matches_allowlist(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allowed_hosts: tuple[str, ...],
) -> bool:
    """Return True when an IP address matches an allowlisted IP or CIDR range."""
    for entry in allowed_hosts:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if ip.version == network.version and ip in network:
            return True
    return False


def _parse_ip_literal(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IPv4 or IPv6 literal, returning None for DNS hostnames."""
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        return None


def _resolve_host_ips(hostname: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve a Pack source hostname to IP addresses or raise ValueError."""
    try:
        addrinfo = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        msg = f"Could not resolve Pack source host '{hostname}': {exc}"
        raise ValueError(msg) from exc

    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for entry in addrinfo:
        raw_ip = str(entry[4][0]).split("%", 1)[0]
        try:
            parsed_ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if parsed_ip not in seen:
            seen.add(parsed_ip)
            ips.append(parsed_ip)

    if not ips:
        msg = f"Pack source host '{hostname}' did not resolve to any IP address."
        raise ValueError(msg)
    return ips


def _validate_pack_source_url(source: str, *, policy: PackSecurityPolicy) -> str:
    """Validate a remote https:// or git+https:// Pack source URL."""
    parsed = urlsplit(source)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_PACK_SOURCE_SCHEMES:
        msg = (
            f"Unsupported Pack source URL scheme '{parsed.scheme}'. "
            "Only 'https://' and 'git+https://' URLs or uploaded Pack identifiers are allowed."
        )
        raise ValueError(msg)

    if not parsed.netloc or not parsed.hostname:
        msg = f"Invalid Pack source URL '{source}': hostname is required."
        raise ValueError(msg)

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        msg = "Pack source URL must not include embedded credentials."
        raise ValueError(msg)

    port = parsed.port or _DEFAULT_HTTPS_PORT
    normalized_host = parsed.hostname.rstrip(".").lower()
    if not normalized_host:
        msg = f"Invalid Pack source URL '{source}': hostname is required."
        raise ValueError(msg)

    if _host_matches_allowlist(normalized_host, policy.allowed_source_hosts):
        return source

    if normalized_host == "localhost" or normalized_host.endswith(".localhost"):
        msg = f"Pack source host '{normalized_host}' is not allowed."
        raise ValueError(msg)

    ip_literal = _parse_ip_literal(normalized_host)
    resolved_ips = [ip_literal] if ip_literal is not None else _resolve_host_ips(normalized_host, port)
    for ip in resolved_ips:
        if _is_disallowed_ip(ip) and not _ip_matches_allowlist(ip, policy.allowed_source_hosts):
            msg = f"Pack source host '{normalized_host}' resolves to a disallowed non-public IP address ({ip})."
            raise ValueError(msg)
    return source


def validate_pack_source(source: object, *, policy: PackSecurityPolicy | None = None) -> str:
    """Validate a Pack source as a safe uploaded Pack identifier or public https/git+https URL."""
    effective_policy = policy or PackSecurityPolicy()
    if not isinstance(source, str):
        msg = "Pack source must be a string."
        raise TypeError(msg)
    if not source.strip():
        msg = "Pack source must not be blank."
        raise ValueError(msg)
    if source != source.strip() or any(ord(ch) < _ASCII_CONTROL_LIMIT or ch.isspace() for ch in source):
        msg = "Pack source must not contain whitespace or control characters."
        raise ValueError(msg)

    if "://" in source or ":" in source or source.lower().startswith("git+"):
        return _validate_pack_source_url(source, policy=effective_policy)

    if "/" in source or "\\" in source or ".." in source or not _UPLOADED_PACK_ID_PATTERN.fullmatch(source):
        msg = f"Invalid Pack source '{source}'. Expected an uploaded Pack identifier or an 'https://' / 'git+https://' URL."
        raise ValueError(msg)
    return source


def _resolve_allow_custom_functions(value: object, *, policy: PackSecurityPolicy) -> bool:
    """Validate and default the allow_custom_functions flag against server policy."""
    if value is None:
        return False
    if not isinstance(value, bool):
        msg = "allow_custom_functions must be a boolean."
        raise TypeError(msg)
    if value and not policy.allow_custom_functions:
        msg = (
            "Custom JavaScript functions in Packs are disabled by default. "
            "Set allow_custom_pack_functions = true in config.toml to opt in."
        )
        raise ValueError(msg)
    return value


def _validate_install_pack_request(
    request: Mapping[str, Any],
    *,
    policy: PackSecurityPolicy | None = None,
) -> dict[str, Any]:
    """Validate Pack install request fields, source URL/ID, and custom-function policy."""
    effective_policy = policy or PackSecurityPolicy()
    unknown_fields = sorted(field for field in request if field not in _INSTALL_REQUEST_FIELDS)
    if unknown_fields:
        allowed = ", ".join(sorted(_INSTALL_REQUEST_FIELDS))
        unknown = ", ".join(unknown_fields)
        msg = f"Unsupported Pack install request field(s): {unknown}. Allowed fields: {allowed}."
        raise ValueError(msg)

    validated = dict(request)
    if "source" in validated and validated["source"] is not None:
        validated["source"] = validate_pack_source(validated["source"], policy=effective_policy)

    has_camel = "allowCustomFunctions" in validated
    has_snake = "allow_custom_functions" in validated
    camel_value = validated.pop("allowCustomFunctions", None)
    snake_value = validated.get("allow_custom_functions")

    if has_camel and camel_value is not None and not isinstance(camel_value, bool):
        msg = "allowCustomFunctions must be a boolean."
        raise TypeError(msg)
    if has_snake and snake_value is not None and not isinstance(snake_value, bool):
        msg = "allow_custom_functions must be a boolean."
        raise TypeError(msg)
    if has_camel and has_snake and camel_value is not None and snake_value is not None and camel_value != snake_value:
        msg = "Conflicting values for allowCustomFunctions and allow_custom_functions."
        raise ValueError(msg)

    requested_allow = snake_value if snake_value is not None else camel_value
    validated["allow_custom_functions"] = _resolve_allow_custom_functions(requested_allow, policy=effective_policy)
    return validated


def validate_pack_install_request(
    request: Mapping[str, Any],
    *,
    policy: PackSecurityPolicy | None = None,
) -> dict[str, Any]:
    """Validate and normalize a Pack install request before invoking Cribl."""
    return _validate_install_pack_request(request, policy=policy)


def validate_pack_update_request(
    *,
    pack_id: str,
    request: PackUpdateRequest,
    policy: PackSecurityPolicy | None = None,
) -> tuple[str, bool]:
    """Validate a Pack upgrade target ID, source, and custom-function policy."""
    effective_policy = policy or PackSecurityPolicy()
    validate_path_segment(pack_id, field_name="pack_id")
    validated_source = validate_pack_source(request.source, policy=effective_policy)
    allow_custom_functions = _resolve_allow_custom_functions(
        request.options.allow_custom_functions,
        policy=effective_policy,
    )
    return validated_source, allow_custom_functions


def _pack_update_kwargs(
    *,
    pack_id: str,
    request: PackUpdateRequest,
    timeout_ms: int,
    server_url: str | None,
    policy: PackSecurityPolicy | None = None,
) -> dict[str, Any]:
    """Build Pack update SDK kwargs after validating source and custom-function policy."""
    validated_source, allow_custom_functions = validate_pack_update_request(
        pack_id=pack_id,
        request=request,
        policy=policy,
    )
    kwargs: dict[str, Any] = {
        "id": pack_id,
        "source": validated_source,
        "allow_custom_functions": allow_custom_functions,
        **_pack_call_kwargs(timeout_ms=timeout_ms, server_url=server_url),
    }
    options = request.options
    if options.minor is not None:
        kwargs["minor"] = options.minor
    if options.spec is not None:
        kwargs["spec"] = options.spec
    return kwargs


def _resolve_pack_file(file_path: str | Path) -> Path:
    """Return an existing Pack file path or raise a clear error."""
    path = Path(file_path).expanduser()
    if not path.is_file():
        msg = f"Pack file not found: {path}"
        raise ValueError(msg)
    if path.suffix.lower() != ".crbl":
        msg = f"Invalid Pack file extension: {path.suffix}. Expected .crbl"
        raise ValueError(msg)
    return path


def _normalize_group_text(value: object) -> str | None:
    """Normalize group metadata values into comparable strings."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _matching_groups(
    groups: list[dict[str, Any]],
    *,
    selector: str,
    field: GroupMatchField,
    case_sensitive: bool,
) -> list[dict[str, Any]]:
    """Return all groups whose selected field matches the selector."""
    expected = selector if case_sensitive else selector.casefold()
    matches: list[dict[str, Any]] = []
    for group in groups:
        actual = _normalize_group_text(group.get(field))
        if actual is None:
            continue
        candidate = actual if case_sensitive else actual.casefold()
        if candidate == expected:
            matches.append(group)
    return matches


def _select_group_match(
    groups: list[dict[str, Any]],
    *,
    selector: str,
    product: ProductsCore,
) -> tuple[dict[str, Any], GroupMatchField] | None:
    """Find the best matching distributed group by id, name, or description."""
    # Prefer exact/case-sensitive matches before broader case-insensitive matches.
    # Within each pass, stable identifiers intentionally win over display metadata.
    for case_sensitive in (True, False):
        for match_field in ("id", "name", "description"):
            matches = _matching_groups(
                groups,
                selector=selector,
                field=match_field,
                case_sensitive=case_sensitive,
            )
            if len(matches) == 1:
                return matches[0], match_field
            if len(matches) > 1:
                msg = f"Group selector '{selector}' matched multiple {product.value} groups by {match_field}."
                raise ValueError(msg)
    return None


async def resolve_pack_group_scope(
    client: CriblControlPlane,
    *,
    product: ProductsCore,
    group: str,
    timeout_ms: int,
) -> ResolvedPackGroupScope:
    """Resolve a distributed Pack group selector into a group-scoped SDK server URL."""
    normalized_group = group.strip()
    if not normalized_group:
        msg = "group must not be blank when scoping Pack tools to a distributed group."
        raise ValueError(msg)

    groups = await list_groups_minimal(client, product=product, timeout_ms=timeout_ms)
    matched = _select_group_match(groups, selector=normalized_group, product=product)
    if matched is None:
        msg = f"Could not resolve group selector '{normalized_group}' for product '{product.value}'."
        raise ValueError(msg)

    matched_group, matched_by = matched
    group_id = extract_group_id(matched_group)
    if group_id is None:
        msg = f"Resolved group selector '{normalized_group}' but the matching group did not include an id."
        raise ValueError(msg)

    return ResolvedPackGroupScope(
        product=product,
        group_selector=normalized_group,
        group_id=group_id,
        matched_by=matched_by,
        group_name=_normalize_group_text(matched_group.get("name")),
        group_description=_normalize_group_text(matched_group.get("description")),
        server_url=get_group_url(client, group_id),
    )


async def collect_packs(
    client: CriblControlPlane,
    *,
    timeout_ms: int,
    with_: str | None = None,
    server_url: str | None = None,
) -> dict[str, Any]:
    """Fetch installed Packs, optionally against a group-scoped Pack API URL.

    Args:
        client: The Cribl Control Plane client.
        timeout_ms: Request timeout in milliseconds.
        with_: Optional comma-separated properties to count in the response.
        server_url: Optional group-scoped SDK server URL.

    Returns:
        Serialized counted Pack response.

    """
    return await _run_pack_api_call(
        lambda: client.packs.list_async(
            with_=with_,
            **_pack_call_kwargs(timeout_ms=timeout_ms, server_url=server_url),
        ),
        serializer=_serialize_paginated_counted_response,
        resource_type="packs",
        server_url=server_url,
    )


async def get_pack(  # ruff: ignore[too-many-return-statements]
    client: CriblControlPlane,
    *,
    timeout_ms: int,
    pack_id: str,
    server_url: str | None = None,
    security: Security | None = None,
    kind: PackObjectKind | None = None,
    object_id: str | None = None,
    detail: PackObjectDetail = "summary",
    cursor: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """Fetch one installed Pack by ID or drill into objects contained by it."""
    _validate_pack_identifiers(pack_id, object_id)
    if object_id is not None and kind == "knowledge":
        msg = "Use a concrete knowledge kind such as 'knowledge.lookups' when object_id is provided."
        raise ValueError(msg)
    if object_id is not None and kind == "settings":
        msg = "Use a concrete settings kind such as 'settings.conf' when object_id is provided."
        raise ValueError(msg)
    if (
        kind not in {None, "knowledge", "settings"}
        and kind not in _SDK_SECTION_TO_CONFIG_KIND
        and kind not in _KNOWLEDGE_ENDPOINTS
        and kind not in _SETTINGS_ENDPOINTS
    ):
        msg = f"Unsupported Pack object kind: {kind}"
        raise ValueError(msg)
    _validate_pack_detail_request(kind=kind, detail=detail, cursor=cursor, limit=limit)

    if kind in _SDK_SECTION_TO_CONFIG_KIND:
        objects = await _collect_shaped_sdk_section(
            client,
            security=security,
            section_kind=cast("Literal['sources', 'destinations', 'pipelines', 'routes']", kind),
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            object_id=object_id,
            detail=detail,
            cursor=cursor,
            limit=limit,
        )
        return {
            "status": objects.get("status", "ok"),
            "pack_id": pack_id,
            "kind": kind,
            "object_id": object_id,
            "objects": objects,
        }

    http_security = _require_security(security)
    if kind in _KNOWLEDGE_ENDPOINTS:
        objects = await _collect_shaped_http_section(
            client,
            security=http_security,
            section_kind=kind,
            endpoint_path=_KNOWLEDGE_ENDPOINTS[kind],
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            object_id=object_id,
            detail=detail,
            cursor=cursor,
            limit=limit,
        )
        return {
            "status": objects.get("status", "ok"),
            "pack_id": pack_id,
            "kind": kind,
            "object_id": object_id,
            "objects": objects,
        }

    if kind in _SETTINGS_ENDPOINTS:
        objects = await _collect_shaped_http_section(
            client,
            security=http_security,
            section_kind=kind,
            endpoint_path=_SETTINGS_ENDPOINTS[kind],
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            object_id=object_id,
            detail=detail,
            cursor=cursor,
            limit=limit,
        )
        return {
            "status": objects.get("status", "ok"),
            "pack_id": pack_id,
            "kind": kind,
            "object_id": object_id,
            "objects": objects,
        }

    metadata = await _run_pack_api_call(
        lambda: client.packs.get_async(
            id=pack_id,
            **_pack_call_kwargs(timeout_ms=timeout_ms, server_url=server_url),
        ),
        serializer=_serialize_counted_response,
        resource_type="packs",
        server_url=server_url,
    )
    metadata_failure = _metadata_failure_response(metadata, pack_id=pack_id, detail=detail, kind=kind)
    if metadata_failure is not None:
        return metadata_failure

    if kind == "knowledge":
        knowledge_categories = await _gather_pack_http_categories(
            client,
            security=http_security,
            endpoints=_KNOWLEDGE_ENDPOINTS,
            category_names=_KNOWLEDGE_CATEGORY_NAMES,
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            detail=detail,
            cursor=cursor,
            limit=limit,
        )
        objects = _group_pack_categories(knowledge_categories, detail=detail)
        return {
            "status": objects["status"],
            "pack_id": pack_id,
            "kind": kind,
            "metadata": metadata,
            "objects": objects,
        }

    if kind == "settings":
        settings_categories = await _gather_pack_http_categories(
            client,
            security=http_security,
            endpoints=_SETTINGS_ENDPOINTS,
            category_names=_SETTINGS_CATEGORY_NAMES,
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            detail=detail,
            cursor=cursor,
            limit=limit,
        )
        objects = _group_pack_categories(settings_categories, detail=detail)
        return {
            "status": objects["status"],
            "pack_id": pack_id,
            "kind": kind,
            "metadata": metadata,
            "objects": objects,
        }

    sources, destinations, pipelines, routes, knowledge_categories, settings_categories = await asyncio.gather(
        _collect_shaped_sdk_section(
            client,
            security=security,
            section_kind="sources",
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            object_id=None,
            detail=detail,
            cursor=None,
            limit=None,
        ),
        _collect_shaped_sdk_section(
            client,
            security=security,
            section_kind="destinations",
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            object_id=None,
            detail=detail,
            cursor=None,
            limit=None,
        ),
        _collect_shaped_sdk_section(
            client,
            security=security,
            section_kind="pipelines",
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            object_id=None,
            detail=detail,
            cursor=None,
            limit=None,
        ),
        _collect_shaped_sdk_section(
            client,
            security=security,
            section_kind="routes",
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            object_id=None,
            detail=detail,
            cursor=None,
            limit=None,
        ),
        _gather_pack_http_categories(
            client,
            security=http_security,
            endpoints=_KNOWLEDGE_ENDPOINTS,
            category_names=_KNOWLEDGE_CATEGORY_NAMES,
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            detail=detail,
            cursor=None,
            limit=None,
        ),
        _gather_pack_http_categories(
            client,
            security=http_security,
            endpoints=_SETTINGS_ENDPOINTS,
            category_names=_SETTINGS_CATEGORY_NAMES,
            timeout_ms=timeout_ms,
            pack_id=pack_id,
            server_url=server_url,
            detail=detail,
            cursor=None,
            limit=None,
        ),
    )

    sections = {
        "sources": sources,
        "destinations": destinations,
        "pipelines": pipelines,
        "routes": routes,
        "knowledge": _group_pack_categories(knowledge_categories, detail=detail),
        "settings": _group_pack_categories(settings_categories, detail=detail),
    }
    section_statuses = [section.get("status") for section in sections.values()]
    has_error = any(status not in {"ok", "unavailable", "partial_unavailable"} for status in section_statuses)
    has_unavailable = any(status in {"unavailable", "partial_unavailable"} for status in section_statuses)
    return {
        "status": "partial_error" if has_error else "partial_unavailable" if has_unavailable else "ok",
        "pack_id": pack_id,
        "detail": detail,
        "metadata": metadata,
        "sections": sections,
    }


async def install_pack(
    client: CriblControlPlane,
    *,
    timeout_ms: int,
    request: Mapping[str, Any],
    server_url: str | None = None,
    policy: PackSecurityPolicy | None = None,
) -> dict[str, Any]:
    """Install a Pack from an ID/source request body."""
    validated_request = _validate_install_pack_request(request, policy=policy)
    return await _run_pack_api_call(
        lambda: client.packs.install_async(
            request=cast("Any", validated_request),
            **_pack_call_kwargs(timeout_ms=timeout_ms, server_url=server_url),
        ),
        serializer=_serialize_counted_response,
        resource_type="packs",
        server_url=server_url,
    )


async def upload_pack(
    client: CriblControlPlane,
    *,
    timeout_ms: int,
    file_path: str | Path,
    server_url: str | None = None,
) -> dict[str, Any]:
    """Upload a local Pack file and return the install source returned by Cribl."""
    path = _resolve_pack_file(file_path)
    request_body = await asyncio.to_thread(path.read_bytes)

    return await _run_pack_api_call(
        lambda: client.packs.upload_async(
            filename=path.name,
            request_body=request_body,
            **_pack_call_kwargs(timeout_ms=timeout_ms, server_url=server_url),
        ),
        serializer=_serialize_single_response,
        resource_type="packs",
        server_url=server_url,
    )


async def update_pack(
    client: CriblControlPlane,
    *,
    timeout_ms: int,
    pack_id: str,
    request: PackUpdateRequest,
    server_url: str | None = None,
    policy: PackSecurityPolicy | None = None,
) -> dict[str, Any]:
    """Upgrade an installed Pack from a source URL or uploaded source ID."""
    update_kwargs = _pack_update_kwargs(
        pack_id=pack_id,
        request=request,
        timeout_ms=timeout_ms,
        server_url=server_url,
        policy=policy,
    )
    return await _run_pack_api_call(
        lambda: client.packs.update_async(**update_kwargs),
        serializer=_serialize_counted_response,
        resource_type="packs",
        server_url=server_url,
    )


async def delete_pack(
    client: CriblControlPlane,
    *,
    timeout_ms: int,
    pack_id: str,
    server_url: str | None = None,
) -> dict[str, Any]:
    """Uninstall an installed Pack by ID."""
    validate_path_segment(pack_id, field_name="pack_id")
    return await _run_pack_api_call(
        lambda: client.packs.delete_async(
            id=pack_id,
            **_pack_call_kwargs(timeout_ms=timeout_ms, server_url=server_url),
        ),
        serializer=_serialize_counted_response,
        resource_type="packs",
        server_url=server_url,
    )


__all__ = [
    "PackObjectDetail",
    "PackObjectKind",
    "PackSecurityPolicy",
    "PackUpdateRequest",
    "PackUpgradeOptions",
    "ResolvedPackGroupScope",
    "collect_packs",
    "delete_pack",
    "get_pack",
    "install_pack",
    "resolve_pack_group_scope",
    "update_pack",
    "upload_pack",
    "validate_pack_install_request",
    "validate_pack_source",
    "validate_pack_update_request",
]
