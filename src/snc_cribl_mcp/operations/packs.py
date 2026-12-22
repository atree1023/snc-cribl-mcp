"""Helpers for managing top-level and distributed worker-group or Edge-fleet Cribl Packs."""

import asyncio
import errno
import ipaddress
import os
import re
import socket
import stat
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlsplit, urlunsplit

import httpx
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.errors import CriblControlPlaneError, ResponseValidationError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security

from ..config import DEFAULT_MAX_PACK_UPLOAD_BYTES
from .common import (
    DEFAULT_MAX_CONCURRENCY,
    HTTP_NOT_FOUND,
    GroupMatchField,
    build_unavailable_result,
    coerce_cursor,
    coerce_limit,
    collect_paginated_sdk_response_items,
    counted_sdk_response_count,
    counted_sdk_response_items,
    enabled_state,
    encode_path_segment,
    extract_group_id,
    gather_bounded,
    get_auth_headers,
    get_group_url,
    is_counted_sdk_response,
    list_groups_minimal,
    normalize_group_text,
    optional_str,
    require_security,
    select_group_match,
    serialize_model,
    unwrap_sdk_response,
    validate_path_segment,
)
from .config_objects import ConfigObjectKind, extract_config_object_refs
from .pipeline_api import request_pipelines
from .redaction import redact_sensitive_values
from .validation_errors import format_response_validation_error, sanitize_exception_message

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

_DEFAULT_HTTPS_PORT = 443
_ASCII_CONTROL_LIMIT = 32
_HTTP_REDIRECT_MIN = 300
_HTTP_REDIRECT_MAX = 400
_MAX_REMOTE_PACK_BYTES = 50 * 1024 * 1024
_DEFAULT_REMOTE_PACK_FILENAME = "pack.crbl"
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
_SDK_PACK_SECTIONS: tuple[Literal["sources", "destinations", "pipelines", "routes"], ...] = (
    "sources",
    "destinations",
    "pipelines",
    "routes",
)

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
    """Server-side policy controlling Pack source hosts, local uploads, and custom JavaScript functions."""

    allow_custom_functions: bool = False
    allowed_source_hosts: tuple[str, ...] = ()
    pack_upload_dir: Path | None = None
    max_pack_upload_bytes: int = DEFAULT_MAX_PACK_UPLOAD_BYTES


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
class ValidatedPackInstallRequest:
    """Pre-validated and normalized Pack install request payload."""

    payload: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ValidatedPackUpdateRequest:
    """Pre-validated Pack upgrade target ID, source, and upgrade options."""

    pack_id: str
    source: str
    allow_custom_functions: bool
    minor: bool | None = None
    spec: str | None = None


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


def _pack_item_id(item: dict[str, Any]) -> str | None:
    """Return the most useful identifier for a Pack object."""
    for key in ("id", "name", "fileName", "filename", "path"):
        value = item.get(key)
        if value is not None:
            return str(value)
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
        "name": optional_str(item.get("name")),
        "type": optional_str(item.get("type")),
        "enabled": enabled_state(item),
        "description": optional_str(item.get("description")),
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
        summary["payload"] = redact_sensitive_values(item)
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
    start = coerce_cursor(cursor)
    bounded_limit = coerce_limit(limit)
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
        return format_response_validation_error(
            exc=exc,
            resource_type=resource_type,
            product="packs",
            group_id=_pack_scope_label(server_url),
        )

    if exc.status_code == HTTP_NOT_FOUND:
        return build_unavailable_result(is_grouped=False)

    return {
        "status": "error",
        "error": sanitize_exception_message(exc),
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
            "error": f"Network error while managing Cribl Packs: {sanitize_exception_message(exc)}",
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
            "error": sanitize_exception_message(exc),
            "error_type": exc.__class__.__name__,
            "status_code": exc.response.status_code,
        }
    except httpx.HTTPError as exc:
        return {
            "status": "error",
            "error": f"Network error while reading Pack contents: {sanitize_exception_message(exc)}",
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
    semaphore: asyncio.Semaphore | None = None,
) -> dict[str, dict[str, Any]]:
    """Collect direct-HTTP Pack categories and return them keyed by friendly category name."""
    results = await gather_bounded(
        [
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
        ],
        semaphore=semaphore,
    )
    return {category_names[endpoint_kind]: category for endpoint_kind, category in zip(endpoints, results, strict=True)}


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


def _normalize_ip_address(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 addresses so IPv4 range checks apply uniformly."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_unsafe_pack_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True when an IP falls in loopback, link-local, unspecified, multicast, or reserved ranges."""
    normalized = _normalize_ip_address(ip)
    return (
        normalized.is_loopback
        or normalized.is_link_local
        or normalized.is_unspecified
        or normalized.is_multicast
        or normalized.is_reserved
    )


def _ip_matches_allowlist(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allowed_hosts: tuple[str, ...],
) -> bool:
    """Return True when an IP address matches an allowlisted IP or CIDR range."""
    normalized = _normalize_ip_address(ip)
    candidates = (ip, normalized) if normalized != ip else (ip,)
    for entry in allowed_hosts:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if any(candidate.version == network.version and candidate in network for candidate in candidates):
            return True
    return False


def _has_ip_allowlist_entries(allowed_hosts: tuple[str, ...]) -> bool:
    """Return True when allowed_hosts contains at least one IP address or CIDR range."""
    for entry in allowed_hosts:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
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


def _validate_resolved_ips(
    *,
    normalized_host: str,
    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    allowed_hosts: tuple[str, ...],
    host_matched: bool,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Validate every resolved IP against allowlist and unsafe-range rules, returning normalized IPs."""
    validated: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for ip in resolved_ips:
        explicit_ip_match = _ip_matches_allowlist(ip, allowed_hosts)
        if not host_matched and not explicit_ip_match:
            msg = f"Pack source host '{normalized_host}' resolves to an IP address ({ip}) not in allowed_pack_source_hosts."
            raise ValueError(msg)
        if _is_unsafe_pack_ip(ip) and not explicit_ip_match:
            msg = f"Pack source host '{normalized_host}' resolves to a disallowed IP address ({ip})."
            raise ValueError(msg)
        validated.append(_normalize_ip_address(ip))
    return validated


def _check_pack_source_allowlist_static(
    *,
    scheme: str,
    normalized_host: str,
    allowed_hosts: tuple[str, ...],
) -> bool:
    """Run pure in-memory allowlist checks; return True if allowed without DNS, False if DNS is required."""
    if not allowed_hosts:
        msg = (
            f"Remote Pack source host '{normalized_host}' is not allowed. "
            "Configure allowed_pack_source_hosts in config.toml or upload a local .crbl file with upload_pack."
        )
        raise ValueError(msg)

    if _host_matches_allowlist(normalized_host, allowed_hosts):
        return True

    ip_literal = _parse_ip_literal(normalized_host)
    if ip_literal is not None:
        if _ip_matches_allowlist(ip_literal, allowed_hosts):
            return True
        msg = f"Remote Pack source host '{normalized_host}' is not in allowed_pack_source_hosts."
        raise ValueError(msg)

    if scheme == "git+https":
        msg = (
            f"Remote git+https Pack source host '{normalized_host}' must explicitly match "
            "allowed_pack_source_hosts in config.toml."
        )
        raise ValueError(msg)

    if normalized_host == "localhost" or normalized_host.endswith(".localhost"):
        msg = f"Pack source host '{normalized_host}' is not allowed."
        raise ValueError(msg)

    if not _has_ip_allowlist_entries(allowed_hosts):
        msg = f"Remote Pack source host '{normalized_host}' is not in allowed_pack_source_hosts."
        raise ValueError(msg)

    return False


def _parse_pack_source_url_target(source: str) -> tuple[str, str, int]:
    """Validate URL syntax, scheme, credentials, and host, returning (scheme, normalized_host, port)."""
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

    return scheme, normalized_host, port


def _is_valid_uploaded_pack_id(value: object) -> bool:
    """Return True when value is a safe uploaded Pack identifier."""
    if not isinstance(value, str) or not value:
        return False
    if "/" in value or "\\" in value or ".." in value:
        return False
    return _UPLOADED_PACK_ID_PATTERN.fullmatch(value) is not None


def _validate_pack_source_static(
    source: object,
    *,
    policy: PackSecurityPolicy,
) -> tuple[str, tuple[str, int] | None]:
    """Run all non-blocking Pack source checks, returning (source, dns_target_or_none)."""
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
        scheme, normalized_host, port = _parse_pack_source_url_target(source)
        allowed_statically = _check_pack_source_allowlist_static(
            scheme=scheme,
            normalized_host=normalized_host,
            allowed_hosts=policy.allowed_source_hosts,
        )
        return source, None if allowed_statically else (normalized_host, port)

    if not _is_valid_uploaded_pack_id(source):
        msg = f"Invalid Pack source '{source}'. Expected an uploaded Pack identifier or an 'https://' / 'git+https://' URL."
        raise ValueError(msg)
    return source, None


def validate_pack_source(source: object, *, policy: PackSecurityPolicy | None = None) -> str:
    """Validate a Pack source as a safe uploaded Pack identifier or allowlisted https/git+https URL."""
    effective_policy = policy or PackSecurityPolicy()
    validated_source, dns_target = _validate_pack_source_static(source, policy=effective_policy)
    if dns_target is not None:
        normalized_host, port = dns_target
        resolved_ips = _resolve_host_ips(normalized_host, port)
        _validate_resolved_ips(
            normalized_host=normalized_host,
            resolved_ips=resolved_ips,
            allowed_hosts=effective_policy.allowed_source_hosts,
            host_matched=False,
        )
    return validated_source


async def validate_pack_source_async(source: object, *, policy: PackSecurityPolicy | None = None) -> str:
    """Asynchronously validate a Pack source, offloading CIDR-allowlist DNS resolution off the event loop."""
    effective_policy = policy or PackSecurityPolicy()
    validated_source, dns_target = _validate_pack_source_static(source, policy=effective_policy)
    if dns_target is not None:
        normalized_host, port = dns_target
        resolved_ips = await asyncio.to_thread(_resolve_host_ips, normalized_host, port)
        _validate_resolved_ips(
            normalized_host=normalized_host,
            resolved_ips=resolved_ips,
            allowed_hosts=effective_policy.allowed_source_hosts,
            host_matched=False,
        )
    return validated_source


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


def _validate_install_request_unknown_fields(request: Mapping[str, Any]) -> dict[str, Any]:
    """Reject unknown Pack install request fields and return a mutable copy."""
    unknown_fields = sorted(field for field in request if field not in _INSTALL_REQUEST_FIELDS)
    if unknown_fields:
        allowed = ", ".join(sorted(_INSTALL_REQUEST_FIELDS))
        unknown = ", ".join(unknown_fields)
        msg = f"Unsupported Pack install request field(s): {unknown}. Allowed fields: {allowed}."
        raise ValueError(msg)
    return dict(request)


def _finalize_install_pack_request(validated: dict[str, Any], *, policy: PackSecurityPolicy) -> dict[str, Any]:
    """Validate and normalize allowCustomFunctions / allow_custom_functions on a Pack install request."""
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
    validated["allow_custom_functions"] = _resolve_allow_custom_functions(requested_allow, policy=policy)
    return validated


def validate_pack_install_request(
    request: Mapping[str, Any],
    *,
    policy: PackSecurityPolicy | None = None,
) -> dict[str, Any]:
    """Validate and normalize a Pack install request before invoking Cribl."""
    effective_policy = policy or PackSecurityPolicy()
    validated = _validate_install_request_unknown_fields(request)
    if "source" in validated and validated["source"] is not None:
        validated["source"] = validate_pack_source(validated["source"], policy=effective_policy)
    return _finalize_install_pack_request(validated, policy=effective_policy)


async def validate_pack_install_request_async(
    request: Mapping[str, Any],
    *,
    policy: PackSecurityPolicy | None = None,
) -> ValidatedPackInstallRequest:
    """Asynchronously validate and normalize a Pack install request before invoking Cribl."""
    effective_policy = policy or PackSecurityPolicy()
    validated = _validate_install_request_unknown_fields(request)
    if "source" in validated and validated["source"] is not None:
        validated["source"] = await validate_pack_source_async(validated["source"], policy=effective_policy)
    return ValidatedPackInstallRequest(payload=_finalize_install_pack_request(validated, policy=effective_policy))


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


async def validate_pack_update_request_async(
    *,
    pack_id: str,
    request: PackUpdateRequest,
    policy: PackSecurityPolicy | None = None,
) -> ValidatedPackUpdateRequest:
    """Asynchronously validate a Pack upgrade target ID, source, and custom-function policy."""
    effective_policy = policy or PackSecurityPolicy()
    validate_path_segment(pack_id, field_name="pack_id")
    validated_source = await validate_pack_source_async(request.source, policy=effective_policy)
    allow_custom_functions = _resolve_allow_custom_functions(
        request.options.allow_custom_functions,
        policy=effective_policy,
    )
    return ValidatedPackUpdateRequest(
        pack_id=pack_id,
        source=validated_source,
        allow_custom_functions=allow_custom_functions,
        minor=request.options.minor,
        spec=request.options.spec,
    )


def _pack_update_kwargs_from_validated(
    validated: ValidatedPackUpdateRequest,
    *,
    timeout_ms: int,
    server_url: str | None,
) -> dict[str, Any]:
    """Build Pack update SDK kwargs from a pre-validated update request."""
    kwargs: dict[str, Any] = {
        "id": validated.pack_id,
        "source": validated.source,
        "allow_custom_functions": validated.allow_custom_functions,
        **_pack_call_kwargs(timeout_ms=timeout_ms, server_url=server_url),
    }
    if validated.minor is not None:
        kwargs["minor"] = validated.minor
    if validated.spec is not None:
        kwargs["spec"] = validated.spec
    return kwargs


def _validate_max_pack_upload_bytes(max_bytes: int) -> int:
    """Ensure the configured local Pack upload byte limit is a positive integer."""
    if isinstance(max_bytes, bool) or max_bytes < 1:
        msg = "max_pack_upload_bytes must be a positive integer."
        raise ValueError(msg)
    return max_bytes


def _normalize_allowed_upload_dir(allowed_dir: str | Path | None) -> Path:
    """Return the canonical allowed Pack upload directory or raise ValueError."""
    if allowed_dir is None:
        msg = "Local Pack uploads require pack_upload_dir to be configured in config.toml."
        raise ValueError(msg)
    if isinstance(allowed_dir, str) and not allowed_dir.strip():
        msg = "Local Pack uploads require pack_upload_dir to be configured in config.toml."
        raise ValueError(msg)
    canonical = Path(allowed_dir).expanduser().resolve()
    if not canonical.is_dir():
        msg = "Configured pack_upload_dir does not exist or is not a directory."
        raise ValueError(msg)
    return canonical


def _reject_relative_symlink_components(raw_path: Path, *, allowed_dir: Path) -> None:
    """Reject symlinks and escapes while walking a relative path beneath allowed_dir."""
    current = allowed_dir
    for part in raw_path.parts:
        if part in {"", "."}:
            continue
        if part == "..":
            current = current.parent
            if not current.is_relative_to(allowed_dir):
                msg = "Pack file path must be within the configured pack_upload_dir."
                raise ValueError(msg)
            continue
        current /= part
        if current.is_symlink():
            msg = "Symlinks are not allowed for Pack uploads."
            raise ValueError(msg)


def _reject_symlink_components(candidate: Path, *, allowed_dir: Path, raw_path: Path) -> None:
    """Reject symlinks at the target or any intermediate component beneath allowed_dir."""
    if candidate.is_symlink():
        msg = "Symlinks are not allowed for Pack uploads."
        raise ValueError(msg)
    if not raw_path.is_absolute():
        _reject_relative_symlink_components(raw_path, allowed_dir=allowed_dir)
        return

    for parent in candidate.parents:
        if parent == allowed_dir:
            return
        if parent.is_symlink():
            msg = "Symlinks are not allowed for Pack uploads."
            raise ValueError(msg)
        if parent.resolve(strict=False) == allowed_dir:
            return


def _resolve_pack_file(file_path: str | Path, *, allowed_dir: str | Path | None) -> Path:
    """Return a canonical regular .crbl Pack file confined to allowed_dir."""
    base_dir = _normalize_allowed_upload_dir(allowed_dir)
    raw_text = str(file_path)
    if not raw_text.strip():
        msg = "Pack file_path must not be blank."
        raise ValueError(msg)
    if "\x00" in raw_text:
        msg = "Pack file_path must not contain null bytes."
        raise ValueError(msg)

    raw_path = Path(file_path)
    candidate = raw_path if raw_path.is_absolute() else base_dir / raw_path

    _reject_symlink_components(candidate, allowed_dir=base_dir, raw_path=raw_path)

    # Check lexical confinement before strict resolution to avoid an outside existence oracle.
    if not candidate.resolve(strict=False).is_relative_to(base_dir):
        msg = "Pack file path must be within the configured pack_upload_dir."
        raise ValueError(msg)

    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        msg = "Pack file not found."
        raise ValueError(msg) from exc

    if not resolved.is_relative_to(base_dir):
        msg = "Pack file path must be within the configured pack_upload_dir."
        raise ValueError(msg)
    if resolved.suffix.lower() != ".crbl":
        msg = f"Invalid Pack file extension: {resolved.suffix}. Expected .crbl"
        raise ValueError(msg)
    if not resolved.is_file():
        msg = "Pack file must be a regular file."
        raise ValueError(msg)
    return resolved


def _read_pack_file_bytes(path: Path, *, max_bytes: int) -> bytes:
    """Safely open, stat, size-check, and read a regular Pack file without following symlinks."""
    validated_max = _validate_max_pack_upload_bytes(max_bytes)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            msg = "Symlinks are not allowed for Pack uploads."
            raise ValueError(msg) from exc
        if exc.errno == errno.ENOENT:
            msg = "Pack file not found."
            raise ValueError(msg) from exc
        msg = f"Unable to open Pack file: {exc.strerror or type(exc).__name__}"
        raise ValueError(msg) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            msg = "Pack file must be a regular file."
            raise ValueError(msg)
        if st.st_size > validated_max:
            msg = f"Pack file exceeds maximum allowed size of {validated_max} bytes."
            raise ValueError(msg)
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(validated_max + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(data) > validated_max:
        msg = f"Pack file exceeds maximum allowed size of {validated_max} bytes."
        raise ValueError(msg)
    return data


def validate_pack_upload_request(
    file_path: str | Path,
    *,
    policy: PackSecurityPolicy | None = None,
) -> Path:
    """Validate a local Pack upload path and file size against the active security policy."""
    effective_policy = policy or PackSecurityPolicy()
    max_bytes = _validate_max_pack_upload_bytes(effective_policy.max_pack_upload_bytes)
    resolved = _resolve_pack_file(file_path, allowed_dir=effective_policy.pack_upload_dir)
    try:
        st = resolved.lstat()
    except OSError as exc:
        msg = "Pack file not found."
        raise ValueError(msg) from exc
    if stat.S_ISLNK(st.st_mode):
        msg = "Symlinks are not allowed for Pack uploads."
        raise ValueError(msg)
    if not stat.S_ISREG(st.st_mode):
        msg = "Pack file must be a regular file."
        raise ValueError(msg)
    if st.st_size > max_bytes:
        msg = f"Pack file exceeds maximum allowed size of {max_bytes} bytes."
        raise ValueError(msg)
    return resolved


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
    matched = select_group_match(groups, selector=normalized_group, product=product)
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
        group_name=normalize_group_text(matched_group.get("name")),
        group_description=normalize_group_text(matched_group.get("description")),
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

    http_security = require_security(security, message="security is required for HTTP-backed Pack kinds")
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

    semaphore = asyncio.Semaphore(DEFAULT_MAX_CONCURRENCY)
    sdk_sections, knowledge_categories, settings_categories = await asyncio.gather(
        gather_bounded(
            [
                _collect_shaped_sdk_section(
                    client,
                    security=security,
                    section_kind=section_kind,
                    timeout_ms=timeout_ms,
                    pack_id=pack_id,
                    server_url=server_url,
                    object_id=None,
                    detail=detail,
                    cursor=None,
                    limit=None,
                )
                for section_kind in _SDK_PACK_SECTIONS
            ],
            semaphore=semaphore,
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
            semaphore=semaphore,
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
            semaphore=semaphore,
        ),
    )
    sections = {
        **dict(zip(_SDK_PACK_SECTIONS, sdk_sections, strict=True)),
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


def _is_remote_https_source(source: object) -> bool:
    """Return True when source is an https:// URL that must be fetched on the MCP server."""
    return isinstance(source, str) and urlsplit(source).scheme.lower() == "https"


def _pack_filename_from_url(url: str) -> str:
    """Derive a safe .crbl upload filename from an allowlisted HTTPS Pack URL."""
    candidate = Path(urlsplit(url).path).name
    if candidate and candidate.lower().endswith(".crbl") and _UPLOADED_PACK_ID_PATTERN.fullmatch(candidate):
        return candidate
    return _DEFAULT_REMOTE_PACK_FILENAME


def _check_content_length_cap(headers: httpx.Headers, *, url: str, max_bytes: int) -> None:
    """Reject responses whose Content-Length header exceeds the maximum download size."""
    raw_length = headers.get("content-length")
    if raw_length is None:
        return
    try:
        declared_bytes = int(raw_length)
    except ValueError:
        return
    if declared_bytes > max_bytes:
        msg = f"Remote Pack archive '{url}' exceeds maximum allowed size of {max_bytes} bytes."
        raise ValueError(msg)


@dataclass(frozen=True)
class _PinnedDownloadTarget:
    """Validated, IP-pinned target for a remote HTTPS Pack download."""

    url: str
    host_header: str
    sni_hostname: str


def _format_host_header(normalized_host: str, port: int | None) -> str:
    """Format an HTTP Host header value, bracketing IPv6 literals and preserving non-default ports."""
    is_ipv6 = isinstance(_parse_ip_literal(normalized_host), ipaddress.IPv6Address)
    formatted_host = f"[{normalized_host}]" if is_ipv6 else normalized_host
    if port is not None and port != _DEFAULT_HTTPS_PORT:
        return f"{formatted_host}:{port}"
    return formatted_host


async def _resolve_pinned_download_target(
    url: str,
    *,
    allowed_hosts: tuple[str, ...],
) -> _PinnedDownloadTarget:
    """Resolve and validate the destination IP once, returning an IP-pinned download target."""
    parsed = urlsplit(url)
    if not parsed.hostname:
        msg = f"Invalid Pack source URL '{url}': hostname is required."
        raise ValueError(msg)

    normalized_host = parsed.hostname.rstrip(".").lower()
    if not normalized_host:
        msg = f"Invalid Pack source URL '{url}': hostname is required."
        raise ValueError(msg)

    if not allowed_hosts:
        msg = (
            f"Remote Pack source host '{normalized_host}' is not allowed. "
            "Configure allowed_pack_source_hosts in config.toml or upload a local .crbl file with upload_pack."
        )
        raise ValueError(msg)

    port = parsed.port or _DEFAULT_HTTPS_PORT
    host_matched = _host_matches_allowlist(normalized_host, allowed_hosts)
    ip_literal = _parse_ip_literal(normalized_host)
    if ip_literal is not None:
        validated_ips = _validate_resolved_ips(
            normalized_host=normalized_host,
            resolved_ips=[ip_literal],
            allowed_hosts=allowed_hosts,
            host_matched=host_matched,
        )
    else:
        if not host_matched:
            if normalized_host == "localhost" or normalized_host.endswith(".localhost"):
                msg = f"Pack source host '{normalized_host}' is not allowed."
                raise ValueError(msg)
            if not _has_ip_allowlist_entries(allowed_hosts):
                msg = f"Remote Pack source host '{normalized_host}' is not in allowed_pack_source_hosts."
                raise ValueError(msg)
        resolved_ips = await asyncio.to_thread(_resolve_host_ips, normalized_host, port)
        validated_ips = _validate_resolved_ips(
            normalized_host=normalized_host,
            resolved_ips=resolved_ips,
            allowed_hosts=allowed_hosts,
            host_matched=host_matched,
        )

    pinned_ip = validated_ips[0]
    pinned_host = f"[{pinned_ip}]" if isinstance(pinned_ip, ipaddress.IPv6Address) else str(pinned_ip)
    pinned_url = urlunsplit(("https", f"{pinned_host}:{port}", parsed.path, parsed.query, ""))
    return _PinnedDownloadTarget(
        url=pinned_url,
        host_header=_format_host_header(normalized_host, parsed.port),
        sni_hostname=normalized_host,
    )


async def _download_remote_pack(
    url: str,
    *,
    timeout_ms: int,
    policy: PackSecurityPolicy | None = None,
) -> tuple[str, bytes]:
    """Download an allowlisted HTTPS Pack archive on the MCP host without following redirects."""
    effective_policy = policy or PackSecurityPolicy()
    target = await _resolve_pinned_download_target(url, allowed_hosts=effective_policy.allowed_source_hosts)
    timeout_seconds = max(timeout_ms / 1000.0, 0.001)
    filename = _pack_filename_from_url(url)
    payload = bytearray()

    async with (
        httpx.AsyncClient(follow_redirects=False, timeout=httpx.Timeout(timeout_seconds)) as http_client,
        http_client.stream(
            "GET",
            target.url,
            headers={"Host": target.host_header},
            extensions={"sni_hostname": target.sni_hostname},
        ) as response,
    ):
        if _HTTP_REDIRECT_MIN <= response.status_code < _HTTP_REDIRECT_MAX:
            msg = f"Remote Pack source URL '{url}' returned an HTTP {response.status_code} redirect, which is not allowed."
            raise ValueError(msg)
        response.raise_for_status()
        _check_content_length_cap(response.headers, url=url, max_bytes=_MAX_REMOTE_PACK_BYTES)

        async for chunk in response.aiter_bytes():
            payload.extend(chunk)
            if len(payload) > _MAX_REMOTE_PACK_BYTES:
                msg = f"Remote Pack archive '{url}' exceeds maximum allowed size of {_MAX_REMOTE_PACK_BYTES} bytes."
                raise ValueError(msg)

    if not payload:
        msg = f"Remote Pack archive '{url}' returned an empty response body."
        raise ValueError(msg)

    return filename, bytes(payload)


async def _stage_remote_https_pack(
    client: CriblControlPlane,
    *,
    source: str,
    timeout_ms: int,
    server_url: str | None,
    policy: PackSecurityPolicy | None = None,
) -> tuple[str | None, dict[str, Any] | None]:
    """Download an allowlisted HTTPS Pack archive on the MCP host and upload it to Cribl."""
    try:
        filename, pack_bytes = await _download_remote_pack(source, timeout_ms=timeout_ms, policy=policy)
    except httpx.HTTPError as exc:
        error_payload: dict[str, Any] = {
            "status": "error",
            "error": sanitize_exception_message(exc),
            "error_type": type(exc).__name__,
        }
        if isinstance(exc, httpx.HTTPStatusError):
            error_payload["status_code"] = exc.response.status_code
        return None, error_payload

    upload_result = await _run_pack_api_call(
        lambda: client.packs.upload_async(
            filename=filename,
            request_body=pack_bytes,
            **_pack_call_kwargs(timeout_ms=timeout_ms, server_url=server_url),
        ),
        serializer=_serialize_single_response,
        resource_type="packs",
        server_url=server_url,
    )
    if upload_result.get("status") != "ok":
        return None, upload_result

    uploaded_source = upload_result.get("source")
    if not _is_valid_uploaded_pack_id(uploaded_source):
        return None, {
            "status": "error",
            "error": "Cribl Pack upload response did not include a valid uploaded source identifier.",
            "error_type": "ValueError",
        }
    return cast("str", uploaded_source), None


async def install_pack(
    client: CriblControlPlane,
    *,
    timeout_ms: int,
    request: Mapping[str, Any] | ValidatedPackInstallRequest,
    server_url: str | None = None,
    policy: PackSecurityPolicy | None = None,
) -> dict[str, Any]:
    """Install a Pack from an ID/source request body."""
    if isinstance(request, ValidatedPackInstallRequest):
        validated_request = dict(request.payload)
    else:
        validated_request = dict((await validate_pack_install_request_async(request, policy=policy)).payload)
    source = validated_request.get("source")
    if _is_remote_https_source(source):
        uploaded_source, error_payload = await _stage_remote_https_pack(
            client,
            source=cast("str", source),
            timeout_ms=timeout_ms,
            server_url=server_url,
            policy=policy,
        )
        if error_payload is not None:
            return error_payload
        validated_request["source"] = uploaded_source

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
    allowed_dir: str | Path | None = None,
    max_bytes: int = DEFAULT_MAX_PACK_UPLOAD_BYTES,
) -> dict[str, Any]:
    """Upload a local Pack file and return the install source returned by Cribl."""
    validated_max = _validate_max_pack_upload_bytes(max_bytes)
    path = _resolve_pack_file(file_path, allowed_dir=allowed_dir)
    request_body = await asyncio.to_thread(_read_pack_file_bytes, path, max_bytes=validated_max)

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
    request: PackUpdateRequest | ValidatedPackUpdateRequest,
    server_url: str | None = None,
    policy: PackSecurityPolicy | None = None,
) -> dict[str, Any]:
    """Upgrade an installed Pack from a source URL or uploaded source ID."""
    if isinstance(request, ValidatedPackUpdateRequest):
        if request.pack_id != pack_id:
            msg = f"Validated Pack update request pack_id '{request.pack_id}' does not match '{pack_id}'."
            raise ValueError(msg)
        validated = request
    else:
        validated = await validate_pack_update_request_async(pack_id=pack_id, request=request, policy=policy)

    update_kwargs = _pack_update_kwargs_from_validated(
        validated,
        timeout_ms=timeout_ms,
        server_url=server_url,
    )
    source = update_kwargs.get("source")
    if _is_remote_https_source(source):
        uploaded_source, error_payload = await _stage_remote_https_pack(
            client,
            source=cast("str", source),
            timeout_ms=timeout_ms,
            server_url=server_url,
            policy=policy,
        )
        if error_payload is not None:
            return error_payload
        update_kwargs["source"] = uploaded_source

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
    "ValidatedPackInstallRequest",
    "ValidatedPackUpdateRequest",
    "collect_packs",
    "delete_pack",
    "get_pack",
    "install_pack",
    "resolve_pack_group_scope",
    "update_pack",
    "upload_pack",
    "validate_pack_install_request",
    "validate_pack_install_request_async",
    "validate_pack_source",
    "validate_pack_source_async",
    "validate_pack_update_request",
    "validate_pack_update_request_async",
    "validate_pack_upload_request",
]
