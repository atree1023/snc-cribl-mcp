"""Context-free CRUD helpers over SDK and direct HTTP transports.

Each resource's transport (Cribl Control Plane SDK or direct HTTP) and
supported actions are defined by ``RESOURCE_SPECS``. These helpers are
intentionally independent of FastMCP ``Context`` so they can be reused by
aggregate workflows such as cross-leader copy and sync validation.
"""

import hashlib
import inspect
import re
from copy import deepcopy
from dataclasses import dataclass
from functools import cache, partial
from typing import Any, Literal, cast

from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security

from ..client.cribl_client import sdk_http_client
from ..models.json_types import JsonValue
from .common import (
    HTTP_NOT_FOUND,
    collect_paginated_sdk_response_items,
    counted_sdk_response_items,
    encode_path_segment,
    gather_bounded,
    get_auth_headers,
    get_group_url,
    serialize_model,
    validate_path_segment,
)
from .lossless_api import CONNECTOR_ENDPOINTS, config_security, request_config
from .pipeline_api import request_pipelines

type CrudAction = Literal["append", "create", "get", "list", "update"]
type ResourceKind = Literal[
    "breakers",
    "destinations",
    "groups",
    "lookups",
    "pipelines",
    "routes",
    "sources",
    "variables",
]
type ResourceScope = Literal["group", "product"]
type ResourceTransport = Literal["http", "sdk"]

# Generated 0.15 input/output models can drop OpenTelemetry and Cribl Lake
# settings. Keep both directions on the same lossless path as pipeline JSON.
_LOSSLESS_REQUESTS = {
    "pipelines": request_pipelines,
    "sources": partial(request_config, resource="sources"),
    "destinations": partial(request_config, resource="destinations"),
}
_CONNECTOR_MANAGED_FIELDS = frozenset({"status", "notifications", "__srcGroup", "__srcOverridden"})
_SOURCE_MANAGED_FIELDS = _CONNECTOR_MANAGED_FIELDS | {
    "criblSourceProvenance",
    "captureHeadersWarning",
    "visibilityTimeoutWarning",
}

_DUMMY_CLIENT = CriblControlPlane(server_url="https://example.invalid")
_METHOD_NAME_BY_ACTION: dict[CrudAction, str] = {
    "append": "append_async",
    "create": "create_async",
    "get": "get_async",
    "list": "list_async",
    "update": "update_async",
}
_METHOD_INFRASTRUCTURE_PARAMS = {
    "http_headers",
    "product",
    "retries",
    "self",
    "server_url",
    "timeout_ms",
}
_CAMEL_BOUNDARY = re.compile(r"(?<!^)(?=[A-Z])")
_LOOKUP_NON_CONFIG = frozenset(
    {
        "_content",
        "_content_type",
        "_content_sha256",
        "fileInfo",
        "modified",
        "modifiedAt",
        "pendingTask",
        "rows",
        "size",
        "status",
        "version",
    }
)
# These are accepted by the create schema, but describe the installation or
# the origin of a group. Cross-Leader copies must not change cloud provisioning.
_GROUP_LOCAL_PARAMS = frozenset(
    {
        "cloud",
        "estimated_ingest_rate",
        "on_prem",
        "provisioned",
        "source_group_id",
        "src_group",
        "src_overridden",
    }
)


@dataclass(frozen=True, slots=True)
class ResourceSpec:
    """Describe the transport and CRUD surface for a managed Cribl resource."""

    kind: ResourceKind
    client_attr: str | None
    scope: ResourceScope
    supported_actions: frozenset[CrudAction]
    transport: ResourceTransport = "sdk"
    endpoint_path: str | None = None

    def supports(self, action: CrudAction) -> bool:
        """Return whether the configured transport supports the given action for this resource."""
        return action in self.supported_actions


RESOURCE_SPECS: dict[ResourceKind, ResourceSpec] = {
    "groups": ResourceSpec(
        kind="groups",
        client_attr="groups",
        scope="product",
        supported_actions=frozenset({"create", "get", "list", "update"}),
    ),
    "sources": ResourceSpec(
        kind="sources",
        client_attr=None,
        transport="http",
        endpoint_path=CONNECTOR_ENDPOINTS["sources"],
        scope="group",
        supported_actions=frozenset({"create", "get", "list", "update"}),
    ),
    "destinations": ResourceSpec(
        kind="destinations",
        client_attr=None,
        transport="http",
        endpoint_path=CONNECTOR_ENDPOINTS["destinations"],
        scope="group",
        supported_actions=frozenset({"create", "get", "list", "update"}),
    ),
    "pipelines": ResourceSpec(
        kind="pipelines",
        client_attr=None,
        scope="group",
        supported_actions=frozenset({"create", "get", "list", "update"}),
        transport="http",
        endpoint_path="pipelines",
    ),
    # Routes stay on direct HTTP: generated SDK request models fix the routing-table id (so generic id
    # arguments do not bind) and the SDK route-group model omits the ``disabled`` field, which a
    # whole-table update would silently reset on the target.
    "routes": ResourceSpec(
        kind="routes",
        client_attr=None,
        scope="group",
        supported_actions=frozenset({"append", "get", "list", "update"}),
        transport="http",
        endpoint_path="routes",
    ),
    "breakers": ResourceSpec(
        kind="breakers",
        client_attr=None,
        scope="group",
        supported_actions=frozenset({"create", "get", "list", "update"}),
        transport="http",
        endpoint_path="lib/breakers",
    ),
    "lookups": ResourceSpec(
        kind="lookups",
        client_attr=None,
        scope="group",
        supported_actions=frozenset({"create", "get", "list", "update"}),
        transport="http",
        endpoint_path="system/lookups",
    ),
    "variables": ResourceSpec(
        kind="variables",
        client_attr=None,
        scope="group",
        supported_actions=frozenset({"create", "get", "list", "update"}),
        transport="http",
        endpoint_path="lib/vars",
    ),
}


def get_resource_spec(kind: ResourceKind) -> ResourceSpec:
    """Return the static transport and CRUD spec for the given resource kind."""
    return RESOURCE_SPECS[kind]


@cache
def _allowed_method_params(kind: ResourceKind, action: CrudAction) -> frozenset[str]:
    """Return the accepted SDK parameter names for a resource action."""
    method_name = _METHOD_NAME_BY_ACTION[action]
    client_attr = RESOURCE_SPECS[kind].client_attr
    if client_attr is None:
        msg = f"Resource kind '{kind}' is not backed by an SDK component."
        raise ValueError(msg)
    component = getattr(_DUMMY_CLIENT, client_attr)
    method = getattr(component, method_name)
    params = set(inspect.signature(method).parameters)
    return frozenset(params - _METHOD_INFRASTRUCTURE_PARAMS)


def _camel_to_snake(name: str) -> str:
    """Convert lower/upper camel case SDK output keys to snake_case kwargs."""
    if name == "type":
        return "type_"
    return _CAMEL_BOUNDARY.sub("_", name).lower()


def _strip_none_and_copy(value: JsonValue) -> JsonValue:
    """Deep-copy a structure while removing keys with ``None`` values."""
    if isinstance(value, dict):
        result: dict[str, JsonValue] = {}
        typed_value = value
        for key, val in typed_value.items():
            if val is not None:
                result[key] = _strip_none_and_copy(val)
        return result
    if isinstance(value, list):
        typed_value = value
        return [_strip_none_and_copy(item) for item in typed_value]
    return deepcopy(value)


def _normalize_keyword_payload(kind: ResourceKind, action: CrudAction, item: dict[str, Any]) -> dict[str, Any]:
    """Normalize item data into explicit SDK keyword arguments."""
    allowed = _allowed_method_params(kind, action)
    return {
        name: deepcopy(value) for key, value in item.items() if value is not None and (name := _camel_to_snake(key)) in allowed
    }


def group_copy_payload(source: dict[str, Any], target: dict[str, Any] | None = None) -> dict[str, Any]:
    """Overlay portable settings on the target's managed state for a complete group PATCH."""
    portable = _allowed_method_params("groups", "create") - _GROUP_LOCAL_PARAMS
    payload = {key: value for key, value in source.items() if _camel_to_snake(key) in portable}
    if target is not None:
        if target.get("id") != source.get("id"):
            msg = "Source and target group ids must match for a group update."
            raise ValueError(msg)
        # A group PATCH replaces all fields. Retain target-only values, including
        # configVersion, worker counters and lookupDeployments, even if false or empty.
        payload.update({key: value for key, value in target.items() if _camel_to_snake(key) not in portable})
    return payload


def _build_create_kwargs(kind: ResourceKind, item: dict[str, Any]) -> dict[str, Any]:
    """Build SDK create kwargs from a serialized resource item."""
    if kind == "groups":
        return _normalize_keyword_payload(kind, "create", item)
    msg = f"Create is not supported for resource kind '{kind}'."
    raise ValueError(msg)


def _build_update_kwargs(kind: ResourceKind, item_id: str, item: dict[str, Any]) -> dict[str, Any]:
    """Build SDK update kwargs from a serialized resource item."""
    if kind == "groups":
        kwargs = _normalize_keyword_payload(kind, "update", item)
        kwargs["id_param"] = item_id
        kwargs["id"] = str(item.get("id", item_id))
        return kwargs
    msg = f"Update is not supported for resource kind '{kind}'."
    raise ValueError(msg)


def _routes_table_payload(clean_item: dict[str, Any]) -> dict[str, Any]:
    """Return the comparable shape of a routing table.

    Cribl omits ``comments`` and ``groups`` when they are empty, so both default to empty values here to
    keep an absent key equal to an empty one. Any other top-level key is preserved for comparison.
    """
    payload: dict[str, Any] = {
        "id": str(clean_item["id"]),
        "routes": cast("list[dict[str, Any]]", clean_item.get("routes", [])),
        "comments": cast("list[dict[str, Any]]", clean_item.get("comments", [])),
        "groups": cast("dict[str, Any]", clean_item.get("groups", {})),
    }
    payload.update({key: value for key, value in clean_item.items() if key not in payload})
    return payload


def _lookup_metadata(item: dict[str, Any]) -> dict[str, Any]:
    """Compare and write only portable metadata, excluding server-generated file details."""
    return {key: value for key, value in item.items() if key not in _LOOKUP_NON_CONFIG and value is not None}


def _lookup_bytes(item: dict[str, Any]) -> bytes:
    """Avoid a lossy text transcoding step when copying a lookup."""
    content = item.get("_content")
    if isinstance(content, bytes):
        return content
    if isinstance(content, str):
        return content.encode("utf-8")
    msg = f"Lookup '{item['id']}' does not include downloadable content."
    raise TypeError(msg)


def canonicalize_resource_item(kind: ResourceKind, item: dict[str, Any]) -> dict[str, Any]:
    """Project a resource into a stable, comparable config payload."""
    if kind in CONNECTOR_ENDPOINTS:
        managed = _SOURCE_MANAGED_FIELDS if kind == "sources" else _CONNECTOR_MANAGED_FIELDS
        return {key: deepcopy(value) for key, value in item.items() if key not in managed}
    if kind == "pipelines":
        # The raw pipeline write path preserves explicit nulls inside function config.
        # Review and drift digests must include the same state that will be written.
        return {"id": str(item["id"]), "conf": deepcopy(item["conf"])}
    if kind == "lookups":
        payload = _lookup_metadata(item)
        digest = item.get("_content_sha256")
        if digest is None and "_content" in item:
            digest = hashlib.sha256(_lookup_bytes(item)).hexdigest()
        if digest is not None:
            payload["content_sha256"] = digest
        return payload
    if kind == "groups":
        return _build_create_kwargs(kind, group_copy_payload(item))
    clean_item = cast("dict[str, Any]", _strip_none_and_copy(item))
    if kind in {"breakers", "variables"}:
        return clean_item
    if kind == "routes":
        return _routes_table_payload(clean_item)
    msg = f"Unsupported resource kind '{kind}'."
    raise ValueError(msg)


def _component(client: CriblControlPlane, kind: ResourceKind) -> object:
    """Return the SDK component object for the given resource kind."""
    client_attr = RESOURCE_SPECS[kind].client_attr
    if client_attr is None:
        msg = f"Resource kind '{kind}' is not backed by an SDK component."
        raise ValueError(msg)
    return getattr(client, client_attr)


def _base_call_kwargs(
    client: CriblControlPlane,
    spec: ResourceSpec,
    *,
    timeout_ms: int,
    product: ProductsCore | None = None,
    group_id: str | None = None,
) -> dict[str, Any]:
    """Build shared SDK kwargs for product- or group-scoped operations."""
    kwargs: dict[str, Any] = {"timeout_ms": timeout_ms}
    if spec.scope == "product":
        if product is None:
            msg = f"Resource kind '{spec.kind}' requires a product."
            raise ValueError(msg)
        kwargs["product"] = product
        return kwargs

    if group_id is None:
        msg = f"Resource kind '{spec.kind}' requires a group_id."
        raise ValueError(msg)
    kwargs["server_url"] = get_group_url(client, group_id)
    return kwargs


def _serialize_items(response: object, *, context: str = "SDK response") -> list[dict[str, Any]]:
    """Serialize a counted SDK response into plain dictionaries."""
    raw_items = counted_sdk_response_items(response, context=context)
    return [serialize_model(item) for item in raw_items]


def _require_security(kind: ResourceKind, security: Security | None, client: CriblControlPlane | None = None) -> Security:
    """Return bearer security for direct HTTP resources or raise a clear error."""
    if kind in CONNECTOR_ENDPOINTS and client is not None:
        return config_security(client, security)
    if security is None:
        msg = f"Resource kind '{kind}' requires direct HTTP security."
        raise ValueError(msg)
    return security


def _require_http_spec(kind: ResourceKind) -> ResourceSpec:
    """Return a direct-HTTP resource spec."""
    spec = get_resource_spec(kind)
    if spec.transport != "http" or spec.endpoint_path is None:
        msg = f"Resource kind '{kind}' is not a direct HTTP resource."
        raise ValueError(msg)
    return spec


def _direct_collection_url(client: CriblControlPlane, spec: ResourceSpec, group_id: str | None) -> str:
    """Return the collection URL for a group-scoped direct resource."""
    if group_id is None:
        msg = f"Resource kind '{spec.kind}' requires a group_id."
        raise ValueError(msg)
    return f"{get_group_url(client, group_id).rstrip('/')}/{spec.endpoint_path}"


def _direct_item_url(client: CriblControlPlane, spec: ResourceSpec, group_id: str | None, item_id: str) -> str:
    """Return the item URL for a group-scoped direct resource."""
    encoded_id = encode_path_segment(item_id, field_name="item_id")
    return f"{_direct_collection_url(client, spec, group_id)}/{encoded_id}"


def _response_items(payload: object) -> list[dict[str, Any]]:
    """Extract a standard Cribl `items` array from a JSON payload."""
    if isinstance(payload, dict):
        payload_dict = cast("dict[str, object]", payload)
        items = payload_dict.get("items", [])
        if isinstance(items, list):
            typed_items = cast("list[object]", items)
            return [cast("dict[str, Any]", item) for item in typed_items if isinstance(item, dict)]
    return []


async def _direct_request_json(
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
    payload = response.json()
    return cast("dict[str, Any]", payload) if isinstance(payload, dict) else {}


async def _hydrate_lookup_content(
    client: CriblControlPlane,
    *,
    group_id: str | None,
    item: dict[str, Any],
    security: Security,
    timeout_ms: int,
    retain_content: bool = True,
) -> dict[str, Any]:
    """Attach raw lookup content so lookups can be copied and compared."""
    item_id = item.get("id")
    if not isinstance(item_id, str) or not item_id:
        return item

    spec = _require_http_spec("lookups")
    url = f"{_direct_item_url(client, spec, group_id, item_id)}/content?raw=1"
    response = await sdk_http_client(client).get(
        url,
        headers=get_auth_headers(security),
        timeout=timeout_ms / 1000,
    )
    if response.status_code == HTTP_NOT_FOUND:
        # A metadata GET already found the lookup. Never turn a missing body
        # into a missing object (which would authorize a create).
        msg = f"Could not download content for existing lookup '{item_id}'."
        raise RuntimeError(msg)
    response.raise_for_status()
    hydrated = dict(item)
    hydrated["_content_sha256"] = hashlib.sha256(response.content).hexdigest()
    if retain_content:
        hydrated["_content"] = response.content
        hydrated["_content_type"] = response.headers.get("content-type", "text/csv").split(";", maxsplit=1)[0]
    return hydrated


async def _direct_list_resource(
    client: CriblControlPlane,
    kind: ResourceKind,
    *,
    timeout_ms: int,
    security: Security,
    group_id: str | None,
    hydrate_lookup_content: bool,
) -> list[dict[str, Any]]:
    """List a direct-HTTP resource in a group scope."""
    spec = _require_http_spec(kind)
    if kind in _LOSSLESS_REQUESTS:
        response = await _LOSSLESS_REQUESTS[kind](
            client,
            collection_url=_direct_collection_url(client, spec, group_id),
            timeout_ms=timeout_ms,
            security=security,
        )
        return _serialize_items(response)
    payload = await _direct_request_json(
        client,
        method="GET",
        url=_direct_collection_url(client, spec, group_id),
        security=security,
        timeout_ms=timeout_ms,
    )
    items = _response_items(payload)
    if kind == "lookups" and hydrate_lookup_content:
        return await gather_bounded(
            _hydrate_lookup_content(
                client,
                group_id=group_id,
                item=item,
                security=security,
                timeout_ms=timeout_ms,
            )
            for item in items
        )
    return items


async def _direct_get_resource(
    client: CriblControlPlane,
    kind: ResourceKind,
    *,
    item_id: str,
    timeout_ms: int,
    security: Security,
    group_id: str | None,
    hydrate_lookup_content: bool,
) -> dict[str, Any]:
    """Fetch one direct-HTTP resource item."""
    spec = _require_http_spec(kind)
    if kind in _LOSSLESS_REQUESTS:
        response = await _LOSSLESS_REQUESTS[kind](
            client,
            collection_url=_direct_collection_url(client, spec, group_id),
            item_id=item_id,
            timeout_ms=timeout_ms,
            security=security,
        )
        items = _serialize_items(response)
    else:
        payload = await _direct_request_json(
            client,
            method="GET",
            url=_direct_item_url(client, spec, group_id, item_id),
            security=security,
            timeout_ms=timeout_ms,
        )
        items = _response_items(payload)
    if not items:
        msg = f"Resource '{kind}' with id '{item_id}' returned no items."
        raise RuntimeError(msg)
    item = items[0]
    if kind in CONNECTOR_ENDPOINTS and (len(items) != 1 or item.get("id") != item_id):
        # Raw connector JSON has no generated model enforcing the identity.
        # Never authorize a copy from an ambiguous or unrelated detail response.
        msg = f"Expected exactly one matching {kind} item for '{item_id}'."
        raise RuntimeError(msg)
    if kind == "lookups" and hydrate_lookup_content:
        return await _hydrate_lookup_content(
            client,
            group_id=group_id,
            item=item,
            security=security,
            timeout_ms=timeout_ms,
        )
    return item


async def _upload_lookup_content(
    client: CriblControlPlane,
    *,
    item: dict[str, Any],
    timeout_ms: int,
    security: Security,
    group_id: str | None,
) -> str:
    """Upload lookup content and return the temporary filename from Cribl."""
    item_id = str(item["id"])
    content = _lookup_bytes(item)

    spec = _require_http_spec("lookups")
    response = await sdk_http_client(client).put(
        _direct_collection_url(client, spec, group_id),
        params={"filename": item_id},
        headers={**get_auth_headers(security), "Content-Type": str(item.get("_content_type") or "text/csv")},
        content=content,
        timeout=timeout_ms / 1000,
    )
    response.raise_for_status()
    payload = cast("dict[str, object]", response.json())
    filename = payload.get("filename")
    if not isinstance(filename, str) or not filename:
        msg = f"Lookup upload for '{item_id}' did not return a temporary filename."
        raise RuntimeError(msg)
    return filename


def _lookup_write_payload(item: dict[str, Any], uploaded_filename: str) -> dict[str, Any]:
    """Build a create/update body for a lookup from hydrated metadata."""
    payload = _lookup_metadata(item)
    payload["id"] = str(item["id"])
    # Cribl requires the temporary upload name here, not the source lookup's original fileInfo metadata.
    payload["fileInfo"] = {"filename": uploaded_filename}
    return payload


async def _direct_write_resource(
    client: CriblControlPlane,
    kind: ResourceKind,
    *,
    action: Literal["create", "update"],
    item: dict[str, Any],
    timeout_ms: int,
    security: Security,
    group_id: str | None,
    item_id: str | None = None,
) -> list[dict[str, Any]]:
    """Create or update one direct-HTTP resource."""
    spec = _require_http_spec(kind)
    if kind in _LOSSLESS_REQUESTS:
        response = await _LOSSLESS_REQUESTS[kind](
            client,
            collection_url=_direct_collection_url(client, spec, group_id),
            method="POST" if action == "create" else "PATCH",
            item_id=None if action == "create" else item_id or str(item["id"]),
            item=canonicalize_resource_item(kind, item),
            timeout_ms=timeout_ms,
            security=security,
        )
        return _serialize_items(response)
    if kind == "lookups":
        uploaded_filename = await _upload_lookup_content(
            client,
            item=item,
            timeout_ms=timeout_ms,
            security=security,
            group_id=group_id,
        )
        body = _lookup_write_payload(item, uploaded_filename)
    else:
        body = cast("dict[str, Any]", _strip_none_and_copy(item))

    if action == "create":
        url = _direct_collection_url(client, spec, group_id)
        method = "POST"
    else:
        resolved_item_id = item_id or str(item["id"])
        url = _direct_item_url(client, spec, group_id, resolved_item_id)
        method = "PATCH"

    payload = await _direct_request_json(
        client,
        method=method,
        url=url,
        security=security,
        timeout_ms=timeout_ms,
        json_body=body,
    )
    return _response_items(payload)


async def list_resource(
    client: CriblControlPlane,
    kind: ResourceKind,
    *,
    timeout_ms: int,
    product: ProductsCore | None = None,
    group_id: str | None = None,
    security: Security | None = None,
    hydrate_lookup_content: bool = False,
) -> list[dict[str, Any]]:
    """List resource items within the requested scope."""
    spec = get_resource_spec(kind)
    if spec.scope == "group" and group_id is None:
        msg = f"Resource kind '{kind}' requires a group_id."
        raise ValueError(msg)
    if spec.transport == "http":
        return await _direct_list_resource(
            client,
            kind,
            timeout_ms=timeout_ms,
            security=_require_security(kind, security, client),
            group_id=group_id,
            hydrate_lookup_content=hydrate_lookup_content,
        )

    component = _component(client, kind)
    method = getattr(component, _METHOD_NAME_BY_ACTION["list"])
    response = await method(**_base_call_kwargs(client, spec, timeout_ms=timeout_ms, product=product, group_id=group_id))
    raw_items, _reported_count = await collect_paginated_sdk_response_items(
        response,
        context=f"{kind} list response",
    )
    return [serialize_model(item) for item in raw_items]


async def get_resource(
    client: CriblControlPlane,
    kind: ResourceKind,
    *,
    item_id: str,
    timeout_ms: int,
    product: ProductsCore | None = None,
    group_id: str | None = None,
    security: Security | None = None,
    hydrate_lookup_content: bool = False,
) -> dict[str, Any]:
    """Fetch one resource item by id."""
    validate_path_segment(item_id, field_name="item_id")
    spec = get_resource_spec(kind)
    if spec.transport == "http":
        return await _direct_get_resource(
            client,
            kind,
            item_id=item_id,
            timeout_ms=timeout_ms,
            security=_require_security(kind, security, client),
            group_id=group_id,
            hydrate_lookup_content=hydrate_lookup_content,
        )

    component = _component(client, kind)
    method = getattr(component, _METHOD_NAME_BY_ACTION["get"])
    response = await method(
        id=item_id,
        **_base_call_kwargs(client, spec, timeout_ms=timeout_ms, product=product, group_id=group_id),
    )
    items = _serialize_items(response, context=f"{kind} get response")
    if not items:
        msg = f"Resource '{kind}' with id '{item_id}' returned no items."
        raise RuntimeError(msg)
    return items[0]


async def create_resource(
    client: CriblControlPlane,
    kind: ResourceKind,
    *,
    item: dict[str, Any],
    timeout_ms: int,
    product: ProductsCore | None = None,
    group_id: str | None = None,
    security: Security | None = None,
) -> list[dict[str, Any]]:
    """Create a resource from serialized item data."""
    spec = get_resource_spec(kind)
    if not spec.supports("create"):
        msg = f"Create is not supported for resource kind '{kind}'."
        raise ValueError(msg)
    if spec.transport == "http":
        return await _direct_write_resource(
            client,
            kind,
            action="create",
            item=item,
            timeout_ms=timeout_ms,
            security=_require_security(kind, security, client),
            group_id=group_id,
        )

    component = _component(client, kind)
    method = getattr(component, _METHOD_NAME_BY_ACTION["create"])
    response = await method(
        **_base_call_kwargs(client, spec, timeout_ms=timeout_ms, product=product, group_id=group_id),
        **_build_create_kwargs(kind, item),
    )
    return _serialize_items(response, context=f"{kind} create response")


async def update_resource(
    client: CriblControlPlane,
    kind: ResourceKind,
    *,
    item_id: str,
    item: dict[str, Any],
    timeout_ms: int,
    product: ProductsCore | None = None,
    group_id: str | None = None,
    security: Security | None = None,
) -> list[dict[str, Any]]:
    """Replace a resource with serialized item data."""
    validate_path_segment(item_id, field_name="item_id")
    spec = get_resource_spec(kind)
    if not spec.supports("update"):
        msg = f"Update is not supported for resource kind '{kind}'."
        raise ValueError(msg)
    if spec.transport == "http":
        return await _direct_write_resource(
            client,
            kind,
            action="update",
            item_id=item_id,
            item=item,
            timeout_ms=timeout_ms,
            security=_require_security(kind, security, client),
            group_id=group_id,
        )

    component = _component(client, kind)
    method = getattr(component, _METHOD_NAME_BY_ACTION["update"])
    response = await method(
        **_base_call_kwargs(client, spec, timeout_ms=timeout_ms, product=product, group_id=group_id),
        **_build_update_kwargs(kind, item_id, item),
    )
    return _serialize_items(response, context=f"{kind} update response")


async def append_resource(
    client: CriblControlPlane,
    kind: ResourceKind,
    *,
    item_id: str,
    item: dict[str, Any],
    timeout_ms: int,
    group_id: str,
    security: Security | None = None,
) -> list[dict[str, Any]]:
    """Append the item's route definitions to the end of an existing routing table."""
    spec = get_resource_spec(kind)
    if not spec.supports("append"):
        msg = f"Append is not supported for resource kind '{kind}'."
        raise ValueError(msg)

    http_spec = _require_http_spec(kind)
    clean_item = cast("dict[str, Any]", _strip_none_and_copy(item))
    payload = await _direct_request_json(
        client,
        method="POST",
        url=f"{_direct_item_url(client, http_spec, group_id, item_id)}/append",
        security=_require_security(kind, security, client),
        timeout_ms=timeout_ms,
        json_body=cast("list[dict[str, Any]]", clean_item.get("routes", [])),
    )
    return _response_items(payload)


__all__ = [
    "RESOURCE_SPECS",
    "CrudAction",
    "ResourceKind",
    "ResourceScope",
    "ResourceSpec",
    "append_resource",
    "canonicalize_resource_item",
    "create_resource",
    "get_resource",
    "get_resource_spec",
    "group_copy_payload",
    "list_resource",
    "update_resource",
]
