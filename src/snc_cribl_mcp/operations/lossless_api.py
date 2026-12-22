"""Lossless, paginated JSON for configuration that the generated SDK models omit."""

from typing import Annotated, Any, Literal

from cribl_control_plane import CriblControlPlane
from cribl_control_plane.errors import CriblControlPlaneError, ResponseValidationError
from cribl_control_plane.models.security import Security
from pydantic import BaseModel, ConfigDict, Field, RootModel, ValidationError

from ..client.cribl_client import sdk_http_client
from .common import HTTP_NOT_FOUND, encode_path_segment, get_auth_headers

CONNECTOR_ENDPOINTS = {"sources": "system/inputs", "destinations": "system/outputs"}
DEFAULT_PAGE_LIMIT = 250


class ConfigJSON(RootModel[dict[str, Any]]):
    """One object without generated model coercion."""


class ConfigResponse(BaseModel):
    """Strict counted response compatible with the shared collection helpers."""

    model_config = ConfigDict(strict=True, hide_input_in_errors=True)

    items: list[ConfigJSON]
    count: int
    offset: int | None = None
    limit: int | None = None
    total_count: Annotated[int | None, Field(alias="totalCount")] = None


def _pagination_state(page: ConfigResponse, *, resource: str, offset: int, total: int | None) -> tuple[int | None, bool]:
    """Return the running total and whether this page completes a consistent collection."""
    if page.offset is not None and page.offset != offset:
        msg = f"{resource} pagination returned an unexpected offset. Refusing an incomplete collection."
        raise RuntimeError(msg)
    if page.total_count is not None:
        if total is not None and page.total_count != total:
            msg = f"{resource} pagination changed totalCount during collection."
            raise RuntimeError(msg)
        total = page.total_count
    if total is None:
        return None, not page.items or (page.limit is not None and len(page.items) < page.limit)
    end = offset + len(page.items)
    if end > total or (not page.items and end < total):
        msg = f"{resource} pagination returned {end} items for totalCount {total}. Refusing an incomplete collection."
        raise RuntimeError(msg)
    return total, end == total


def _append_unique_page_items(
    items: list[ConfigJSON],
    seen_ids: set[str],
    page_items: list[ConfigJSON],
    *,
    resource: str,
) -> None:
    """Validate unique non-empty IDs on a page and append items to the collection."""
    for entry in page_items:
        object_id = entry.root.get("id")
        if not isinstance(object_id, str) or not object_id or object_id in seen_ids:
            msg = f"{resource} pagination returned a missing or repeated ID. Refusing an incomplete collection."
            raise RuntimeError(msg)
        seen_ids.add(object_id)
    items.extend(page_items)


def config_security(client: CriblControlPlane, security: Security | None) -> Security:
    """Resolve explicit or SDK-configured bearer security without another login."""
    if security is not None:
        return security
    configured: object = client.sdk_configuration.security
    configured = configured() if callable(configured) else configured
    if not isinstance(configured, Security):
        msg = "Configuration requests require bearer security."
        raise TypeError(msg)
    return configured


async def request_config(
    client: CriblControlPlane,
    *,
    resource: str,
    collection_url: str,
    timeout_ms: int,
    method: Literal["GET", "POST", "PATCH"] = "GET",
    item_id: str | None = None,
    item: dict[str, Any] | None = None,
    security: Security | None = None,
) -> ConfigResponse:
    """Read every page or write one complete configuration object without losing config fields."""
    url = collection_url.rstrip("/")
    if item_id is not None:
        url = f"{url}/{encode_path_segment(item_id, field_name='item_id')}"
    http_client = sdk_http_client(client)
    security = config_security(client, security)

    is_collection_get = method == "GET" and item_id is None
    items: list[ConfigJSON] = []
    seen_ids: set[str] = set()
    total: int | None = None
    while True:
        offset = len(items)
        response = await http_client.request(
            method,
            url,
            headers=get_auth_headers(security),
            params={"offset": offset, "limit": DEFAULT_PAGE_LIMIT} if is_collection_get else None,
            json=item,
            timeout=timeout_ms / 1000,
        )
        if not response.is_success:
            # A first-page 404 means an unavailable endpoint to the group
            # collectors. A later 404 must never erase earlier pages.
            if offset and response.status_code == HTTP_NOT_FOUND:
                msg = f"{resource} pagination failed with HTTP 404. Refusing an incomplete collection."
                raise RuntimeError(msg)
            msg = f"{resource} request failed with HTTP {response.status_code}."
            raise CriblControlPlaneError(message=msg, body=None, raw_response=response)
        try:
            page = ConfigResponse.model_validate_json(response.content)
        except ValidationError as exc:
            if resource not in CONNECTOR_ENDPOINTS:
                raise
            # Keep the shared collector's structured and redacted failure contract.
            msg = f"Invalid {resource} response"
            raise ResponseValidationError(msg, response, exc) from exc
        if not is_collection_get:
            return page
        total, last_page = _pagination_state(page, resource=resource, offset=offset, total=total)
        _append_unique_page_items(items, seen_ids, page.items, resource=resource)
        if last_page:
            break
    return ConfigResponse(items=items, count=len(items))


async def collect_connectors(
    client: CriblControlPlane,
    *,
    kind: Literal["sources", "destinations"],
    server_url: str,
    timeout_ms: int,
) -> ConfigResponse:
    """Read all regular inputs or outputs through the authenticated SDK-owned client."""
    return await request_config(
        client,
        resource=kind,
        collection_url=f"{server_url.rstrip('/')}/{CONNECTOR_ENDPOINTS[kind]}",
        timeout_ms=timeout_ms,
    )
