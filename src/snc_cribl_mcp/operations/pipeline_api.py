"""Lossless pipeline JSON transport for incomplete generated SDK schemas.

Generated SDK schemas have incomplete or empty models for some function
configurations, including ``local_search_datatype_schema_mapper``. Parsing or
writing through those models silently discards fields. Keep the SDK-owned
authenticated HTTP client, but preserve pipeline objects verbatim at this
boundary.
"""

from typing import Any, Literal

import httpx
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.errors import CriblControlPlaneError
from cribl_control_plane.models.security import Security
from pydantic import BaseModel, ConfigDict, RootModel

from .common import encode_path_segment, get_auth_headers


class PipelineJSON(RootModel[dict[str, Any]]):
    """One pipeline object without generated function-schema coercion."""


class PipelineResponse(BaseModel):
    """Strict counted response compatible with the shared collection helpers."""

    model_config = ConfigDict(strict=True)

    items: list[PipelineJSON]
    count: int


def _pipeline_security(client: CriblControlPlane, security: Security | None) -> Security:
    """Resolve explicit or SDK-configured bearer security without another login."""
    if security is not None:
        return security
    configured: object = client.sdk_configuration.security
    configured = configured() if callable(configured) else configured
    if not isinstance(configured, Security):
        msg = "Pipeline requests require bearer security."
        raise TypeError(msg)
    return configured


async def request_pipelines(
    client: CriblControlPlane,
    *,
    collection_url: str,
    timeout_ms: int,
    method: Literal["GET", "POST", "PATCH"] = "GET",
    item_id: str | None = None,
    item: dict[str, Any] | None = None,
    security: Security | None = None,
) -> PipelineResponse:
    """Read every page or write one complete pipeline without losing config fields."""
    url = collection_url.rstrip("/")
    if item_id is not None:
        url = f"{url}/{encode_path_segment(item_id, field_name='item_id')}"
    http_client = client.sdk_configuration.async_client
    if not isinstance(http_client, httpx.AsyncClient):
        msg = "Cribl SDK client does not expose an httpx.AsyncClient."
        raise TypeError(msg)
    security = _pipeline_security(client, security)

    items: list[PipelineJSON] = []
    seen_ids: set[str] = set()
    offset = 0
    while True:
        response = await http_client.request(
            method,
            url,
            headers=get_auth_headers(security),
            params={"offset": offset} if offset else None,
            json=item,
            timeout=timeout_ms / 1000,
        )
        if not response.is_success:
            msg = f"Pipeline request failed with HTTP {response.status_code}."
            raise CriblControlPlaneError(message=msg, body=None, raw_response=response)
        page = PipelineResponse.model_validate(response.json())
        if method != "GET" or item_id is not None:
            return page
        if not page.items:
            return PipelineResponse(items=items, count=len(items))
        for pipeline in page.items:
            pipeline_id = pipeline.root.get("id")
            if not isinstance(pipeline_id, str) or not pipeline_id or pipeline_id in seen_ids:
                msg = "Pipeline pagination returned a missing or repeated ID; refusing an incomplete collection."
                raise RuntimeError(msg)
            seen_ids.add(pipeline_id)
        items.extend(page.items)
        offset += len(page.items)


async def collect_pipelines(
    client: CriblControlPlane,
    *,
    server_url: str,
    timeout_ms: int,
    pipeline_id: str | None = None,
) -> PipelineResponse:
    """Adapt lossless HTTP reads to the shared group collector call signature."""
    return await request_pipelines(
        client,
        collection_url=f"{server_url.rstrip('/')}/pipelines",
        timeout_ms=timeout_ms,
        item_id=pipeline_id,
    )
