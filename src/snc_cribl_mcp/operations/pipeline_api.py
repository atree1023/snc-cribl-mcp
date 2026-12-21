"""Lossless pipeline JSON transport for incomplete generated SDK schemas.

Generated SDK schemas have incomplete or empty models for some function
configurations, including ``local_search_datatype_schema_mapper``. Parsing or
writing through those models silently discards fields. Keep the SDK-owned
authenticated HTTP client, but preserve pipeline objects verbatim at this
boundary.
"""

from functools import partial

from cribl_control_plane import CriblControlPlane

from .lossless_api import ConfigResponse, request_config

request_pipelines = partial(request_config, resource="Pipeline")


async def collect_pipelines(
    client: CriblControlPlane,
    *,
    server_url: str,
    timeout_ms: int,
    pipeline_id: str | None = None,
) -> ConfigResponse:
    """Adapt lossless HTTP reads to the shared group collector call signature."""
    return await request_pipelines(
        client,
        collection_url=f"{server_url.rstrip('/')}/pipelines",
        timeout_ms=timeout_ms,
        item_id=pipeline_id,
    )
