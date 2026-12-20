"""Helpers for listing configured pipelines across products and groups."""

from functools import partial

from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.productscore import ProductsCore
from fastmcp import Context

from .common import (
    CollectionContext,
    ProductResult,
    collect_items_via_sdk,
    validate_path_segment,
)
from .pipeline_api import collect_pipelines


async def collect_product_pipelines(
    client: CriblControlPlane,
    *,
    product: ProductsCore,
    timeout_ms: int,
    ctx: Context,
    pipeline_id: str | None = None,
    group_id: str | None = None,
) -> ProductResult:
    """Fetch pipelines for all groups of a product, optionally filtered by pipeline ID.

    Args:
        client: The Cribl Control Plane client.
        product: The product type (Stream or Edge).
        timeout_ms: Request timeout in milliseconds.
        ctx: FastMCP context for logging.
        pipeline_id: Optional pipeline identifier to fetch a single pipeline per group.
        group_id: Optional exact group/fleet id (case-insensitive) to collect from; None collects every group.

    Returns:
        Standard result dictionary with grouped pipeline items.

    """
    if pipeline_id is not None:
        validate_path_segment(pipeline_id, field_name="pipeline_id")
    coll_ctx = CollectionContext(
        client=client,
        product=product,
        timeout_ms=timeout_ms,
        ctx=ctx,
        resource_type="pipelines",
        group_id=group_id,
    )
    list_method = partial(collect_pipelines, client, pipeline_id=pipeline_id)
    return await collect_items_via_sdk(coll_ctx, list_method, single_response=pipeline_id is not None)


__all__ = ["collect_product_pipelines"]
