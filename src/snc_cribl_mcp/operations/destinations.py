"""Helpers for listing configured destinations across products and groups."""

from functools import partial

from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.productscore import ProductsCore
from fastmcp import Context

from .common import CollectionContext, ProductResult, collect_items_via_sdk
from .lossless_api import collect_connectors


async def collect_product_destinations(
    client: CriblControlPlane,
    *,
    product: ProductsCore,
    timeout_ms: int,
    ctx: Context,
    group_id: str | None = None,
) -> ProductResult:
    """Fetch all configured destinations for all groups of a product.

    Args:
        client: The Cribl Control Plane client.
        product: The product type (Stream or Edge).
        timeout_ms: Request timeout in milliseconds.
        ctx: FastMCP context for logging.
        group_id: Optional exact group/fleet id (case-insensitive) to collect from; None collects every group.

    Returns:
        Standard result dictionary with grouped destination items.

    """
    coll_ctx = CollectionContext(
        client=client,
        product=product,
        timeout_ms=timeout_ms,
        ctx=ctx,
        resource_type="destinations",
        group_id=group_id,
    )
    return await collect_items_via_sdk(coll_ctx, partial(collect_connectors, client, kind="destinations"))


__all__ = ["collect_product_destinations"]
