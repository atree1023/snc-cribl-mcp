"""Helpers for listing configured routes across products and groups."""

import logging

from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Context

from .common import (
    CollectionContext,
    HttpCollectionContext,
    ProductResult,
    collect_items_via_http,
)

logger = logging.getLogger("snc_cribl_mcp.operations.routes")


async def collect_product_routes(
    client: CriblControlPlane,
    security: Security,
    *,
    product: ProductsCore,
    timeout_ms: int,
    ctx: Context,
    group_id: str | None = None,
) -> ProductResult:
    """Fetch the routing table for all groups of a product.

    The SDK exposes a routes list method, but its route-group model has no `disabled` field, so a read
    through it hides whether a route group is disabled. This function therefore performs direct HTTP
    requests to the `/m/{group_id}/routes` endpoint and returns every stored field.

    Args:
        client: The Cribl Control Plane client.
        security: Security configuration with bearer token.
        product: The product type (Stream or Edge).
        timeout_ms: Request timeout in milliseconds.
        ctx: FastMCP context for logging.
        group_id: Optional exact group/fleet id (case-insensitive) to collect from; None collects every group.

    Returns:
        Standard result dictionary with grouped route items.

    """
    coll_ctx = CollectionContext(
        client=client,
        product=product,
        timeout_ms=timeout_ms,
        ctx=ctx,
        resource_type="routes",
        group_id=group_id,
    )
    http_ctx = HttpCollectionContext(
        coll_ctx=coll_ctx,
        security=security,
        endpoint_path="routes",
    )
    return await collect_items_via_http(http_ctx)


__all__ = ["collect_product_routes"]
