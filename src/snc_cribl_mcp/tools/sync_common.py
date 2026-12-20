"""Shared helpers for sync and validation MCP tools."""

from typing import Literal

from cribl_control_plane.models.productscore import ProductsCore

type ProductName = Literal["edge", "stream"]


def parse_product(product: str) -> ProductsCore:
    """Convert a tool-friendly product value into the SDK enum."""
    normalized = product.strip()
    if normalized == "stream":
        return ProductsCore.STREAM
    if normalized == "edge":
        return ProductsCore.EDGE
    msg = "product must be exactly 'stream' or 'edge'."
    raise ValueError(msg)


def validate_group_scope(
    resource_kind: str,
    *,
    source_group: str | None,
    target_group: str | None,
) -> None:
    """Validate source_group and target_group selectors against resource_kind."""
    if resource_kind == "groups":
        if source_group is not None or target_group is not None:
            msg = (
                "source_group and target_group only apply to sources, destinations, pipelines, and routes, "
                "plus breakers, lookups, and variables."
            )
            raise ValueError(msg)
    elif source_group is None:
        msg = "source_group is required for sources, destinations, pipelines, routes, breakers, lookups, and variables."
        raise ValueError(msg)


__all__ = [
    "ProductName",
    "parse_product",
    "validate_group_scope",
]
