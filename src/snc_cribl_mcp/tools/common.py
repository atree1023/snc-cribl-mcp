"""Common utilities for MCP tool registration.

Provides factories and helpers for registering tools with consistent patterns.
"""

import asyncio
import inspect
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Context

from ..operations.common import CollectorFunc, ProductResult
from ..operations.redaction import redact_sensitive_values
from ..operations.validation_errors import sanitize_exception_message


@dataclass(frozen=True, slots=True)
class ToolConfig:
    """Configuration for a generic list tool."""

    collector: CollectorFunc
    section_name: str
    log_message: str
    requires_security: bool = False


async def collect_products_concurrently(
    products: Sequence[ProductsCore],
    collect_one: Callable[[ProductsCore], Awaitable[ProductResult]],
    *,
    downgrade_errors: bool = False,
) -> dict[str, ProductResult]:
    """Run a per-product async collector concurrently while preserving product order.

    Args:
        products: Ordered sequence of Cribl products to collect.
        collect_one: Async callback invoked once per product.
        downgrade_errors: When True, convert collector exceptions into structured
            error payloads per product (with error messages sanitized via
            ``sanitize_exception_message``) instead of failing the whole request.

    Returns:
        Dictionary mapping product names to their collected results in the exact
        order of ``products``.

    """
    product_list = tuple(products)

    async def _run_one(product: ProductsCore) -> ProductResult:
        if not downgrade_errors:
            return await collect_one(product)
        try:
            return await collect_one(product)
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - propagated as JSON error payload
            return {
                "status": "error",
                "error": sanitize_exception_message(exc),
                "error_type": exc.__class__.__name__,
            }

    gathered = await asyncio.gather(*(_run_one(product) for product in product_list))
    return {product.value: result for product, result in zip(product_list, gathered, strict=True)}


async def collect_for_products(
    deps: SimpleNamespace,
    collector: CollectorFunc,
    *,
    requires_security: bool = False,
    collector_kwargs: dict[str, Any] | None = None,
    downgrade_errors: bool = False,
) -> dict[str, ProductResult]:
    """Collect data concurrently across all products using the given collector function.

    Args:
        deps: Resolved dependencies namespace with the FastMCP context attached,
            containing config, products, token_manager, create_cp, and ctx.
        collector: Async function to call for each product.
        requires_security: Whether the collector requires a security parameter.
        collector_kwargs: Extra keyword arguments forwarded to the collector.
        downgrade_errors: When True, convert per-product exceptions into structured
            error payloads (with error messages sanitized via
            ``sanitize_exception_message``) instead of propagating them.

    Returns:
        Dictionary mapping product names to their collected results.

    """
    extra_kwargs = collector_kwargs or {}
    security: Security = await deps.token_manager.get_security()
    async with deps.create_cp(deps.config, security=security) as client:

        async def _collect_one(product: ProductsCore) -> ProductResult:
            if requires_security:
                return await collector(
                    client,
                    security=security,
                    product=product,
                    timeout_ms=deps.config.timeout_ms,
                    ctx=deps.ctx,
                    **extra_kwargs,
                )
            return await collector(
                client,
                product=product,
                timeout_ms=deps.config.timeout_ms,
                ctx=deps.ctx,
                **extra_kwargs,
            )

        return await collect_products_concurrently(
            deps.products,
            _collect_one,
            downgrade_errors=downgrade_errors,
        )


def build_tool_response(
    deps: SimpleNamespace,
    section_name: str,
    data: dict[str, ProductResult],
) -> dict[str, Any]:
    """Build a standard tool response with metadata and redacted payload data.

    Args:
        deps: Dependencies namespace with config.
        section_name: Name of the data section (e.g., "sources", "destinations").
        data: Collected data to pass through ``redact_sensitive_values`` before
            including it in the response.

    Returns:
        Standard response dictionary with metadata and redacted section data.

    """
    return {
        "retrieved_at": datetime.now(UTC).isoformat(),
        "base_url": deps.config.base_url_str,
        section_name: redact_sensitive_values(data),
    }


async def resolve_tool_deps_async(
    deps: SimpleNamespace,
    server: str | None,
) -> SimpleNamespace:
    """Resolve per-request dependencies for a tool or resource invocation.

    Awaits ``deps.resolve_config(server)`` when it returns an awaitable
    (such as ``CriblConfig.resolve_async``), and accepts a synchronous
    return value directly for test stubs.

    Args:
        deps: Base dependency namespace with resolve_config and get_token_manager.
        server: Optional server name passed to the tool.

    Returns:
        Resolved dependency namespace containing config and token_manager.

    """
    resolved = deps.resolve_config(server)
    config = await resolved if inspect.isawaitable(resolved) else resolved
    token_manager = deps.get_token_manager(config)
    base = dict(vars(deps))
    base.pop("config", None)
    base.pop("token_manager", None)
    return SimpleNamespace(**base, config=config, token_manager=token_manager)


async def generic_list_tool(
    ctx: Context,
    deps: SimpleNamespace,
    tool_config: ToolConfig,
    *,
    server: str | None = None,
    collector_kwargs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generic implementation for list tools.

    Args:
        ctx: FastMCP context.
        deps: Dependencies namespace.
        tool_config: Configuration for the tool including collector and settings.
        server: Optional server name passed to the tool.
        collector_kwargs: Extra keyword arguments forwarded to the collector.

    Returns:
        Tool response dictionary.

    """
    await ctx.info(tool_config.log_message)

    resolved_deps = await resolve_tool_deps_async(deps, server)
    deps_with_ctx = SimpleNamespace(**vars(resolved_deps), ctx=ctx)

    results = await collect_for_products(
        deps_with_ctx,
        tool_config.collector,
        requires_security=tool_config.requires_security,
        collector_kwargs=collector_kwargs,
    )
    return build_tool_response(resolved_deps, tool_config.section_name, results)


__all__ = [
    "ToolConfig",
    "build_tool_response",
    "collect_for_products",
    "collect_products_concurrently",
    "generic_list_tool",
    "resolve_tool_deps_async",
]
