"""MCP resources for Cribl configuration.

Exposes Cribl configuration as read-only resources.
"""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from fastmcp import Context, FastMCP

from .operations.redaction import redact_sensitive_values
from .operations.validation_errors import sanitize_exception_message
from .tools.common import collect_for_products, resolve_tool_deps_async


def register(app: FastMCP, *, deps: SimpleNamespace) -> None:  # ruff: ignore[complex-structure] (many nested resource definitions)
    """Register resources on the provided app instance.

    Args:
        app: The FastMCP application instance to add resources to.
        deps: Dependencies namespace containing resolve_config, get_token_manager,
            products, create_cp, and all collector functions.

    """

    async def _collect_resource_payload(
        ctx: Context,
        *,
        collect_fn: Callable[..., Awaitable[dict[str, Any]]],
        resolved_deps: SimpleNamespace,
    ) -> dict[str, Any]:
        """Collect per-product data concurrently while guarding against collector errors.

        Args:
            ctx: FastMCP context for logging.
            collect_fn: Async collector function to invoke for each product.
            resolved_deps: Dependencies resolved for the current server.

        Returns:
            Dictionary mapping product names to their collected results.

        """
        direct_http_collectors = tuple(
            collector
            for collector in (
                getattr(deps, "collect_product_breakers", None),
                getattr(deps, "collect_product_lookups", None),
                getattr(deps, "collect_product_routes", None),
                getattr(deps, "collect_product_variables", None),
            )
            if collector is not None
        )
        deps_with_ctx = SimpleNamespace(**vars(resolved_deps), ctx=ctx)
        return await collect_for_products(
            deps_with_ctx,
            collect_fn,
            requires_security=collect_fn in direct_http_collectors,
            downgrade_errors=True,
        )

    async def _collect_top_level_resource_payload(
        *,
        collect_fn: Callable[..., Awaitable[dict[str, Any]]],
        resolved_deps: SimpleNamespace,
    ) -> dict[str, Any]:
        """Collect leader-level data while guarding against collector errors.

        Args:
            collect_fn: Async collector function to invoke once against the leader.
            resolved_deps: Dependencies resolved for the current server.

        Returns:
            Collected result dictionary, or a structured error payload whose
            error message is sanitized via ``sanitize_exception_message``.

        """
        security = await resolved_deps.token_manager.get_security()
        async with resolved_deps.create_cp(resolved_deps.config, security=security) as client:
            try:
                return await collect_fn(
                    client,
                    timeout_ms=resolved_deps.config.timeout_ms,
                )
            except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - propagated as JSON error payload
                return {
                    "status": "error",
                    "error": sanitize_exception_message(exc),
                    "error_type": exc.__class__.__name__,
                }

    def _build_response(section: str, data: dict[str, Any], *, base_url: str) -> dict[str, Any]:
        """Build a standard resource response with metadata and redacted payload data.

        Args:
            section: Name of the data section (e.g., "groups", "sources").
            data: Collected data to pass through ``redact_sensitive_values`` before
                including it in the response.
            base_url: Base URL used for the request.

        Returns:
            Response dictionary with timestamp, base_url, and redacted data section.

        """
        timestamp = datetime.now(UTC).isoformat()
        return {
            "retrieved_at": timestamp,
            "base_url": base_url,
            section: redact_sensitive_values(data),
        }

    @app.resource(
        uri="cribl://groups",
        name="Cribl Groups",
        description=(
            "Every Stream worker group and Edge fleet "
            "on the default leader (first in config.toml), keyed by product (stream, edge), with retrieved_at and base_url."
        ),
        mime_type="application/json",
        tags={"groups", "config"},
    )
    async def get_groups(ctx: Context) -> dict[str, Any]:
        resolved_deps = await resolve_tool_deps_async(deps, server=None)
        data = await _collect_resource_payload(
            ctx,
            collect_fn=deps.collect_product_groups,
            resolved_deps=resolved_deps,
        )
        return _build_response("groups", data, base_url=resolved_deps.config.base_url_str)

    @app.resource(
        uri="cribl://sources",
        name="Cribl Sources",
        description=(
            "Configured sources for every Stream worker group and Edge fleet "
            "on the default leader (first in config.toml), keyed by product (stream, edge), with retrieved_at and base_url."
        ),
        mime_type="application/json",
        tags={"sources", "config"},
    )
    async def get_sources(ctx: Context) -> dict[str, Any]:
        resolved_deps = await resolve_tool_deps_async(deps, server=None)
        data = await _collect_resource_payload(
            ctx,
            collect_fn=deps.collect_product_sources,
            resolved_deps=resolved_deps,
        )
        return _build_response("sources", data, base_url=resolved_deps.config.base_url_str)

    @app.resource(
        uri="cribl://destinations",
        name="Cribl Destinations",
        description=(
            "Configured destinations for every Stream worker group and Edge fleet "
            "on the default leader (first in config.toml), keyed by product (stream, edge), with retrieved_at and base_url."
        ),
        mime_type="application/json",
        tags={"destinations", "config"},
    )
    async def get_destinations(ctx: Context) -> dict[str, Any]:
        resolved_deps = await resolve_tool_deps_async(deps, server=None)
        data = await _collect_resource_payload(
            ctx,
            collect_fn=deps.collect_product_destinations,
            resolved_deps=resolved_deps,
        )
        return _build_response("destinations", data, base_url=resolved_deps.config.base_url_str)

    @app.resource(
        uri="cribl://pipelines",
        name="Cribl Pipelines",
        description=(
            "Configured pipelines for every Stream worker group and Edge fleet "
            "on the default leader (first in config.toml), keyed by product (stream, edge), with retrieved_at and base_url."
        ),
        mime_type="application/json",
        tags={"pipelines", "config"},
    )
    async def get_pipelines(ctx: Context) -> dict[str, Any]:
        resolved_deps = await resolve_tool_deps_async(deps, server=None)
        data = await _collect_resource_payload(
            ctx,
            collect_fn=deps.collect_product_pipelines,
            resolved_deps=resolved_deps,
        )
        return _build_response("pipelines", data, base_url=resolved_deps.config.base_url_str)

    @app.resource(
        uri="cribl://routes",
        name="Cribl Routes",
        description=(
            "Configured routes for every Stream worker group and Edge fleet "
            "on the default leader (first in config.toml), keyed by product (stream, edge), with retrieved_at and base_url."
        ),
        mime_type="application/json",
        tags={"routes", "config"},
    )
    async def get_routes(ctx: Context) -> dict[str, Any]:
        resolved_deps = await resolve_tool_deps_async(deps, server=None)
        data = await _collect_resource_payload(
            ctx,
            collect_fn=deps.collect_product_routes,
            resolved_deps=resolved_deps,
        )
        return _build_response("routes", data, base_url=resolved_deps.config.base_url_str)

    @app.resource(
        uri="cribl://breakers",
        name="Cribl Event Breakers",
        description=(
            "Configured event breakers for every Stream worker group and Edge fleet "
            "on the default leader (first in config.toml), keyed by product (stream, edge), with retrieved_at and base_url."
        ),
        mime_type="application/json",
        tags={"breakers", "config"},
    )
    async def get_breakers(ctx: Context) -> dict[str, Any]:
        resolved_deps = await resolve_tool_deps_async(deps, server=None)
        data = await _collect_resource_payload(
            ctx,
            collect_fn=deps.collect_product_breakers,
            resolved_deps=resolved_deps,
        )
        return _build_response("breakers", data, base_url=resolved_deps.config.base_url_str)

    @app.resource(
        uri="cribl://lookups",
        name="Cribl Lookups",
        description=(
            "Configured lookups for every Stream worker group and Edge fleet "
            "on the default leader (first in config.toml), keyed by product (stream, edge), with retrieved_at and base_url."
        ),
        mime_type="application/json",
        tags={"lookups", "config"},
    )
    async def get_lookups(ctx: Context) -> dict[str, Any]:
        resolved_deps = await resolve_tool_deps_async(deps, server=None)
        data = await _collect_resource_payload(
            ctx,
            collect_fn=deps.collect_product_lookups,
            resolved_deps=resolved_deps,
        )
        return _build_response("lookups", data, base_url=resolved_deps.config.base_url_str)

    @app.resource(
        uri="cribl://variables",
        name="Cribl Variables",
        description=(
            "Configured variables for every Stream worker group and Edge fleet "
            "on the default leader (first in config.toml), keyed by product (stream, edge), with retrieved_at and base_url."
        ),
        mime_type="application/json",
        tags={"variables", "config"},
    )
    async def get_variables(ctx: Context) -> dict[str, Any]:
        resolved_deps = await resolve_tool_deps_async(deps, server=None)
        data = await _collect_resource_payload(
            ctx,
            collect_fn=deps.collect_product_variables,
            resolved_deps=resolved_deps,
        )
        return _build_response("variables", data, base_url=resolved_deps.config.base_url_str)

    @app.resource(
        uri="cribl://packs",
        name="Cribl Packs",
        description=(
            "Installed leader-level Packs on the default leader (first in config.toml), with retrieved_at and base_url."
        ),
        mime_type="application/json",
        tags={"packs", "config"},
    )
    async def get_packs(ctx: Context) -> dict[str, Any]:
        _ = ctx
        resolved_deps = await resolve_tool_deps_async(deps, server=None)
        data = await _collect_top_level_resource_payload(
            collect_fn=deps.collect_packs,
            resolved_deps=resolved_deps,
        )
        return _build_response("packs", data, base_url=resolved_deps.config.base_url_str)


__all__ = ["register"]
