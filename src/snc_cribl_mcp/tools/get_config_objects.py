"""MCP tool: get_config_objects."""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast

from cribl_control_plane.models.productscore import ProductsCore
from fastmcp import Context, FastMCP

from ..operations.config_objects import (
    CONFIG_OBJECT_CATALOG,
    ConfigObjectKind,
    shape_config_object_response,
)
from .common import collect_products_concurrently, resolve_tool_deps_async
from .params import (
    ConfigCursor,
    ConfigDetail,
    ConfigGroupId,
    ConfigKind,
    ConfigLimit,
    ConfigSelector,
    IncludeDependencies,
    OptionalProduct,
    Server,
)
from .sync_common import ProductName, parse_product

type ProductCollector = Callable[..., Awaitable[dict[str, Any]]]

_COLLECTOR_ATTRS: dict[ConfigObjectKind, str] = {
    "breakers": "collect_product_breakers",
    "destinations": "collect_product_destinations",
    "groups": "collect_product_groups",
    "lookups": "collect_product_lookups",
    "pipelines": "collect_product_pipelines",
    "routes": "collect_product_routes",
    "sources": "collect_product_sources",
    "variables": "collect_product_variables",
}


def _selected_products(products: tuple[ProductsCore, ...], product: ProductName | None) -> tuple[ProductsCore, ...]:
    if product is None:
        return products
    selected = parse_product(product)
    return (selected,)


def _collector_for_kind(deps: SimpleNamespace, kind: ConfigObjectKind) -> ProductCollector:
    if kind not in CONFIG_OBJECT_CATALOG:
        supported = ", ".join(sorted(CONFIG_OBJECT_CATALOG))
        msg = f"Unsupported config object kind '{kind}'. Supported kinds: {supported}."
        raise ValueError(msg)
    collector = getattr(deps, _COLLECTOR_ATTRS[kind], None)
    if not callable(collector):
        msg = f"Config object kind '{kind}' is not registered on this server."
        raise TypeError(msg)
    return cast("ProductCollector", collector)


async def _collect_product_results(
    *,
    deps: SimpleNamespace,
    ctx: Context,
    kind: ConfigObjectKind,
    server: str | None,
    product: ProductName | None,
    group_id: str | None = None,
) -> tuple[str, dict[str, dict[str, Any]]]:
    resolved_deps = await resolve_tool_deps_async(deps, server)
    config = resolved_deps.config
    security = await resolved_deps.token_manager.get_security()
    collector = _collector_for_kind(resolved_deps, kind)
    entry = CONFIG_OBJECT_CATALOG[kind]
    # Push the group scope down to collection so one group's query reads only that
    # group. Product-scoped kinds (groups) have no per-group fan-out to restrict.
    scope: dict[str, Any] = {"group_id": group_id} if group_id is not None and entry.scope == "group" else {}

    async with resolved_deps.create_cp(config, security=security) as client:

        async def _collect_one(selected_product: ProductsCore) -> dict[str, Any]:
            positional = (client, security) if entry.requires_security else (client,)
            return await collector(
                *positional,
                product=selected_product,
                timeout_ms=config.timeout_ms,
                ctx=ctx,
                **scope,
            )

        results = await collect_products_concurrently(
            _selected_products(resolved_deps.products, product),
            _collect_one,
        )

    return config.base_url_str, results


def register(app: FastMCP, *, deps: SimpleNamespace) -> None:
    """Register the consolidated config object retrieval tool."""

    @app.tool(
        name="get_config_objects",
        description=(
            "Query Cribl config objects with bounded results. Supports groups, sources, destinations, "
            "pipelines, routes, breakers, lookups, and variables. Returns compact summaries by default; use filters "
            "and detail='full' for selected payloads. The selector is case-insensitive and supports shell-style "
            "wildcards such as 'source-sysinfo-*'; without wildcards it performs a substring match. "
            "Use it instead of the list_* tools when you need filtering, paging, or only part of a large deployment; "
            "pages default to 50 rows (maximum 250). product and group_id narrow what is read from Cribl, so a "
            "group-scoped query never reads other groups or fleets; selector and limit only narrow the response."
        ),
        annotations={
            "title": "Get config objects",
            "readOnlyHint": True,
        },
    )
    async def get_config_objects(
        ctx: Context,
        kind: ConfigKind,
        server: Server = None,
        product: OptionalProduct = None,
        group_id: ConfigGroupId = None,
        selector: ConfigSelector = None,
        detail: ConfigDetail = "summary",
        *,
        include_dependencies: IncludeDependencies = False,
        cursor: ConfigCursor = None,
        limit: ConfigLimit = None,
    ) -> dict[str, Any]:
        """Return a bounded, normalized config object listing."""
        await ctx.info(f"Querying Cribl config objects of kind '{kind}'.")
        base_url, product_results = await _collect_product_results(
            deps=deps,
            ctx=ctx,
            kind=kind,
            server=server,
            product=product,
            group_id=group_id,
        )
        response = shape_config_object_response(
            kind=kind,
            product_results=product_results,
            detail=detail,
            product=product,
            group_id=group_id,
            selector=selector,
            include_dependencies=include_dependencies,
            cursor=cursor,
            limit=limit,
        )
        return {
            "retrieved_at": datetime.now(UTC).isoformat(),
            "base_url": base_url,
            **response,
        }


__all__ = ["register"]
