"""MCP tool: list_routes.

Lists all configured Stream and Edge routes across all groups in the
configured Cribl deployment.
"""

from types import SimpleNamespace
from typing import Any

from fastmcp import Context, FastMCP

from .common import ToolConfig, generic_list_tool
from .params import Server


def register(app: FastMCP, *, deps: SimpleNamespace) -> None:
    """Register the list_routes tool on the provided app instance.

    Args:
        app: The FastMCP application instance to add the tool to.
        deps: Dependencies namespace containing resolve_config, get_token_manager,
            products, create_cp, and collect_product_routes.

    """
    tool_config = ToolConfig(
        collector=deps.collect_product_routes,
        section_name="routes",
        log_message="Listing Cribl Stream and Edge routes across all groups.",
        requires_security=True,
    )

    @app.tool(
        name="list_routes",
        description=(
            "Return JSON describing all configured Stream and Edge routes in all groups in the Cribl deployment. "
            "The response is not paged or truncated: it holds every object's full configuration "
            "for every group in both products."
        ),
        annotations={
            "title": "List configured routes",
            "readOnlyHint": True,
        },
    )
    async def list_routes(ctx: Context, server: Server = None) -> dict[str, Any]:
        return await generic_list_tool(ctx, deps, tool_config, server=server)


__all__ = ["register"]
