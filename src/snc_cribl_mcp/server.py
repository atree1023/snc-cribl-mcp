"""Entry point for the SNC Cribl MCP server.

This module wires together the FastMCP app and registers tools. Implementation
logic has been split into focused modules under ``snc_cribl_mcp/`` to avoid
duplication and improve maintainability.

Tool capability categories (see ``src/snc_cribl_mcp/tools/`` for exact tool
names and schemas):
- Leader overview and inventory reads (groups/fleets, sources, destinations,
  pipelines, routes, event breakers, lookups, variables, and bounded config
  object queries)
- Edge provisioning (Edge fleet/subfleet creation and Leader fleet-mapping
  ruleset replication)
- Pack management (listing, inspecting, installing, uploading, upgrading, and
  uninstalling Packs at Leader or group/fleet scope)
- Cross-leader replication and semantic validation (individual resources,
  whole worker groups/Edge fleets, local users, and global system settings)
- Strict YAML manifest workflows (authoring, cleanup, multi-leader apply,
  semantic validation, receipt preflight, and receipt-gated rollout)
- Git version-control and deployment workflows (group/Leader status and diffs,
  targeted or dependency-ordered commits and deployments, remote pushes, and
  asynchronous job polling)
"""

import atexit
import logging
import os
import signal
import sys
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from cribl_control_plane.models.productscore import ProductsCore
from fastmcp import Context, FastMCP

from . import resources
from .client.cribl_client import create_control_plane
from .client.http_pool import aclose_http_clients
from .client.token_manager import TokenManager, get_token_manager
from .config import CriblConfig, job_poll_interval_seconds, state_database_path
from .operations.breakers import collect_product_breakers
from .operations.destinations import collect_product_destinations
from .operations.group_sync import replicate_group_config, validate_group_config_sync
from .operations.groups import collect_product_groups, serialize_config_group
from .operations.leader_overview import collect_leader_overview
from .operations.lookups import collect_product_lookups
from .operations.manifest_state import ManifestStateStore
from .operations.packs import collect_packs
from .operations.pipelines import collect_product_pipelines
from .operations.routes import collect_product_routes
from .operations.sources import collect_product_sources
from .operations.sync import copy_resource_config, validate_resource_sync
from .operations.system_settings import replicate_system_settings, validate_system_settings_sync
from .operations.users import sync_user
from .operations.variables import collect_product_variables
from .operations.version_control import (
    collect_group_git_diff,
    collect_group_git_status,
    collect_leader_git_diff,
    commit_and_deploy_all,
    commit_and_deploy_group,
    commit_group_config,
    commit_leader_config,
    deploy_group_config,
    push_config_git,
)
from .operations.version_control_jobs import VersionControlJobManager
from .tools.config_manifest import register as register_config_manifest_tools
from .tools.copy_resource_config import register as register_copy_resource_config
from .tools.edge_provisioning import register as register_edge_provisioning
from .tools.get_config_objects import register as register_get_config_objects
from .tools.group_sync import register as register_group_sync_tools
from .tools.leader_overview import register as register_leader_overview
from .tools.list_breakers import register as register_list_breakers
from .tools.list_destinations import register as register_list_destinations
from .tools.list_groups import register as register_list_groups
from .tools.list_lookups import register as register_list_lookups
from .tools.list_pipelines import register as register_list_pipelines
from .tools.list_routes import register as register_list_routes
from .tools.list_sources import register as register_list_sources
from .tools.list_variables import register as register_list_variables
from .tools.packs import register as register_pack_tools
from .tools.system_settings import register as register_system_settings_tools
from .tools.users import register as register_user_tools
from .tools.validate_config_objects import register as register_validate_config_objects
from .tools.validate_resource_sync import register as register_validate_resource_sync
from .tools.version_control import register as register_version_control_tools

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s %(name)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("snc_cribl_mcp.server")

PRODUCTS: tuple[ProductsCore, ...] = (
    ProductsCore.STREAM,
    ProductsCore.EDGE,
)


@asynccontextmanager
async def _app_lifespan(_server: FastMCP) -> AsyncGenerator[dict[str, Any]]:
    """Manage server-wide async resources across the FastMCP lifecycle."""
    try:
        yield {}
    finally:
        await aclose_http_clients()


app = FastMCP(
    name="snc-cribl-mcp",
    instructions=(
        "Operates one or more Cribl Stream and Edge leaders (on-prem or Cribl.Cloud). Each leader is a named section in "
        "config.toml: pass that name as server, source_server, or target_server, or omit server to use the first configured "
        "leader. An unknown name returns an error that lists the configured names. Read tools inspect configuration, runtime "
        "health, and Git and deployment state. Mutating tools copy configuration between leaders, manage "
        "Packs, local users, and Edge fleets, and commit, deploy, and push configuration. Tools that take dry_run default to "
        "dry_run=true and return a plan with plan_sha256; they change nothing until called with dry_run=false and that exact "
        "hash as expected_plan_sha256. Pack installs, upgrades, and removals, local-user sync, and whole-group or "
        "system-settings replication have no dry run and apply immediately. Copied configuration stays uncommitted on the "
        "target until it is committed and deployed."
    ),
    lifespan=_app_lifespan,
)
_STATE_DATABASE_PATH = state_database_path()
version_control_jobs = VersionControlJobManager(database_path=_STATE_DATABASE_PATH, poll_interval=job_poll_interval_seconds)
manifest_state = ManifestStateStore(_STATE_DATABASE_PATH)
atexit.register(version_control_jobs.close)
atexit.register(manifest_state.close)


async def list_groups_impl(ctx: Context, server: str | None = None) -> dict[str, Any]:
    """Return worker groups and Edge fleets from the Cribl deployment as JSON."""
    await ctx.info("Listing Cribl worker groups and Edge fleets.")

    config = CriblConfig.resolve(server)
    token_manager = get_token_manager(config)
    results: dict[str, Any] = {}
    security = await token_manager.get_security()
    async with create_control_plane(config, security=security) as client:
        for product in PRODUCTS:
            result = await collect_product_groups(
                client,
                product=product,
                timeout_ms=config.timeout_ms,
                ctx=ctx,
            )
            results[product.value] = result

    return {
        "retrieved_at": datetime.now(UTC).isoformat(),
        "base_url": config.base_url_str,
        "groups": results,
    }


__all__ = [
    "PRODUCTS",
    "CriblConfig",
    "TokenManager",
    "aclose_http_clients",
    "app",
    "collect_product_groups",
    "create_control_plane",
    "get_token_manager",
    "handle_interrupt",
    "list_groups_impl",
    "main",
    "serialize_config_group",
]


def _register_capabilities() -> None:
    """Import tool and resource modules and register them with the app instance."""
    register_list_groups(app, impl=list_groups_impl)
    deps = SimpleNamespace(
        resolve_config=CriblConfig.resolve,
        get_token_manager=get_token_manager,
        products=PRODUCTS,
        create_cp=create_control_plane,
        collect_product_groups=collect_product_groups,
        collect_product_sources=collect_product_sources,
        collect_product_destinations=collect_product_destinations,
        collect_product_pipelines=collect_product_pipelines,
        collect_product_routes=collect_product_routes,
        collect_product_breakers=collect_product_breakers,
        collect_product_lookups=collect_product_lookups,
        collect_product_variables=collect_product_variables,
        collect_packs=collect_packs,
        collect_leader_overview=collect_leader_overview,
    )
    register_leader_overview(app, deps=deps)
    register_list_sources(app, deps=deps)
    register_list_destinations(app, deps=deps)
    register_list_pipelines(app, deps=deps)
    register_list_routes(app, deps=deps)
    register_list_breakers(app, deps=deps)
    register_list_lookups(app, deps=deps)
    register_list_variables(app, deps=deps)
    register_pack_tools(app, deps=deps)
    register_get_config_objects(app, deps=deps)
    register_copy_resource_config(app, impl=copy_resource_config)
    register_validate_resource_sync(app, impl=validate_resource_sync)
    register_validate_config_objects(app, impl=validate_resource_sync)
    register_user_tools(app, impl=sync_user)
    register_group_sync_tools(
        app,
        replicate_impl=replicate_group_config,
        validate_impl=validate_group_config_sync,
    )
    register_system_settings_tools(
        app,
        replicate_impl=replicate_system_settings,
        validate_impl=validate_system_settings_sync,
    )
    register_edge_provisioning(app, job_manager=version_control_jobs)
    register_config_manifest_tools(
        app,
        job_manager=version_control_jobs,
        state_store=manifest_state,
    )
    register_version_control_tools(
        app,
        status_impl=collect_group_git_status,
        diff_impl=collect_group_git_diff,
        leader_diff_impl=collect_leader_git_diff,
        commit_impl=commit_group_config,
        leader_commit_impl=commit_leader_config,
        deploy_impl=deploy_group_config,
        commit_deploy_impl=commit_and_deploy_group,
        commit_deploy_all_impl=commit_and_deploy_all,
        push_impl=push_config_git,
        job_manager=version_control_jobs,
    )
    resources.register(app, deps=deps)


_register_capabilities()


def handle_interrupt(signum: int, frame: object) -> None:  # ruff: ignore[unused-function-parameter]
    """Handle keyboard interrupt gracefully."""
    logger.info("Received interrupt signal, shutting down...")
    sys.exit(0)


def main() -> None:
    """Entry point for the snc-cribl-mcp console script."""
    signal.signal(signal.SIGINT, handle_interrupt)
    signal.signal(signal.SIGTERM, handle_interrupt)
    app.run()


if __name__ == "__main__":
    main()
