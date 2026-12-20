"""MCP tool: sync_user."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from fastmcp import Context, FastMCP

from .params import (
    PasswordEnv,
    TargetServer,
    UserDisabled,
    UserEmail,
    UserFirst,
    UserLast,
    Username,
    UserOverwrite,
    UserPassword,
    UserRoles,
    UserSourceServer,
    UserValidateAfter,
)

type SyncUserFunc = Callable[..., Awaitable[dict[str, Any]]]


def register(app: FastMCP, *, impl: SyncUserFunc) -> None:
    """Register the sync_user MCP tool."""

    @app.tool(
        name="sync_user",
        description=(
            "Create or replicate a local Cribl user on a target leader. When source_server is provided, "
            "user profile fields and roles are copied from that leader. Passwords are not readable from "
            "Cribl, so provide password or an allowlisted password_env (matching SNC_CRIBL_MCP_*_PASSWORD, "
            "CRIBL_USER_*_PASSWORD, or the user's supported candidate variable names) when creating a "
            "missing target user."
        ),
        annotations={
            "title": "Create or replicate local user",
            "readOnlyHint": False,
        },
    )
    async def sync_user(
        ctx: Context,
        target_server: TargetServer,
        username: Username,
        source_server: UserSourceServer = None,
        password: UserPassword = None,
        password_env: PasswordEnv = None,
        first: UserFirst = None,
        last: UserLast = None,
        email: UserEmail = None,
        roles: UserRoles = None,
        *,
        disabled: UserDisabled = None,
        overwrite: UserOverwrite = True,
        validate_after: UserValidateAfter = True,
    ) -> dict[str, Any]:
        """Create or replicate a local user."""
        await ctx.info(f"Syncing local Cribl user '{username}' to '{target_server}'.")
        return await impl(
            target_server=target_server,
            username=username,
            source_server=source_server,
            password=password,
            password_env=password_env,
            first=first,
            last=last,
            email=email,
            roles=roles,
            disabled=disabled,
            overwrite=overwrite,
            validate_after=validate_after,
        )


__all__ = ["register"]
