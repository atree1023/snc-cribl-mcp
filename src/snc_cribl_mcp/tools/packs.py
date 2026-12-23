"""MCP tools for managing Cribl Packs."""

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.security import Security
from fastmcp import Context, FastMCP

from ..config import DEFAULT_MAX_PACK_UPLOAD_BYTES
from ..operations.packs import (
    PackSecurityPolicy,
    PackUpdateRequest,
    PackUpgradeOptions,
    ValidatedPackInstallRequest,
    ValidatedPackUpdateRequest,
    collect_packs,
    delete_pack,
    get_pack,
    install_pack,
    resolve_pack_group_scope,
    update_pack,
    upload_pack,
    validate_pack_install_request_async,
    validate_pack_update_request_async,
    validate_pack_upload_request,
)
from .common import resolve_tool_deps_async
from .params import (
    AllowCustomFunctions,
    PackCounts,
    PackCursor,
    PackDetail,
    PackFilePath,
    PackGroup,
    PackId,
    PackInstallRequest,
    PackKind,
    PackLimit,
    PackMinor,
    PackObjectId,
    PackProduct,
    PackSource,
    PackSpec,
    Server,
)
from .sync_common import ProductName, parse_product

type PackOperation = Callable[
    [CriblControlPlane, int, str | None, Security, PackSecurityPolicy],
    Awaitable[dict[str, Any]],
]
type PackPreflightValidator = Callable[[PackSecurityPolicy], Awaitable[None] | None]

_PACK_SCOPE_DESCRIPTION = (
    'For distributed environments, pass both product="stream" or product="edge" and a group selector. '
    "The group selector can match the group's id, name, or description. "
    "Omit group for top-level Pack API calls."
)


@dataclass(frozen=True, slots=True)
class PackToolCall:
    """Resolved Pack operation details for one MCP tool invocation."""

    server: str | None
    log_message: str
    operation: PackOperation
    section_name: str
    product: ProductName
    group: str | None
    preflight_validator: PackPreflightValidator | None = None


def _pack_security_policy(deps: SimpleNamespace) -> PackSecurityPolicy:
    """Build a PackSecurityPolicy from the resolved server configuration."""
    return PackSecurityPolicy(
        allow_custom_functions=bool(getattr(deps.config, "allow_custom_pack_functions", False)),
        allowed_source_hosts=tuple(getattr(deps.config, "allowed_pack_source_hosts", ())),
        pack_upload_dir=getattr(deps.config, "pack_upload_dir", None),
        max_pack_upload_bytes=int(getattr(deps.config, "max_pack_upload_bytes", DEFAULT_MAX_PACK_UPLOAD_BYTES)),
    )


def _validation_error_payload(message: str, *, error_type: str = "ValueError") -> dict[str, Any]:
    """Build a structured validation error payload for Pack tool input issues."""
    return {
        "status": "validation_error",
        "message": message,
        "error_type": error_type,
    }


def _build_pack_response(
    deps: SimpleNamespace,
    *,
    section_name: str,
    payload: dict[str, Any],
    scope: dict[str, str | None] | None = None,
) -> dict[str, Any]:
    """Build a Pack tool response with standard metadata and optional scope details."""
    response = {
        "retrieved_at": datetime.now(UTC).isoformat(),
        "base_url": deps.config.base_url_str,
        section_name: payload,
    }
    if scope is not None:
        response["scope"] = scope
    return response


def _validate_requested_scope(call: PackToolCall) -> dict[str, Any] | None:
    """Return a validation payload when Pack scope arguments are inconsistent."""
    if call.group is None and call.product != "stream":
        return _validation_error_payload(
            "product is only used when group is provided for distributed Pack scope. "
            "Pass group with product, or omit product for a top-level Pack API call."
        )
    return None


async def _run_pack_operation(
    ctx: Context,
    deps: SimpleNamespace,
    call: PackToolCall,
) -> dict[str, Any]:
    """Resolve dependencies, run one Pack operation, and wrap the response."""
    await ctx.info(call.log_message)

    resolved_deps = await resolve_tool_deps_async(deps, call.server)
    policy = _pack_security_policy(resolved_deps)
    validation_payload = _validate_requested_scope(call)
    if validation_payload is not None:
        return _build_pack_response(
            resolved_deps,
            section_name=call.section_name,
            payload=validation_payload,
        )

    if call.preflight_validator is not None:
        try:
            preflight_result = call.preflight_validator(policy)
            if inspect.isawaitable(preflight_result):
                await preflight_result
        except (TypeError, ValueError) as exc:
            return _build_pack_response(
                resolved_deps,
                section_name=call.section_name,
                payload=_validation_error_payload(str(exc), error_type=type(exc).__name__),
            )

    security = await resolved_deps.token_manager.get_security()
    scope: dict[str, str | None] | None = None
    try:
        async with resolved_deps.create_cp(resolved_deps.config, security=security) as client:
            server_url = None
            if call.group is not None:
                resolved_scope = await resolve_pack_group_scope(
                    client,
                    product=parse_product(call.product),
                    group=call.group,
                    timeout_ms=resolved_deps.config.timeout_ms,
                )
                server_url = resolved_scope.server_url
                scope = resolved_scope.as_dict()
            payload = await call.operation(client, resolved_deps.config.timeout_ms, server_url, security, policy)
    except (TypeError, ValueError) as exc:
        payload = _validation_error_payload(str(exc), error_type=type(exc).__name__)

    return _build_pack_response(
        resolved_deps,
        section_name=call.section_name,
        payload=payload,
        scope=scope,
    )


def register(app: FastMCP, *, deps: SimpleNamespace) -> None:  # ruff: ignore[complex-structure]
    """Register Pack management MCP tools."""

    @app.tool(
        name="list_packs",
        description=(
            "Return JSON describing installed Cribl Packs. Optionally include counts for Pack inputs and outputs "
            'by passing with_="inputs", "outputs", "collectors", or a comma-separated combination. '
            f"{_PACK_SCOPE_DESCRIPTION}"
        ),
        annotations={
            "title": "List Packs",
            "readOnlyHint": True,
            "idempotentHint": True,
        },
    )
    async def list_packs(
        ctx: Context,
        server: Server = None,
        with_: PackCounts = None,
        product: PackProduct = "stream",
        group: PackGroup = None,
    ) -> dict[str, Any]:
        async def _operation(
            client: CriblControlPlane,
            timeout_ms: int,
            server_url: str | None,
            security: Security,  # ruff: ignore[unused-function-parameter]
            policy: PackSecurityPolicy,  # ruff: ignore[unused-function-parameter]
        ) -> dict[str, Any]:
            return await collect_packs(client, timeout_ms=timeout_ms, with_=with_, server_url=server_url)

        return await _run_pack_operation(
            ctx,
            deps,
            PackToolCall(
                server=server,
                log_message="Listing installed Cribl Packs.",
                operation=_operation,
                section_name="packs",
                product=product,
                group=group,
            ),
        )

    @app.tool(
        name="get_pack",
        description=(
            "Return JSON describing one installed Cribl Pack by Pack ID. By default this summarizes Pack contents "
            "including sources, destinations, pipelines, routes, settings, and knowledge. Pass kind to drill into "
            'one concrete section, object_id to fetch one object, detail="full" for full payloads (with sensitive '
            f"values redacted) from that section, and cursor/limit to page that section. {_PACK_SCOPE_DESCRIPTION}"
        ),
        annotations={
            "title": "Get Pack",
            "readOnlyHint": True,
            "idempotentHint": True,
        },
    )
    async def get_pack_tool(
        ctx: Context,
        pack_id: PackId,
        server: Server = None,
        product: PackProduct = "stream",
        group: PackGroup = None,
        kind: PackKind = None,
        object_id: PackObjectId = None,
        detail: PackDetail = "summary",
        cursor: PackCursor = None,
        limit: PackLimit = None,
    ) -> dict[str, Any]:
        async def _operation(
            client: CriblControlPlane,
            timeout_ms: int,
            server_url: str | None,
            security: Security,
            policy: PackSecurityPolicy,  # ruff: ignore[unused-function-parameter]
        ) -> dict[str, Any]:
            return await get_pack(
                client,
                timeout_ms=timeout_ms,
                pack_id=pack_id,
                server_url=server_url,
                security=security,
                kind=kind,
                object_id=object_id,
                detail=detail,
                cursor=cursor,
                limit=limit,
            )

        return await _run_pack_operation(
            ctx,
            deps,
            PackToolCall(
                server=server,
                log_message=f"Getting Cribl Pack '{pack_id}'.",
                operation=_operation,
                section_name="pack",
                product=product,
                group=group,
            ),
        )

    @app.tool(
        name="install_pack",
        description=(
            "Install a Cribl Pack. Pass the SDK Pack request body as JSON, such as an id for an empty Pack, "
            "an uploaded source identifier returned by upload_pack (the default safe path), or an https:// / "
            "git+https:// remote URL whose host is explicitly allowlisted in allowed_pack_source_hosts in "
            "config.toml. Remote URLs are rejected by default unless allowlisted; allowlisted https:// Pack "
            "archives are fetched on the MCP server (without following redirects), blocking unsafe IP ranges "
            "and pinning connections to a validated IP to prevent DNS rebinding, and uploaded before install. "
            "Disallowed schemes and embedded credentials are rejected. allowCustomFunctions defaults to false "
            "and true is rejected unless allow_custom_pack_functions = true is configured in config.toml. "
            f"{_PACK_SCOPE_DESCRIPTION}"
        ),
        annotations={
            "title": "Install Pack",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    )
    async def install_pack_tool(
        ctx: Context,
        request: PackInstallRequest,
        server: Server = None,
        product: PackProduct = "stream",
        group: PackGroup = None,
    ) -> dict[str, Any]:
        validated_request: ValidatedPackInstallRequest | None = None

        async def _preflight(policy: PackSecurityPolicy) -> None:
            nonlocal validated_request
            validated_request = await validate_pack_install_request_async(request, policy=policy)

        async def _operation(
            client: CriblControlPlane,
            timeout_ms: int,
            server_url: str | None,
            security: Security,  # ruff: ignore[unused-function-parameter]
            policy: PackSecurityPolicy,
        ) -> dict[str, Any]:
            return await install_pack(
                client,
                timeout_ms=timeout_ms,
                request=validated_request if validated_request is not None else request,
                server_url=server_url,
                policy=policy,
            )

        return await _run_pack_operation(
            ctx,
            deps,
            PackToolCall(
                server=server,
                log_message="Installing Cribl Pack.",
                operation=_operation,
                section_name="install",
                product=product,
                group=group,
                preflight_validator=_preflight,
            ),
        )

    @app.tool(
        name="upload_pack",
        description=(
            "Upload a local .crbl Pack file and return the source value to pass to install_pack or update_pack. "
            "Uploads are rejected until pack_upload_dir is configured in config.toml. "
            "Files must be regular .crbl files inside the configured pack_upload_dir (symlinks and path traversal "
            "are rejected) and must not exceed max_pack_upload_bytes (default 100 MiB). "
            f"{_PACK_SCOPE_DESCRIPTION}"
        ),
        annotations={
            "title": "Upload Pack",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    )
    async def upload_pack_tool(
        ctx: Context,
        file_path: PackFilePath,
        server: Server = None,
        product: PackProduct = "stream",
        group: PackGroup = None,
    ) -> dict[str, Any]:
        def _preflight(policy: PackSecurityPolicy) -> None:
            validate_pack_upload_request(file_path, policy=policy)

        async def _operation(
            client: CriblControlPlane,
            timeout_ms: int,
            server_url: str | None,
            security: Security,  # ruff: ignore[unused-function-parameter]
            policy: PackSecurityPolicy,
        ) -> dict[str, Any]:
            return await upload_pack(
                client,
                timeout_ms=timeout_ms,
                file_path=file_path,
                server_url=server_url,
                allowed_dir=policy.pack_upload_dir,
                max_bytes=policy.max_pack_upload_bytes,
            )

        return await _run_pack_operation(
            ctx,
            deps,
            PackToolCall(
                server=server,
                log_message="Uploading Cribl Pack file.",
                operation=_operation,
                section_name="upload",
                product=product,
                group=group,
                preflight_validator=_preflight,
            ),
        )

    @app.tool(
        name="update_pack",
        description=(
            "Upgrade an installed Cribl Pack from an uploaded source identifier returned by upload_pack (the "
            "default safe path), or an https:// / git+https:// remote URL whose host is explicitly allowlisted "
            "in allowed_pack_source_hosts in config.toml. Remote URLs are rejected by default unless allowlisted; "
            "allowlisted https:// Pack archives are fetched on the MCP server (without following redirects), "
            "blocking unsafe IP ranges and pinning connections to a validated IP to prevent DNS rebinding, and "
            "uploaded before upgrade. Disallowed schemes and embedded credentials are rejected. "
            "allow_custom_functions defaults to false and true is rejected unless allow_custom_pack_functions = true "
            f"is configured in config.toml. {_PACK_SCOPE_DESCRIPTION}"
        ),
        annotations={
            "title": "Upgrade Pack",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
        },
    )
    async def update_pack_tool(
        ctx: Context,
        pack_id: PackId,
        source: PackSource,
        server: Server = None,
        product: PackProduct = "stream",
        group: PackGroup = None,
        allow_custom_functions: AllowCustomFunctions = None,
        minor: PackMinor = None,
        spec: PackSpec = None,
    ) -> dict[str, Any]:
        update_request = PackUpdateRequest(
            source=source,
            options=PackUpgradeOptions(
                allow_custom_functions=allow_custom_functions,
                minor=minor,
                spec=spec,
            ),
        )
        validated_request: ValidatedPackUpdateRequest | None = None

        async def _preflight(policy: PackSecurityPolicy) -> None:
            nonlocal validated_request
            validated_request = await validate_pack_update_request_async(
                pack_id=pack_id,
                request=update_request,
                policy=policy,
            )

        async def _operation(
            client: CriblControlPlane,
            timeout_ms: int,
            server_url: str | None,
            security: Security,  # ruff: ignore[unused-function-parameter]
            policy: PackSecurityPolicy,
        ) -> dict[str, Any]:
            return await update_pack(
                client,
                timeout_ms=timeout_ms,
                pack_id=pack_id,
                server_url=server_url,
                request=validated_request if validated_request is not None else update_request,
                policy=policy,
            )

        return await _run_pack_operation(
            ctx,
            deps,
            PackToolCall(
                server=server,
                log_message=f"Upgrading Cribl Pack '{pack_id}'.",
                operation=_operation,
                section_name="update",
                product=product,
                group=group,
                preflight_validator=_preflight,
            ),
        )

    @app.tool(
        name="delete_pack",
        description=f"Uninstall an installed Cribl Pack by Pack ID. {_PACK_SCOPE_DESCRIPTION}",
        annotations={
            "title": "Uninstall Pack",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
        },
    )
    async def delete_pack_tool(
        ctx: Context,
        pack_id: PackId,
        server: Server = None,
        product: PackProduct = "stream",
        group: PackGroup = None,
    ) -> dict[str, Any]:
        async def _operation(
            client: CriblControlPlane,
            timeout_ms: int,
            server_url: str | None,
            security: Security,  # ruff: ignore[unused-function-parameter]
            policy: PackSecurityPolicy,  # ruff: ignore[unused-function-parameter]
        ) -> dict[str, Any]:
            return await delete_pack(client, timeout_ms=timeout_ms, pack_id=pack_id, server_url=server_url)

        return await _run_pack_operation(
            ctx,
            deps,
            PackToolCall(
                server=server,
                log_message=f"Uninstalling Cribl Pack '{pack_id}'.",
                operation=_operation,
                section_name="delete",
                product=product,
                group=group,
            ),
        )


__all__ = ["register"]
