"""Cribl Control Plane client setup and helpers.

Provides the async context manager to create a configured ``CriblControlPlane``
client instance with shared HTTP settings.
"""

from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import cast

import httpx
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.security import Security
from cribl_control_plane.utils import BackoffStrategy, RetryConfig

from ..config import CriblConfig
from .http_pool import aclose_http_clients, get_http_client
from .token_manager import get_token_manager

type SecurityProvider = Callable[[], Awaitable[Security]]


@dataclass(frozen=True, slots=True)
class ResolvedControlPlane:
    """Resolved server metadata bundled with an authenticated SDK client."""

    server_name: str
    config: CriblConfig
    client: CriblControlPlane
    security: Security
    security_provider: SecurityProvider | None = None

    async def get_security(self) -> Security:
        """Return fresh bearer security when a provider is available."""
        if self.security_provider is None:
            return self.security
        return await self.security_provider()


def sdk_http_client(client: CriblControlPlane) -> httpx.AsyncClient:
    """Return the SDK's underlying httpx client for direct HTTP requests."""
    http_client = client.sdk_configuration.async_client
    if not isinstance(http_client, httpx.AsyncClient):
        msg = "Cribl SDK client does not expose an httpx.AsyncClient."
        raise TypeError(msg)
    return http_client


async def resolve_security(resolved: ResolvedControlPlane) -> Security:
    """Return fresh bearer security for direct API calls when available."""
    get_security = cast("SecurityProvider | None", getattr(resolved, "get_security", None))
    if get_security is not None:
        return await get_security()
    return resolved.security


async def resolve_optional_security(resolved: ResolvedControlPlane) -> Security | None:
    """Return fresh bearer security when the resolved client provides one."""
    get_security = cast("SecurityProvider | None", getattr(resolved, "get_security", None))
    if get_security is not None:
        return await get_security()
    security = getattr(resolved, "security", None)
    return security if isinstance(security, Security) else None


@asynccontextmanager
async def create_control_plane(
    config: CriblConfig,
    *,
    security: Security | Callable[[], Security] | None = None,
) -> AsyncGenerator[CriblControlPlane]:
    """Create a configured Cribl Control Plane client.

    Args:
        config: The configuration containing base URL, TLS verification, and timeouts.
        security: Optional security configuration (token or callback).

    Yields:
        Configured CriblControlPlane client instance.

    """
    retry_config = RetryConfig(
        "backoff",
        BackoffStrategy(1, 50, 1.1, 100),
        retry_connection_errors=True,
    )  # Custom backoff: 1 ms initial, 50 ms max, 1.1 exponent, 100 ms max elapsed; retries connection errors
    client = await get_http_client(verify_ssl=config.verify_ssl, timeout_ms=config.timeout_ms)
    control_plane = CriblControlPlane(
        server_url=config.base_url_str,
        security=security,
        async_client=client,
        retry_config=retry_config,
    )
    async with control_plane:
        yield control_plane


@asynccontextmanager
async def connect_to_server(server: str | None) -> AsyncGenerator[ResolvedControlPlane]:
    """Resolve a configured server name and yield an authenticated SDK client."""
    config = CriblConfig.resolve(server)
    token_manager = get_token_manager(config)
    security = await token_manager.get_security()
    resolved_name = config.server_name or server or "default"
    async with create_control_plane(config, security=security) as client:
        yield ResolvedControlPlane(
            server_name=resolved_name,
            config=config,
            client=client,
            security=security,
            security_provider=token_manager.get_security,
        )


@asynccontextmanager
async def connect_server_pair(
    source_server: str,
    target_server: str,
) -> AsyncGenerator[tuple[ResolvedControlPlane, ResolvedControlPlane]]:
    """Yield authenticated SDK clients for a source/target server pair."""
    async with connect_to_server(source_server) as source, connect_to_server(target_server) as target:
        yield source, target


__all__ = [
    "ResolvedControlPlane",
    "aclose_http_clients",
    "connect_server_pair",
    "connect_to_server",
    "create_control_plane",
    "resolve_optional_security",
    "resolve_security",
    "sdk_http_client",
]
