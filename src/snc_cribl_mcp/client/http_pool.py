"""Shared event-loop-scoped HTTP client pool for Cribl Control Plane requests.

Keeps ``httpx.AsyncClient`` instances warm across MCP tool invocations and token
refreshes while isolating TLS verification, timeout settings, and asyncio event
loops.
"""

import asyncio
from collections import OrderedDict
from contextlib import AsyncExitStack
from weakref import WeakKeyDictionary

import httpx

type HttpClientPoolKey = tuple[bool, int]

DEFAULT_MAX_CONNECTIONS = 100
DEFAULT_MAX_KEEPALIVE_CONNECTIONS = 20
DEFAULT_KEEPALIVE_EXPIRY_SECONDS = 30.0
DEFAULT_HTTP_LIMITS = httpx.Limits(
    max_connections=DEFAULT_MAX_CONNECTIONS,
    max_keepalive_connections=DEFAULT_MAX_KEEPALIVE_CONNECTIONS,
    keepalive_expiry=DEFAULT_KEEPALIVE_EXPIRY_SECONDS,
)

_HTTP_CLIENT_POOL_MAXSIZE = 16
_HTTP_CLIENT_POOLS: WeakKeyDictionary[asyncio.AbstractEventLoop, OrderedDict[HttpClientPoolKey, httpx.AsyncClient]] = (
    WeakKeyDictionary()
)


def _get_loop_pool(loop: asyncio.AbstractEventLoop) -> OrderedDict[HttpClientPoolKey, httpx.AsyncClient]:
    """Return the LRU client pool bound to the given event loop."""
    pool = _HTTP_CLIENT_POOLS.get(loop)
    if pool is None:
        pool = OrderedDict[HttpClientPoolKey, httpx.AsyncClient]()
        _HTTP_CLIENT_POOLS[loop] = pool
    return pool


def _build_http_client(*, verify_ssl: bool, timeout_ms: int) -> httpx.AsyncClient:
    """Create a configured ``httpx.AsyncClient`` with bounded connection limits."""
    return httpx.AsyncClient(
        verify=verify_ssl,
        timeout=httpx.Timeout(timeout_ms / 1000),
        limits=DEFAULT_HTTP_LIMITS,
    )


async def get_http_client(*, verify_ssl: bool, timeout_ms: int) -> httpx.AsyncClient:
    """Return a warm ``httpx.AsyncClient`` for the active event loop and settings.

    Replaces stale entries automatically if a cached client has been closed or
    if execution moves to a different event loop. Evicts and closes the least
    recently used client(s) when the per-loop pool exceeds its bound.

    Args:
        verify_ssl: Whether TLS certificates are verified.
        timeout_ms: Request timeout in milliseconds.

    Returns:
        Open ``httpx.AsyncClient`` scoped to the running event loop and settings.

    """
    loop = asyncio.get_running_loop()
    pool = _get_loop_pool(loop)
    key: HttpClientPoolKey = (verify_ssl, timeout_ms)

    cached = pool.get(key)
    if cached is not None and not cached.is_closed:
        pool.move_to_end(key)
        return cached

    client = _build_http_client(verify_ssl=verify_ssl, timeout_ms=timeout_ms)
    pool[key] = client
    pool.move_to_end(key)

    evicted: list[httpx.AsyncClient] = []
    while len(pool) > _HTTP_CLIENT_POOL_MAXSIZE:
        _, stale_client = pool.popitem(last=False)
        if not stale_client.is_closed:
            evicted.append(stale_client)

    if evicted:
        async with AsyncExitStack() as stack:
            for stale_client in evicted:
                stack.push_async_callback(stale_client.aclose)

    return client


async def aclose_http_clients() -> None:
    """Close and remove all pooled HTTP clients for the active event loop."""
    loop = asyncio.get_running_loop()
    pool = _HTTP_CLIENT_POOLS.pop(loop, None)
    if not pool:
        return

    clients = list(pool.values())
    pool.clear()

    async with AsyncExitStack() as stack:
        for client in clients:
            if not client.is_closed:
                stack.push_async_callback(client.aclose)


__all__ = [
    "DEFAULT_HTTP_LIMITS",
    "aclose_http_clients",
    "get_http_client",
]
