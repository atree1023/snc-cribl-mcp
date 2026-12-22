"""Unit tests for Cribl Control Plane connection helpers."""

import asyncio
import base64
import json
import threading
import warnings
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cribl_control_plane import CriblControlPlane
from cribl_control_plane.models.security import Security
from cribl_control_plane.utils import RetryConfig
from pytest_httpx import HTTPXMock

import snc_cribl_mcp.client.cribl_client as cribl_client_module
import snc_cribl_mcp.client.http_pool as http_pool_module
import snc_cribl_mcp.client.token_manager as token_manager_module
from snc_cribl_mcp.client.http_pool import DEFAULT_HTTP_LIMITS, aclose_http_clients, get_http_client
from snc_cribl_mcp.client.token_manager import TokenManager
from snc_cribl_mcp.config import CriblConfig


def _config(server_name: str | None = "resolved") -> CriblConfig:
    """Return a minimal valid on-prem config for client helper tests."""
    return CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
        server_name=server_name,
    )


async def test_connect_to_server_resolves_security_and_yields_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    """connect_to_server should resolve config, fetch security, and yield metadata."""
    config = _config()
    security = object()
    manager = SimpleNamespace(get_security=AsyncMock(return_value=security))
    client = MagicMock()

    @asynccontextmanager
    async def _create_control_plane(
        cp_config: CriblConfig,
        *,
        security: object | None = None,
    ) -> AsyncGenerator[MagicMock]:
        assert cp_config is config
        assert security is not None
        yield client

    def _resolve_config(_server: str | None) -> CriblConfig:
        return config

    def _get_token_manager(_config: CriblConfig) -> SimpleNamespace:
        return manager

    monkeypatch.setattr(cribl_client_module.CriblConfig, "resolve", staticmethod(_resolve_config))
    monkeypatch.setattr(cribl_client_module, "get_token_manager", _get_token_manager)
    monkeypatch.setattr(cribl_client_module, "create_control_plane", _create_control_plane)

    async with cribl_client_module.connect_to_server("golden.oak") as resolved:
        assert resolved.server_name == "resolved"
        assert resolved.config is config
        assert resolved.client is client

    manager.get_security.assert_awaited_once()


async def test_connect_to_server_uses_requested_name_when_config_name_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The requested server name should be used when config has no server_name."""
    config = _config(server_name=None)
    manager = SimpleNamespace(get_security=AsyncMock(return_value=object()))

    @asynccontextmanager
    async def _create_control_plane(
        _config: CriblConfig,
        *,
        security: object | None = None,
    ) -> AsyncGenerator[MagicMock]:
        _ = security
        yield MagicMock()

    def _resolve_config(_server: str | None) -> CriblConfig:
        return config

    def _get_token_manager(_config: CriblConfig) -> SimpleNamespace:
        return manager

    monkeypatch.setattr(cribl_client_module.CriblConfig, "resolve", staticmethod(_resolve_config))
    monkeypatch.setattr(cribl_client_module, "get_token_manager", _get_token_manager)
    monkeypatch.setattr(cribl_client_module, "create_control_plane", _create_control_plane)

    async with cribl_client_module.connect_to_server("golden.oak") as resolved:
        assert resolved.server_name == "golden.oak"


async def test_connect_server_pair_yields_source_and_target(monkeypatch: pytest.MonkeyPatch) -> None:
    """connect_server_pair should compose two resolved connection contexts."""
    config = _config()
    entered: list[str | None] = []

    @asynccontextmanager
    async def _connect_to_server(server: str | None) -> AsyncGenerator[cribl_client_module.ResolvedControlPlane]:
        entered.append(server)
        yield cribl_client_module.ResolvedControlPlane(
            server_name=server or "default",
            config=config,
            client=MagicMock(),
            security=Security(bearer_auth="token"),
        )

    monkeypatch.setattr(cribl_client_module, "connect_to_server", _connect_to_server)

    async with cribl_client_module.connect_server_pair("source", "target") as (source, target):
        assert source.server_name == "source"
        assert target.server_name == "target"

    assert entered == ["source", "target"]


async def test_resolved_control_plane_get_security_returns_static_security() -> None:
    """Resolved metadata should reuse the initial security when no provider is present."""
    security = Security(bearer_auth="initial-token")
    resolved = cribl_client_module.ResolvedControlPlane(
        server_name="target",
        config=_config(),
        client=MagicMock(),
        security=security,
    )

    assert await resolved.get_security() is security


async def test_resolved_control_plane_get_security_uses_provider() -> None:
    """Resolved metadata should ask the provider for fresh security when available."""
    initial_security = Security(bearer_auth="initial-token")
    fresh_security = Security(bearer_auth="fresh-token")
    provider = AsyncMock(return_value=fresh_security)
    resolved = cribl_client_module.ResolvedControlPlane(
        server_name="target",
        config=_config(),
        client=MagicMock(),
        security=initial_security,
        security_provider=provider,
    )

    assert await resolved.get_security() is fresh_security
    provider.assert_awaited_once()


def _make_jwt(expires_at: datetime) -> str:
    """Create a minimal unsigned JWT with an exp claim for token tests."""
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"exp": int(expires_at.timestamp())}).encode()).decode().rstrip("=")
    signature = base64.urlsafe_b64encode(b"sig").decode().rstrip("=")
    return f"{header}.{payload}.{signature}"


async def test_create_control_plane_reuses_pooled_http_client_without_closing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Repeated create_control_plane calls must reuse one open httpx.AsyncClient."""
    created_clients: list[httpx.AsyncClient] = []
    real_async_client = httpx.AsyncClient

    def _counting_client(*, verify: bool, timeout: httpx.Timeout, limits: httpx.Limits) -> httpx.AsyncClient:
        client = real_async_client(verify=verify, timeout=timeout, limits=limits)
        created_clients.append(client)
        return client

    monkeypatch.setattr(http_pool_module.httpx, "AsyncClient", _counting_client)
    config = _config()
    security = Security(bearer_auth="token")

    try:
        async with cribl_client_module.create_control_plane(config, security=security) as first_cp:
            first_http = first_cp.sdk_configuration.async_client
            assert isinstance(first_http, real_async_client)

        assert not first_http.is_closed

        async with cribl_client_module.create_control_plane(config, security=security) as second_cp:
            second_http = second_cp.sdk_configuration.async_client
            assert second_http is first_http

        assert not first_http.is_closed
        assert len(created_clients) == 1
    finally:
        await aclose_http_clients()


async def test_cold_on_prem_connect_to_server_shares_single_pooled_client(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cold on-prem connect_to_server call must share one pooled client across auth and SDK calls."""
    created_clients: list[httpx.AsyncClient] = []
    seen_sdk_clients: list[object] = []
    real_async_client = httpx.AsyncClient
    real_control_plane = CriblControlPlane
    token_jwt = _make_jwt(datetime.now(UTC) + timedelta(hours=1))

    def _counting_client(*, verify: bool, timeout: httpx.Timeout, limits: httpx.Limits) -> httpx.AsyncClient:
        client = real_async_client(verify=verify, timeout=timeout, limits=limits)
        created_clients.append(client)
        return client

    def _capturing_token_cp(*, server_url: str, async_client: httpx.AsyncClient) -> MagicMock:
        _ = server_url
        seen_sdk_clients.append(async_client)
        mock_cp = MagicMock()
        mock_cp.__aenter__ = AsyncMock(return_value=mock_cp)
        mock_cp.__aexit__ = AsyncMock(return_value=None)
        mock_cp.auth.tokens.get_async = AsyncMock(return_value=SimpleNamespace(token=token_jwt))
        return mock_cp

    def _capturing_api_cp(
        *,
        server_url: str,
        security: Security | None,
        async_client: httpx.AsyncClient,
        retry_config: RetryConfig,
    ) -> CriblControlPlane:
        seen_sdk_clients.append(async_client)
        return real_control_plane(
            server_url=server_url,
            security=security,
            async_client=async_client,
            retry_config=retry_config,
        )

    config = _config(server_name="onprem-cold")
    manager = TokenManager(config)

    monkeypatch.setattr(http_pool_module.httpx, "AsyncClient", _counting_client)
    monkeypatch.setattr(token_manager_module, "CriblControlPlane", _capturing_token_cp)
    monkeypatch.setattr(cribl_client_module, "CriblControlPlane", _capturing_api_cp)
    monkeypatch.setattr(cribl_client_module.CriblConfig, "resolve", staticmethod(lambda _server: config))
    monkeypatch.setattr(cribl_client_module, "get_token_manager", lambda _config: manager)

    try:
        async with cribl_client_module.connect_to_server("onprem-cold") as resolved:
            api_http = resolved.client.sdk_configuration.async_client
            assert isinstance(api_http, real_async_client)

        assert len(created_clients) == 1
        assert len(seen_sdk_clients) == 2
        assert seen_sdk_clients[0] is seen_sdk_clients[1] is created_clients[0]
        assert not created_clients[0].is_closed
    finally:
        await aclose_http_clients()


async def test_pool_separates_distinct_tls_and_timeout_settings() -> None:
    """Different verify_ssl or timeout_ms values must receive distinct pooled clients."""
    try:
        base = await get_http_client(verify_ssl=True, timeout_ms=10000)
        same = await get_http_client(verify_ssl=True, timeout_ms=10000)
        insecure = await get_http_client(verify_ssl=False, timeout_ms=10000)
        longer_timeout = await get_http_client(verify_ssl=True, timeout_ms=20000)

        assert same is base
        assert insecure is not base
        assert longer_timeout is not base
        assert insecure is not longer_timeout
    finally:
        await aclose_http_clients()


async def test_oauth_token_request_reuses_shared_pool_and_leaves_client_open(httpx_mock: HTTPXMock) -> None:
    """OAuth token fetches should use the shared pool and keep the pooled client open."""
    httpx_mock.add_response(
        method="POST",
        url=token_manager_module.DEFAULT_OAUTH_TOKEN_URL,
        json={"access_token": "oauth-tok", "expires_in": 3600},
    )
    config = CriblConfig(
        url="https://tenant.cribl.cloud/api/v1",
        client_id="client-id",
        client_secret="client-secret",
        verify_ssl=True,
        timeout_ms=15000,
    )
    manager = TokenManager(config)

    try:
        pooled_before = await get_http_client(verify_ssl=config.verify_ssl, timeout_ms=config.timeout_ms)
        security = await manager.get_security()
        pooled_after = await get_http_client(verify_ssl=config.verify_ssl, timeout_ms=config.timeout_ms)

        assert security.bearer_auth == "oauth-tok"
        assert pooled_after is pooled_before
        assert not pooled_after.is_closed
    finally:
        await aclose_http_clients()


async def test_pool_applies_explicit_httpx_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pooled clients must be constructed with explicit bounded httpx.Limits."""
    captured_limits: list[object] = []
    real_async_client = httpx.AsyncClient

    def _inspecting_client(*, verify: bool, timeout: httpx.Timeout, limits: httpx.Limits) -> httpx.AsyncClient:
        captured_limits.append(limits)
        return real_async_client(verify=verify, timeout=timeout, limits=limits)

    monkeypatch.setattr(http_pool_module.httpx, "AsyncClient", _inspecting_client)

    try:
        client = await get_http_client(verify_ssl=True, timeout_ms=10000)
        assert not client.is_closed
        assert captured_limits == [DEFAULT_HTTP_LIMITS]
        assert DEFAULT_HTTP_LIMITS.max_connections is not None
        assert DEFAULT_HTTP_LIMITS.max_keepalive_connections is not None
        assert DEFAULT_HTTP_LIMITS.keepalive_expiry is not None
    finally:
        await aclose_http_clients()


async def test_pool_evicts_and_closes_lru_clients_when_bound_exceeded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exceeding the per-loop pool size should evict and close the least recently used client."""
    monkeypatch.setattr(http_pool_module, "_HTTP_CLIENT_POOL_MAXSIZE", 2)

    try:
        first = await get_http_client(verify_ssl=True, timeout_ms=10000)
        second = await get_http_client(verify_ssl=True, timeout_ms=20000)
        # Touch first so second becomes the least recently used entry.
        assert await get_http_client(verify_ssl=True, timeout_ms=10000) is first

        third = await get_http_client(verify_ssl=True, timeout_ms=30000)

        assert not first.is_closed
        assert second.is_closed
        assert not third.is_closed
        assert await get_http_client(verify_ssl=True, timeout_ms=10000) is first
        assert await get_http_client(verify_ssl=True, timeout_ms=30000) is third
    finally:
        await aclose_http_clients()


async def test_pool_replaces_manually_closed_client_transparently() -> None:
    """A cached client that was closed externally must be replaced with a fresh open client."""
    try:
        first = await get_http_client(verify_ssl=True, timeout_ms=10000)
        await first.aclose()
        assert first.is_closed

        replacement = await get_http_client(verify_ssl=True, timeout_ms=10000)
        assert replacement is not first
        assert not replacement.is_closed
    finally:
        await aclose_http_clients()


async def test_aclose_http_clients_closes_all_and_clears_loop_pool() -> None:
    """aclose_http_clients should close all clients on the active loop and clear its pool."""
    first = await get_http_client(verify_ssl=True, timeout_ms=10000)
    second = await get_http_client(verify_ssl=False, timeout_ms=15000)

    await aclose_http_clients()

    assert first.is_closed
    assert second.is_closed
    assert asyncio.get_running_loop() not in http_pool_module._HTTP_CLIENT_POOLS

    # Calling aclose_http_clients again on an empty loop should be a safe no-op.
    await aclose_http_clients()


def test_separate_event_loops_receive_isolated_pools_without_warnings() -> None:
    """Consecutive event loops must receive distinct fresh pools without closed-loop errors or warnings."""
    clients: list[httpx.AsyncClient] = []

    async def _run_on_loop() -> None:
        client = await get_http_client(verify_ssl=True, timeout_ms=10000)
        assert not client.is_closed
        clients.append(client)
        # Second call on the same loop reuses the client.
        assert await get_http_client(verify_ssl=True, timeout_ms=10000) is client
        await aclose_http_clients()
        assert client.is_closed

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        asyncio.run(_run_on_loop())
        asyncio.run(_run_on_loop())

    assert len(clients) == 2
    assert clients[0] is not clients[1]
    resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert resource_warnings == []


async def test_connect_to_server_offloads_config_resolution_to_worker_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """connect_to_server should resolve config via resolve_async off the event loop thread."""
    config = _config(server_name="golden.oak")
    security = Security(bearer_auth="token")
    manager = SimpleNamespace(get_security=AsyncMock(return_value=security))
    client = MagicMock()
    loop = asyncio.get_running_loop()
    loop_thread_id = threading.get_ident()
    resolve_thread_ids: list[int] = []
    entered_resolve = asyncio.Event()
    release_resolve = threading.Event()

    @asynccontextmanager
    async def _create_control_plane(
        cp_config: CriblConfig,
        *,
        security: object | None = None,
    ) -> AsyncGenerator[MagicMock]:
        assert cp_config is config
        assert security is not None
        yield client

    def _blocking_resolve(server: str | None) -> CriblConfig:
        assert server == "golden.oak"
        resolve_thread_ids.append(threading.get_ident())
        loop.call_soon_threadsafe(entered_resolve.set)
        assert release_resolve.wait(timeout=2.0)
        return config

    monkeypatch.setattr(cribl_client_module.CriblConfig, "resolve", staticmethod(_blocking_resolve))
    monkeypatch.setattr(cribl_client_module, "get_token_manager", lambda _cfg: manager)
    monkeypatch.setattr(cribl_client_module, "create_control_plane", _create_control_plane)

    async def _open_connection() -> str:
        async with cribl_client_module.connect_to_server("golden.oak") as resolved:
            assert resolved.config is config
            assert resolved.client is client
            return resolved.server_name

    connect_task = asyncio.create_task(_open_connection())
    await asyncio.wait_for(entered_resolve.wait(), timeout=2.0)

    concurrent_ticks = 0
    for _ in range(5):
        await asyncio.sleep(0.005)
        concurrent_ticks += 1

    assert not connect_task.done()
    release_resolve.set()

    assert await connect_task == "golden.oak"
    assert resolve_thread_ids
    assert resolve_thread_ids[0] != loop_thread_id
    assert concurrent_ticks == 5
