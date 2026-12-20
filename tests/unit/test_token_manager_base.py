"""Unit tests for the base TokenManager in client.token_manager.

Covers caching behavior and error handling independent of server subclassing.
"""

import json
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pytest_httpx import HTTPXMock

import snc_cribl_mcp.client.token_manager as token_manager_module
from snc_cribl_mcp.client.token_manager import ExpiredTokenError, TokenManager, get_token_manager
from snc_cribl_mcp.config import CriblConfig


@contextmanager
def _isolated_token_manager_cache() -> Generator[None]:
    token_manager_module._TOKEN_MANAGERS.clear()
    try:
        yield
    finally:
        token_manager_module._TOKEN_MANAGERS.clear()


def _cached_token_managers() -> list[TokenManager]:
    return [manager for managers in token_manager_module._TOKEN_MANAGERS.values() for manager in managers]


def _config_with_credentials() -> CriblConfig:
    return CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
    )


def _config_with_oauth() -> CriblConfig:
    return CriblConfig(
        url="https://tenant.cribl.cloud/api/v1",
        client_id="client-id",
        client_secret="client-secret",
    )


def _config_with_unique_base_url() -> CriblConfig:
    return CriblConfig(
        url="https://cribl-unique.example.com/api/v1",
        username="user",
        password="pass",
    )


@pytest.mark.asyncio
async def test_get_security_returns_existing() -> None:
    """It should return the cached bearer token without network calls."""
    manager = TokenManager(_config_with_credentials())
    manager._cached_token = "tok"
    manager._token_expires_at = datetime.now(UTC) + timedelta(hours=1)
    security = await manager.get_security()
    assert security.bearer_auth == "tok"


@pytest.mark.asyncio
async def test_fetch_new_token_success() -> None:
    """It should fetch a new token when none exists and then cache it."""
    manager = TokenManager(_config_with_credentials())

    with (
        patch.object(TokenManager, "_request_token", new_callable=AsyncMock, return_value="newtok") as mock_request,
        patch.object(manager, "_get_jwt_exp", return_value=datetime.now(UTC) + timedelta(hours=1)),
    ):
        security = await manager.get_security()
        assert security.bearer_auth == "newtok"

        security2 = await manager.get_security()
        assert security2.bearer_auth == "newtok"

    mock_request.assert_awaited_once()


@pytest.mark.asyncio
async def test_fetch_new_token_missing_credentials_raises() -> None:
    """Missing credentials at fetch time should raise a RuntimeError."""
    manager = TokenManager(_config_with_credentials())
    manager._config.username = None
    manager._config.password = None
    manager._cached_token = None

    with pytest.raises(RuntimeError, match="Username/password or client_id/client_secret"):
        await manager.get_security()


@pytest.mark.asyncio
async def test_fetch_new_token_empty_response_raises() -> None:
    """An empty token in the auth response should raise a RuntimeError."""
    manager = TokenManager(_config_with_credentials())

    with (
        patch.object(TokenManager, "_request_token", new_callable=AsyncMock, return_value=""),
        pytest.raises(RuntimeError, match="empty token"),
    ):
        await manager.get_security()


@pytest.mark.asyncio
async def test_fetch_new_token_expired_response_raises() -> None:
    """Tokens that are already expired should be rejected immediately."""
    manager = TokenManager(_config_with_credentials())

    with (
        patch.object(TokenManager, "_request_token", new_callable=AsyncMock, return_value="newtok"),
        patch.object(manager, "_get_jwt_exp", return_value=datetime.now(UTC) - timedelta(minutes=1)),
        pytest.raises(RuntimeError, match="expired token"),
    ):
        await manager.get_security()


@pytest.mark.asyncio
async def test_request_token_missing_token_raises() -> None:
    """Missing token attribute should raise a RuntimeError."""
    manager = TokenManager(_config_with_credentials())

    with patch("snc_cribl_mcp.client.token_manager.httpx.AsyncClient") as mock_client_class:
        mock_client = AsyncMock()
        mock_client_class.return_value.__aenter__.return_value = mock_client

        mock_control_plane = MagicMock()
        mock_control_plane.__aenter__ = AsyncMock(return_value=mock_control_plane)
        mock_control_plane.__aexit__ = AsyncMock(return_value=None)
        mock_response = MagicMock()
        mock_control_plane.auth.tokens.get_async = AsyncMock(return_value=mock_response)

        with (
            patch("snc_cribl_mcp.client.token_manager.CriblControlPlane", return_value=mock_control_plane),
            pytest.raises(RuntimeError, match="empty token"),
        ):
            await manager._request_token(username="user", password="pass")


@pytest.mark.asyncio
async def test_request_token_nested_result_token() -> None:
    """Nested result.token should be accepted from SDK response wrappers."""
    manager = TokenManager(_config_with_credentials())

    with patch("snc_cribl_mcp.client.token_manager.httpx.AsyncClient") as mock_client_class:
        mock_client = AsyncMock()
        mock_client_class.return_value.__aenter__.return_value = mock_client

        mock_control_plane = MagicMock()
        mock_control_plane.__aenter__ = AsyncMock(return_value=mock_control_plane)
        mock_control_plane.__aexit__ = AsyncMock(return_value=None)

        result = MagicMock()
        result.token = "nested-token"
        response = MagicMock()
        response.result = result
        mock_control_plane.auth.tokens.get_async = AsyncMock(return_value=response)

        with patch("snc_cribl_mcp.client.token_manager.CriblControlPlane", return_value=mock_control_plane):
            token = await manager._request_token(username="user", password="pass")

    assert token == "nested-token"


def test_close_is_idempotent() -> None:
    """TokenManager.close should be safe to call multiple times."""
    manager = TokenManager(_config_with_credentials())
    manager.close()
    manager.close()


def test_context_manager_calls_close() -> None:
    """Using TokenManager as a context manager should still call close()."""
    manager = TokenManager(_config_with_credentials())
    with patch.object(manager, "close") as mock_close, manager:
        pass

    mock_close.assert_called_once()


@pytest.mark.asyncio
async def test_fetch_oauth_token_success() -> None:
    """OAuth client credentials should fetch and cache tokens."""
    manager = TokenManager(_config_with_oauth())

    with patch.object(TokenManager, "_request_oauth_token", new_callable=AsyncMock, return_value=("oauth-token", 3600)):
        security = await manager.get_security()
        assert security.bearer_auth == "oauth-token"

        security2 = await manager.get_security()
        assert security2.bearer_auth == "oauth-token"


@pytest.mark.asyncio
async def test_fetch_oauth_token_empty_response_raises() -> None:
    """Empty OAuth token responses should raise a RuntimeError."""
    manager = TokenManager(_config_with_oauth())

    with (
        patch.object(
            TokenManager,
            "_request_oauth_token_with_logging",
            new_callable=AsyncMock,
            return_value=("", None),
        ),
        pytest.raises(RuntimeError, match="empty token"),
    ):
        await manager.get_security()


def test_resolve_oauth_expiration_falls_back_to_jwt() -> None:
    """OAuth expiration should fall back to JWT parsing when expires_in missing."""
    manager = TokenManager(_config_with_oauth())
    future = datetime.now(UTC) + timedelta(hours=1)

    with patch.object(manager, "_get_jwt_exp", return_value=future):
        result = manager._resolve_oauth_expiration("token", None)

    assert result == future


@pytest.mark.asyncio
async def test_request_oauth_token_parses_expires_in() -> None:
    """OAuth token request should parse numeric expires_in values."""
    manager = TokenManager(_config_with_oauth())

    mock_response = MagicMock()
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = {"access_token": "tok", "expires_in": "3600"}

    mock_client = AsyncMock()
    mock_client.post = AsyncMock(return_value=mock_response)

    mock_cm = AsyncMock()
    mock_cm.__aenter__.return_value = mock_client
    mock_cm.__aexit__.return_value = None

    with patch("snc_cribl_mcp.client.token_manager.httpx.AsyncClient", return_value=mock_cm):
        token, expires_in = await manager._request_oauth_token(client_id="id", client_secret="secret")

    assert token == "tok"
    assert expires_in == 3600


@pytest.mark.parametrize("payload", [None, [], "not-an-object"])
async def test_request_oauth_token_rejects_non_object_payload(httpx_mock: HTTPXMock, payload: object) -> None:
    """Malformed OAuth responses must fail before token caching."""
    httpx_mock.add_response(method="POST", url=token_manager_module.DEFAULT_OAUTH_TOKEN_URL, text=json.dumps(payload))
    manager = TokenManager(_config_with_oauth())

    with pytest.raises(TypeError, match="JSON object"):
        await manager.get_security()

    assert manager._cached_token is None
    assert manager._token_expires_at is None


@pytest.mark.parametrize("token", [None, "", "  ", 123, True, {"token": "unexpected"}, ["unexpected"]])
async def test_request_oauth_token_rejects_invalid_access_token(httpx_mock: HTTPXMock, token: object) -> None:
    """Only nonempty string access tokens may reach the authorization header."""
    httpx_mock.add_response(
        method="POST", url=token_manager_module.DEFAULT_OAUTH_TOKEN_URL, json={"access_token": token, "expires_in": 3600}
    )
    manager = TokenManager(_config_with_oauth())

    with pytest.raises(RuntimeError, match="empty or invalid access token"):
        await manager.get_security()

    assert manager._cached_token is None
    assert manager._token_expires_at is None


@pytest.mark.asyncio
async def test_request_oauth_token_invalid_expires_in_logs() -> None:
    """Invalid expires_in values should log a warning and return None."""
    manager = TokenManager(_config_with_oauth())

    mock_response = MagicMock()
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = {"access_token": "tok", "expires_in": "bad"}

    mock_client = AsyncMock()
    mock_client.post = AsyncMock(return_value=mock_response)

    mock_cm = AsyncMock()
    mock_cm.__aenter__.return_value = mock_client
    mock_cm.__aexit__.return_value = None

    with (
        patch("snc_cribl_mcp.client.token_manager.httpx.AsyncClient", return_value=mock_cm),
        patch("snc_cribl_mcp.client.token_manager.logger.warning") as mock_warning,
    ):
        token, expires_in = await manager._request_oauth_token(client_id="id", client_secret="secret")
        mock_warning.assert_called_once()

    assert token == "tok"
    assert expires_in is None


@pytest.mark.asyncio
async def test_request_oauth_token_without_expires_in() -> None:
    """Missing expires_in should return None for expiration."""
    manager = TokenManager(_config_with_oauth())

    mock_response = MagicMock()
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = {"access_token": "tok"}

    mock_client = AsyncMock()
    mock_client.post = AsyncMock(return_value=mock_response)

    mock_cm = AsyncMock()
    mock_cm.__aenter__.return_value = mock_client
    mock_cm.__aexit__.return_value = None

    with patch("snc_cribl_mcp.client.token_manager.httpx.AsyncClient", return_value=mock_cm):
        token, expires_in = await manager._request_oauth_token(client_id="id", client_secret="secret")

    assert token == "tok"
    assert expires_in is None


@pytest.mark.asyncio
async def test_request_oauth_token_with_logging_logs_exception() -> None:
    """OAuth token logging wrapper should log and re-raise exceptions."""
    manager = TokenManager(_config_with_oauth())

    with (
        patch.object(TokenManager, "_request_oauth_token", side_effect=RuntimeError("boom")),
        patch("snc_cribl_mcp.client.token_manager.logger.exception") as mock_logger,
        pytest.raises(RuntimeError, match="boom"),
    ):
        await manager._request_oauth_token_with_logging(client_id="id", client_secret="secret")

    mock_logger.assert_called_once()


def test_get_token_manager_returns_cached() -> None:
    """Token manager factory should reuse instances per token request settings."""
    with _isolated_token_manager_cache():
        config = _config_with_unique_base_url()
        first = get_token_manager(config)
        second = get_token_manager(config)
        matching_config = _config_with_unique_base_url()
        third = get_token_manager(matching_config)

    assert first is second
    assert third is first


def test_get_token_manager_separates_same_url_different_credentials() -> None:
    """Configs sharing a base URL but not credentials must not share token managers."""
    with _isolated_token_manager_cache():
        first_config = CriblConfig(
            url="https://cribl.example.com/api/v1",
            username="user-one",
            password="pass-one",
        )
        second_config = CriblConfig(
            url="https://cribl.example.com/api/v1",
            username="user-two",
            password="pass-two",
        )

        first = get_token_manager(first_config)
        second = get_token_manager(second_config)

    assert first is not second
    assert first._config is first_config
    assert second._config is second_config


def test_secret_values_match_without_hashing() -> None:
    """Secret comparison should distinguish values without producing hash fingerprints."""
    assert token_manager_module._secret_values_match(None, None) is True
    assert token_manager_module._secret_values_match("pass", "pass") is True
    assert token_manager_module._secret_values_match("pass", "other") is False
    assert token_manager_module._secret_values_match("pass", None) is False


def test_get_token_manager_evicts_old_entries_after_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rotating credentials should not grow the token-manager cache without bound."""
    monkeypatch.setattr(token_manager_module, "_TOKEN_MANAGER_CACHE_MAXSIZE", 2)
    with _isolated_token_manager_cache():
        first = get_token_manager(CriblConfig(url="https://cribl.example.com/api/v1", username="user", password="pass-1"))
        second = get_token_manager(CriblConfig(url="https://cribl.example.com/api/v1", username="user", password="pass-2"))
        third = get_token_manager(CriblConfig(url="https://cribl.example.com/api/v1", username="user", password="pass-3"))

        cached_managers = _cached_token_managers()
        assert first not in cached_managers
        assert second in cached_managers
        assert third in cached_managers
        assert token_manager_module._cached_token_manager_count() == 2


def test_get_token_manager_evicts_empty_oldest_bucket_after_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    """Evicting the only manager in an oldest bucket should remove that bucket."""
    monkeypatch.setattr(token_manager_module, "_TOKEN_MANAGER_CACHE_MAXSIZE", 1)
    with _isolated_token_manager_cache():
        first = get_token_manager(CriblConfig(url="https://first.example.com/api/v1", username="user", password="pass"))
        with patch.object(first, "close") as close:
            second = get_token_manager(CriblConfig(url="https://second.example.com/api/v1", username="user", password="pass"))

        close.assert_called_once()
        assert _cached_token_managers() == [second]
        assert len(token_manager_module._TOKEN_MANAGERS) == 1


@pytest.mark.asyncio
async def test_expired_cached_token_without_refresh_credentials_raises_specific_error() -> None:
    """Expired cached tokens without refresh credentials should use a catchable error type."""
    manager = TokenManager(_config_with_credentials())
    manager._cached_token = "preexisting-token"
    manager._config.username = None
    manager._config.password = None
    manager._token_expires_at = datetime.now(UTC) - timedelta(hours=1)

    with pytest.raises(ExpiredTokenError, match=r"Expired or near-expiration cached token.*refresh credentials"):
        await manager.get_security()
