"""Unit tests for local user sync helpers."""

import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import cast
from unittest.mock import AsyncMock

import httpx
import pytest
from cribl_control_plane.models.security import Security

import snc_cribl_mcp.operations.users as users_module


def _resolved(name: str, base_url: str, http_client: httpx.AsyncClient) -> SimpleNamespace:
    """Return a resolved-server stand-in for user sync tests."""
    return SimpleNamespace(
        server_name=name,
        config=SimpleNamespace(base_url_str=base_url, timeout_ms=1000),
        client=SimpleNamespace(sdk_configuration=SimpleNamespace(async_client=http_client)),
        security=Security(bearer_auth="token"),
    )


def test_resolve_user_password_prefers_explicit_then_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """User password resolution should support prompt and env-driven workflows."""
    monkeypatch.setenv("SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD", "env-secret")

    assert users_module.resolve_user_password("test-user", password="prompt-secret") == ("prompt-secret", "prompt", [])
    assert users_module.resolve_user_password("test-user", password_env="SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD") == (
        "env-secret",
        "SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD",
        ["SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD"],
    )
    resolved, source, checked = users_module.resolve_user_password("test-user", target_server="golden.oak.new")

    assert resolved == "env-secret"
    assert source == "SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD"
    assert checked == [
        "SNC_CRIBL_MCP_USER_GOLDEN_OAK_NEW_TEST_USER_PASSWORD",
        "CRIBL_USER_GOLDEN_OAK_NEW_TEST_USER_PASSWORD",
        "SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD",
    ]


def test_resolve_user_password_accepts_allowlisted_password_env_names(monkeypatch: pytest.MonkeyPatch) -> None:
    """Allowlisted password_env names should be accepted and trimmed of outer whitespace."""
    monkeypatch.setenv("SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD", "candidate-secret")
    monkeypatch.setenv("SNC_CRIBL_MCP_USER_SANDBOX_CANARYUSER_PASSWORD", "prefixed-secret")
    monkeypatch.setenv("CRIBL_USER_SHARED_PASSWORD", "shared-secret")

    assert users_module.resolve_user_password("test-user", password_env="  SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD  ") == (
        "candidate-secret",
        "SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD",
        ["SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD"],
    )
    assert users_module.resolve_user_password(
        "canaryuser",
        target_server="sandbox",
        password_env="SNC_CRIBL_MCP_USER_SANDBOX_CANARYUSER_PASSWORD",
    ) == (
        "prefixed-secret",
        "SNC_CRIBL_MCP_USER_SANDBOX_CANARYUSER_PASSWORD",
        ["SNC_CRIBL_MCP_USER_SANDBOX_CANARYUSER_PASSWORD"],
    )
    assert users_module.resolve_user_password(
        "test-user",
        password_env="CRIBL_USER_SHARED_PASSWORD",
    ) == (
        "shared-secret",
        "CRIBL_USER_SHARED_PASSWORD",
        ["CRIBL_USER_SHARED_PASSWORD"],
    )


def test_resolve_user_password_fallback_ignores_leader_and_host_service_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    """Automatic password fallback must ignore bare host service and non-USER leader variables."""
    monkeypatch.setenv("POSTGRES_PASSWORD", "inert-host-pw")
    monkeypatch.setenv("POSTGRES_PASS", "inert-host-pass")
    monkeypatch.setenv("SNC_CRIBL_MCP_DEV_POSTGRES_PASSWORD", "inert-legacy-snc")
    monkeypatch.setenv("CRIBL_DEV_POSTGRES_PASSWORD", "inert-legacy-cribl")
    monkeypatch.setenv("SNC_CRIBL_MCP_DEV_PASSWORD", "inert-leader-pw")
    monkeypatch.setenv("CRIBL_DEV_PASSWORD", "inert-leader-cribl-pw")

    resolved, source, checked = users_module.resolve_user_password("postgres", target_server="dev")

    assert resolved is None
    assert source is None
    assert checked == [
        "SNC_CRIBL_MCP_USER_DEV_POSTGRES_PASSWORD",
        "CRIBL_USER_DEV_POSTGRES_PASSWORD",
        "SNC_CRIBL_MCP_USER_POSTGRES_PASSWORD",
        "CRIBL_USER_POSTGRES_PASSWORD",
    ]


@pytest.mark.parametrize(
    "bad_env",
    [
        "SNC_SECURITY_TEST_CANARY",
        "AWS_SECRET_ACCESS_KEY",
        "",
        "   ",
        "test_user_password",
        "snc_cribl_mcp_user_sandbox_canaryuser_password",
        "SNC_CRIBL_MCP__PASSWORD",
        "SNC_CRIBL_MCP_PASSWORD",
        "SNC_CRIBL_MCP_USER_PASSWORD",
        "SNC_CRIBL_MCP_USER__PASSWORD",
        "CRIBL_USER_PASSWORD",
        "OTHER_USER_PASSWORD",
        "SNC_CRIBL_MCP_PROD_PASSWORD",
        "CRIBL_PROD_PASSWORD",
        "SNC_CRIBL_MCP_SANDBOX_CANARYUSER_PASSWORD",
        "CRIBL_SANDBOX_CANARYUSER_PASSWORD",
        "TEST_USER_PASSWORD",
        "TEST_USER_PASS",
        "POSTGRES_PASSWORD",
        "POSTGRES_PASS",
    ],
)
def test_resolve_user_password_rejects_disallowed_password_env_without_reading_env(
    monkeypatch: pytest.MonkeyPatch,
    bad_env: str,
) -> None:
    """Disallowed password_env names must raise ValueError before calling os.getenv."""
    canary_value = "inert-canary-value-9f3a"
    if bad_env.strip():
        monkeypatch.setenv(bad_env.strip(), canary_value)

    getenv_calls: list[str] = []

    def _forbid_getenv(name: str, default: str | None = None) -> str | None:
        getenv_calls.append(name)
        return default

    monkeypatch.setattr(users_module.os, "getenv", _forbid_getenv)

    with pytest.raises(ValueError, match=r"SNC_CRIBL_MCP_USER_\*_PASSWORD") as exc_info:
        users_module.resolve_user_password("test-user", target_server="sandbox", password_env=bad_env)

    assert getenv_calls == []
    assert canary_value not in str(exc_info.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("bad_env", "overwrite"),
    [
        ("SNC_SECURITY_TEST_CANARY", True),
        ("SNC_CRIBL_MCP_PROD_PASSWORD", True),
        ("SNC_CRIBL_MCP_PROD_PASSWORD", False),
        ("CRIBL_PROD_PASSWORD", True),
        ("POSTGRES_PASSWORD", True),
        ("POSTGRES_PASS", False),
    ],
)
async def test_sync_user_rejects_disallowed_password_env_before_api_calls(
    monkeypatch: pytest.MonkeyPatch,
    bad_env: str,
    *,
    overwrite: bool,
) -> None:
    """sync_user must reject disallowed password_env names before reading env or connecting."""
    canary_value = "inert-canary-value-9f3a"
    monkeypatch.setenv(bad_env, canary_value)
    getenv_calls: list[str] = []
    connect_called = False

    def _forbid_getenv(name: str, default: str | None = None) -> str | None:
        getenv_calls.append(name)
        return default

    @asynccontextmanager
    async def _forbid_connect(_target: str) -> AsyncGenerator[SimpleNamespace]:
        nonlocal connect_called
        connect_called = True
        msg = "connect_to_server must not be called for disallowed password_env"
        raise AssertionError(msg)
        yield SimpleNamespace()  # pragma: no cover

    monkeypatch.setattr(users_module.os, "getenv", _forbid_getenv)
    monkeypatch.setattr(users_module, "connect_to_server", _forbid_connect)

    with pytest.raises(ValueError, match=r"SNC_CRIBL_MCP_USER_\*_PASSWORD") as exc_info:
        await users_module.sync_user(
            target_server="sandbox",
            username="canaryuser",
            password_env=bad_env,
            overwrite=overwrite,
            validate_after=False,
        )

    assert getenv_calls == []
    assert connect_called is False
    assert canary_value not in str(exc_info.value)


def test_public_user_payload_strips_common_secret_field_names() -> None:
    """User responses should recursively strip known and compound credential-bearing fields."""
    assert users_module._public_user_payload(
        {
            "id": "test-user",
            "username": "test-user",
            "first": "Test",
            "last": "User",
            "email": "test.user@example.invalid",
            "disabled": False,
            "policies": ["read-only"],
            "authType": "local",
            "passwordPolicy": "strict",
            "password": "hidden",
            "newPassword": "hidden",
            "apiKey": "hidden",
            "sshPrivateKey": "hidden",
            "accessToken": "hidden",
            "refreshToken": "hidden",
            "passwordHash": "hidden",
            "clientSecret": "hidden",
            "mfaSecret": "hidden",
            "auth": {"password": "hidden", "token": "hidden"},
            "credentials": [{"apiKey": "hidden"}],
            "metadata": {
                "displayName": "Test User",
                "accessToken": "hidden",
                "integrations": [{"name": "ok", "apiKey": "hidden"}],
            },
            "roles": ["admin"],
        }
    ) == {
        "id": "test-user",
        "username": "test-user",
        "first": "Test",
        "last": "User",
        "email": "test.user@example.invalid",
        "disabled": False,
        "policies": ["read-only"],
        "authType": "local",
        "passwordPolicy": "strict",
        "metadata": {
            "displayName": "Test User",
            "integrations": [{"name": "ok"}],
        },
        "roles": ["admin"],
    }


def test_extract_single_user_handles_empty_malformed_and_non_object_items() -> None:
    """Counted user responses should return None for malformed item shapes."""
    assert users_module._extract_single_user({"items": []}) is None
    assert users_module._extract_single_user({"items": "not-a-list"}) is None
    assert users_module._extract_single_user({"items": ["not-an-object"]}) is None


@pytest.mark.asyncio
async def test_user_request_json_requires_httpx_client_and_uses_fresh_security() -> None:
    """Direct user API calls should validate the SDK HTTP client and refresh security when possible."""
    bad_resolved = SimpleNamespace(
        config=SimpleNamespace(base_url_str="https://target.example/api/v1", timeout_ms=1000),
        client=SimpleNamespace(sdk_configuration=SimpleNamespace(async_client=object())),
        security=Security(bearer_auth="old-token"),
    )
    with pytest.raises(TypeError, match=r"does not expose an httpx\.AsyncClient"):
        await users_module._request_user_json(
            cast("users_module.ResolvedControlPlane", bad_resolved),
            method="GET",
            url="https://target.example/api/v1/system/users/test-user",
        )

    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"items": [{"username": "test-user"}], "count": 1})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        resolved = _resolved("target", "https://target.example/api/v1", http_client)
        resolved.get_security = AsyncMock(return_value=Security(bearer_auth="fresh-token"))

        result = await users_module._request_user_json(
            cast("users_module.ResolvedControlPlane", resolved),
            method="GET",
            url="https://target.example/api/v1/system/users/test-user",
        )

    assert result["items"] == [{"username": "test-user"}]
    assert requests[0].headers["Authorization"] == "Bearer fresh-token"
    resolved.get_security.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_user_reraises_non_404_http_errors() -> None:
    """Only 404 local-user lookups should be translated to None."""
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(500, text="boom"))
    ) as http_client:
        resolved = _resolved("target", "https://target.example/api/v1", http_client)

        with pytest.raises(httpx.HTTPStatusError):
            await users_module._get_user(cast("users_module.ResolvedControlPlane", resolved), "test-user")


def test_build_user_payload_applies_optional_overrides_and_strips_secrets() -> None:
    """User payload construction should preserve profile overrides without copying secret fields."""
    payload = users_module._build_user_payload(
        username="test-user",
        source_user={"username": "old", "password": "hidden", "apiKey": "hidden", "roles": ["reader"]},
        password="new-secret",
        first="Test",
        last="User",
        email="test.user@example.invalid",
        roles=["admin"],
        disabled=True,
    )

    assert payload == {
        "username": "test-user",
        "id": "test-user",
        "password": "new-secret",
        "first": "Test",
        "last": "User",
        "email": "test.user@example.invalid",
        "roles": ["admin"],
        "disabled": True,
    }


@pytest.mark.asyncio
async def test_sync_user_replicates_profile_and_uses_env_password(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replicating a missing target user should fetch source metadata and supply a password."""
    monkeypatch.setenv("SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD", "env-secret")
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        url = str(request.url)
        if request.method == "GET" and url == "https://source.example/api/v1/system/users/test-user":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "username": "test-user",
                            "id": "test-user",
                            "first": "Test",
                            "last": "User",
                            "email": "test.user@example.invalid",
                            "roles": ["admin"],
                        }
                    ],
                    "count": 1,
                },
            )
        if request.method == "GET" and url == "https://target.example/api/v1/system/users/test-user":
            if sum(req.method == "GET" and str(req.url) == url for req in requests) == 1:
                return httpx.Response(404, text="missing")
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "username": "test-user",
                            "id": "test-user",
                            "first": "Test",
                            "last": "User",
                            "email": "test.user@example.invalid",
                            "roles": ["admin"],
                        }
                    ],
                    "count": 1,
                },
            )
        if request.method == "POST" and url == "https://target.example/api/v1/system/users":
            payload = request.read()
            assert b"env-secret" in payload
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "username": "test-user",
                            "id": "test-user",
                            "first": "Test",
                            "last": "User",
                            "email": "test.user@example.invalid",
                            "roles": ["admin"],
                        }
                    ],
                    "count": 1,
                },
            )
        return httpx.Response(500, text=f"unexpected {request.method} {url}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:

        @asynccontextmanager
        async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
            yield (
                _resolved("source", "https://source.example/api/v1", http_client),
                _resolved("target", "https://target.example/api/v1", http_client),
            )

        monkeypatch.setattr(users_module, "connect_server_pair", _pair)
        result = await users_module.sync_user(
            source_server="source",
            target_server="target",
            username="test-user",
        )

    assert result["action"] == "created"
    assert result["password_source"] == "SNC_CRIBL_MCP_USER_TEST_USER_PASSWORD"
    assert result["user"]["username"] == "test-user"
    assert result["validation"]["status"] == "in_sync"
    assert "password" not in result["user"]


@pytest.mark.asyncio
async def test_sync_user_strips_compound_and_nested_secrets_from_outbound_and_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """sync_user must strip compound and nested secrets from both target writes and responses."""
    canaries = [
        "canary-top-level-password",
        "canary-access-token",
        "canary-refresh-token",
        "canary-password-hash",
        "canary-client-secret",
        "canary-mfa-secret",
        "canary-nested-password",
        "canary-nested-token",
        "canary-list-apikey",
        "canary-profile-secret",
        "canary-integration-apikey",
    ]
    source_user = {
        "id": "alice",
        "username": "alice",
        "first": "Alice",
        "last": "Example",
        "email": "alice@example.invalid",
        "roles": ["admin"],
        "disabled": False,
        "policies": ["default"],
        "authType": "local",
        "passwordPolicy": "strict",
        "password": "canary-top-level-password",
        "accessToken": "canary-access-token",
        "refreshToken": "canary-refresh-token",
        "passwordHash": "canary-password-hash",
        "clientSecret": "canary-client-secret",
        "mfaSecret": "canary-mfa-secret",
        "auth": {"password": "canary-nested-password", "token": "canary-nested-token"},
        "credentials": [{"apiKey": "canary-list-apikey"}],
        "profile": {
            "displayName": "Alice Example",
            "clientSecret": "canary-profile-secret",
            "integrations": [{"name": "siem", "apiKey": "canary-integration-apikey"}],
        },
    }
    captured_post_bodies: list[dict[str, object]] = []
    target_get_count = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal target_get_count
        url = str(request.url)
        if request.method == "GET" and url == "https://source.example/api/v1/system/users/alice":
            return httpx.Response(200, json={"items": [source_user], "count": 1})
        if request.method == "GET" and url == "https://target.example/api/v1/system/users/alice":
            target_get_count += 1
            if target_get_count == 1:
                return httpx.Response(404, text="missing")
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            **captured_post_bodies[-1],
                            "passwordHash": "canary-password-hash",
                            "auth": {"token": "canary-nested-token"},
                        }
                    ],
                    "count": 1,
                },
            )
        if request.method == "POST" and url == "https://target.example/api/v1/system/users":
            posted = json.loads(request.content)
            captured_post_bodies.append(posted)
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            **posted,
                            "accessToken": "canary-access-token",
                            "credentials": [{"apiKey": "canary-list-apikey"}],
                        }
                    ],
                    "count": 1,
                },
            )
        return httpx.Response(500, text=f"unexpected {request.method} {url}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:

        @asynccontextmanager
        async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
            yield (
                _resolved("source", "https://source.example/api/v1", http_client),
                _resolved("target", "https://target.example/api/v1", http_client),
            )

        monkeypatch.setattr(users_module, "connect_server_pair", _pair)
        result = await users_module.sync_user(
            source_server="source",
            target_server="target",
            username="alice",
            password="new-target-password",
        )

    assert len(captured_post_bodies) == 1
    posted_json = json.dumps(captured_post_bodies[0])
    response_json = json.dumps(result)
    for canary in canaries:
        assert canary not in posted_json
        assert canary not in response_json

    assert captured_post_bodies[0]["password"] == "new-target-password"
    assert "new-target-password" not in response_json
    assert result["action"] == "created"
    assert result["validation"]["status"] == "in_sync"
    assert result["user"] == {
        "id": "alice",
        "username": "alice",
        "first": "Alice",
        "last": "Example",
        "email": "alice@example.invalid",
        "roles": ["admin"],
        "disabled": False,
        "policies": ["default"],
        "authType": "local",
        "passwordPolicy": "strict",
        "profile": {
            "displayName": "Alice Example",
            "integrations": [{"name": "siem"}],
        },
    }


@pytest.mark.asyncio
async def test_sync_user_requires_password_when_creating_missing_target(monkeypatch: pytest.MonkeyPatch) -> None:
    """Creating a user without a source still requires password material."""
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(404, text="missing"))
    ) as http_client:

        @asynccontextmanager
        async def _target(_target: str) -> AsyncGenerator[SimpleNamespace]:
            yield _resolved("target", "https://target.example/api/v1", http_client)

        monkeypatch.setattr(users_module, "connect_to_server", _target)
        with pytest.raises(ValueError, match="requires a password"):
            await users_module.sync_user(
                target_server="target",
                username="test-user",
            )


@pytest.mark.asyncio
async def test_sync_user_preserves_existing_target_fields_when_patching_without_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Password rotation should patch from the existing target profile plus overrides."""
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        url = str(request.url)
        existing_user = {
            "username": "test-user",
            "id": "test-user",
            "first": "Existing",
            "last": "User",
            "email": "existing@example.invalid",
            "roles": ["admin"],
            "disabled": False,
        }
        updated_user = {**existing_user, "disabled": True}
        if request.method == "GET" and url == "https://target.example/api/v1/system/users/test-user":
            if sum(req.method == "GET" and str(req.url) == url for req in requests) == 1:
                return httpx.Response(200, json={"items": [existing_user], "count": 1})
            return httpx.Response(200, json={"items": [updated_user], "count": 1})
        if request.method == "PATCH" and url == "https://target.example/api/v1/system/users/test-user":
            payload = json.loads(request.content)
            assert payload["password"] == "new-secret"
            assert payload["roles"] == ["admin"]
            assert payload["first"] == "Existing"
            assert payload["disabled"] is True
            return httpx.Response(200, json={"items": [updated_user], "count": 1})
        return httpx.Response(500, text=f"unexpected {request.method} {url}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:

        @asynccontextmanager
        async def _target(_target: str) -> AsyncGenerator[SimpleNamespace]:
            yield _resolved("target", "https://target.example/api/v1", http_client)

        monkeypatch.setattr(users_module, "connect_to_server", _target)
        result = await users_module.sync_user(
            target_server="target",
            username="test-user",
            password="new-secret",
            disabled=True,
        )

    assert result["action"] == "updated"
    assert result["validation"]["status"] == "in_sync"
    assert result["user"]["roles"] == ["admin"]
    assert result["user"]["disabled"] is True


@pytest.mark.asyncio
async def test_sync_user_overwrite_false_skips_existing_target(monkeypatch: pytest.MonkeyPatch) -> None:
    """Existing users should be left untouched when overwrite is disabled."""

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"items": [{"username": "test-user", "id": "test-user"}], "count": 1})
        return httpx.Response(500, text="unexpected mutation")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:

        @asynccontextmanager
        async def _target(_target: str) -> AsyncGenerator[SimpleNamespace]:
            yield _resolved("target", "https://target.example/api/v1", http_client)

        monkeypatch.setattr(users_module, "connect_to_server", _target)
        result = await users_module.sync_user(
            target_server="target",
            username="test-user",
            overwrite=False,
        )

    assert result["action"] == "skipped"
    assert result["target_user"] == {"username": "test-user", "id": "test-user"}


@pytest.mark.asyncio
async def test_sync_user_source_missing_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replication should fail clearly when the source user is absent."""
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _request: httpx.Response(404))) as http_client:

        @asynccontextmanager
        async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
            yield (
                _resolved("source", "https://source.example/api/v1", http_client),
                _resolved("target", "https://target.example/api/v1", http_client),
            )

        monkeypatch.setattr(users_module, "connect_server_pair", _pair)
        with pytest.raises(ValueError, match="was not found on source server"):
            await users_module.sync_user(
                source_server="source",
                target_server="target",
                username="missing-user",
                password="secret",
            )


@pytest.mark.asyncio
async def test_sync_user_missing_explicit_password_env_lists_checked_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing explicit allowlisted password env var should be surfaced in the create error."""
    monkeypatch.delenv("CRIBL_USER_MISSING_PASSWORD", raising=False)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(404, text="missing"))
    ) as http_client:

        @asynccontextmanager
        async def _target(_target: str) -> AsyncGenerator[SimpleNamespace]:
            yield _resolved("target", "https://target.example/api/v1", http_client)

        monkeypatch.setattr(users_module, "connect_to_server", _target)
        with pytest.raises(ValueError, match="CRIBL_USER_MISSING_PASSWORD"):
            await users_module.sync_user(
                target_server="target",
                username="test-user",
                password_env="CRIBL_USER_MISSING_PASSWORD",
            )


@pytest.mark.asyncio
async def test_sync_user_to_target_can_skip_post_write_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    """validate_after=false should avoid the post-write user lookup."""
    target = SimpleNamespace(
        server_name="target",
        config=SimpleNamespace(base_url_str="https://target.example/api/v1", timeout_ms=1000),
    )
    get_user = AsyncMock(return_value=None)
    request_user_json = AsyncMock(return_value={"items": [{"username": "test-user", "id": "test-user"}]})
    monkeypatch.setattr(users_module, "_get_user", get_user)
    monkeypatch.setattr(users_module, "_request_user_json", request_user_json)

    result = await users_module._sync_user_to_target(
        target=cast("users_module.ResolvedControlPlane", target),
        target_server="target",
        username="test-user",
        source_user=None,
        password="secret",
        password_source="prompt",
        checked_env=[],
        first=None,
        last=None,
        email=None,
        roles=None,
        disabled=None,
        overwrite=True,
        validate_after=False,
    )

    assert result["action"] == "created"
    assert "validation" not in result
    assert get_user.await_count == 1


@pytest.mark.asyncio
async def test_sync_user_to_target_preserves_write_when_validation_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Post-write validation errors should be reported without discarding the write result."""
    target = SimpleNamespace(
        server_name="target",
        config=SimpleNamespace(base_url_str="https://target.example/api/v1", timeout_ms=1000),
    )
    get_user = AsyncMock(side_effect=[None, RuntimeError("validation unavailable")])
    request_user_json = AsyncMock(return_value={"items": [{"username": "test-user", "id": "test-user"}]})
    monkeypatch.setattr(users_module, "_get_user", get_user)
    monkeypatch.setattr(users_module, "_request_user_json", request_user_json)

    result = await users_module._sync_user_to_target(
        target=cast("users_module.ResolvedControlPlane", target),
        target_server="target",
        username="test-user",
        source_user=None,
        password="secret",
        password_source="prompt",
        checked_env=[],
        first=None,
        last=None,
        email=None,
        roles=None,
        disabled=None,
        overwrite=True,
        validate_after=True,
    )

    assert result["action"] == "created"
    assert result["validation_error"] == {"type": "RuntimeError", "message": "validation unavailable"}


def test_type_placeholder() -> None:
    """Keep the type checker aware that SimpleNamespace stand-ins are intentionally dynamic."""
    assert cast("object", _resolved) is not None
