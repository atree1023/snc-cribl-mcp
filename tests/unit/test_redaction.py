"""Unit and integration tests for the shared secret-redaction layer."""

import copy
import json
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastmcp import Client

import snc_cribl_mcp.config as config_module
from snc_cribl_mcp.operations.redaction import (
    REDACTED_VALUE,
    is_sensitive_field_name,
    redact_all_values,
    redact_sensitive_values,
)
from snc_cribl_mcp.operations.sync import _compare_items
from snc_cribl_mcp.operations.system_settings import replicate_system_settings
from snc_cribl_mcp.server import app

_CANARY_SECRETS: dict[str, str] = {
    "password": "CANARY-PASSWORD-9f1a",
    "apiKey": "CANARY-APIKEY-8e2b",
    "awsSecretKey": "CANARY-AWS-SECRET-7d3c",
    "privKey": "CANARY-PRIVKEY-6c4d",
    "passphrase": "CANARY-PASSPHRASE-5b5e",
    "authToken": "CANARY-AUTHTOKEN-4a6f",
    "connectionString": "CANARY-CONNSTR-3970",
    "secretKey": "CANARY-SECRETKEY-2881",
    "clientSecret": "CANARY-CLIENTSECRET-1792",
    "targetPassword": "CANARY-TARGET-PASSWORD-06a3",
}


@pytest.mark.parametrize(
    "field_name",
    [
        "password",
        "apiKey",
        "awsSecretKey",
        "SQSAwsSecretKey",
        "secretKey",
        "privKey",
        "privateKey",
        "authKey",
        "accessKey",
        "workspaceKey",
        "passphrase",
        "authToken",
        "authTokens",
        "authTokensExt",
        "authRequestHeaders",
        "authRequestParams",
        "oauthHeaders",
        "oauthParams",
        "connectionString",
        "clientSecret",
        "clientSecretParamValue",
        "keytab",
        "pem",
        "authentication",
        "token",
        "secret",
        "authorization",
        "credential",
        "credentials",
        "aws_secret_key",
        "tls_priv_key",
        "azure_connection_string",
    ],
)
def test_is_sensitive_field_name_matches_cribl_secret_keys(field_name: str) -> None:
    """Cribl-specific and generic secret key names are classified as sensitive."""
    assert is_sensitive_field_name(field_name) is True


@pytest.mark.parametrize(
    "field_name",
    [
        "id",
        "name",
        "type",
        "host",
        "port",
        "description",
        "region",
        "bucket",
        "username",
        "email",
        "enabled",
        "streamtags",
        "connections",
        "authType",
        "authMethod",
        "keyName",
        "kmsKeyId",
        "keyExpr",
        "metadataKeys",
    ],
)
def test_is_sensitive_field_name_preserves_non_secret_fields(field_name: str) -> None:
    """Operational metadata and non-secret config keys are not classified as sensitive."""
    assert is_sensitive_field_name(field_name) is False


def test_redact_all_values_masks_scalars_lists_and_nested_containers_without_mutation() -> None:
    """redact_all_values masks every leaf value while keeping container structure intact."""
    original: dict[str, Any] = {
        "user": "admin",
        "tokens": ["tok-1", "tok-2"],
        "nested": [{"secret": "val", "count": 2}],
    }
    snapshot = copy.deepcopy(original)

    assert redact_all_values("raw-secret") == REDACTED_VALUE
    assert redact_all_values(12345) == REDACTED_VALUE
    assert redact_all_values(["tok-1", "tok-2"]) == [REDACTED_VALUE, REDACTED_VALUE]
    assert redact_all_values(original) == {
        "user": REDACTED_VALUE,
        "tokens": [REDACTED_VALUE, REDACTED_VALUE],
        "nested": [{"secret": REDACTED_VALUE, "count": REDACTED_VALUE}],
    }
    assert original == snapshot


def test_redact_sensitive_values_recursively_masks_nested_structures_without_mutation() -> None:
    """Nested dicts and lists are redacted recursively while preserving non-secret fields and inputs."""
    original: dict[str, Any] = {
        "id": "dest-s3",
        "type": "s3",
        "region": "us-west-2",
        "enabled": True,
        "port": 443,
        "password": _CANARY_SECRETS["password"],
        "apiKey": _CANARY_SECRETS["apiKey"],
        "awsSecretKey": _CANARY_SECRETS["awsSecretKey"],
        "tls": {
            "disabled": False,
            "privKey": _CANARY_SECRETS["privKey"],
            "passphrase": _CANARY_SECRETS["passphrase"],
        },
        "connections": [
            {
                "host": "ingest.example.test",
                "authToken": _CANARY_SECRETS["authToken"],
                "connectionString": _CANARY_SECRETS["connectionString"],
                "secretKey": _CANARY_SECRETS["secretKey"],
            }
        ],
    }
    snapshot = copy.deepcopy(original)

    redacted = redact_sensitive_values(original)

    # Original input must not be mutated in place.
    assert original == snapshot
    assert redacted is not original
    assert redacted["tls"] is not original["tls"]
    assert redacted["connections"] is not original["connections"]

    # Non-secret fields remain intact.
    assert redacted["id"] == "dest-s3"
    assert redacted["type"] == "s3"
    assert redacted["region"] == "us-west-2"
    assert redacted["enabled"] is True
    assert redacted["port"] == 443
    assert redacted["tls"]["disabled"] is False
    assert redacted["connections"][0]["host"] == "ingest.example.test"

    # All sensitive fields are masked.
    assert redacted["password"] == REDACTED_VALUE
    assert redacted["apiKey"] == REDACTED_VALUE
    assert redacted["awsSecretKey"] == REDACTED_VALUE
    assert redacted["tls"]["privKey"] == REDACTED_VALUE
    assert redacted["tls"]["passphrase"] == REDACTED_VALUE
    assert redacted["connections"][0]["authToken"] == REDACTED_VALUE
    assert redacted["connections"][0]["connectionString"] == REDACTED_VALUE
    assert redacted["connections"][0]["secretKey"] == REDACTED_VALUE

    serialized = json.dumps(redacted)
    for secret in _CANARY_SECRETS.values():
        assert secret not in serialized


def test_compare_items_reports_secret_diff_paths_while_redacting_payloads() -> None:
    """_compare_items detects differing secrets in differing_paths and masks returned payloads."""
    source: dict[str, Any] = {
        "id": "system_settings",
        "host": "leader-a.example.test",
        "auth": {"type": "local"},
        "api": {
            "password": _CANARY_SECRETS["password"],
            "apiKey": _CANARY_SECRETS["apiKey"],
            "tls": {"privKey": _CANARY_SECRETS["privKey"]},
        },
    }
    target: dict[str, Any] = {
        "id": "system_settings",
        "host": "leader-a.example.test",
        "auth": {"type": "local"},
        "api": {
            "password": _CANARY_SECRETS["targetPassword"],
            "apiKey": _CANARY_SECRETS["apiKey"],
            "tls": {"privKey": _CANARY_SECRETS["privKey"]},
        },
    }
    source_before = copy.deepcopy(source)
    target_before = copy.deepcopy(target)

    for include_payloads in (True, "different"):
        result = _compare_items("raw", "system_settings", source, target, include_payloads=include_payloads)

        assert result["status"] == "different"
        assert "api.password" in result["differing_paths"]
        assert result["source"]["host"] == "leader-a.example.test"
        assert result["source"]["api"]["password"] == REDACTED_VALUE
        assert result["source"]["api"]["apiKey"] == REDACTED_VALUE
        assert result["source"]["api"]["tls"]["privKey"] == REDACTED_VALUE
        assert result["target"]["api"]["password"] == REDACTED_VALUE
        assert result["target"]["api"]["apiKey"] == REDACTED_VALUE
        assert result["target"]["api"]["tls"]["privKey"] == REDACTED_VALUE

        serialized = json.dumps(result)
        assert _CANARY_SECRETS["password"] not in serialized
        assert _CANARY_SECRETS["targetPassword"] not in serialized
        assert _CANARY_SECRETS["apiKey"] not in serialized
        assert _CANARY_SECRETS["privKey"] not in serialized

    # Original payloads remain unmutated for replication workflows.
    assert source == source_before
    assert target == target_before


def _build_mock_cribl_handler(captured_patches: list[dict[str, Any]] | None = None) -> httpx.MockTransport:
    """Build an in-process mock Cribl HTTP transport covering both leaders."""
    state: dict[str, dict[str, Any]] = {
        "leader-a.example.test": {
            "id": "system_settings",
            "api": {
                "host": "127.0.0.1",
                "port": 9000,
                "password": _CANARY_SECRETS["password"],
                "apiKey": _CANARY_SECRETS["apiKey"],
                "privKey": _CANARY_SECRETS["privKey"],
            },
        },
        "leader-b.example.test": {
            "id": "system_settings",
            "api": {
                "host": "127.0.0.1",
                "port": 9000,
                "password": _CANARY_SECRETS["targetPassword"],
                "apiKey": _CANARY_SECRETS["apiKey"],
                "privKey": _CANARY_SECRETS["privKey"],
            },
        },
    }
    static_routes: dict[str, dict[str, Any]] = {
        "/auth/login": {"token": "mock-session-token", "forcePasswordChange": False},
        "/packs/demo": {"count": 1, "items": [{"id": "demo", "displayName": "Demo Pack", "version": "1.0.0"}]},
        "/p/demo/lib/database-connections": {
            "count": 1,
            "items": [
                {
                    "id": "demo_db",
                    "type": "postgres",
                    "password": _CANARY_SECRETS["password"],
                    "clientSecret": _CANARY_SECRETS["clientSecret"],
                    "authToken": _CANARY_SECRETS["authToken"],
                }
            ],
        },
        "/products/edge/groups": {"count": 0, "items": []},
        "/m/default/lib/vars": {
            "count": 1,
            "items": [
                {
                    "id": "var_creds",
                    "type": "object",
                    "description": "Credentials bundle",
                    "password": _CANARY_SECRETS["password"],
                    "apiKey": _CANARY_SECRETS["apiKey"],
                    "awsSecretKey": _CANARY_SECRETS["awsSecretKey"],
                }
            ],
        },
    }
    paginated_routes: dict[str, list[dict[str, Any]]] = {
        "/products/stream/groups": [{"id": "default", "name": "default"}],
        "/m/default/system/outputs": [
            {
                "id": "s3_archive",
                "type": "s3",
                "bucket": "logs-bucket",
                "awsSecretKey": _CANARY_SECRETS["awsSecretKey"],
                "secretKey": _CANARY_SECRETS["secretKey"],
                "connectionString": _CANARY_SECRETS["connectionString"],
                "tls": {"passphrase": _CANARY_SECRETS["passphrase"]},
            }
        ],
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/system/settings/conf"):
            host = request.url.host
            if request.method == "PATCH":
                body = json.loads(request.content.decode("utf-8"))
                if captured_patches is not None:
                    captured_patches.append(body)
                state[host] = body
                return httpx.Response(200, json={"count": 1, "items": [body]}, request=request)
            return httpx.Response(200, json={"count": 1, "items": [state[host]]}, request=request)

        for suffix, payload in static_routes.items():
            if path.endswith(suffix):
                return httpx.Response(200, json=payload, request=request)

        for suffix, first_page in paginated_routes.items():
            if path.endswith(suffix):
                offset = int(request.url.params.get("offset", "0"))
                items = first_page if offset == 0 else []
                return httpx.Response(200, json={"count": len(items), "items": items}, request=request)

        return httpx.Response(404, json={"message": f"Unhandled path: {path}"}, request=request)

    return httpx.MockTransport(_handler)


@contextmanager
def _patched_config_toml(tmp_path: Path) -> Generator[None]:
    """Point CriblConfig at a temporary two-leader config.toml and clear cache around the run."""
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[leader_a]
url = "https://leader-a.example.test/api/v1"
username = "admin"
password = "login-pass-a"

[leader_b]
url = "https://leader-b.example.test/api/v1"
username = "admin"
password = "login-pass-b"
""".strip(),
        encoding="utf-8",
    )
    original_path = config_module.CONFIG_PATH
    config_module.CONFIG_PATH = config_file
    config_module.clear_config_cache()
    try:
        yield
    finally:
        config_module.CONFIG_PATH = original_path
        config_module.clear_config_cache()


def _assert_no_canary_secrets(text: str) -> None:
    """Assert that none of the canary secrets appear anywhere in serialized output."""
    for secret in _CANARY_SECRETS.values():
        assert secret not in text


async def test_mcp_read_validation_and_resource_responses_redact_all_canary_secrets(tmp_path: Path) -> None:
    """End-to-end FastMCP client checks confirm secrets are masked across read, validation, and resource paths."""
    mock_http_client = httpx.AsyncClient(transport=_build_mock_cribl_handler())
    try:
        with (
            _patched_config_toml(tmp_path),
            patch(
                "snc_cribl_mcp.client.cribl_client.get_http_client",
                new=AsyncMock(return_value=mock_http_client),
            ),
            patch(
                "snc_cribl_mcp.client.token_manager.get_http_client",
                new=AsyncMock(return_value=mock_http_client),
            ),
        ):
            async with Client(app) as client:
                pack_res = await client.call_tool(
                    "get_pack",
                    {"pack_id": "demo", "kind": "knowledge.database_connections", "detail": "full"},
                )
                sys_res = await client.call_tool(
                    "validate_system_settings",
                    {
                        "source_server": "leader_a",
                        "target_server": "leader_b",
                        "include_payloads": True,
                    },
                )
                cfg_res = await client.call_tool(
                    "get_config_objects",
                    {"kind": "variables", "detail": "full"},
                )
                list_vars_res = await client.call_tool("list_variables", {})
                list_dest_res = await client.call_tool("list_destinations", {})
                res_contents = await client.read_resource("cribl://variables")
    finally:
        await mock_http_client.aclose()

    pack_text = str(pack_res)
    sys_text = str(sys_res)
    cfg_text = str(cfg_res)
    list_vars_text = str(list_vars_res)
    list_dest_text = str(list_dest_res)
    res_text = str(res_contents)

    for output_text in (pack_text, sys_text, cfg_text, list_vars_text, list_dest_text, res_text):
        _assert_no_canary_secrets(output_text)
        assert REDACTED_VALUE in output_text

    # Verify validate_system_settings still reports the differing secret path.
    assert "api.password" in sys_text
    # Verify non-secret operational fields remain intact.
    assert "demo_db" in pack_text
    assert "var_creds" in cfg_text
    assert "var_creds" in list_vars_text
    assert "logs-bucket" in list_dest_text
    assert "var_creds" in res_text


@pytest.mark.parametrize("single", [True, False])
async def test_semantic_validation_compares_auth_before_masking(tmp_path: Path, *, single: bool) -> None:
    """A masked authentication block must retain functional and identity drift without exposing either value."""
    fallback = _build_mock_cribl_handler()
    outputs = "/m/default/system/outputs"

    async def _respond(request: httpx.Request) -> httpx.Response:
        if outputs not in request.url.path:
            return await fallback.handle_async_request(request)
        assert request.method == "GET"
        target = request.url.host == "leader-b.example.test"
        auth = {"disabled": target, "password": _CANARY_SECRETS["password"]}
        rows = [
            {"id": "elastic", "type": "elastic", "index": "'events'", "auth": auth},
            {"id": "reference", "auth": {"token": _CANARY_SECRETS["targetPassword" if target else "password"]}},
            {"id": "same", "auth": {"password": _CANARY_SECRETS["password"]}},
        ]
        if request.url.path.endswith("/elastic"):
            rows = rows[:1]
        return httpx.Response(200, json={"items": rows, "count": len(rows), "totalCount": len(rows)})

    selection = {
        "source_server": "leader_a",
        "target_server": "leader_b",
        "source_group": "default",
        "resource_kind": "destinations",
    }
    if single:
        selection["item_id"] = "elastic"
    async with httpx.AsyncClient(transport=httpx.MockTransport(_respond)) as mock_http:
        with (
            _patched_config_toml(tmp_path),
            patch("snc_cribl_mcp.client.cribl_client.get_http_client", new=AsyncMock(return_value=mock_http)),
            patch("snc_cribl_mcp.client.token_manager.get_http_client", new=AsyncMock(return_value=mock_http)),
        ):
            async with Client(app) as client:
                strict = await client.call_tool("validate_resource_sync", {**selection, "include_payloads": True})
                semantic = await client.call_tool("validate_config_objects", selection)

    _assert_no_canary_secrets(str(strict))
    _assert_no_canary_secrets(str(semantic))
    assert strict.structured_content is not None
    changed = strict.structured_content["items"][0]
    assert changed["differing_paths"] == ["auth.disabled"]
    assert changed["source"]["auth"] == changed["target"]["auth"] == REDACTED_VALUE
    result = semantic.structured_content
    assert result is not None
    assert result["semantic_evaluation_complete"] is True
    assert result["semantic_in_sync"] is False
    assert result["semantic_counts"]["functional_difference"] == 1
    items = {row["item_id"]: row for row in result["items"]}
    assert all("source" not in item and "target" not in item for item in items.values())
    assert items["elastic"]["functional_differences"] == [{"path": "auth.disabled", "reason": "functional configuration"}]
    if not single:
        assert items["reference"]["semantic_status"] == "functionally_equivalent"
        assert items["reference"]["identity_differences"] == [
            {"path": "auth.token", "reason": "environment credential reference"}
        ]
        assert items["same"]["sync_status"] == "in_sync"


async def test_replicate_system_settings_writes_unredacted_payload_to_target(tmp_path: Path) -> None:
    """Cross-leader replication still sends intact unredacted secrets to the target leader."""
    captured_patches: list[dict[str, Any]] = []
    mock_http_client = httpx.AsyncClient(transport=_build_mock_cribl_handler(captured_patches))
    try:
        with (
            _patched_config_toml(tmp_path),
            patch(
                "snc_cribl_mcp.client.cribl_client.get_http_client",
                new=AsyncMock(return_value=mock_http_client),
            ),
            patch(
                "snc_cribl_mcp.client.token_manager.get_http_client",
                new=AsyncMock(return_value=mock_http_client),
            ),
        ):
            result = await replicate_system_settings("leader_a", "leader_b")
    finally:
        await mock_http_client.aclose()

    assert result["action"] == "updated"
    assert result["validation"]["status"] == "in_sync"
    assert len(captured_patches) == 1
    assert captured_patches[0]["api"]["password"] == _CANARY_SECRETS["password"]
    assert captured_patches[0]["api"]["apiKey"] == _CANARY_SECRETS["apiKey"]
    assert captured_patches[0]["api"]["privKey"] == _CANARY_SECRETS["privKey"]
    _assert_no_canary_secrets(json.dumps(result))
