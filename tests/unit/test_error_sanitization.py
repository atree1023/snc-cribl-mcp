"""Unit and end-to-end regression tests for centralized SDK error sanitization."""

import asyncio
import json
from collections.abc import AsyncGenerator, Generator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from cribl_control_plane.errors import APIError, CriblControlPlaneError, ResponseValidationError
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Client
from pydantic import BaseModel, ValidationError

import snc_cribl_mcp.config as config_module
import snc_cribl_mcp.server as server_mod
from snc_cribl_mcp.operations import (
    config_manifest,
    group_sync,
    leader_overview,
    packs,
    sync,
    system_settings,
    users,
    version_control,
    version_control_jobs,
    version_control_progress,
)
from snc_cribl_mcp.operations.common import (
    MAX_ERROR_MESSAGE_CHARS,
    build_bounded_error_payload,
    exception_detail,
)
from snc_cribl_mcp.operations.redaction import REDACTED_VALUE
from snc_cribl_mcp.operations.validation_errors import sanitize_exception_message
from snc_cribl_mcp.tools.common import collect_products_concurrently


class _StrictSchema(BaseModel):
    id: str
    port: int


def _make_validation_error(secret: str) -> ValidationError:
    try:
        _StrictSchema.model_validate({"id": "src-1", "port": "not-an-int", "apiKey": secret})
    except ValidationError as exc:
        return exc
    msg = "Expected ValidationError"
    raise AssertionError(msg)


def _make_api_error(
    status_code: int,
    *,
    json_body: dict[str, Any] | None = None,
    text_body: str | None = None,
) -> APIError:
    request = httpx.Request("POST", "https://cribl.example.test/api/v1/system/inputs")
    if json_body is not None:
        raw_body = json.dumps(json_body)
        response = httpx.Response(status_code, json=json_body, request=request)
    else:
        raw_body = text_body or ""
        response = httpx.Response(status_code, text=raw_body, request=request)
    return APIError("API error occurred", response, body=raw_body)


def _make_http_status_error(
    status_code: int,
    *,
    json_body: dict[str, Any] | None = None,
    text_body: str | None = None,
) -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://cribl.example.test/api/v1/p/demo/lib/vars?token=CANARY_URL_TOKEN")
    if json_body is not None:
        response = httpx.Response(status_code, json=json_body, request=request)
    else:
        response = httpx.Response(status_code, text=text_body or "", request=request)
    return httpx.HTTPStatusError(f"HTTP {status_code}: {response.text}", request=request, response=response)


def _make_response_validation_error(secret: str) -> ResponseValidationError:
    body = json.dumps({"items": [{"id": "src-1", "port": "bad", "apiKey": secret}]})
    response = httpx.Response(200, text=body, request=httpx.Request("GET", "https://cribl.example.test/api/v1/items"))
    cause = _make_validation_error(secret)
    err = ResponseValidationError("Response validation failed", response, cause=cause, body=body)
    err.__cause__ = cause
    return err


class TestSanitizeExceptionMessage:
    """Direct unit tests for sanitize_exception_message."""

    def test_sanitizes_response_validation_error_without_input_value_or_secrets(self) -> None:
        """ResponseValidationError must never expose raw Pydantic input_value or secrets."""
        canary = "CANARY_VAL_KEY_1111"
        exc = _make_response_validation_error(canary)

        sanitized = sanitize_exception_message(exc)

        assert canary not in sanitized
        assert "input_value" not in sanitized
        assert "Validation error" in sanitized

    def test_sanitizes_raw_pydantic_validation_error(self) -> None:
        """Direct Pydantic ValidationError must also suppress raw input_value dumps."""
        canary = "CANARY_PYDANTIC_KEY_2222"
        exc = _make_validation_error(canary)

        sanitized = sanitize_exception_message(exc)

        assert canary not in sanitized
        assert "input_value" not in sanitized
        assert "Validation error" in sanitized

    def test_sanitizes_api_error_json_body_and_preserves_status_code(self) -> None:
        """APIError JSON bodies are redacted recursively while keeping HTTP status and non-secret fields."""
        canary_pass = "CANARY_API_PASS_3333"
        canary_auth = "CANARY_API_AUTH_4444"
        exc = _make_api_error(
            502,
            json_body={
                "message": "Upstream leader unavailable",
                "echoed_config": {
                    "password": canary_pass,
                    "authorization": canary_auth,
                    "host": "leader.example.test",
                },
            },
        )

        sanitized = sanitize_exception_message(exc)

        assert "502" in sanitized
        assert "Upstream leader unavailable" in sanitized
        assert "leader.example.test" in sanitized
        assert REDACTED_VALUE in sanitized
        assert canary_pass not in sanitized
        assert canary_auth not in sanitized

    def test_omits_non_json_raw_body_for_api_error_and_cribl_error(self) -> None:
        """Non-JSON upstream error bodies are omitted rather than echoed verbatim."""
        canary = "CANARY_NON_JSON_5555"
        exc = _make_api_error(502, text_body=f"<html>Error: password={canary}</html>")

        sanitized = sanitize_exception_message(exc)

        assert "502" in sanitized
        assert canary not in sanitized
        assert "<html>" not in sanitized

    def test_sanitizes_http_status_error_json_and_non_json_bodies(self) -> None:
        """httpx.HTTPStatusError redacts JSON bodies and omits non-JSON bodies and URL query tokens."""
        canary_json = "CANARY_HTTP_JSON_6666"
        json_err = _make_http_status_error(502, json_body={"token": canary_json, "detail": "bad gateway"})
        sanitized_json = sanitize_exception_message(json_err)
        assert "502" in sanitized_json
        assert "bad gateway" in sanitized_json
        assert REDACTED_VALUE in sanitized_json
        assert canary_json not in sanitized_json
        assert "CANARY_URL_TOKEN" not in sanitized_json

        canary_plain = "CANARY_HTTP_PLAIN_7777"
        plain_err = _make_http_status_error(500, text_body=f"secret={canary_plain}")
        sanitized_plain = sanitize_exception_message(plain_err)
        assert "500" in sanitized_plain
        assert canary_plain not in sanitized_plain
        assert "CANARY_URL_TOKEN" not in sanitized_plain

    def test_handles_generic_exceptions_json_messages_and_bounding(self) -> None:
        """Generic exceptions redact JSON payloads, preserve type on empty messages, and bound length."""
        assert sanitize_exception_message(RuntimeError("")) == "RuntimeError"

        canary = "CANARY_GENERIC_SECRET_8888"
        json_runtime = RuntimeError(json.dumps({"awsSecretKey": canary, "reason": "denied"}))
        sanitized_json = sanitize_exception_message(json_runtime)
        assert canary not in sanitized_json
        assert REDACTED_VALUE in sanitized_json
        assert "denied" in sanitized_json

        long_exc = RuntimeError("a" * 500)
        bounded = sanitize_exception_message(long_exc, max_length=50)
        assert len(bounded) == 50
        assert bounded.endswith("...")
        assert sanitize_exception_message(long_exc, max_length=3) == "aaa"
        assert not sanitize_exception_message(long_exc, max_length=0)

    def test_handles_mock_cribl_error_without_string_body(self) -> None:
        """MagicMock raw_response attributes that are not strings do not break sanitization."""
        exc = CriblControlPlaneError(message="Boom", body=None, raw_response=MagicMock(status_code=500))
        sanitized = sanitize_exception_message(exc)
        assert sanitized == "Cribl API error (HTTP 500)"


class TestModuleErrorBoundaries:
    """Regression tests across all nine affected modules plus shared helpers."""

    def test_common_exception_detail_and_bounded_error_payload(self) -> None:
        """exception_detail and build_bounded_error_payload sanitize SDK and HTTP errors."""
        canary = "CANARY_COMMON_9999"
        api_err = _make_api_error(502, json_body={"apiKey": canary, "error": "gateway"})
        http_err = _make_http_status_error(503, json_body={"privateKey": canary, "error": "unavailable"})

        detail = exception_detail(api_err)
        assert canary not in detail
        assert REDACTED_VALUE in detail

        api_payload = build_bounded_error_payload(api_err)
        assert api_payload["type"] == "APIError"
        assert api_payload["status_code"] == 502
        assert canary not in api_payload["message"]
        assert REDACTED_VALUE in api_payload["message"]

        http_payload = build_bounded_error_payload(http_err)
        assert http_payload["type"] == "HTTPStatusError"
        assert http_payload["status_code"] == 503
        assert canary not in http_payload["message"]
        assert REDACTED_VALUE in http_payload["message"]

        long_payload = build_bounded_error_payload(RuntimeError("z" * (MAX_ERROR_MESSAGE_CHARS + 500)))
        assert len(long_payload["message"]) == MAX_ERROR_MESSAGE_CHARS
        assert long_payload["message_truncated"] is True

    def test_sync_serialize_copy_error_sanitizes_api_and_validation_errors(self) -> None:
        """sync._serialize_copy_error (shared with users.py and system_settings.py) redacts secrets."""
        canary_api = "CANARY_SYNC_API_1001"
        canary_val = "CANARY_SYNC_VAL_1002"
        api_payload = sync._serialize_copy_error(_make_api_error(502, json_body={"password": canary_api}))
        val_payload = sync._serialize_copy_error(_make_response_validation_error(canary_val))

        assert api_payload["status_code"] == 502
        assert canary_api not in json.dumps(api_payload)
        assert REDACTED_VALUE in api_payload["message"]

        assert canary_val not in json.dumps(val_payload)
        assert "input_value" not in val_payload["message"]

    async def test_users_and_system_settings_sanitize_post_write_validation_errors(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        """sync_user and replicate_system_settings sanitize post-write validation_error payloads."""
        canary_user = "CANARY_USER_SECRET_1003"
        canary_sys = "CANARY_SYS_SECRET_1004"

        user_err = _make_api_error(502, json_body={"password": canary_user})
        sys_err = _make_response_validation_error(canary_sys)

        class _AsyncConnectPair:
            def __init__(self, source_server: str, target_server: str) -> None:
                self.source_server = source_server
                self.target_server = target_server

            async def __aenter__(self) -> tuple[SimpleNamespace, SimpleNamespace]:
                source = SimpleNamespace(
                    client=MagicMock(),
                    config=SimpleNamespace(timeout_ms=5000, base_url_str=f"https://{self.source_server}.example.test/api/v1"),
                    server_name=self.source_server,
                    security=Security(bearer_auth="tok"),
                    get_security=AsyncMock(return_value=Security(bearer_auth="tok")),
                )
                target = SimpleNamespace(
                    client=MagicMock(),
                    config=SimpleNamespace(timeout_ms=5000, base_url_str=f"https://{self.target_server}.example.test/api/v1"),
                    server_name=self.target_server,
                    security=Security(bearer_auth="tok"),
                    get_security=AsyncMock(return_value=Security(bearer_auth="tok")),
                )
                return source, target

            async def __aexit__(self, *_args: object) -> None:
                return None

        # users.sync_user post-write validation failure
        monkeypatch.setattr(users, "connect_server_pair", _AsyncConnectPair)
        monkeypatch.setattr(
            users,
            "_get_user",
            AsyncMock(
                side_effect=[
                    {"id": "alice", "username": "alice", "roles": ["admin"]},
                    None,
                    user_err,
                ]
            ),
        )
        monkeypatch.setattr(users, "request_resolved_json", AsyncMock(return_value={"items": [{"id": "alice"}]}))
        with _patched_two_leader_config(tmp_path):
            user_result = await users.sync_user(
                username="alice",
                target_server="target",
                source_server="source",
                password="InitialPassword123!",
                validate_after=True,
            )
        assert "validation_error" in user_result
        assert canary_user not in json.dumps(user_result)
        assert user_result["validation_error"]["status_code"] == 502

        # system_settings.replicate_system_settings post-write validation failure
        monkeypatch.setattr(system_settings, "connect_server_pair", _AsyncConnectPair)
        monkeypatch.setattr(
            system_settings,
            "_get_system_settings",
            AsyncMock(
                side_effect=[
                    {"id": "system_settings", "api": {"host": "a"}},
                    {"id": "system_settings", "api": {"host": "b"}},
                    sys_err,
                ]
            ),
        )
        monkeypatch.setattr(system_settings, "_patch_system_settings", AsyncMock(return_value=None))
        sys_result = await system_settings.replicate_system_settings(
            "source",
            "target",
            validate_after=True,
        )
        assert "validation_error" in sys_result
        assert canary_sys not in json.dumps(sys_result)
        assert "input_value" not in json.dumps(sys_result)

    async def test_group_sync_validate_sanitizes_section_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """group_sync.validate_group_config_sync sanitizes section errors in content_results."""
        canary = "CANARY_GROUP_SYNC_1005"
        api_err = _make_api_error(502, json_body={"secret": canary})
        resolved_group = SimpleNamespace(
            group_id="default",
            group={"id": "default"},
            selector="default",
            matched_by="id",
        )
        pair = (
            SimpleNamespace(server_name="source", config=SimpleNamespace(timeout_ms=1000), client=object()),
            SimpleNamespace(server_name="target", config=SimpleNamespace(timeout_ms=1000), client=object()),
        )

        @asynccontextmanager
        async def _pair(_source: str, _target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
            yield pair

        monkeypatch.setattr(group_sync, "connect_server_pair", _pair)
        monkeypatch.setattr(group_sync, "_resolve_group_selector", AsyncMock(return_value=resolved_group))
        monkeypatch.setattr(group_sync, "validate_resource_sync", AsyncMock(side_effect=api_err))

        result = await group_sync.validate_group_config_sync(
            "source",
            "target",
            product=ProductsCore.STREAM,
            source_group="default",
            content_kinds=["sources"],
            include_group_settings=False,
        )

        serialized = json.dumps(result)
        assert canary not in serialized
        assert REDACTED_VALUE in result["content_results"]["sources"]["error"]["message"]

    async def test_packs_api_and_direct_http_errors_are_sanitized(self) -> None:
        """packs._pack_api_error_payload and _collect_pack_http_objects redact secrets."""
        canary_api = "CANARY_PACK_API_1006"
        canary_http = "CANARY_PACK_HTTP_1007"

        api_payload = packs._pack_api_error_payload(
            _make_api_error(502, json_body={"token": canary_api}),
            resource_type="packs",
            server_url=None,
        )
        assert api_payload["status"] == "error"
        assert api_payload["status_code"] == 502
        assert canary_api not in json.dumps(api_payload)
        assert REDACTED_VALUE in api_payload["error"]

        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(502, json={"apiKey": canary_http, "detail": "pack error"}, request=request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
            fake_client = SimpleNamespace(
                sdk_configuration=SimpleNamespace(
                    async_client=http_client,
                    server_url="https://cribl.example.test/api/v1",
                )
            )
            http_payload = await packs._collect_pack_http_objects(
                fake_client,  # ty: ignore[invalid-argument-type]
                security=Security(bearer_auth="tok"),
                timeout_ms=5000,
                pack_id="demo",
                endpoint_path="lib/vars",
                server_url=None,
            )

        assert http_payload["status"] == "error"
        assert http_payload["status_code"] == 502
        assert canary_http not in json.dumps(http_payload)
        assert REDACTED_VALUE in http_payload["error"]

    async def test_tools_common_collect_products_concurrently_sanitizes_downgraded_errors(self) -> None:
        """collect_products_concurrently sanitizes downgraded per-product exceptions."""
        canary = "CANARY_PRODUCTS_1008"
        api_err = _make_api_error(502, json_body={"apiKey": canary})

        async def _failing_collector(_product: ProductsCore) -> dict[str, Any]:
            raise api_err

        results = await collect_products_concurrently(
            (ProductsCore.STREAM,),
            _failing_collector,
            downgrade_errors=True,
        )
        assert results["stream"]["status"] == "error"
        assert canary not in json.dumps(results)
        assert REDACTED_VALUE in results["stream"]["error"]

    async def test_config_manifest_bounded_map_sanitizes_blocked_reasons_and_error(self) -> None:
        """config_manifest._bounded_map sanitizes blocked_reasons and error payloads."""
        canary = "CANARY_MANIFEST_1009"

        async def _failing_op(_server: str) -> dict[str, Any]:
            raise _make_api_error(502, json_body={"password": canary})

        results = await config_manifest._bounded_map(["target-a"], concurrency=1, operation=_failing_op)
        serialized = json.dumps(results)
        assert canary not in serialized
        assert REDACTED_VALUE in results[0]["blocked_reasons"][0]
        assert results[0]["error"]["status_code"] == 502

    async def test_version_control_jobs_and_progress_sanitize_failures(self, tmp_path: Path) -> None:
        """version_control_jobs and version_control_progress sanitize background job errors."""
        canary_job = "CANARY_JOB_1010"
        canary_prog = "CANARY_PROGRESS_1011"
        manager = version_control_jobs.VersionControlJobManager()

        async def _failing_runner() -> dict[str, Any]:
            raise _make_api_error(502, json_body={"token": canary_job})

        with _patched_two_leader_config(tmp_path):
            submitted = await manager.submit(
                operation="deploy_test",
                server="source",
                expected_plan_sha256="abc",
                runner=_failing_runner,
            )
            job_id = str(submitted["job_id"])
            snapshot: dict[str, Any] = {}
            for _ in range(50):
                snapshot = await manager.get(job_id=job_id)
                if snapshot["status"] == "failed":
                    break
                await asyncio.sleep(0.02)

        assert snapshot["status"] == "failed"
        assert canary_job not in json.dumps(snapshot)
        assert snapshot["error"]["status_code"] == 502
        assert REDACTED_VALUE in snapshot["error"]["message"]

        # Also verify FleetJobProgress.fail()
        fake_ctx = MagicMock()
        progress = version_control_progress.FleetJobProgress(fake_ctx, "prod")
        progress.fail(_make_api_error(502, json_body={"awsSecretKey": canary_prog}))
        call_kwargs = fake_ctx.record_snapshot.call_args.kwargs
        prod_error = call_kwargs["target_details"]["prod"]["error"]
        assert canary_prog not in json.dumps(prod_error)
        assert REDACTED_VALUE in prod_error["message"]

    def test_version_control_and_leader_overview_sanitize_errors(self) -> None:
        """version_control error payload helper and leader_overview._exception_text redact secrets."""
        canary_vc = "CANARY_VC_1012"
        canary_lo = "CANARY_LO_1013"

        vc_payload = version_control.build_bounded_error_payload(_make_api_error(502, json_body={"secret": canary_vc}))
        assert canary_vc not in json.dumps(vc_payload)
        assert vc_payload["status_code"] == 502

        lo_text = leader_overview._exception_text(_make_api_error(502, json_body={"apiKey": canary_lo}))
        assert canary_lo not in lo_text
        assert REDACTED_VALUE in lo_text


@contextmanager
def _patched_two_leader_config(tmp_path: Path) -> Generator[None]:
    """Point CriblConfig at a temporary two-leader config.toml for FastMCP e2e tests."""
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[source]
url = "https://source.example.test/api/v1"
username = "admin"
password = "login-pass-source"

[target]
url = "https://target.example.test/api/v1"
username = "admin"
password = "login-pass-target"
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


def _build_e2e_error_transport(
    *,
    copy_canary: str,
    pack_canary: str,
    resource_canary: str,
    state: dict[str, bool],
) -> httpx.MockTransport:
    """Build a mock Cribl HTTP transport returning canary-laden 502 error payloads."""

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        desc = "src" if request.url.host == "source.example.test" else "dst"
        status = 404
        payload: dict[str, Any] = {"message": f"Unhandled {request.method} {path}"}

        if path.endswith("/auth/login"):
            status, payload = 200, {"token": "mock-jwt", "forcePasswordChange": False}
        elif path.endswith("/packs"):
            status, payload = 502, {"message": "pack upstream failed", "token": pack_canary}
        elif path.endswith(("/products/stream/groups", "/products/stream/groups/default")):
            if state["fail_groups_reads"]:
                status, payload = 502, {"message": "groups upstream failed", "apiKey": resource_canary}
            elif request.method in {"POST", "PATCH"}:
                status, payload = 502, {"echoed_config": {"password": copy_canary}}
            else:
                status, payload = 200, {"count": 1, "items": [{"id": "default", "name": "default", "description": desc}]}
        elif path.endswith("/products/edge/groups"):
            status, payload = (
                (502, {"message": "edge groups upstream failed", "apiKey": resource_canary})
                if state["fail_groups_reads"]
                else (200, {"count": 0, "items": []})
            )

        return httpx.Response(status, json=payload, request=request)

    return httpx.MockTransport(_handler)


async def test_mcp_client_end_to_end_sanitizes_copy_packs_and_resources(tmp_path: Path) -> None:
    """End-to-end FastMCP Client verification for copy_resource_config, list_packs, and cribl://groups."""
    copy_canary = "CANARY_COPY_PASSWORD_5b4a3c2d"
    pack_canary = "CANARY_PACK_TOKEN_1e2f3a4b"
    resource_canary = "CANARY_RESOURCE_API_KEY_9f8e7d6c"
    state = {"fail_groups_reads": False}

    transport = _build_e2e_error_transport(
        copy_canary=copy_canary,
        pack_canary=pack_canary,
        resource_canary=resource_canary,
        state=state,
    )
    mock_http_client = httpx.AsyncClient(transport=transport)
    try:
        with (
            _patched_two_leader_config(tmp_path),
            patch(
                "snc_cribl_mcp.client.cribl_client.get_http_client",
                new=AsyncMock(return_value=mock_http_client),
            ),
            patch(
                "snc_cribl_mcp.client.token_manager.get_http_client",
                new=AsyncMock(return_value=mock_http_client),
            ),
        ):
            async with Client(server_mod.app) as client:
                dry_run_res = await client.call_tool(
                    "copy_resource_config",
                    {
                        "resource_kind": "groups",
                        "source_server": "source",
                        "target_server": "target",
                        "product": "stream",
                        "item_id": "default",
                        "overwrite": True,
                        "validate_after": False,
                        "dry_run": True,
                    },
                )
                plan_sha256 = json.loads(dry_run_res.content[0].text)["plan_sha256"]

                res1 = await client.call_tool(
                    "copy_resource_config",
                    {
                        "resource_kind": "groups",
                        "source_server": "source",
                        "target_server": "target",
                        "product": "stream",
                        "item_id": "default",
                        "overwrite": True,
                        "validate_after": False,
                        "dry_run": False,
                        "expected_plan_sha256": plan_sha256,
                    },
                )
                assert copy_canary not in str(res1)
                assert REDACTED_VALUE in str(res1)

                res2 = await client.call_tool("list_packs", {"server": "source"})
                assert pack_canary not in str(res2)
                assert REDACTED_VALUE in str(res2)
                assert "502" in str(res2)

                state["fail_groups_reads"] = True
                res3 = await client.read_resource("cribl://groups")
                assert resource_canary not in str(res3)
                assert REDACTED_VALUE in str(res3)
                assert "502" in str(res3)

                res4 = await client.read_resource("cribl://packs")
                assert pack_canary not in str(res4)
                assert REDACTED_VALUE in str(res4)
    finally:
        await mock_http_client.aclose()
