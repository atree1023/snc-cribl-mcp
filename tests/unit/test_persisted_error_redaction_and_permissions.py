"""Unit and acceptance tests for persisted error redaction and SQLite state permissions."""

import copy
import json
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from cribl_control_plane.errors import APIError, RestAPIJSONError
from cribl_control_plane.errors.restapijsonerror import RestAPIJSONErrorData
from cribl_control_plane.models.productscore import ProductsCore
from fastmcp import Context

import snc_cribl_mcp.config as config_module
from snc_cribl_mcp.operations import version_control as vc
from snc_cribl_mcp.operations.common import build_bounded_error_payload
from snc_cribl_mcp.operations.config_manifest import plan_config_manifest_replication
from snc_cribl_mcp.operations.manifest_state import ManifestStateStore
from snc_cribl_mcp.operations.redaction import (
    REDACTED_VALUE,
    redact_sensitive_text,
    sanitize_exception_message,
    sanitize_persisted_payload,
)
from snc_cribl_mcp.operations.version_control_jobs import JobContext, VersionControlJobManager
from snc_cribl_mcp.operations.version_control_progress import FleetJobProgress
from snc_cribl_mcp.tools.version_control import register as register_vc_tools

from .test_version_control import _group_payload, _Harness, _install_harness
from .test_version_control_tools import _FakeApp, _wait_for_job

_BEARER_CANARY = "CANARY-BEARER-TOKEN-99ab12"
_SECRET_CANARY = "CANARY-CLIENT-SECRET-77cd34"
_PASSWORD_CANARY = "CANARY-ADMIN-PASS-55ef67"
_BODY_CANARY = "CANARY-RAW-UPSTREAM-BODY-33gh89"
_ALL_CANARIES = (_BEARER_CANARY, _SECRET_CANARY, _PASSWORD_CANARY, _BODY_CANARY)


def _assert_no_canaries(text: str) -> None:
    """Assert that none of the secret/body canaries appear in ``text``."""
    for canary in _ALL_CANARIES:
        assert canary not in text


def _mode(path: Path) -> int:
    """Return the POSIX permission bits for ``path``."""
    return stat.S_IMODE(path.stat().st_mode)


def _assert_sqlite_permissions(state_dir: Path, db_path: Path, *, directory_mode: int = 0o700) -> None:
    """Check the directory mode and owner-only access to the database and any WAL/SHM sidecars."""
    if os.name != "posix":
        return
    assert _mode(state_dir) == directory_mode
    assert _mode(db_path) == 0o600
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists():
            assert _mode(sidecar) == 0o600


def _make_502_api_error() -> APIError:
    """Build a realistic Cribl SDK APIError with HTTP 502 and sensitive response body."""
    request = httpx.Request(
        "POST",
        f"https://admin:{_PASSWORD_CANARY}@leader-b.example.test/api/v1/m/default/version/commit",
        headers={"Authorization": f"Bearer {_BEARER_CANARY}"},
    )
    raw_body = json.dumps(
        {
            "error": "Bad Gateway",
            "upstream_proxy": _BODY_CANARY,
            "authorization": f"Bearer {_BEARER_CANARY}",
            "clientSecret": _SECRET_CANARY,
            "password": _PASSWORD_CANARY,
        }
    )
    response = httpx.Response(
        502,
        text=raw_body,
        headers={"content-type": "application/json"},
        request=request,
    )
    return APIError("API error occurred", response, raw_body)


def _seed_legacy_unredacted_job(db_path: Path, legacy_job_id: str) -> None:
    """Insert a legacy unredacted failed job and target detail directly into SQLite."""
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            """
            INSERT INTO config_jobs (
                job_id, operation, server, servers_json, expected_plan_sha256, status,
                submitted_at, started_at, completed_at, result_json, error_json,
                progress_json, request_json, resume_of
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                legacy_job_id,
                "commit_and_deploy_all",
                "prod",
                json.dumps(["prod"]),
                "legacy-plan",
                "failed",
                "2025-01-01T00:00:00Z",
                "2025-01-01T00:00:01Z",
                "2025-01-01T00:00:02Z",
                None,
                json.dumps(
                    {
                        "type": "APIError",
                        "status_code": 502,
                        "message": f"API error occurred: Status 502. Body: Bearer {_BEARER_CANARY} {_BODY_CANARY}",
                    }
                ),
                None,
                None,
                None,
            ),
        )
        conn.execute(
            "INSERT INTO config_job_target_details (job_id, target, detail_json) VALUES (?, ?, ?)",
            (
                legacy_job_id,
                "prod",
                json.dumps(
                    {
                        "server": "prod",
                        "status": "failed",
                        "error": {
                            "type": "APIError",
                            "status_code": 502,
                            "message": f"Authorization: Bearer {_BEARER_CANARY} password={_PASSWORD_CANARY}",
                        },
                    }
                ),
            ),
        )
        conn.commit()


def _write_manifest_acceptance_fixtures(tmp_path: Path) -> Path:
    """Create temporary manifest and two-leader config.toml files for the acceptance test."""
    manifest_dir = tmp_path / "manifests"
    manifest_dir.mkdir()
    (manifest_dir / "wave.yaml").write_text(
        """
schema: 1
wave: security-test
source:
  server: leader_a
  product: stream
targets:
  - leader_b
content:
  - group: default
    kind: variables
    items:
      - var1
options:
  overwrite: true
  concurrency: 1
  on_drift: skip
""".strip(),
        encoding="utf-8",
    )
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        f"""
[defaults]
manifest_root = "{manifest_dir}"

[leader_a]
url = "https://leader-a.example.test/api/v1"
username = "admin"
password = "leader-a-password"

[leader_b]
url = "https://leader-b.example.test/api/v1"
username = "admin"
password = "leader-b-password"
""".strip(),
        encoding="utf-8",
    )
    return config_file


def _mock_502_transport() -> httpx.MockTransport:
    """Return a mock transport where leader_a succeeds and leader_b returns HTTP 502 with canaries."""

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/auth/login"):
            return httpx.Response(200, json={"token": _BEARER_CANARY, "forcePasswordChange": False}, request=request)
        if request.url.host == "leader-a.example.test":
            if path.endswith("/products/stream/groups"):
                offset = int(request.url.params.get("offset", "0"))
                items = [{"id": "default", "name": "default"}] if offset == 0 else []
                return httpx.Response(200, json={"count": len(items), "items": items}, request=request)
            if path.endswith("/m/default/lib/vars/var1"):
                return httpx.Response(200, json={"count": 1, "items": [{"id": "var1", "value": "ok"}]}, request=request)
            return httpx.Response(404, json={"message": f"Unhandled leader_a path {path}"}, request=request)
        return httpx.Response(
            502,
            text=json.dumps(
                {
                    "error": "Bad Gateway",
                    "authorization": f"Bearer {_BEARER_CANARY}",
                    "clientSecret": _SECRET_CANARY,
                    "password": _PASSWORD_CANARY,
                    "detail": _BODY_CANARY,
                }
            ),
            headers={"content-type": "application/json"},
            request=request,
        )

    return httpx.MockTransport(_handler)


def test_redact_sensitive_text_strips_tokens_headers_creds_kvs_and_bodies() -> None:
    """Free-form error text must strip bearer tokens, headers, URL creds, secret KVs, and raw bodies."""
    raw = (
        f"Request to https://admin:{_PASSWORD_CANARY}@leader.example.test/api/v1?api_key={_SECRET_CANARY} failed "
        f"(Authorization: Bearer {_BEARER_CANARY}, Cookie: session_id=abc123; theme=dark, "
        f'"clientSecret": "{_SECRET_CANARY}", "status_code": 502). '
        f"Body: {_BODY_CANARY}\nsecond line with {_SECRET_CANARY}"
    )

    sanitized = redact_sensitive_text(raw)

    _assert_no_canaries(sanitized)
    assert "session_id=abc123" not in sanitized
    assert REDACTED_VALUE in sanitized
    assert "leader.example.test/api/v1" in sanitized
    assert '"status_code": 502' in sanitized
    assert not redact_sensitive_text("")


def test_redact_sensitive_text_handles_escaped_quotes_and_unclosed_backslashes_in_linear_time() -> None:
    r"""Quoted KV redaction must handle escaped quotes and never exponentially backtrack on repeated '\a'."""
    escaped_double = r'{"password": "abc\"' + _PASSWORD_CANARY + r'\\end", "status": "ok"}'
    escaped_single = r"{'clientSecret': 'foo\'" + _SECRET_CANARY + r"\\end', 'status': 'ok'}"

    sanitized_double = redact_sensitive_text(escaped_double)
    sanitized_single = redact_sensitive_text(escaped_single)

    _assert_no_canaries(sanitized_double)
    _assert_no_canaries(sanitized_single)
    assert f'"password": "{REDACTED_VALUE}"' in sanitized_double
    assert '"status": "ok"' in sanitized_double
    assert f"'clientSecret': '{REDACTED_VALUE}'" in sanitized_single
    assert "'status': 'ok'" in sanitized_single

    # Pathological input that previously triggered O(2^n) backtracking on unclosed quotes with repeated '\a'.
    pathological = '"token":"' + (r"\a" * 5000)
    assert redact_sensitive_text(pathological) == pathological


def test_sanitize_exception_message_and_bounded_payload_preserve_diagnostics() -> None:
    """SDK and httpx HTTP errors must drop raw bodies/secrets while retaining type and status_code."""
    api_err = _make_502_api_error()
    payload = build_bounded_error_payload(api_err)
    assert payload["type"] == "APIError"
    assert payload["status_code"] == 502
    assert "Status 502" in payload["message"]
    _assert_no_canaries(json.dumps(payload))

    req = httpx.Request("GET", "https://leader-b.example.test/api/v1/groups")
    raw_text = f"raw proxy failure {_BODY_CANARY} Bearer {_BEARER_CANARY}"
    resp = httpx.Response(502, text=raw_text, request=req)
    rest_err = RestAPIJSONError(RestAPIJSONErrorData(message=raw_text), resp, raw_text)
    rest_payload = build_bounded_error_payload(rest_err)
    assert rest_payload["type"] == "RestAPIJSONError"
    assert rest_payload["status_code"] == 502
    assert "502" in rest_payload["message"]
    _assert_no_canaries(json.dumps(rest_payload))

    http_req = httpx.Request(
        "GET",
        f"https://leader-b.example.test/api/v1/m/default/vars?token={_BEARER_CANARY}",
    )
    http_resp = httpx.Response(502, text=_BODY_CANARY, request=http_req)
    http_err = httpx.HTTPStatusError(
        f"Server error '502 Bad Gateway' for url '{http_req.url}' response body: {_BODY_CANARY}",
        request=http_req,
        response=http_resp,
    )
    http_payload = build_bounded_error_payload(http_err)
    assert http_payload["type"] == "HTTPStatusError"
    assert http_payload["status_code"] == 502
    assert "502" in http_payload["message"]
    _assert_no_canaries(json.dumps(http_payload))

    generic = RuntimeError(f"Upstream auth failed for target prod: password={_PASSWORD_CANARY}")
    assert _PASSWORD_CANARY not in sanitize_exception_message(generic)
    assert "prod" in sanitize_exception_message(generic)


def test_sanitize_persisted_payload_recursively_scrubs_without_mutation() -> None:
    """Persisted payload sanitizer must scrub nested dicts, lists, and strings without mutating inputs."""
    original: dict[str, Any] = {
        "server": "leader-b",
        "group_id": "default",
        "blocked_reasons": [f"HTTP 502 Authorization: Bearer {_BEARER_CANARY}. Body: {_BODY_CANARY}"],
        "error": {
            "type": "APIError",
            "status_code": 502,
            "message": f"failed with secret={_SECRET_CANARY}",
            "apiKey": _SECRET_CANARY,
        },
    }
    snapshot = copy.deepcopy(original)

    sanitized = sanitize_persisted_payload(original)

    assert original == snapshot
    assert sanitized["server"] == "leader-b"
    assert sanitized["group_id"] == "default"
    assert sanitized["error"]["type"] == "APIError"
    assert sanitized["error"]["status_code"] == 502
    assert sanitized["error"]["apiKey"] == REDACTED_VALUE
    _assert_no_canaries(json.dumps(sanitized))


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission semantics require a POSIX host")
def test_manifest_state_store_enforces_permissions_and_redacts_plans_and_legacy_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ManifestStateStore must enforce 0o700/0o600 permissions and redact both new and legacy rows."""
    monkeypatch.setattr(config_module, "CONFIG_PATH", tmp_path / "config.toml")
    monkeypatch.delenv("SNC_CRIBL_STATE_DATABASE", raising=False)
    state_dir = tmp_path / ".snc-cribl-mcp"
    state_dir.mkdir(mode=0o755)
    state_dir.chmod(0o755)
    db_path = config_module.state_database_path()
    assert db_path == state_dir / "state.sqlite3"
    db_path.write_bytes(b"")
    db_path.chmod(0o644)

    store = ManifestStateStore(db_path)
    try:
        store.save_plan(
            plan_sha256="plan-secret",
            operation="replicate_config_manifest",
            intent_sha256="intent-1",
            manifest_path="wave.yaml",
            created_at="2026-01-01T00:00:00Z",
            payload={
                "plan_sha256": "plan-secret",
                "targets": [
                    {
                        "server": "leader-b",
                        "blocked_reasons": [
                            f"Could not inspect default/sources/in1: API error occurred: Status 502. Body: {_BODY_CANARY}"
                        ],
                        "error": {
                            "type": "APIError",
                            "status_code": 502,
                            "message": f"Authorization: Bearer {_BEARER_CANARY} password={_PASSWORD_CANARY}",
                        },
                    }
                ],
            },
        )
        store.save_receipt(
            receipt_sha256="receipt-secret",
            job_id="job-secret",
            intent_sha256="intent-1",
            manifest_path="wave.yaml",
            created_at="2026-01-01T00:01:00Z",
            payload={
                "receipt_sha256": "receipt-secret",
                "targets": {"leader-b": {"error": {"message": f"Bearer {_BEARER_CANARY}"}}},
            },
        )

        _assert_sqlite_permissions(state_dir, db_path)

        with closing(sqlite3.connect(db_path)) as conn:
            plan_raw = str(
                conn.execute("SELECT payload_json FROM manifest_plans WHERE plan_sha256 = 'plan-secret'").fetchone()[0]
            )
            receipt_raw = str(
                conn.execute("SELECT payload_json FROM manifest_receipts WHERE receipt_sha256 = 'receipt-secret'").fetchone()[0]
            )
            _assert_no_canaries(plan_raw)
            _assert_no_canaries(receipt_raw)
            assert "502" in plan_raw
            assert "leader-b" in plan_raw

            conn.execute(
                "INSERT INTO manifest_plans VALUES (?, ?, ?, ?, ?, ?)",
                (
                    "legacy-plan",
                    "replicate_config_manifest",
                    "intent-legacy",
                    "wave.yaml",
                    "2025-01-01T00:00:00Z",
                    json.dumps({"blocked_reasons": [f"Bearer {_BEARER_CANARY} secret={_SECRET_CANARY}"]}),
                ),
            )
            conn.commit()

        legacy_plan = store.get_plan("legacy-plan")
        _assert_no_canaries(json.dumps(legacy_plan))
    finally:
        store.close()


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission semantics require a POSIX host")
@pytest.mark.parametrize("directory", ["shared", ".snc-cribl-mcp"])
async def test_custom_sqlite_path_preserves_parent_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directory: str
) -> None:
    """Opening, saving and reopening either store must leave an existing custom folder alone."""
    shared = tmp_path / "other" / directory
    shared.mkdir(parents=True)
    shared.chmod(0o750)
    db = shared / "state.sqlite3"
    db.touch(mode=0o644)
    db.chmod(0o644)
    monkeypatch.setattr(config_module, "CONFIG_PATH", tmp_path / "config.toml")
    monkeypatch.setenv("SNC_CRIBL_STATE_DATABASE", str(db))
    path = config_module.state_database_path()
    with closing(VersionControlJobManager(database_path=path)) as jobs, closing(ManifestStateStore(path)) as store:
        assert (await jobs.get())["count"] == 0
        assert _mode(shared) == 0o750
        store.save_plan(
            plan_sha256="plan",
            operation="replicate_config_manifest",
            intent_sha256="intent",
            manifest_path="test.yaml",
            created_at="2026-01-01T00:00:00Z",
            payload={"plan_sha256": "plan"},
        )
        _assert_sqlite_permissions(shared, db, directory_mode=0o750)
    with closing(ManifestStateStore(path)) as reopened:
        assert reopened.get_plan("plan") == {"plan_sha256": "plan"}
    assert _mode(shared) == 0o750


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission semantics require a POSIX host")
def test_directory_supplied_as_database_path_keeps_its_mode(tmp_path: Path) -> None:
    """A mistaken directory path must not receive database file permissions before SQLite rejects it."""
    directory = tmp_path / "shared"
    directory.mkdir()
    directory.chmod(0o750)
    with closing(ManifestStateStore(directory)) as store, pytest.raises(sqlite3.OperationalError):
        store.latest_receipt(manifest_path="case.yaml", intent_sha256="test")
    assert _mode(directory) == 0o750


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission semantics require a POSIX host")
@pytest.mark.parametrize("redirect_before_resolution", [True, False])
def test_redirected_sqlite_directory_keeps_its_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, redirect_before_resolution: bool
) -> None:
    """A symlink at the default location can also appear between startup and the first database access."""
    monkeypatch.setattr(config_module, "CONFIG_PATH", tmp_path / "config.toml")
    monkeypatch.delenv("SNC_CRIBL_STATE_DATABASE", raising=False)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o750)
    link = tmp_path / ".snc-cribl-mcp"
    if redirect_before_resolution:
        link.symlink_to(shared, target_is_directory=True)
    with closing(ManifestStateStore(config_module.state_database_path())) as store:
        if not redirect_before_resolution:
            link.symlink_to(shared, target_is_directory=True)
        assert store.latest_receipt(manifest_path="case.yaml", intent_sha256="test") is None
        _assert_sqlite_permissions(shared, shared / "state.sqlite3", directory_mode=0o750)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission semantics require a POSIX host")
def test_new_custom_sqlite_directory_is_private(tmp_path: Path) -> None:
    """A newly created database directory remains private even with a custom filename."""
    path = tmp_path / "new-directory" / "custom.sqlite"
    with closing(ManifestStateStore(path)) as store:
        assert store.latest_receipt(manifest_path="case.yaml", intent_sha256="test") is None
        _assert_sqlite_permissions(path.parent, path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission semantics require a POSIX host")
def test_sqlite_permission_enforcement_handles_unsupported_chmod_gracefully(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An OSError from Path.chmod must log a warning without breaking store initialization."""
    db_path = tmp_path / ".snc-cribl-mcp" / "state.sqlite3"
    db_path.parent.mkdir()
    db_path.touch()
    db_path.chmod(0o644)
    original_chmod = Path.chmod

    def _failing_chmod(self: Path, mode: int, *, follow_symlinks: bool = True) -> None:
        if self.name.startswith("state.sqlite3") or self.name == ".snc-cribl-mcp":
            msg = "chmod unsupported on filesystem"
            raise OSError(msg)
        original_chmod(self, mode, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "chmod", _failing_chmod)
    store = ManifestStateStore(db_path)
    try:
        store.save_plan(
            plan_sha256="plan-ok",
            operation="replicate_config_manifest",
            intent_sha256="intent-ok",
            manifest_path="wave.yaml",
            created_at="2026-01-01T00:00:00Z",
            payload={"plan_sha256": "plan-ok"},
        )
        assert store.get_plan("plan-ok") == {"plan_sha256": "plan-ok"}
        assert "Could not enforce mode 600" in caplog.text
    finally:
        store.close()


@pytest.mark.usefixtures("job_servers")
async def test_job_manager_redacts_persisted_errors_and_sanitizes_legacy_rows_on_restart(tmp_path: Path) -> None:
    """VersionControlJobManager and FleetJobProgress must redact on write and sanitize legacy rows on restore."""
    state_dir = tmp_path / ".snc-cribl-mcp"
    db_path = state_dir / "state.sqlite3"
    manager = VersionControlJobManager(database_path=db_path)

    async def _failing_runner(context: JobContext) -> dict[str, Any]:
        progress = FleetJobProgress(context, "prod")
        exc = _make_502_api_error()
        progress.fail(exc)
        context.set_target_detail(
            "test",
            {
                "server": "test",
                "status": "failed",
                "error": {
                    "type": "RuntimeError",
                    "message": f"Authorization: Bearer {_BEARER_CANARY} client_secret={_SECRET_CANARY}",
                },
            },
        )
        raise exc

    try:
        accepted = await manager.submit_aggregate(
            operation="commit_and_deploy_all",
            servers=("prod", "test"),
            expected_plan_sha256="plan-1",
            runner=_failing_runner,
        )
        job_id = str(accepted["job_id"])
        terminal = await _wait_for_job(manager, job_id)
        assert terminal["status"] == "failed"
        assert terminal["error"]["type"] == "APIError"
        assert terminal["error"]["status_code"] == 502
        _assert_no_canaries(json.dumps(terminal))

        _assert_sqlite_permissions(state_dir, db_path)

        with closing(sqlite3.connect(db_path)) as conn:
            err_row = str(conn.execute("SELECT error_json FROM config_jobs WHERE job_id = ?", (job_id,)).fetchone()[0])
            detail_rows = [
                str(r[0])
                for r in conn.execute(
                    "SELECT detail_json FROM config_job_target_details WHERE job_id = ?", (job_id,)
                ).fetchall()
            ]
            _assert_no_canaries(err_row)
            assert detail_rows
            for raw_detail in detail_rows:
                _assert_no_canaries(raw_detail)
    finally:
        manager.close()

    _seed_legacy_unredacted_job(db_path, "legacy-job-502")

    restarted = VersionControlJobManager(database_path=db_path)
    try:
        for candidate_id in (job_id, "legacy-job-502"):
            restored_job = await restarted.get(job_id=candidate_id)
            restored_detail = await restarted.get(job_id=candidate_id, target="prod")
            assert restored_job["error"]["type"] == "APIError"
            assert restored_job["error"]["status_code"] == 502
            assert restored_detail["target_detail"]["error"]["type"] == "APIError"
            assert restored_detail["target_detail"]["error"]["status_code"] == 502
            _assert_no_canaries(json.dumps(restored_job))
            _assert_no_canaries(json.dumps(restored_detail))
    finally:
        restarted.close()


async def _no_retry(func: Any, _retries: object) -> Any:  # ruff: ignore[any-type] - test double for SDK retry_async
    """Return the first HTTP response immediately so 502 errors do not sleep on SDK backoff."""
    return await func()


async def _run_manifest_dry_run_against_502(db_path: Path) -> None:
    """Execute replicate_config_manifest(dry_run=True) against a mock HTTP 502 leader."""
    mock_http_client = httpx.AsyncClient(transport=_mock_502_transport())
    state_store = ManifestStateStore(db_path)
    try:
        with (
            patch("snc_cribl_mcp.client.cribl_client.get_http_client", new=AsyncMock(return_value=mock_http_client)),
            patch("snc_cribl_mcp.client.token_manager.get_http_client", new=AsyncMock(return_value=mock_http_client)),
            patch("cribl_control_plane.utils.retry_async", new=_no_retry),
        ):
            plan = await plan_config_manifest_replication("wave.yaml", state_store=state_store)
        assert plan["status"] == "planned"
        assert plan["blocked_target_count"] == 1
        _assert_no_canaries(json.dumps(plan))
    finally:
        state_store.close()
        await mock_http_client.aclose()


async def _run_commit_deploy_all_against_502(db_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Execute commit_and_deploy_all(dry_run=False) against a mock leader raising HTTP 502."""
    harness = _Harness((ProductsCore.STREAM, _group_payload("default", product=ProductsCore.STREAM)))
    _install_harness(monkeypatch, harness)
    job_manager = VersionControlJobManager(database_path=db_path)
    app = _FakeApp()
    register_vc_tools(
        app,  # ty: ignore[invalid-argument-type]
        status_impl=vc.collect_group_git_status,
        diff_impl=vc.collect_group_git_diff,
        leader_diff_impl=vc.collect_leader_git_diff,
        commit_impl=vc.commit_group_config,
        leader_commit_impl=vc.commit_leader_config,
        deploy_impl=vc.deploy_group_config,
        commit_deploy_impl=vc.commit_and_deploy_group,
        commit_deploy_all_impl=vc.commit_and_deploy_all,
        push_impl=vc.push_config_git,
        job_manager=job_manager,
    )
    ctx = MagicMock(spec=Context)
    ctx.info = AsyncMock()
    try:
        dry_plan = await app.tools["commit_and_deploy_all"](ctx, server="leader_b", product="stream", message="Rollout")
        harness.client.groups.list_async.side_effect = _make_502_api_error()
        accepted = await app.tools["commit_and_deploy_all"](
            ctx,
            server="leader_b",
            product="stream",
            message="Rollout",
            dry_run=False,
            expected_plan_sha256=dry_plan["plan"]["plan_sha256"],
        )
        job_id = str(accepted["job_id"])
        terminal = await _wait_for_job(job_manager, job_id)
        assert terminal["status"] == "failed"
    finally:
        job_manager.close()
    return job_id


async def test_acceptance_manifest_dry_run_and_commit_deploy_all_502_redaction_and_permissions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end acceptance test matching all criteria for HTTP 502 failures with canary secrets."""
    state_dir = tmp_path / ".snc-cribl-mcp"
    db_path = state_dir / "state.sqlite3"
    config_file = _write_manifest_acceptance_fixtures(tmp_path)
    original_config_path = config_module.CONFIG_PATH
    config_module.CONFIG_PATH = config_file
    config_module.clear_config_cache()
    try:
        await _run_manifest_dry_run_against_502(db_path)
        job_id = await _run_commit_deploy_all_against_502(db_path, monkeypatch)

        _assert_sqlite_permissions(state_dir, db_path)

        with closing(sqlite3.connect(db_path)) as conn:
            plan_payloads = [str(r[0]) for r in conn.execute("SELECT payload_json FROM manifest_plans").fetchall()]
            job_errors = [
                str(r[0]) for r in conn.execute("SELECT error_json FROM config_jobs WHERE error_json IS NOT NULL").fetchall()
            ]
            target_details = [str(r[0]) for r in conn.execute("SELECT detail_json FROM config_job_target_details").fetchall()]

        assert plan_payloads
        assert job_errors
        assert target_details
        for raw_json in (*plan_payloads, *job_errors, *target_details):
            _assert_no_canaries(raw_json)

        fresh_manager = VersionControlJobManager(database_path=db_path)
        try:
            restored_job = await fresh_manager.get(job_id=job_id)
            restored_target = await fresh_manager.get(job_id=job_id, target="leader_b")
            assert restored_job["status"] == "failed"
            assert restored_job["error"]["type"] == "APIError"
            assert restored_job["error"]["status_code"] == 502
            assert restored_target["target_detail"]["status"] == "failed"
            assert restored_target["target_detail"]["error"]["type"] == "APIError"
            assert restored_target["target_detail"]["error"]["status_code"] == 502
            _assert_no_canaries(json.dumps(restored_job))
            _assert_no_canaries(json.dumps(restored_target))
        finally:
            fresh_manager.close()
    finally:
        config_module.CONFIG_PATH = original_config_path
        config_module.clear_config_cache()
