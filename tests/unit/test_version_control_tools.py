"""Unit tests for Cribl version-control MCP tool wrappers."""

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import ANY, AsyncMock, MagicMock

import pytest
from cribl_control_plane.models.productscore import ProductsCore
from fastmcp import Client, Context
from fastmcp.exceptions import ToolError

from snc_cribl_mcp.operations import version_control as vc
from snc_cribl_mcp.operations.version_control_jobs import VersionControlJobManager
from snc_cribl_mcp.server import app as mcp_app
from snc_cribl_mcp.tools.version_control import register

pytestmark = pytest.mark.usefixtures("job_servers")


class _FakeApp:
    """Minimal FastMCP stand-in that captures registered version-control tools."""

    def __init__(self) -> None:
        self.tools: dict[str, Callable[..., Awaitable[dict[str, Any]]]] = {}
        self.annotations: dict[str, dict[str, Any] | None] = {}

    def tool(
        self,
        *,
        name: str,
        description: str,
        annotations: dict[str, Any] | None = None,
    ) -> Callable[[Callable[..., Awaitable[dict[str, Any]]]], Callable[..., Awaitable[dict[str, Any]]]]:
        """Capture one tool registration."""

        def _decorator(func: Callable[..., Awaitable[dict[str, Any]]]) -> Callable[..., Awaitable[dict[str, Any]]]:
            assert description
            self.tools[name] = func
            self.annotations[name] = annotations
            return func

        return _decorator


@pytest.fixture
def mock_ctx() -> Context:
    """Return a Context-like mock with async logging."""
    ctx = MagicMock(spec=Context)
    ctx.info = AsyncMock()
    return cast("Context", ctx)


async def _wait_for_job(manager: VersionControlJobManager, job_id: str) -> dict[str, Any]:
    """Wait briefly for one fake mutation job to finish."""
    for _ in range(100):
        snapshot = await manager.get(job_id=job_id)
        if snapshot["status"] in {"completed", "failed"}:
            return snapshot
        await asyncio.sleep(0.01)
    msg = f"Timed out waiting for test job {job_id}."
    raise AssertionError(msg)


async def test_read_tools_forward_status_and_diff_arguments(mock_ctx: Context) -> None:
    """Read-only wrappers should preserve product scope and diff controls."""
    status_impl = AsyncMock(return_value={"targets": []})
    diff_impl = AsyncMock(return_value={"diff": {}})
    leader_diff_impl = AsyncMock(return_value={"scope": "leader"})
    app = _FakeApp()
    register(
        app,  # ty: ignore[invalid-argument-type]
        status_impl=status_impl,
        diff_impl=diff_impl,
        leader_diff_impl=leader_diff_impl,
        leader_commit_impl=AsyncMock(),
        commit_impl=AsyncMock(),
        deploy_impl=AsyncMock(),
        commit_deploy_impl=AsyncMock(),
        commit_deploy_all_impl=AsyncMock(),
        push_impl=AsyncMock(),
        job_manager=VersionControlJobManager(),
    )

    status = await app.tools["get_group_git_status"](mock_ctx, server="prod", product="edge", group="Fleet One")
    diff = await app.tools["get_group_git_diff"](
        mock_ctx,
        group="Fleet One",
        product="edge",
        server="prod",
        compare_to="head",
        filename="local/edge/inputs.yml",
        diff_line_limit=0,
    )
    leader_diff = await app.tools["get_leader_git_diff"](mock_ctx, server="prod", diff_line_limit=0)

    assert status == {"targets": []}
    assert diff == {"diff": {}}
    assert leader_diff == {"scope": "leader"}
    status_impl.assert_awaited_once_with("prod", product="edge", group="Fleet One")
    diff_impl.assert_awaited_once_with(
        "prod",
        product=ProductsCore.EDGE,
        group="Fleet One",
        compare_to="head",
        filename="local/edge/inputs.yml",
        diff_line_limit=0,
        line_offset=0,
    )
    leader_diff_impl.assert_awaited_once_with("prod", diff_line_limit=0, filename="local/cribl/groups.yml", line_offset=0)
    assert app.annotations["get_group_git_status"] == {
        "title": "Get group and fleet Git status",
        "readOnlyHint": True,
        "idempotentHint": True,
    }


async def test_mutation_tools_forward_review_and_workflow_arguments(mock_ctx: Context) -> None:
    """Mutation wrappers should forward plan hashes and workflow switches exactly."""
    commit_impl = AsyncMock(return_value={"status": "committed"})
    deploy_impl = AsyncMock(return_value={"status": "deployed"})
    commit_deploy_impl = AsyncMock(return_value={"status": "deployed"})
    commit_deploy_all_impl = AsyncMock(return_value={"status": "completed"})
    push_impl = AsyncMock(return_value={"status": "pushed"})
    app = _FakeApp()
    job_manager = VersionControlJobManager()
    register(
        app,  # ty: ignore[invalid-argument-type]
        status_impl=AsyncMock(),
        diff_impl=AsyncMock(),
        leader_diff_impl=AsyncMock(),
        leader_commit_impl=AsyncMock(),
        commit_impl=commit_impl,
        deploy_impl=deploy_impl,
        commit_deploy_impl=commit_deploy_impl,
        commit_deploy_all_impl=commit_deploy_all_impl,
        push_impl=push_impl,
        job_manager=job_manager,
    )

    accepted = [
        await app.tools["commit_group_config"](
            mock_ctx,
            group="workers",
            message="Commit",
            product="stream",
            server="prod",
            files=["local/cribl/inputs.yml"],
            effective=False,
            push=True,
            dry_run=False,
            expected_plan_sha256="commit-plan",
        ),
        await app.tools["deploy_group_config"](
            mock_ctx,
            group="workers",
            version="abc123",
            product="stream",
            server="prod",
            push=True,
            dry_run=False,
            expected_plan_sha256="deploy-plan",
        ),
        await app.tools["commit_and_deploy_group"](
            mock_ctx,
            group="fleet",
            message="Rollout",
            product="edge",
            server="prod",
            files=None,
            effective=True,
            push=False,
            dry_run=False,
            expected_plan_sha256="group-plan",
        ),
        await app.tools["commit_and_deploy_all"](
            mock_ctx,
            message="All rollout",
            server="prod",
            product="all",
            effective=True,
            push=True,
            stop_on_error=False,
            dry_run=False,
            expected_plan_sha256="all-plan",
        ),
        await app.tools["push_config_git"](
            mock_ctx,
            server="prod",
            dry_run=False,
            expected_plan_sha256="push-plan",
        ),
    ]
    snapshots = [await _wait_for_job(job_manager, str(item["job_id"])) for item in accepted]

    assert all(item["status"] == "accepted" for item in accepted)
    assert all(item["status"] == "completed" for item in snapshots)
    commit_impl.assert_awaited_once_with(
        "prod",
        product=ProductsCore.STREAM,
        group="workers",
        message="Commit",
        files=["local/cribl/inputs.yml"],
        effective=False,
        push=True,
        dry_run=False,
        expected_plan_sha256="commit-plan",
    )
    deploy_impl.assert_awaited_once_with(
        "prod",
        product=ProductsCore.STREAM,
        group="workers",
        version="abc123",
        push=True,
        dry_run=False,
        expected_plan_sha256="deploy-plan",
    )
    commit_deploy_impl.assert_awaited_once_with(
        "prod",
        product=ProductsCore.EDGE,
        group="fleet",
        message="Rollout",
        files=None,
        effective=True,
        push=False,
        dry_run=False,
        expected_plan_sha256="group-plan",
    )
    commit_deploy_all_impl.assert_awaited_once_with(
        "prod",
        message="All rollout",
        product="all",
        effective=True,
        push=True,
        stop_on_error=False,
        dry_run=False,
        expected_plan_sha256="all-plan",
        event_callback=ANY,
    )
    push_impl.assert_awaited_once_with(
        "prod",
        dry_run=False,
        expected_plan_sha256="push-plan",
    )
    assert app.annotations["commit_and_deploy_all"] == {
        "title": "Commit and deploy all groups and fleets",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
    }
    polled = await app.tools["get_config_deployment_job"](
        mock_ctx,
        job_id=str(accepted[0]["job_id"]),
    )
    assert polled["status"] == "completed"
    assert app.annotations["get_config_deployment_job"] == {
        "title": "Get configuration deployment job",
        "readOnlyHint": True,
        "idempotentHint": True,
    }


async def test_commit_and_deploy_all_pushes_by_default_and_records_the_leader_commit(mock_ctx: Context) -> None:
    """The all-target workflow ends with a push unless told otherwise; its job detail keeps the Leader commit."""
    leader_commit = {"status": "committed", "commit": "abc1234", "file_count": 1, "files": ["local/cribl/groups.yml"]}
    pushes: list[bool] = []

    async def _impl(
        _server: str | None,
        *,
        push: bool,
        dry_run: bool,
        event_callback: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
        **_kwargs: object,
    ) -> dict[str, Any]:
        pushes.append(push)
        if dry_run or event_callback is None:
            return {"status": "planned", "plan": {"plan_sha256": "all-plan"}}
        await event_callback({"event": "planned", "targets": [{"product": "stream", "id": "default"}]})
        await event_callback(
            {"event": "target_complete", "product": "stream", "group": "default", "phase": "deploy", "status": "deployed"}
        )
        await event_callback({"event": "phase", "phase": "leader_commit"})
        await event_callback(
            {
                "event": "finished",
                "status": "completed",
                "summary": {"target_count": 1},
                "errors": [],
                "leader_commit": leader_commit,
                "push": {"requested": True, "status": "pushed"},
            }
        )
        return {"status": "completed"}

    job_manager = VersionControlJobManager()
    app = _FakeApp()
    register(
        app,  # ty: ignore[invalid-argument-type]
        status_impl=AsyncMock(),
        diff_impl=AsyncMock(),
        leader_diff_impl=AsyncMock(),
        leader_commit_impl=AsyncMock(),
        commit_impl=AsyncMock(),
        deploy_impl=AsyncMock(),
        commit_deploy_impl=AsyncMock(),
        commit_deploy_all_impl=_impl,
        push_impl=AsyncMock(),
        job_manager=job_manager,
    )

    planned = await app.tools["commit_and_deploy_all"](mock_ctx, message="All rollout", server="prod")
    assert planned["plan"]["plan_sha256"] == "all-plan"
    accepted = await app.tools["commit_and_deploy_all"](
        mock_ctx, message="All rollout", server="prod", dry_run=False, expected_plan_sha256="all-plan"
    )
    await _wait_for_job(job_manager, str(accepted["job_id"]))
    assert pushes == [True, True]

    detail = await app.tools["get_config_deployment_job"](mock_ctx, job_id=str(accepted["job_id"]), target="prod")
    assert detail["target_detail"]["status"] == "completed"
    assert detail["target_detail"]["leader_commit"] == leader_commit
    assert detail["target_detail"]["push"] == {"requested": True, "status": "pushed"}
    assert detail["progress"]["current_phase"] == "leader_commit"


async def test_mutation_dry_run_returns_plan_inline_without_creating_job(mock_ctx: Context) -> None:
    """Planning should remain synchronous so its digest is available for review."""
    commit_impl = AsyncMock(return_value={"status": "planned", "plan": {"plan_sha256": "review"}})
    job_manager = VersionControlJobManager()
    app = _FakeApp()
    register(
        app,  # ty: ignore[invalid-argument-type]
        status_impl=AsyncMock(),
        diff_impl=AsyncMock(),
        leader_diff_impl=AsyncMock(),
        leader_commit_impl=AsyncMock(),
        commit_impl=commit_impl,
        deploy_impl=AsyncMock(),
        commit_deploy_impl=AsyncMock(),
        commit_deploy_all_impl=AsyncMock(),
        push_impl=AsyncMock(),
        job_manager=job_manager,
    )

    result = await app.tools["commit_group_config"](
        mock_ctx,
        group="workers",
        message="Review",
    )

    assert result["plan"]["plan_sha256"] == "review"
    assert (await job_manager.get())["count"] == 0
    commit_impl.assert_awaited_once_with(
        None,
        product=ProductsCore.STREAM,
        group="workers",
        message="Review",
        files=None,
        effective=True,
        push=False,
        dry_run=True,
        expected_plan_sha256=None,
    )


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        (
            "get_group_git_diff",
            {"server": "mock", "product": "stream", "group": "default", "filename": "../../local/cribl/groups.yml"},
        ),
        (
            "get_group_git_diff",
            {"server": "mock", "product": "stream", "group": "default", "filename": "*"},
        ),
        (
            "get_group_git_diff",
            {"server": "mock", "product": "stream", "group": "default", "filename": "--stat"},
        ),
        (
            "commit_group_config",
            {
                "server": "mock",
                "product": "stream",
                "group": "default",
                "message": "inert-test-commit",
                "files": ["../../local/cribl/groups.yml", "*", "--all"],
                "dry_run": True,
            },
        ),
        (
            "commit_group_config",
            {
                "server": "mock",
                "product": "stream",
                "group": "default",
                "message": "inert-test-commit",
                "files": ["../../local/cribl/groups.yml", "*", "--all"],
                "dry_run": False,
                "expected_plan_sha256": "dummy",
            },
        ),
        (
            "commit_and_deploy_group",
            {
                "server": "mock",
                "product": "stream",
                "group": "default",
                "message": "inert-test-commit-deploy",
                "files": ["../../local/cribl/groups.yml", "*"],
                "dry_run": True,
            },
        ),
        (
            "commit_and_deploy_group",
            {
                "server": "mock",
                "product": "stream",
                "group": "default",
                "message": "inert-test-commit-deploy",
                "files": ["../../local/cribl/groups.yml", "*", "--all"],
                "dry_run": False,
                "expected_plan_sha256": "dummy",
            },
        ),
        (
            "get_leader_git_diff",
            {"server": "mock", "filename": "--stat"},
        ),
        (
            "get_leader_git_diff",
            {"server": "mock", "filename": "local/cribl/auth/users.json"},
        ),
        (
            "get_leader_git_diff",
            {"server": "mock", "filename": "local/cribl/secrets.yml"},
        ),
        (
            "get_leader_git_diff",
            {"server": "mock", "filename": "local/cribl/git.yml"},
        ),
        (
            "get_leader_git_diff",
            {"server": "mock", "filename": "local/cribl/certs/server.key"},
        ),
        (
            "get_leader_git_diff",
            {"server": "mock", "filename": "local/cribl/certs/server.pem"},
        ),
    ],
)
async def test_mcp_version_control_tools_reject_unsafe_git_paths(
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
    arguments: dict[str, Any],
) -> None:
    """FastMCP tool calls must reject traversal, globs, Git flags, and sensitive Leader paths before connecting."""
    connect_mock = MagicMock(side_effect=AssertionError("connect_to_server must not be called"))
    monkeypatch.setattr(vc, "connect_to_server", connect_mock)

    async with Client(mcp_app) as client:
        with pytest.raises(ToolError):
            await client.call_tool(tool_name, arguments)
    connect_mock.assert_not_called()


async def test_fastmcp_git_diff_tools_block_sensitive_leader_path_and_redact_group_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end FastMCP client check confirms Leader auth files are blocked and group diff secrets are redacted."""
    leader_canary = "CANARY_LEADER_SECRET_TOKEN_8f3a2c"
    group_canary = "CANARY_GROUP_API_KEY_9d1e4b"

    group_response = SimpleNamespace(
        items=[
            SimpleNamespace(
                model_dump=lambda **_: {
                    "id": "default",
                    "name": "default",
                    "type": "stream",
                    "configVersion": "abc1234",
                    "git": {"commit": "abc1234", "localChanges": 1},
                    "workerCount": 1,
                    "deployingWorkerCount": 0,
                    "incompatibleWorkerCount": 0,
                }
            )
        ]
    )
    fake_client = MagicMock()
    fake_client.groups.list_async = AsyncMock(return_value=group_response)
    fake_client.groups.get_async = AsyncMock(return_value=group_response)
    fake_client.versions.commits.list_async = AsyncMock(
        return_value=SimpleNamespace(items=[SimpleNamespace(model_dump=lambda **_: {"hash": "abc1234"})])
    )
    fake_client.versions.statuses.get_async = AsyncMock(
        return_value=SimpleNamespace(
            items=[
                SimpleNamespace(
                    model_dump=lambda **_: {
                        "ahead": 0,
                        "behind": 0,
                        "conflicted": [],
                        "created": [],
                        "current": "main",
                        "deleted": [],
                        "files": [{"path": "local/cribl/outputs.yml", "index": "M", "working_dir": "M"}],
                        "modified": ["local/cribl/outputs.yml"],
                        "not_added": [],
                        "renamed": [],
                        "staged": [],
                    }
                )
            ]
        )
    )
    fake_client.versions.commits.diff_async = AsyncMock(
        return_value=SimpleNamespace(
            items=[
                SimpleNamespace(
                    model_dump=lambda **_: {
                        "diffJson": [
                            {
                                "addedLines": 2,
                                "deletedLines": 0,
                                "isBinary": False,
                                "isCombined": False,
                                "isGitDiff": True,
                                "isTooBig": False,
                                "language": "yaml",
                                "newName": "local/cribl/outputs.yml",
                                "oldName": "local/cribl/outputs.yml",
                                "blocks": [
                                    {
                                        "header": "@@ -1,0 +1,2 @@",
                                        "newStartLine": 1,
                                        "oldStartLine": 1,
                                        "lines": [
                                            {"content": "+  id: dest_1", "type": "insert", "oldNumber": None, "newNumber": 1},
                                            {
                                                "content": f"+  apiKey: {group_canary}",
                                                "type": "insert",
                                                "oldNumber": None,
                                                "newNumber": 2,
                                            },
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                )
            ]
        )
    )

    @asynccontextmanager
    async def _fake_connect(_server: str | None) -> AsyncGenerator[SimpleNamespace]:
        yield SimpleNamespace(
            server_name="mock_leader",
            config=SimpleNamespace(base_url_str="https://mock.example.test/api/v1", timeout_ms=5000),
            client=fake_client,
        )

    monkeypatch.setattr(vc, "connect_to_server", _fake_connect)

    async with Client(mcp_app) as client:
        with pytest.raises(ToolError, match="Sensitive Leader auth, secrets, and credential files"):
            await client.call_tool(
                "get_leader_git_diff",
                {"server": "mock_leader", "filename": "local/cribl/auth/users.json"},
            )
        assert leader_canary not in str(fake_client.versions.commits.diff_async.call_args_list)

        group_res = await client.call_tool(
            "get_group_git_diff",
            {"server": "mock_leader", "product": "stream", "group": "default", "filename": "local/cribl/outputs.yml"},
        )
        group_text = str(group_res)
        assert group_canary not in group_text
        assert "[REDACTED]" in group_text
        assert "dest_1" in group_text


async def test_get_config_deployment_job_schema_guides_configured_leader_target() -> None:
    """MCP tool and target parameter descriptions must guide callers to use the configured Leader name."""
    async with Client(mcp_app) as client:
        tools = await client.list_tools()

    job_tool = next(tool for tool in tools if tool.name == "get_config_deployment_job")
    tool_description = job_tool.description or ""
    target_schema = job_tool.input_schema["properties"]["target"]
    target_description = str(target_schema.get("description", ""))

    for text in (tool_description, target_description):
        assert "'default'" not in text
        assert "configured Leader" in text
        assert "'edge:<fleet-id>'" in text
        assert "'stream:<group-id>'" in text
