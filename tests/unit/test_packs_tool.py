"""Unit tests for Pack MCP tool wrappers."""

import asyncio
import socket
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Client, Context, FastMCP
from pytest_httpx import HTTPXMock

from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.operations import packs as packs_ops
from snc_cribl_mcp.tools.packs import register as register_pack_tools


class _FakeApp:
    """Minimal stand-in for FastMCP app to capture registered tools."""

    def __init__(self) -> None:
        self.tools: dict[str, Callable[..., Awaitable[dict[str, Any]]]] = {}
        self.annotations: dict[str, dict[str, Any] | None] = {}
        self.descriptions: dict[str, str] = {}

    def tool(
        self,
        *,
        name: str,
        description: str,
        annotations: dict[str, Any] | None = None,
    ) -> Callable[[Callable[..., Awaitable[dict[str, Any]]]], Callable[..., Awaitable[dict[str, Any]]]]:
        """Register a tool by name and return a decorator that captures the function."""

        def _decorator(func: Callable[..., Awaitable[dict[str, Any]]]) -> Callable[..., Awaitable[dict[str, Any]]]:
            self.descriptions[name] = description
            self.tools[name] = func
            self.annotations[name] = annotations
            return func

        return _decorator


def _counted_response(*items: dict[str, Any], count: int | None = None) -> MagicMock:
    """Build a fake SDK counted response with serializable model items."""
    models: list[MagicMock] = []
    for item in items:
        model = MagicMock()
        model.model_dump.return_value = item
        models.append(model)

    response = MagicMock()
    response.items = models
    response.count = len(items) if count is None else count
    return response


def _single_response(payload: dict[str, Any]) -> MagicMock:
    """Build a fake SDK single-object response."""
    response = MagicMock()
    response.model_dump.return_value = payload
    return response


@pytest.fixture
def mock_ctx() -> Context:
    """Return a Context-like AsyncMock for tool logging."""
    ctx = MagicMock(spec=Context)
    ctx.info = AsyncMock()
    return cast("Context", ctx)


@pytest.fixture
def deps(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Return dependencies with a fake Pack-capable client."""
    monkeypatch.setattr(
        packs_ops.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    config = CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
    )
    security = Security(bearer_auth="test-token")
    token_manager = SimpleNamespace(get_security=AsyncMock(return_value=security))

    client = MagicMock()
    client.packs.list_async = AsyncMock(return_value=_counted_response({"id": "cribl-okta", "source": "git+repo"}))
    client.packs.get_async = AsyncMock(return_value=_counted_response({"id": "cribl-okta", "source": "git+repo"}))
    client.packs.sources.list_async = AsyncMock(return_value=_counted_response())
    client.packs.sources.get_async = AsyncMock(return_value=_counted_response({"id": "in_http", "type": "http"}))
    client.packs.destinations.list_async = AsyncMock(return_value=_counted_response())
    client.packs.destinations.get_async = AsyncMock(return_value=_counted_response({"id": "devnull", "type": "devnull"}))
    client.packs.pipelines.list_async = AsyncMock(return_value=_counted_response())
    client.packs.pipelines.get_async = AsyncMock(return_value=_counted_response({"id": "main"}))
    client.packs.routes.list_async = AsyncMock(return_value=_counted_response())
    client.packs.routes.get_async = AsyncMock(return_value=_counted_response({"id": "default"}))
    client.packs.install_async = AsyncMock(return_value=_counted_response({"id": "cribl-duo", "source": "git+repo"}))
    client.packs.upload_async = AsyncMock(return_value=_single_response({"source": "uploaded.crbl"}))
    client.packs.update_async = AsyncMock(return_value=_counted_response({"id": "cribl-duo", "source": "git+repo"}))
    client.packs.delete_async = AsyncMock(return_value=_counted_response({"id": "cribl-duo", "source": "git+repo"}))
    async_client = MagicMock(spec=httpx.AsyncClient)
    async_client.get = AsyncMock(
        return_value=httpx.Response(
            200,
            json={"count": 0, "items": []},
            request=httpx.Request("GET", "https://cribl.example.com/api/v1/m/worker-main/p/cribl-okta/system/lookups"),
        )
    )

    async def pipeline_request(method: str, url: str, **kwargs: object) -> httpx.Response:
        assert method == "GET"
        items = [{"id": "main"}] if url.endswith("/pipelines/main") else []
        return httpx.Response(200, json={"count": len(items), "items": items}, request=httpx.Request(method, url))

    async_client.request = AsyncMock(side_effect=pipeline_request)
    client.sdk_configuration = MagicMock(server_url=config.base_url_str, async_client=async_client, security=security)
    group_model = MagicMock()
    group_model.model_dump.return_value = {"id": "worker-main", "name": "Main Workers"}
    client.groups.list_async = AsyncMock(return_value=MagicMock(items=[group_model]))

    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=client)
    cm.__aexit__ = AsyncMock(return_value=None)

    return SimpleNamespace(
        resolve_config=MagicMock(return_value=config),
        get_token_manager=MagicMock(return_value=token_manager),
        create_cp=MagicMock(return_value=cm),
        client=client,
        token_manager=token_manager,
        config=config,
    )


async def test_pack_tools_register_with_expected_annotations(deps: SimpleNamespace) -> None:
    """All Pack tools should be registered with read-only hints matching behavior."""
    app = _FakeApp()

    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    assert set(app.tools) == {
        "list_packs",
        "get_pack",
        "install_pack",
        "upload_pack",
        "update_pack",
        "delete_pack",
    }
    assert app.annotations["list_packs"] == {"title": "List Packs", "readOnlyHint": True, "idempotentHint": True}
    assert app.annotations["get_pack"] == {"title": "Get Pack", "readOnlyHint": True, "idempotentHint": True}
    assert app.annotations["install_pack"] == {
        "title": "Install Pack",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
    }
    assert app.annotations["upload_pack"] == {
        "title": "Upload Pack",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
    }
    assert app.annotations["update_pack"] == {
        "title": "Upgrade Pack",
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
    }
    assert app.annotations["delete_pack"] == {
        "title": "Uninstall Pack",
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
    }


async def test_list_packs_tool_resolves_server_and_wraps_response(
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """list_packs should resolve per-request config and return standard metadata."""
    app = _FakeApp()
    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    result = await app.tools["list_packs"](mock_ctx, server="prod", with_="inputs")

    deps.resolve_config.assert_called_once_with("prod")
    deps.get_token_manager.assert_called_once_with(deps.config)
    deps.token_manager.get_security.assert_awaited_once()
    deps.create_cp.assert_called_once_with(deps.config, security=Security(bearer_auth="test-token"))
    deps.client.packs.list_async.assert_awaited_once_with(with_="inputs", timeout_ms=10000)
    assert result["base_url"] == "https://cribl.example.com/api/v1"
    assert result["packs"]["items"] == [{"id": "cribl-okta", "source": "git+repo"}]


async def test_list_packs_tool_supports_distributed_group_scope(
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """list_packs should resolve product and group selectors into a group-scoped SDK server_url."""
    app = _FakeApp()
    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    result = await app.tools["list_packs"](
        mock_ctx,
        product="stream",
        group="Main Workers",
    )

    deps.client.groups.list_async.assert_awaited_once_with(product=ProductsCore.STREAM, timeout_ms=10000)
    deps.client.packs.list_async.assert_awaited_once_with(
        with_=None,
        timeout_ms=10000,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    assert result["scope"] == {
        "product": "stream",
        "group_selector": "Main Workers",
        "group_id": "worker-main",
        "matched_by": "name",
        "group_name": "Main Workers",
        "group_description": None,
    }


async def test_pack_mutation_tools_forward_arguments(
    deps: SimpleNamespace,
    mock_ctx: Context,
    tmp_path: Path,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutating Pack tools should forward validated tool arguments and stage allowlisted https:// archives."""
    pack_file = tmp_path / "uploaded.crbl"
    pack_file.write_bytes(b"pack")
    remote_url = "https://example.com/cribl-duo.crbl"
    monkeypatch.setattr(
        packs_ops.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.10", port))],
    )
    httpx_mock.add_response(url="https://198.51.100.10/cribl-duo.crbl", content=b"remote-pack-bytes")
    deps.config = CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
        allow_custom_pack_functions=True,
        allowed_pack_source_hosts=("example.com",),
        pack_upload_dir=tmp_path,
    )
    deps.resolve_config.return_value = deps.config
    app = _FakeApp()
    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    install_result = await app.tools["install_pack"](mock_ctx, request={"source": "uploaded.crbl"})
    upload_result = await app.tools["upload_pack"](mock_ctx, file_path=str(pack_file))
    update_result = await app.tools["update_pack"](
        mock_ctx,
        pack_id="cribl-duo",
        source=remote_url,
        allow_custom_functions=True,
    )
    delete_result = await app.tools["delete_pack"](mock_ctx, pack_id="cribl-duo")

    deps.client.packs.install_async.assert_awaited_once_with(
        request={"source": "uploaded.crbl", "allow_custom_functions": False},
        timeout_ms=10000,
    )
    assert deps.client.packs.upload_async.await_count == 2
    deps.client.packs.update_async.assert_awaited_once_with(
        id="cribl-duo",
        source="uploaded.crbl",
        allow_custom_functions=True,
        timeout_ms=10000,
    )
    deps.client.packs.delete_async.assert_awaited_once_with(id="cribl-duo", timeout_ms=10000)
    assert install_result["install"]["items"] == [{"id": "cribl-duo", "source": "git+repo"}]
    assert upload_result["upload"] == {"status": "ok", "source": "uploaded.crbl"}
    assert update_result["update"]["items"] == [{"id": "cribl-duo", "source": "git+repo"}]
    assert delete_result["delete"]["items"] == [{"id": "cribl-duo", "source": "git+repo"}]


async def test_pack_mutation_tools_support_distributed_group_scope(
    deps: SimpleNamespace,
    mock_ctx: Context,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutating Pack tools should forward resolved group-scoped server URLs."""
    remote_url = "https://example.com/cribl-duo.crbl"
    monkeypatch.setattr(
        packs_ops.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.10", port))],
    )
    httpx_mock.add_response(url="https://198.51.100.10/cribl-duo.crbl", content=b"remote-pack-bytes")
    deps.config = CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
        allow_custom_pack_functions=True,
        allowed_pack_source_hosts=("example.com",),
    )
    deps.resolve_config.return_value = deps.config
    app = _FakeApp()
    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    update_result = await app.tools["update_pack"](
        mock_ctx,
        pack_id="cribl-duo",
        source=remote_url,
        product="stream",
        group="Main Workers",
        allow_custom_functions=True,
    )
    delete_result = await app.tools["delete_pack"](
        mock_ctx,
        pack_id="cribl-duo",
        product="stream",
        group="Main Workers",
    )

    assert deps.client.groups.list_async.await_count == 2
    for await_args in deps.client.groups.list_async.await_args_list:
        assert await_args.kwargs == {"product": ProductsCore.STREAM, "timeout_ms": 10000}
    deps.client.packs.upload_async.assert_awaited_once_with(
        filename="cribl-duo.crbl",
        request_body=b"remote-pack-bytes",
        timeout_ms=10000,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    deps.client.packs.update_async.assert_awaited_once_with(
        id="cribl-duo",
        source="uploaded.crbl",
        allow_custom_functions=True,
        timeout_ms=10000,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    deps.client.packs.delete_async.assert_awaited_once_with(
        id="cribl-duo",
        timeout_ms=10000,
        server_url="https://cribl.example.com/api/v1/m/worker-main",
    )
    assert update_result["scope"]["group_id"] == "worker-main"
    assert delete_result["scope"]["group_id"] == "worker-main"


async def test_get_pack_schema_advertises_only_pack_content(deps: SimpleNamespace) -> None:
    """The registered FastMCP schema must agree with the actual Pack category registry."""
    app = FastMCP("test-pack-kinds")
    register_pack_tools(app, deps=deps)
    async with Client(app) as client:
        tool = next(tool for tool in await client.list_tools() if tool.name == "get_pack")
        properties = tool.input_schema["properties"]
        kinds = next(choice["enum"] for choice in properties["kind"]["anyOf"] if "enum" in choice)
        assert set(kinds) == {"sources", "destinations", "pipelines", "routes", "knowledge", *packs_ops._KNOWLEDGE_ENDPOINTS}
        assert "settings" not in (tool.description or "").lower()
        assert all("settings" not in prop["description"].lower() for prop in properties.values())
        for kind in ("settings", "settings.conf", "knowledge.appscope_configs"):
            rejected = await client.call_tool("get_pack", {"pack_id": "demo", "kind": kind}, raise_on_error=False)
            assert rejected.is_error
    deps.resolve_config.assert_not_called()


async def test_get_pack_tool_returns_singular_section(deps: SimpleNamespace, mock_ctx: Context) -> None:
    """get_pack should wrap the new Pack content summary under a singular section."""
    app = _FakeApp()
    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    result = await app.tools["get_pack"](mock_ctx, pack_id="cribl-okta")

    deps.client.packs.get_async.assert_awaited_once_with(id="cribl-okta", timeout_ms=10000)
    assert result["pack"]["metadata"]["items"] == [{"id": "cribl-okta", "source": "git+repo"}]
    assert result["pack"]["sections"]["sources"]["total_count"] == 0


async def test_get_pack_tool_forwards_detail_arguments(deps: SimpleNamespace, mock_ctx: Context) -> None:
    """get_pack should forward kind, object_id, and detail to the operation layer."""
    app = _FakeApp()
    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    result = await app.tools["get_pack"](
        mock_ctx,
        pack_id="cribl-okta",
        kind="pipelines",
        object_id="main",
        detail="full",
    )

    request_args = deps.client.sdk_configuration.async_client.request.await_args
    assert request_args.args == ("GET", "https://cribl.example.com/api/v1/p/cribl-okta/pipelines/main")
    assert result["pack"]["objects"]["items"][0]["payload"]["id"] == "main"


async def test_get_pack_tool_reports_validation_error_for_aggregate_cursor(
    deps: SimpleNamespace,
    mock_ctx: Context,
) -> None:
    """get_pack should surface operation validation errors in the standard tool envelope."""
    app = _FakeApp()
    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    result = await app.tools["get_pack"](mock_ctx, pack_id="cribl-okta", cursor="1")

    assert result["pack"]["status"] == "validation_error"
    assert "cursor and limit" in result["pack"]["message"]


async def test_pack_tool_rejects_product_without_group(deps: SimpleNamespace, mock_ctx: Context) -> None:
    """Pack tools should fail fast when product is supplied without distributed group scope."""
    app = _FakeApp()
    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    result = await app.tools["list_packs"](mock_ctx, product="edge")

    assert result["packs"]["status"] == "validation_error"
    assert "product is only used when group is provided" in result["packs"]["message"]
    deps.client.packs.list_async.assert_not_awaited()


async def test_pack_tool_descriptions_document_enforced_source_and_custom_function_rules(
    deps: SimpleNamespace,
) -> None:
    """install_pack and update_pack descriptions should document the enforced security rules."""
    app = _FakeApp()
    register_pack_tools(app, deps=deps)  # ty: ignore[invalid-argument-type]

    for name in ("install_pack", "update_pack"):
        description = app.descriptions[name]
        assert "https://" in description
        assert "git+https://" in description
        assert "allowed_pack_source_hosts" in description
        assert "upload_pack" in description
        assert "allow_custom_pack_functions = true" in description


async def test_install_and_update_pack_reject_disallowed_sources_without_contacting_leader(
    deps: SimpleNamespace,
) -> None:
    """Disallowed and unallowlisted remote Pack sources must return validation_error with zero leader requests."""
    app = FastMCP("test-packs")
    register_pack_tools(app, deps=deps)

    async with Client(app) as client:
        install_result = await client.call_tool(
            "install_pack",
            {
                "server": "local",
                "request": {
                    "source": "http://169.254.169.254/latest/meta-data/inert-pack.crbl",
                    "allowCustomFunctions": True,
                },
            },
        )
        update_result = await client.call_tool(
            "update_pack",
            {
                "server": "local",
                "pack_id": "inert-pack",
                "source": "file:///tmp/inert-pack.crbl",
                "allow_custom_functions": True,
            },
        )
        loopback_result = await client.call_tool(
            "install_pack",
            {
                "server": "local",
                "request": {"source": "https://127.0.0.1:9999/inert-pack.crbl"},
            },
        )
        unallowlisted_install_result = await client.call_tool(
            "install_pack",
            {
                "server": "local",
                "request": {"id": "demo-pack", "source": "https://rebind.example.test/redirect-to-internal.crbl"},
            },
        )
        unallowlisted_update_result = await client.call_tool(
            "update_pack",
            {
                "server": "local",
                "pack_id": "demo-pack",
                "source": "https://rebind.example.test/redirect-to-internal.crbl",
            },
        )
        unallowlisted_git_result = await client.call_tool(
            "install_pack",
            {
                "server": "local",
                "request": {"source": "git+https://github.com/criblpacks/cribl-duo-rest-io"},
            },
        )
        custom_fn_result = await client.call_tool(
            "install_pack",
            {
                "server": "local",
                "request": {"source": "uploaded.crbl", "allowCustomFunctions": True},
            },
        )

    assert cast("dict[str, Any]", install_result.data)["install"]["status"] == "validation_error"
    assert cast("dict[str, Any]", update_result.data)["update"]["status"] == "validation_error"
    assert cast("dict[str, Any]", loopback_result.data)["install"]["status"] == "validation_error"
    assert cast("dict[str, Any]", unallowlisted_install_result.data)["install"]["status"] == "validation_error"
    assert cast("dict[str, Any]", unallowlisted_update_result.data)["update"]["status"] == "validation_error"
    assert cast("dict[str, Any]", unallowlisted_git_result.data)["install"]["status"] == "validation_error"
    assert cast("dict[str, Any]", custom_fn_result.data)["install"]["status"] == "validation_error"
    deps.token_manager.get_security.assert_not_awaited()
    deps.create_cp.assert_not_called()
    deps.client.packs.upload_async.assert_not_awaited()
    deps.client.packs.install_async.assert_not_awaited()
    deps.client.packs.update_async.assert_not_awaited()


async def test_install_and_update_pack_block_redirects_from_allowlisted_hosts(
    deps: SimpleNamespace,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Allowlisted https:// Pack sources that return HTTP 30x redirects must return validation_error."""
    redirect_url = "https://artifacts.internal.local/redirect-to-internal.crbl"
    monkeypatch.setattr(
        packs_ops.socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.1.5", port))],
    )
    httpx_mock.add_response(
        url="https://10.20.1.5/redirect-to-internal.crbl",
        status_code=302,
        headers={"Location": "http://169.254.169.254/latest/meta-data/"},
    )
    httpx_mock.add_response(
        url="https://10.20.1.5/redirect-to-internal.crbl",
        status_code=302,
        headers={"Location": "http://169.254.169.254/latest/meta-data/"},
    )
    deps.config = CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
        allowed_pack_source_hosts=("artifacts.internal.local",),
    )
    deps.resolve_config.return_value = deps.config
    app = FastMCP("test-packs-redirect")
    register_pack_tools(app, deps=deps)

    async with Client(app) as client:
        install_result = await client.call_tool(
            "install_pack",
            {"server": "local", "request": {"id": "demo-pack", "source": redirect_url}},
        )
        update_result = await client.call_tool(
            "update_pack",
            {"server": "local", "pack_id": "demo-pack", "source": redirect_url},
        )

    assert cast("dict[str, Any]", install_result.data)["install"]["status"] == "validation_error"
    assert "redirect" in cast("dict[str, Any]", install_result.data)["install"]["message"]
    assert cast("dict[str, Any]", update_result.data)["update"]["status"] == "validation_error"
    assert "redirect" in cast("dict[str, Any]", update_result.data)["update"]["message"]
    deps.client.packs.upload_async.assert_not_awaited()
    deps.client.packs.install_async.assert_not_awaited()
    deps.client.packs.update_async.assert_not_awaited()


async def test_upload_pack_tool_rejects_traversal_symlinks_oversized_and_unconfigured(
    deps: SimpleNamespace,
    tmp_path: Path,
) -> None:
    """upload_pack must confine reads to pack_upload_dir, reject symlinks/oversized files, and allow valid .crbl files."""
    allowed_dir = tmp_path / "allowed"
    outside_dir = tmp_path / "outside"
    allowed_dir.mkdir()
    outside_dir.mkdir()

    (outside_dir / "inert-canary.crbl").write_bytes(b"canary")
    outside_target = outside_dir / "inert-target.txt"
    outside_target.write_text("inert-secret", encoding="utf-8")
    (allowed_dir / "inert-link.crbl").symlink_to(outside_target)
    (allowed_dir / "oversized.crbl").write_bytes(b"123456789")
    (allowed_dir / "valid.crbl").write_bytes(b"ok")

    app = FastMCP("test-upload-packs")
    register_pack_tools(app, deps=deps)

    async with Client(app) as client:
        unconfigured_res = await client.call_tool("upload_pack", {"file_path": "valid.crbl", "server": "local"})

        deps.config = CriblConfig(
            url="https://cribl.example.com/api/v1",
            username="user",
            password="pass",
            pack_upload_dir=allowed_dir,
            max_pack_upload_bytes=8,
        )
        deps.resolve_config.return_value = deps.config

        traversal_res = await client.call_tool(
            "upload_pack",
            {"file_path": "../outside/inert-canary.crbl", "server": "local"},
        )
        symlink_res = await client.call_tool(
            "upload_pack",
            {"file_path": "inert-link.crbl", "server": "local"},
        )
        oversized_res = await client.call_tool(
            "upload_pack",
            {"file_path": "oversized.crbl", "server": "local"},
        )

        deps.token_manager.get_security.assert_not_awaited()
        deps.create_cp.assert_not_called()
        deps.client.packs.upload_async.assert_not_awaited()

        valid_res = await client.call_tool(
            "upload_pack",
            {"file_path": "valid.crbl", "server": "local"},
        )

    assert cast("dict[str, Any]", unconfigured_res.data)["upload"]["status"] == "validation_error"
    assert cast("dict[str, Any]", traversal_res.data)["upload"]["status"] == "validation_error"
    assert str(outside_dir) not in cast("dict[str, Any]", traversal_res.data)["upload"]["message"]
    assert cast("dict[str, Any]", symlink_res.data)["upload"]["status"] == "validation_error"
    assert cast("dict[str, Any]", oversized_res.data)["upload"]["status"] == "validation_error"
    assert cast("dict[str, Any]", valid_res.data)["upload"] == {"status": "ok", "source": "uploaded.crbl"}
    deps.client.packs.upload_async.assert_awaited_once_with(
        filename="valid.crbl",
        request_body=b"ok",
        timeout_ms=10000,
    )


async def test_install_and_update_pack_tools_offload_dns_and_validate_once(
    deps: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """install_pack and update_pack tools must offload CIDR DNS and validate each request once."""
    deps.config = CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
        allowed_pack_source_hosts=("10.20.0.0/16",),
    )
    deps.resolve_config.return_value = deps.config
    url = "https://artifacts.example/pack.crbl"
    dns_calls = 0

    def _slow_getaddrinfo(_host: str, port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        nonlocal dns_calls
        dns_calls += 1
        time.sleep(0.1)
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.20.1.5", port))]

    async def _fake_stage(*_args: object, **_kwargs: object) -> tuple[str, None]:
        return "staged-pack.crbl", None

    monkeypatch.setattr(packs_ops.socket, "getaddrinfo", _slow_getaddrinfo)
    monkeypatch.setattr(packs_ops, "_stage_remote_https_pack", _fake_stage)

    app = FastMCP("test-packs-async-dns")
    register_pack_tools(app, deps=deps)

    ticks = 0
    stop = asyncio.Event()

    async def _heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    async with Client(app) as client:
        hb_task = asyncio.create_task(_heartbeat())
        try:
            install_res = await client.call_tool(
                "install_pack",
                {"server": "local", "request": {"id": "demo-pack", "source": url}},
            )
            install_dns_calls = dns_calls
            update_res = await client.call_tool(
                "update_pack",
                {"server": "local", "pack_id": "demo-pack", "source": url},
            )
            total_dns_calls = dns_calls
        finally:
            stop.set()
            await hb_task

    assert cast("dict[str, Any]", install_res.data)["install"]["status"] == "ok"
    assert cast("dict[str, Any]", update_res.data)["update"]["status"] == "ok"
    assert install_dns_calls == 1
    assert total_dns_calls == 2
    assert ticks >= 8


async def test_install_pack_tool_cidr_rejection_offloads_dns_without_token_acquisition(
    deps: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rejected CIDR-allowlisted hostnames must resolve off the event loop before token acquisition."""
    deps.config = CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
        allowed_pack_source_hosts=("10.20.0.0/16",),
    )
    deps.resolve_config.return_value = deps.config
    dns_calls = 0

    def _slow_disallowed_dns(_host: str, port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        nonlocal dns_calls
        dns_calls += 1
        time.sleep(0.1)
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("169.254.169.254", port))]

    monkeypatch.setattr(packs_ops.socket, "getaddrinfo", _slow_disallowed_dns)

    app = FastMCP("test-packs-async-reject")
    register_pack_tools(app, deps=deps)

    ticks = 0
    stop = asyncio.Event()

    async def _heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    async with Client(app) as client:
        hb_task = asyncio.create_task(_heartbeat())
        try:
            result = await client.call_tool(
                "install_pack",
                {"server": "local", "request": {"id": "demo-pack", "source": "https://blocked.example/pack.crbl"}},
            )
        finally:
            stop.set()
            await hb_task

    assert cast("dict[str, Any]", result.data)["install"]["status"] == "validation_error"
    assert "not in allowed_pack_source_hosts" in cast("dict[str, Any]", result.data)["install"]["message"]
    assert dns_calls == 1
    assert ticks >= 4
    deps.token_manager.get_security.assert_not_awaited()
    deps.create_cp.assert_not_called()
