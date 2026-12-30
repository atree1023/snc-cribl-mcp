"""Explicit review hints for SDK calls, direct HTTP and shared MCP workflows.

Keep method-specific. A new DELETE on a collection does not imply that its
read-only list tool can delete anything. These are inspection starting points.
"""

import ast
import re
from dataclasses import dataclass

from .inputs import ROOT

_SOURCE = ROOT / "src/snc_cribl_mcp"
_LOCAL_TOOLS = {"get_config_deployment_job", "write_manifest", "delete_manifest"}
_COPY = {"copy_resource_config", "replicate_group_config", "replicate_config_manifest"}
_COMPARE = _COPY | {"validate_resource_sync", "validate_config_objects", "validate_group_config", "validate_config_manifest"}
_MANIFEST = {
    "replicate_config_manifest",
    "validate_config_manifest",
    "check_manifest_receipt_validity",
    "commit_and_deploy_manifest",
}
_DEPLOY = {"deploy_group_config", "commit_and_deploy_group", "commit_and_deploy_all", "commit_and_deploy_manifest"}
_COMMIT = _DEPLOY | {"commit_group_config", "commit_leader_config"}
_GIT = (
    _COMMIT
    | _MANIFEST
    | {
        "get_group_git_status",
        "get_group_git_diff",
        "get_leader_git_diff",
        "get_manifest_git_status",
        "create_edge_fleet",
        "replicate_fleet_mapping_ruleset",
        "push_config_git",
    }
)
_PACK = {"list_packs", "get_pack", "upload_pack", "install_pack", "update_pack", "delete_pack"}


@dataclass(frozen=True, slots=True)
class Review:
    """Local ownership and the smallest useful test selection for a route family."""

    area: str
    transport: str
    tools: list[str]
    modules: list[str]
    tests: list[str]
    check: str


def _review(area: str, transport: str, tools: set[str], modules: str, tests: str, check: str) -> Review:
    paths = [name if "/" in name else f"operations/{name}" for name in modules.split()]
    return Review(
        area,
        transport,
        sorted(tools),
        [f"src/snc_cribl_mcp/{p}.py" for p in paths],
        [f"tests/unit/test_{t}.py" for t in tests.split()],
        check,
    )


def _config_routes() -> dict[str, Review]:
    result: dict[str, Review] = {}
    for kind, endpoint, modules, tests in (
        ("sources", "/system/inputs", "sources lossless_api", "sources connector_api sdk_contracts"),
        ("destinations", "/system/outputs", "destinations lossless_api", "destinations connector_api sdk_contracts"),
        ("pipelines", "/pipelines", "pipelines pipeline_api lossless_api", "pipelines pipeline_api"),
        ("routes", "/routes", "routes common", "routes"),
        ("breakers", "/lib/breakers", "breakers common", "breakers"),
        ("variables", "/lib/vars", "variables common", "list_variables_tool common"),
        ("lookups", "/system/lookups", "lookups common", "lookups lookup_sync"),
    ):
        for op in (
            f"GET {endpoint}",
            f"GET {endpoint}/{{id}}",
            f"PATCH {endpoint}/{{id}}",
            "POST /routes/{id}/append" if kind == "routes" else f"POST {endpoint}",
        ):
            reads = op.startswith("GET ")
            tools = _COMPARE.copy() if reads else _COPY
            if reads and (op.endswith(endpoint) or kind == "pipelines"):
                tools.add(f"list_{kind}")
                if op.endswith(endpoint):
                    tools.add("get_config_objects")
            if reads and op.endswith(endpoint):
                tools.difference_update({"replicate_config_manifest", "validate_config_manifest"})
            result[op] = _review(
                kind.title(),
                "direct HTTP",
                tools,
                modules + " resource_actions sync",
                tests + " resource_actions sync config_manifest_operations",
                "Check counted lists, pagination, stored fields and explicit nulls across read and copy.",
            )
    result["GET /system/lookups/{id}/content"] = result["GET /system/lookups/{id}"]
    result["PUT /system/lookups"] = result["POST /system/lookups"]
    return result


def _packs() -> dict[str, Review]:
    def review(tools: set[str], transport: str = "SDK", extra: str = "") -> Review:
        return _review(
            "Packs",
            transport,
            tools,
            "packs" + extra,
            "packs packs_tool",
            "Check Leader and group scope, Pack IDs, pagination and upload or install arguments.",
        )

    result = {
        "GET /packs": review({"list_packs"}),
        "GET /packs/{id}": review({"get_pack"}),
        "POST /packs": review({"install_pack"}),
        "PUT /packs": review({"upload_pack", "install_pack", "update_pack"}),
        "PATCH /packs/{id}": review({"update_pack"}),
        "DELETE /packs/{id}": review({"delete_pack"}),
    }
    for section in ("system/inputs", "system/outputs", "routes"):
        for suffix in ("", "/{id}"):
            result[f"GET /p/{{pack}}/{section}{suffix}"] = review({"get_pack"})
    for section in (
        "pipelines",
        "lib/appscope-configs",
        "lib/breakers",
        "lib/database-connections",
        "functions",
        "lib/grok",
        "lib/hmac-functions",
        "system/lookups",
        "lib/parsers",
        "lib/regex",
        "system/samples",
        "lib/schemas",
        "lib/vars",
        "system/settings/auth",
        "system/settings/conf",
        "system/settings/cribl",
        "system/settings/git-settings",
        "system/settings",
    ):
        for suffix in ("", "/{id}"):
            result[f"GET /p/{{pack}}/{section}{suffix}"] = review(
                {"get_pack"}, "direct HTTP", " pipeline_api lossless_api" if section == "pipelines" else ""
            )
    return result


def _version_control() -> dict[str, Review]:
    history = _DEPLOY | {
        "commit_group_config",
        "get_group_git_status",
        "get_group_git_diff",
        "get_manifest_git_status",
        "replicate_config_manifest",
    }
    return {
        path: _review(
            "Version control",
            "SDK",
            tools,
            "version_control leader_git config_manifest",
            "version_control config_manifest_operations edge_provisioning",
            "Check the single-commit history fallback, pagination and full versus abbreviated hashes."
            if path == "GET /version"
            else "Check Git status, complete diffs, commit hashes, deployment order and push readback with mocks.",
        )
        for path, tools in {
            "GET /version": history,
            "GET /version/diff": _GIT
            - {"push_config_git", "get_manifest_git_status", "get_group_git_status", "validate_config_manifest"},
            "GET /version/status": _GIT - {"validate_config_manifest"},
            "GET /version/info": _COMMIT | {"push_config_git"},
            "POST /version/commit": _COMMIT,
            "POST /version/push": _COMMIT | {"push_config_git"},
            "POST /products/{product}/groups/{id}/deploy": _DEPLOY,
        }.items()
    }


def _groups() -> dict[str, Review]:
    lists = {
        f"list_{k}" for k in ("groups", "sources", "destinations", "pipelines", "routes", "breakers", "lookups", "variables")
    }
    scoped = _COMPARE | (_GIT - {"push_config_git", "commit_leader_config", "get_leader_git_diff"})
    consumers = lists | scoped | _PACK | {"get_config_objects", "get_leader_overview"}
    return {
        path: _review(
            "Groups and fleets",
            "SDK",
            tools,
            "groups common resource_actions edge_provisioning version_control",
            "server common resource_actions edge_provisioning version_control",
            "Check product scoping, projected Git fields, inventory completeness and target-local settings.",
        )
        for path, tools in {
            "GET /products/{product}/groups": consumers,
            "GET /products/{product}/groups/{id}": scoped,
            "POST /products/{product}/groups": _COPY | {"create_edge_fleet"},
            "PATCH /products/{product}/groups/{id}": _COPY,
        }.items()
    }


def _catalog() -> dict[str, Review]:
    routes = _config_routes() | _groups() | _version_control() | _packs()
    routes["GET /lib/jobs"] = _review(
        "Saved collectors",
        "SDK",
        {"list_sources", "get_config_objects"},
        "sources common",
        "sources common",
        "Check collector filtering and multi-page reads.",
    )
    for path in (
        "GET /health",
        "GET /system/info",
        "GET /products/{product}/workers",
        "GET /products/{product}/summary",
        "GET /system/status/inputs",
        "GET /system/status/outputs",
    ):
        routes[path] = _review(
            "Leader overview",
            "direct HTTP" if path == "GET /system/info" else "SDK",
            {"get_leader_overview"},
            "leader_overview",
            "leader_overview",
            "Check version extraction, counts and partial status failures.",
        )
    for path in ("GET /system/users/{id}", "POST /system/users", "PATCH /system/users/{id}"):
        routes[path] = _review(
            "Users",
            "direct HTTP",
            {"sync_user"},
            "users",
            "users",
            "Verify user fields, password handling and redaction with synthetic users.",
        )
    for method in ("GET", "PATCH"):
        tools = {"replicate_system_settings"}
        if method == "GET":
            tools.add("validate_system_settings")
        routes[f"{method} /system/settings/conf"] = _review(
            "System settings",
            "direct HTTP",
            tools,
            "system_settings",
            "system_settings",
            "Check full-object updates and disabled TLS settings.",
        )
    for path in ("GET /fleet-mappings/{id}", "POST /fleet-mappings", "PATCH /fleet-mappings/{id}"):
        routes[path] = _review(
            "Fleet mappings",
            "direct HTTP",
            {"replicate_config_manifest", "validate_config_manifest", "replicate_fleet_mapping_ruleset"}
            if path.startswith("GET ")
            else {"replicate_config_manifest", "replicate_fleet_mapping_ruleset"},
            "edge_provisioning config_manifest",
            "edge_provisioning config_manifest_operations",
            "Check rule ordering, activation and receipt guards.",
        )
    consumers = {tool for area in routes.values() for tool in area.tools}
    routes["POST /auth/login"] = _review(
        "On-prem authentication",
        "SDK",
        consumers,
        "client/token_manager",
        "token_manager_base token_manager_extended",
        "Check login, bearer token extraction and refresh.",
    )
    return routes


def route_key(operation: str) -> str:
    """Match path templates by shape, independently of placeholder spelling."""
    return re.sub(r"\{[^/{}]+\}", "{}", operation)


CATALOG = _catalog()
BY_ROUTE = {route_key(op): review for op, review in CATALOG.items()}


def mapping_warnings() -> list[str]:
    """Surface repository drift without importing the server or its configuration."""
    names: set[str] = set()
    for module in (_SOURCE / "tools").glob("*.py"):
        for node in ast.walk(ast.parse(module.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "tool":
                names.update(str(k.value.value) for k in node.keywords if k.arg == "name" and isinstance(k.value, ast.Constant))
    mapped = {tool for review in CATALOG.values() for tool in review.tools}
    paths = {p for review in CATALOG.values() for p in review.modules + review.tests}
    return [
        *(f"Registration and review map disagree on {n}" for n in sorted(names ^ (mapped | _LOCAL_TOOLS))),
        *(f"Missing review file {p}" for p in sorted(paths) if not (ROOT / p).is_file()),
    ]
