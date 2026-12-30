"""Regression tests for reviewed fleet creation and mapping replication."""

import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from copy import deepcopy
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock

import httpx
import pytest
from cribl_control_plane.models.productscore import ProductsCore
from cribl_control_plane.models.security import Security
from fastmcp import Client
from pydantic import ValidationError
from pytest_httpx import HTTPXMock

from snc_cribl_mcp.client.cribl_client import ResolvedControlPlane, create_control_plane
from snc_cribl_mcp.config import CriblConfig
from snc_cribl_mcp.models import config_manifest as models
from snc_cribl_mcp.models.config_manifest import ConfigManifest, LoadedConfigManifest, ManifestContent, ManifestSource
from snc_cribl_mcp.models.edge_fleet import EdgeFleet, ordered_fleets
from snc_cribl_mcp.models.json_types import canonical_json_digest
from snc_cribl_mcp.operations import config_manifest as manifests
from snc_cribl_mcp.operations import edge_provisioning as edge
from snc_cribl_mcp.operations import version_control as vc
from snc_cribl_mcp.operations.manifest_state import ManifestStateStore
from snc_cribl_mcp.operations.version_control_jobs import JobContext
from snc_cribl_mcp.server import app

from .test_config_manifest_operations import _JobContext
from .test_version_control import _Counted, _group_payload, _Harness, _Page


def _mapping(*fleets: str, active: bool = True) -> dict[str, Any]:
    return {
        "id": "rollout",
        "active": active,
        "conf": {
            "functions": [
                {
                    "id": "eval",
                    "filter": f"host == '{fleet}'",
                    "final": True,
                    "conf": {"add": [{"name": "groupId", "value": f"'{fleet}'"}]},
                }
                for fleet in fleets
            ]
        },
    }


class _EdgeHarness(_Harness):
    """Fake both SDK fleets and HTTP mappings, including Leader Git changes."""

    def __init__(self, *fleet_ids: str) -> None:
        super().__init__(
            *(
                (
                    ProductsCore.EDGE,
                    _group_payload(fleet_id, product=ProductsCore.EDGE, committed="base", deployed="base", local_changes=0),
                )
                for fleet_id in fleet_ids
            )
        )
        self.mappings: dict[str, dict[str, Any]] = {}
        self.config = CriblConfig(url="https://cribl.test/api/v1", username="user", password="pass")
        self.mapping_requests: list[tuple[str, str]] = []
        self.single_mapping_response = False
        self.destinations: dict[str, dict[str, Any]] = {}
        self.mapping_dirty = False
        self.events: list[str] = []
        self.client.groups.create_async = AsyncMock(side_effect=self._create)
        self.client.sdk_configuration.server_url = "https://cribl.test/api/v1"
        self.http = httpx.AsyncClient(transport=httpx.MockTransport(self._http))
        self.client.sdk_configuration.async_client = self.http

    async def _list_groups(self, *, product: ProductsCore, **kwargs: object) -> _Counted:
        """Match Cribl's opt-in Git metadata instead of always returning it."""
        result = await super()._list_groups(product=product, **kwargs)
        if kwargs.get("fields") is None:
            return _Counted(*({key: value for key, value in item.payload.items() if key != "git"} for item in result.items))
        return result

    async def _create(self, *, id: str, **kwargs: Any) -> _Counted:  # ruff: ignore[builtin-parameter-shadowing, any-type]
        assert kwargs["product"] == ProductsCore.EDGE
        assert kwargs["type_"] == "edge"
        self.events.append(f"fleet:{id}")
        item = _group_payload(id, product=ProductsCore.EDGE, inherits=kwargs.get("inherits"))
        item.update({key: value for key, value in kwargs.items() if key in {"name", "description"}})
        for key, alias in (("is_search", "isSearch"), ("streamtags", "streamtags")):
            if key in kwargs:
                item[alias] = kwargs[key]
        self.states[ProductsCore.EDGE, id] = item
        self.global_dirty = True
        return _Counted(item)

    def _create_destination(self, group: str, payload: dict[str, Any]) -> None:
        key = f"{group}/{payload['id']}"
        self.events.append(f"destination:{key}")
        self.destinations[key] = payload

    def _http(self, request: httpx.Request) -> httpx.Response:
        if "/system/outputs" in request.url.path:
            group = request.url.path.split("/m/")[1].split("/")[0]
            if request.method == "POST":
                payload = json.loads(request.content)
                self._create_destination(group, payload)
            else:
                assert request.method == "GET"
                key = f"{group}/{request.url.path.rsplit('/', maxsplit=1)[-1]}"
                if key not in self.destinations:
                    return httpx.Response(404, json={"message": "missing"})
                payload = self.destinations[key]
            return httpx.Response(200, json={"count": 1, "items": [payload]})
        return self._mapping_http(request)

    def _mapping_http(self, request: httpx.Request) -> httpx.Response:
        collection = "/api/v1" + self.config.fleet_mapping_path
        self.mapping_requests.append((request.method, request.url.path))
        assert request.method in {"GET", "POST", "PATCH"}
        assert request.headers["authorization"] == "Bearer test"
        assert not request.url.query
        ruleset_id = request.url.path.rsplit("/", maxsplit=1)[-1]
        if request.method == "POST":
            assert request.url.path == collection
            ruleset_id = json.loads(request.content)["id"]
            assert ruleset_id not in self.mappings
        else:
            assert request.url.path == f"{collection}/{ruleset_id}"
            if request.method == "PATCH":
                assert ruleset_id in self.mappings
                assert json.loads(request.content)["id"] == ruleset_id
        if request.method in {"POST", "PATCH"}:
            self.events.append(f"mapping:{ruleset_id}")
            self.mappings[ruleset_id] = json.loads(request.content)
            self.mapping_dirty = True
        if ruleset_id not in self.mappings:
            return httpx.Response(404, json={"message": "missing"})
        if self.single_mapping_response:
            return httpx.Response(200, json=self.mappings[ruleset_id])
        return httpx.Response(200, json={"count": 1, "items": [self.mappings[ruleset_id]]})

    def _global_changed_paths(self) -> list[str]:
        """Report a pending mapping ruleset in both the Leader status and the Leader diff."""
        return [*super()._global_changed_paths(), *([edge.MAPPING_FILE] if self.mapping_dirty else [])]

    async def _diff(self, *, filename: str | None = None, server_url: str | None = None, **kwargs: Any) -> _Counted:  # ruff: ignore[any-type]
        if server_url is None and filename is None:
            result = await super()._diff(**kwargs)
            files = []
            for item in result.items[0].payload["diffJson"]:
                if item["newName"] in {edge.FLEET_FILE, edge.MAPPING_FILE}:
                    specific = await self._diff(filename=item["newName"])
                    files.extend(specific.items[0].payload["diffJson"])
                else:
                    files.append(item)
            return _Counted({"diffJson": files})
        if server_url is None and filename == edge.FLEET_FILE:
            groups = {
                fleet_id: {key: value for key, value in state.items() if key not in {"git", "workerCount"}}
                for (_, fleet_id), state in self.states.items()
            }
            return _Counted(
                {
                    "diffJson": [
                        {
                            **self._diff_file("groups"),
                            "blocks": [{"lines": [{"type": "insert", "content": json.dumps(groups)}]}],
                        }
                    ]
                    if self.global_dirty
                    else []
                }
            )
        if server_url is None and filename == edge.MAPPING_FILE:
            files = (
                [
                    {
                        **self._diff_file("fleet-mappings"),
                        "blocks": [{"lines": [{"type": "insert", "content": json.dumps(self.mappings)}]}],
                    }
                ]
                if self.mapping_dirty
                else []
            )
            return _Counted({"diffJson": files})
        return await super()._diff(filename=filename, server_url=server_url, **kwargs)

    async def _commit(
        self, *, message: str, server_url: str | None = None, files: list[str] | None = None, **kwargs: object
    ) -> _Counted:
        if server_url is None:
            assert files
            self.events.append("leader:" + ",".join(files))
            if edge.MAPPING_FILE in files:
                self.mapping_dirty = False
        return await super()._commit(message=message, server_url=server_url, files=files, **kwargs)


@pytest.fixture
async def leaders(monkeypatch: pytest.MonkeyPatch) -> AsyncGenerator[dict[str, _EdgeHarness]]:
    """Install isolated source/target Leaders across all operation modules."""
    harnesses = {"source": _EdgeHarness("parent", "child"), "target": _EdgeHarness()}
    harnesses["source"].states[ProductsCore.EDGE, "child"]["inherits"] = "parent"
    harnesses["source"].mappings["rollout"] = _mapping("child")
    harnesses["source"].destinations["child/out"] = {"id": "out", "type": "devnull"}

    @asynccontextmanager
    async def _connect(server: str | None) -> AsyncGenerator[ResolvedControlPlane]:
        name = server or "target"
        yield ResolvedControlPlane(
            name,
            harnesses[name].config,
            harnesses[name].client,
            Security(bearer_auth="test"),
        )

    for module in (vc, edge, manifests):
        monkeypatch.setattr(module, "connect_to_server", _connect)
    yield harnesses
    for harness in harnesses.values():
        await harness.http.aclose()


@pytest.mark.parametrize(("is_search", "tags"), [(True, ["prod", "linux"]), (False, [])])
async def test_sdk_fleet_creation_contract(httpx_mock: HTTPXMock, *, is_search: bool, tags: list[str]) -> None:
    """The real installed SDK sends the Edge product, parent, and writable fields."""
    httpx_mock.add_response(
        method="POST",
        url="https://cribl.test/api/v1/products/edge/groups",
        json={"count": 1, "items": [{"id": "child", "type": "edge", "inherits": "parent"}]},
    )
    async with create_control_plane(
        CriblConfig(url="https://cribl.test/api/v1", username="user", password="pass"), security=Security(bearer_auth="test")
    ) as client:
        await edge.create_resource(
            client,
            "groups",
            item=EdgeFleet(id="child", inherits="parent", isSearch=is_search, streamtags=tags).payload(),
            product=ProductsCore.EDGE,
            timeout_ms=1000,
        )
    request = httpx_mock.get_request()
    assert request is not None
    assert json.loads(request.content) == {
        "id": "child",
        "inherits": "parent",
        "type": "edge",
        "isSearch": is_search,
        "streamtags": tags,
    }


async def test_sdk_fleet_inventory_requests_git_metadata(httpx_mock: HTTPXMock) -> None:
    """Verify the actual SDK query and wrapped response used by the parent guard."""
    parent = _group_payload("linux", product=ProductsCore.EDGE, committed="2120a01", deployed="2120a01", local_changes=0)
    httpx_mock.add_response(
        method="GET",
        url="https://cribl.test/api/v1/products/edge/groups?fields=git.commit%2Cgit.localChanges",
        json={"count": 1, "items": [parent]},
    )
    httpx_mock.add_response(
        method="GET",
        url="https://cribl.test/api/v1/products/edge/groups?fields=git.commit%2Cgit.localChanges&offset=1",
        json={"count": 1, "items": []},
    )
    config = CriblConfig(url="https://cribl.test/api/v1", username="user", password="pass")
    security = Security(bearer_auth="test")
    async with create_control_plane(config, security=security) as client:
        inventory = await edge.fleet_inventory(ResolvedControlPlane("test", config, client, security))
    assert inventory[0]["git"]["commit"] == "2120a01"
    assert inventory[0]["configVersion"] == "2120a01"


async def test_fleet_inventory_exhausts_pages(leaders: dict[str, _EdgeHarness]) -> None:
    """Projected inventory still includes ancestors on later SDK pages."""
    target = leaders["target"]
    target.client.groups.list_async.return_value = _Page({"id": "first"}, next_page=_Page({"id": "last"}))
    target.client.groups.list_async.side_effect = None
    async with edge.connect_to_server("target") as resolved:
        inventory = await edge.fleet_inventory(resolved)
    assert [item["id"] for item in inventory] == ["first", "last"]


async def test_create_fleet_plan_drift_noop_and_parent_checks(leaders: dict[str, _EdgeHarness]) -> None:
    """Creation is review-gated, create-only, and checks exact parent readiness."""
    target = leaders["target"]
    fleet = EdgeFleet(id="parent")
    plan = await edge.create_edge_fleet("target", fleet=fleet)
    assert not target.events
    with pytest.raises(ValueError, match="expected_plan_sha256"):
        await edge.create_edge_fleet("target", fleet=fleet, dry_run=False)
    with pytest.raises(ValueError, match="stale"):
        await edge.create_edge_fleet(
            "target", fleet=EdgeFleet(id="different"), dry_run=False, expected_plan_sha256=plan["plan"]["plan_sha256"]
        )
    result = await edge.create_edge_fleet(
        "target", fleet=fleet, dry_run=False, expected_plan_sha256=plan["plan"]["plan_sha256"]
    )
    assert result["status"] == "created"
    assert (await edge.create_edge_fleet("target", fleet=fleet))["plan"]["action"] == "noop"
    conflict = await edge.create_edge_fleet("target", fleet=EdgeFleet(id="parent", name="new name"))
    assert conflict["plan"]["blocked_reasons"]
    child = await edge.create_edge_fleet("target", fleet=EdgeFleet(id="child", inherits="parent"))
    assert any("Parent fleet" in reason for reason in child["plan"]["blocked_reasons"])
    with pytest.raises(ValueError, match="unknown fleet"):
        await edge.create_edge_fleet("target", fleet=EdgeFleet(id="orphan", inherits="absent"))


@pytest.mark.parametrize("ahead", [0, 5])
async def test_parent_preflight_uses_projected_target_commit(leaders: dict[str, _EdgeHarness], ahead: int) -> None:
    """A full history hash must not make the same deployed short hash look pending."""
    target = leaders["target"]
    target.states[ProductsCore.EDGE, "linux"] = _group_payload(
        "linux", product=ProductsCore.EDGE, committed="2120a01", deployed="2120a01", local_changes=0
    )
    target.global_ahead = ahead
    target.client.versions.commits.list_async.return_value = _Counted({"hash": "2120a01" + "a" * 33})
    target.client.versions.commits.list_async.side_effect = None

    result = await edge.create_edge_fleet("target", fleet=EdgeFleet(id="child", inherits="linux"))

    assert result["plan"]["blocked_reasons"] == []
    target.client.versions.commits.list_async.assert_not_awaited()
    guard = result["plan"]["guard"]
    assert guard["existing_fleet_count"] == 1
    assert guard["planned_create_count"] == 1
    assert guard["fleet_count"] == 2
    assert guard["parents"][0]["committed_version"] == "2120a01"
    assert guard["parents"][0]["deployment_pending"] is False
    assert guard["leader_git"]["ahead"] == ahead
    assert not target.events


@pytest.mark.parametrize("signal", ["local_changes", "deployment_pending", "behind", "conflict_count"])
async def test_parent_block_names_signal_and_values(leaders: dict[str, _EdgeHarness], signal: str) -> None:
    """Dry-runs explain the exact target-local signal without follow-up reads."""
    target = leaders["target"]
    parent = _group_payload("linux", product=ProductsCore.EDGE, committed="2120a01", deployed="2120a01", local_changes=0)
    target.states[ProductsCore.EDGE, "linux"] = parent
    if signal == "local_changes":
        parent["git"]["localChanges"] = 1
    elif signal == "deployment_pending":
        parent["git"]["commit"] = "61f03ed"
    else:

        async def _status(**kwargs: Any) -> _Counted:  # ruff: ignore[any-type]
            result = await target._status(**kwargs)
            if kwargs.get("server_url"):
                result.items[0].payload.update({"behind": 2} if signal == "behind" else {"conflicted": ["conflict.yml"]})
            return result

        target.client.versions.statuses.get_async.side_effect = _status

    result = await edge.create_edge_fleet("target", fleet=EdgeFleet(id="child", inherits="linux"))
    reasons = " ".join(result["plan"]["blocked_reasons"])
    assert "Parent fleet 'linux'" in reasons
    assert signal in reasons
    guard = result["plan"]["guard"]
    assert guard["parents"][0][signal]
    if signal == "deployment_pending":
        assert "61f03ed" in reasons
        assert "2120a01" in reasons
    with pytest.raises(ValueError, match="blocked"):
        await edge.create_edge_fleet(
            "target",
            fleet=EdgeFleet(id="child", inherits="linux"),
            dry_run=False,
            expected_plan_sha256=result["plan"]["plan_sha256"],
        )
    assert not target.events


async def test_preflight_follows_new_parent_to_existing_ancestor(leaders: dict[str, _EdgeHarness]) -> None:
    """Declaring intermediate fleets must not hide a dirty existing ancestor."""
    target = leaders["target"]
    target.states[ProductsCore.EDGE, "linux"] = _group_payload("linux", product=ProductsCore.EDGE)
    async with edge.connect_to_server("target") as resolved:
        _, blocked, guard = await edge.provision_preflight(
            resolved,
            fleets=[EdgeFleet(id="child", inherits="new-parent"), EdgeFleet(id="new-parent", inherits="linux")],
            mappings=[],
        )
    assert any("linux" in reason and "local_changes" in reason for reason in blocked)
    assert guard["parent_count"] == 1


async def test_parent_without_git_projection_blocks_without_history_guess(leaders: dict[str, _EdgeHarness]) -> None:
    """Missing requested metadata is unknown readiness, not a clean parent."""
    target = leaders["target"]
    target.client.groups.list_async.return_value = _Counted({"id": "linux", "configVersion": "2120a01"})
    target.client.groups.list_async.side_effect = None
    result = await edge.create_edge_fleet("target", fleet=EdgeFleet(id="child", inherits="linux"))
    assert "committed_version unavailable" in result["plan"]["blocked_reasons"][0]
    assert result["plan"]["guard"]["parents"][0]["status"] == "unavailable"
    target.client.versions.commits.list_async.assert_not_awaited()


async def test_parent_guard_bounds_preview_but_hashes_all_parents(leaders: dict[str, _EdgeHarness]) -> None:
    """Parents outside the bounded preview must still invalidate reviewed plans."""
    target = leaders["target"]
    fleets: list[EdgeFleet] = []
    for index in range(30):
        parent_id = f"parent-{index:02d}"
        target.states[ProductsCore.EDGE, parent_id] = _group_payload(
            parent_id, product=ProductsCore.EDGE, committed="base", deployed="base", local_changes=0
        )
        fleets.append(EdgeFleet(id=f"child-{index:02d}", inherits=parent_id))
    async with edge.connect_to_server("target") as resolved:
        _, blocked, guard = await edge.provision_preflight(resolved, fleets=fleets, mappings=[])
        target.states[ProductsCore.EDGE, "parent-29"]["git"]["localChanges"] = 1
        _, changed_blocked, changed_guard = await edge.provision_preflight(resolved, fleets=fleets, mappings=[])
    assert blocked == []
    assert guard["parent_count"] == 30
    assert len(guard["parents"]) == 25
    assert guard["parents_truncated"] is True
    assert guard["parents"] == changed_guard["parents"]
    assert guard["parents_sha256"] != changed_guard["parents_sha256"]
    assert "parent-29" in changed_blocked[0]


@pytest.mark.parametrize("product_route", [False, True])
async def test_mapping_replication_preserves_order_activation_and_guards(
    leaders: dict[str, _EdgeHarness], *, product_route: bool
) -> None:
    """Both rule order and target destination changes are functional drift."""
    source, target = leaders["source"], leaders["target"]
    if product_route:
        target.config.fleet_mapping_path = "/admin/products/edge/mappings"
        target.single_mapping_response = True
    collection = "/api/v1" + target.config.fleet_mapping_path
    target.states = deepcopy(source.states)
    source.mappings["rollout"] = _mapping("parent", "child")
    plan = await edge.replicate_fleet_mapping_ruleset("target", source_server="source", ruleset_id="rollout")
    assert plan["plan"]["guard"]["fleet_mapping_path"] == target.config.fleet_mapping_path
    assert source.mapping_requests == [("GET", "/api/v1/fleet-mappings/rollout")]
    assert target.mapping_requests == [("GET", f"{collection}/rollout")]
    result = await edge.replicate_fleet_mapping_ruleset(
        "target", source_server="source", ruleset_id="rollout", dry_run=False, expected_plan_sha256=plan["plan"]["plan_sha256"]
    )
    assert result["status"] == "created"
    assert target.mapping_requests[-2:] == [("POST", collection), ("GET", f"{collection}/rollout")]
    assert target.mappings["rollout"]["active"] is False
    assert target.mappings["rollout"]["conf"] == source.mappings["rollout"]["conf"]
    target.mappings["rollout"]["active"] = True
    target.mappings["rollout"]["conf"]["functions"].reverse()
    plan = await edge.replicate_fleet_mapping_ruleset("target", source_server="source", ruleset_id="rollout")
    assert plan["plan"]["action"] == "update"
    target.mappings["rollout"]["conf"]["functions"][0]["groupId"] = "parent"
    with pytest.raises(ValueError, match="stale"):
        await edge.replicate_fleet_mapping_ruleset(
            "target",
            source_server="source",
            ruleset_id="rollout",
            dry_run=False,
            expected_plan_sha256=plan["plan"]["plan_sha256"],
        )
    plan = await edge.replicate_fleet_mapping_ruleset("target", source_server="source", ruleset_id="rollout")
    await edge.replicate_fleet_mapping_ruleset(
        "target", source_server="source", ruleset_id="rollout", dry_run=False, expected_plan_sha256=plan["plan"]["plan_sha256"]
    )
    assert target.mappings["rollout"]["active"] is True
    assert target.mapping_requests[-2:] == [("PATCH", f"{collection}/rollout"), ("GET", f"{collection}/rollout")]
    source.mappings["rollout"] = _mapping("missing")
    plan = await edge.replicate_fleet_mapping_ruleset("target", source_server="source", ruleset_id="rollout")
    assert "missing fleets" in plan["plan"]["blocked_reasons"][0]
    with pytest.raises(ValueError, match="does not exist"):
        await edge.replicate_fleet_mapping_ruleset("target", source_server="source", ruleset_id="missing")


async def test_mapping_route_change_requires_new_review(leaders: dict[str, _EdgeHarness]) -> None:
    """Switching the target collection invalidates the reviewed write even for identical data."""
    source, target = leaders["source"], leaders["target"]
    target.states = deepcopy(source.states)
    plan = await edge.replicate_fleet_mapping_ruleset("target", source_server="source", ruleset_id="rollout")
    target.config.fleet_mapping_path = "/admin/products/edge/mappings"
    with pytest.raises(ValueError, match="stale"):
        await edge.replicate_fleet_mapping_ruleset(
            "target",
            source_server="source",
            ruleset_id="rollout",
            dry_run=False,
            expected_plan_sha256=plan["plan"]["plan_sha256"],
        )
    assert target.events == []


@pytest.mark.parametrize("denied", ["GET", "POST", "PATCH"])
async def test_mapping_permission_failure_never_retries_another_path(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, denied: str
) -> None:
    """A forbidden read cannot authorize a create, and a failed write cannot be replayed."""
    leaders["target"].config.fleet_mapping_path = "/admin/products/edge/mappings"
    calls: list[tuple[str, str]] = []
    base = "https://cribl.test/api/v1/admin/products/edge/mappings"

    async def _request(_resolved: ResolvedControlPlane, *, method: str, url: str, **_kwargs: object) -> dict[str, Any]:
        calls.append((method, url))
        if method == denied:
            httpx.Response(403, request=httpx.Request(method, url)).raise_for_status()
        return _mapping("old") if denied == "PATCH" else {"count": 0, "items": []}

    monkeypatch.setattr(edge, "request_resolved_json", _request)
    async with edge.connect_to_server("target") as target:
        with pytest.raises(httpx.HTTPStatusError) as error:
            await edge.write_leader_item(target, "fleet_mappings", _mapping("child"))
    assert error.value.response.status_code == 403
    expected = [("GET", f"{base}/rollout")]
    if denied != "GET":
        expected.append((denied, base if denied == "POST" else f"{base}/rollout"))
    assert calls == expected


def _loaded(*, mappings_only: bool = False) -> LoadedConfigManifest:
    manifest = ConfigManifest.model_construct(
        schema_=1,
        wave="rollout",
        source=ManifestSource(server="source", product="edge"),
        targets=["target"],
        fleets=[] if mappings_only else [EdgeFleet(id="child", inherits="parent"), EdgeFleet(id="parent")],
        fleet_mappings=["rollout"],
        content=[] if mappings_only else [ManifestContent(group="child", kind="destinations", items=["out"])],
    )
    return LoadedConfigManifest.model_construct(
        manifest=manifest,
        path=Path("/safe/edge.yaml"),
        relative_path="edge.yaml",
        file_sha256="file",
        manifest_sha256=canonical_json_digest(manifest.canonical_payload()),
    )


@pytest.mark.parametrize("dirty", [False, True])
async def test_manifest_parent_guard_is_target_local_and_visible(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, *, dirty: bool
) -> None:
    """Different source/target versions are normal; target blockers remain visible."""
    loaded = _loaded()
    target = leaders["target"]
    parent = _group_payload(
        "parent", product=ProductsCore.EDGE, committed="2120a01", deployed="2120a01", local_changes=int(dirty)
    )
    target.states[ProductsCore.EDGE, "parent"] = parent
    target.global_ahead = 5
    target.client.versions.commits.list_async.return_value = _Counted({"hash": "2120a01" + "a" * 33})
    target.client.versions.commits.list_async.side_effect = None

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)
    result = await manifests.plan_config_manifest_replication("edge.yaml", state_store=ManifestStateStore())
    assert result["blocked_target_count"] == int(dirty)
    plan = result["targets"][0]
    assert plan["provisioning_guard"]["parents"][0]["committed_version"] == "2120a01"
    assert plan["provisioning_guard"]["parents"][0]["deployment_pending"] is False
    assert plan["provisioning_guard"]["leader_git"]["ahead"] == 5
    if dirty:
        assert any("local_changes=1" in reason for reason in plan["blocked_reasons"])
    target.client.versions.commits.list_async.assert_not_awaited()
    assert not target.events


@pytest.mark.parametrize("mappings_only", [False, True])
async def test_manifest_provisions_then_commits_leader_files_last(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, *, mappings_only: bool
) -> None:
    """A reviewed manifest applies dependencies, deploys its fleets, then commits the Leader once."""
    loaded = _loaded(mappings_only=mappings_only)
    if mappings_only:
        leaders["target"].states = deepcopy(leaders["source"].states)
        leaders["target"].config.fleet_mapping_path = "/admin/products/edge/mappings"

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)
    state = ManifestStateStore()
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=state)
    assert plan["targets"][0]["blocked_reasons"] == []
    assert plan["targets"][0]["provisioning_guard"]["fleet_mapping_path"] == leaders["target"].config.fleet_mapping_path
    context = _JobContext()
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=state, job_context=cast("JobContext", context)
    )
    assert result["status"] == "completed", context.details
    assert context.progress[-1]["completed"] == loaded.manifest.item_count
    target = leaders["target"]
    assert target.events == (
        ["mapping:rollout"] if mappings_only else ["fleet:parent", "fleet:child", "destination:child/out", "mapping:rollout"]
    )
    assert (await manifests.validate_config_manifest("edge.yaml"))["status"] == "in_sync"
    receipt = state.get_receipt(receipt_sha256=result["apply_receipt_sha256"])
    files = [edge.MAPPING_FILE] if mappings_only else [edge.FLEET_FILE, edge.MAPPING_FILE]
    assert set(receipt["targets"]["target"]["leader"]) == set(files)
    assert (
        await manifests.check_manifest_receipt_validity(
            "edge.yaml", apply_job_id=None, apply_receipt_sha256=result["apply_receipt_sha256"], state_store=state
        )
    )["status"] == "valid"
    deploy_plan = await manifests.plan_manifest_commit_deploy(
        "edge.yaml",
        apply_job_id=None,
        apply_receipt_sha256=result["apply_receipt_sha256"],
        message="rollout",
        push=False,
        state_store=state,
    )
    assert deploy_plan["targets"][0]["blocked_reasons"] == []
    deployed = await manifests.execute_manifest_commit_deploy(
        "edge.yaml",
        expected_plan_sha256=deploy_plan["plan_sha256"],
        message="rollout",
        push=False,
        state_store=state,
        job_context=cast("JobContext", context),
    )
    assert deployed["status"] == "completed", context.details
    # Fleets are committed and deployed at their own scope first. The single Leader commit
    # that follows holds exactly the Leader-level files and no fleet files.
    assert target.mutation_order == (
        ["leader_commit"]
        if mappings_only
        else ["commit:parent", "commit:child", "deploy:parent", "deploy:child", "leader_commit"]
    )
    assert target.events[loaded.manifest.item_count :] == ["leader:" + ",".join(sorted(files))]
    assert target.deploy_order == ([] if mappings_only else ["parent", "child"])
    for fleet_id in target.deploy_order:
        fleet = target.states[ProductsCore.EDGE, fleet_id]
        assert fleet["configVersion"] == fleet["git"]["commit"]
    assert target.push_count == 0


async def test_manifest_blocks_unowned_and_changed_leader_files(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An apply receipt never authorizes unrelated or subsequently changed Leader files."""
    loaded = _loaded()

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)
    target = leaders["target"]
    target.mapping_dirty = True
    state = ManifestStateStore()
    blocked = await manifests.plan_config_manifest_replication("edge.yaml", state_store=state)
    assert any("already has pending" in reason for reason in blocked["targets"][0]["blocked_reasons"]), blocked
    target.mapping_dirty = False
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=state)
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=state, job_context=cast("JobContext", _JobContext())
    )
    target.mappings["rollout"]["conf"]["functions"].reverse()
    target.mappings["rollout"]["conf"]["functions"][0]["filter"] = "false"
    validity = await manifests.check_manifest_receipt_validity(
        "edge.yaml", apply_job_id=None, apply_receipt_sha256=result["apply_receipt_sha256"], state_store=state
    )
    assert validity["status"] == "stale"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"items": "wrong"},
        {"items": ["wrong"]},
        {"items": [{"id": "other"}]},
        {"id": "other", "conf": {"functions": []}},
        {"id": "rollout", "items": []},
        {"count": 1, "items": []},
    ],
)
async def test_mapping_rejects_unknown_responses(payload: dict[str, Any]) -> None:
    """Malformed responses must not be interpreted as missing and overwritten."""
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _request: httpx.Response(200, json=payload))) as http:
        from cribl_control_plane import CriblControlPlane  # ruff: ignore[import-outside-top-level]

        client = CriblControlPlane(server_url="https://cribl.test/api/v1", async_client=http)
        resolved = ResolvedControlPlane(
            "target",
            CriblConfig(url="https://cribl.test/api/v1", username="user", password="pass"),
            client,
            Security(bearer_auth="test"),
        )
        with pytest.raises(ValueError, match="Mapping API"):
            await edge.read_mapping(resolved, "rollout")


def test_manifest_edge_schema_and_existing_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    """Edge extensions reject cycles/duplicates and leave legacy intent payloads unchanged."""
    monkeypatch.setattr(models, "configured_server_names", lambda: ["source", "target"])
    base: dict[str, Any] = {
        "schema": 1,
        "wave": "test",
        "source": {"server": "source", "product": "edge"},
        "targets": ["target"],
    }
    for additions in (
        {},
        {"fleets": [{"id": "x", "inherits": "x"}]},
        {"fleets": [{"id": "x"}, {"id": "x"}]},
        {"fleet_mappings": ["x", "x"]},
        {"fleets": [{"id": "x", "configVersion": "secret"}]},
        {"fleets": [{"id": "x", "lookupDeployments": [{"deployedVersion": "foreign"}]}]},
        {"fleets": [{"id": "x", "streamtags": "not-a-list"}]},
    ):
        with pytest.raises(ValidationError):
            ConfigManifest.model_validate({**base, **additions})
    with pytest.raises(ValidationError, match="product=edge"):
        ConfigManifest.model_validate({**base, "source": {"server": "source", "product": "stream"}, "fleet_mappings": ["x"]})
    manifest = ConfigManifest.model_validate({**base, "fleet_mappings": [" rollout "]})
    assert manifest.fleet_mappings == ["rollout"]
    fleet_manifest = ConfigManifest.model_validate({**base, "fleets": [{"id": "x", "isSearch": False, "streamtags": []}]})
    assert fleet_manifest.fleets[0].payload() == {"id": "x", "type": "edge", "isSearch": False, "streamtags": []}
    legacy = ConfigManifest.model_validate({**base, "content": [{"group": "x", "kind": "routes", "items": ["default"]}]})
    assert "fleets" not in legacy.canonical_payload()
    assert "fleet_mappings" not in legacy.canonical_payload()
    assert [fleet.id for fleet in ordered_fleets([EdgeFleet(id="child", inherits="parent"), EdgeFleet(id="parent")])] == [
        "parent",
        "child",
    ]


async def test_public_tools_registered_and_guarded() -> None:
    """FastMCP advertises actual creation arguments and mutation annotations."""
    async with Client(app) as client:
        tools = {tool.name: tool for tool in await client.list_tools()}
    assert tools["create_edge_fleet"].input_schema["properties"]["dry_run"]["default"] is True
    assert tools["replicate_fleet_mapping_ruleset"].input_schema["properties"]["overwrite"]["default"] is True
    assert tools["create_edge_fleet"].annotations is not None
    assert tools["create_edge_fleet"].annotations.read_only_hint is False


@pytest.mark.parametrize("failure", ["parent_create", "mapping_write", "receipt_read", "untracked_mapping"])
async def test_manifest_provisioning_failure_stops_dependencies(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """Failed dependencies stop later writes and never yield a usable deployment receipt."""
    loaded = _loaded()

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)
    state = ManifestStateStore()
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=state)
    target = leaders["target"]
    if failure == "parent_create":
        target.client.groups.create_async.side_effect = RuntimeError("create failed")
    elif failure == "mapping_write":
        original_write = edge.write_leader_item

        async def _write(
            resolved: ResolvedControlPlane,
            kind: str,
            item: dict[str, Any],
            *,
            overwrite: bool = True,
            fleet_index: dict[str, dict[str, Any]] | None = None,
        ) -> str:
            if kind == "fleet_mappings":
                msg = "mapping failed"
                raise RuntimeError(msg)
            return await original_write(resolved, kind, item, overwrite=overwrite, fleet_index=fleet_index)

        monkeypatch.setattr(edge, "write_leader_item", _write)
    else:
        original_snapshot = edge.leader_file_snapshot

        async def _snapshot(
            server: str | None,
            files: list[str],
            *,
            resolved: ResolvedControlPlane | None = None,
        ) -> dict[str, Any]:
            if target.mapping_dirty and failure == "untracked_mapping":
                # The API accepted the write but the expected file never appeared.
                target.mapping_dirty = False
            if target.mapping_dirty:
                msg = "receipt unavailable"
                raise RuntimeError(msg)
            return await original_snapshot(server, files, resolved=resolved)

        monkeypatch.setattr(edge, "leader_file_snapshot", _snapshot)
    context = _JobContext()
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=state, job_context=cast("JobContext", context)
    )
    assert result["status"] == "partial_failure"
    assert context.details["target"]["status"] == "partial_failure"
    if failure == "parent_create":
        assert target.events == []
        assert context.progress[-1]["skipped"] == 3
    assert not target.commit_order
    assert not target.deploy_order


async def test_mapping_noop_skip_and_source_drift(leaders: dict[str, _EdgeHarness]) -> None:
    """Noop/skipped writes are absent; source changes invalidate prior review."""
    source, target = leaders["source"], leaders["target"]
    target.states = deepcopy(source.states)
    target.mappings = deepcopy(source.mappings)
    plan = await edge.replicate_fleet_mapping_ruleset("target", source_server="source", ruleset_id="rollout")
    result = await edge.replicate_fleet_mapping_ruleset(
        "target", source_server="source", ruleset_id="rollout", dry_run=False, expected_plan_sha256=plan["plan"]["plan_sha256"]
    )
    assert result["status"] == "noop"
    source.mappings["rollout"]["conf"]["functions"][0]["filter"] = "true"
    with pytest.raises(ValueError, match="stale"):
        await edge.replicate_fleet_mapping_ruleset(
            "target",
            source_server="source",
            ruleset_id="rollout",
            dry_run=False,
            expected_plan_sha256=plan["plan"]["plan_sha256"],
        )
    plan = await edge.replicate_fleet_mapping_ruleset("target", source_server="source", ruleset_id="rollout", overwrite=False)
    result = await edge.replicate_fleet_mapping_ruleset(
        "target",
        source_server="source",
        ruleset_id="rollout",
        overwrite=False,
        dry_run=False,
        expected_plan_sha256=plan["plan"]["plan_sha256"],
    )
    assert result["status"] == "skipped_existing"
    assert target.events == []


@pytest.mark.parametrize("response_status", [200, 403, 500])
async def test_mapping_absence_and_http_errors(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, response_status: int
) -> None:
    """Only an empty counted response or a 404 denotes absence; authorization failures propagate."""

    async def _request(*_args: Any, **_kwargs: Any) -> dict[str, Any]:  # ruff: ignore[any-type]
        response = httpx.Response(
            response_status, json={"count": 0, "items": []}, request=httpx.Request("GET", "https://cribl.test")
        )
        response.raise_for_status()
        return response.json()

    monkeypatch.setattr(edge, "request_resolved_json", _request)
    async with edge.connect_to_server("source") as resolved:
        if response_status == 200:
            assert await edge.read_mapping(resolved, "absent") is None
        else:
            with pytest.raises(httpx.HTTPStatusError):
                await edge.read_mapping(resolved, "rollout")


def test_mapping_literals_and_dynamic_expressions() -> None:
    """Dependency checks retain group IDs and report expressions without evaluating them."""
    mapping = _mapping("child")
    mapping["conf"]["functions"].extend(
        [
            {"disabled": True, "groupId": "disabled"},
            {"groupId": "parent", "conf": {"add": [{"name": "groupId", "value": "cribl.group"}]}},
            {"conf": {"add": [{"name": "unrelated", "value": "ignored"}]}},
        ]
    )
    assert edge.mapping_dependencies(mapping) == ({"child", "parent"}, 1)
    with pytest.raises(TypeError):
        edge.mapping_payload({"id": "rollout", "conf": {"functions": "bad"}})


async def test_leader_commit_failure_is_reported_and_repaired_by_the_next_run(leaders: dict[str, _EdgeHarness]) -> None:
    """The Leader commit closes the run: its failure cannot undo a live deployment, and a rerun repairs it."""
    target = leaders["target"]
    target.states = deepcopy(leaders["source"].states)
    target.states[ProductsCore.EDGE, "parent"]["git"]["localChanges"] = 1
    kwargs: dict[str, Any] = {"message": "rollout", "product": "edge", "groups": ["parent"]}
    plan = await vc.commit_and_deploy_all("target", **kwargs)
    commit = target.client.versions.commits.create_async.side_effect

    async def _reject_leader_commit(**call: Any) -> object:  # ruff: ignore[any-type]
        if call.get("server_url") is None:
            msg = "Leader commit failed"
            raise RuntimeError(msg)
        return await commit(**call)

    target.client.versions.commits.create_async.side_effect = _reject_leader_commit
    result = await vc.commit_and_deploy_all("target", **kwargs, dry_run=False, expected_plan_sha256=plan["plan"]["plan_sha256"])
    assert result["status"] == "partial_failure"
    assert result["errors"] == [
        {"phase": "leader_commit", "error": {"type": "RuntimeError", "message": "Leader commit failed"}}
    ]
    assert result["leader_commit"] is None
    assert target.commit_order == target.deploy_order == ["parent"]
    assert target.global_dirty is True

    target.client.versions.commits.create_async.side_effect = commit
    retry = await vc.commit_and_deploy_all("target", **kwargs)
    assert {item["action"] for item in retry["plan"]["targets"]} == {"noop"}
    assert retry["plan"]["leader_commit"]["action"] == "commit"
    assert retry["plan"]["leader_commit"]["deployment_metadata_pending"] is True
    repaired = await vc.commit_and_deploy_all(
        "target", **kwargs, dry_run=False, expected_plan_sha256=retry["plan"]["plan_sha256"]
    )
    assert repaired["status"] == "completed"
    assert repaired["leader_commit"]["files"] == [edge.FLEET_FILE]
    assert target.global_dirty is False
    assert target.deploy_order == ["parent"]


@pytest.mark.parametrize("operation", ["create_edge_fleet", "replicate_fleet_mapping_ruleset"])
async def test_provisioning_tools_submit_reviewed_background_jobs(monkeypatch: pytest.MonkeyPatch, operation: str) -> None:
    """The exposed tools pass identical reviewed intent into the durable job runner."""
    from unittest.mock import MagicMock  # ruff: ignore[import-outside-top-level]

    from fastmcp import Context, FastMCP  # ruff: ignore[import-outside-top-level]

    from snc_cribl_mcp.operations.version_control_jobs import VersionControlJobManager  # ruff: ignore[import-outside-top-level]
    from snc_cribl_mcp.tools import edge_provisioning as tool_module  # ruff: ignore[import-outside-top-level]

    from .test_config_manifest_tools import _FakeApp  # ruff: ignore[import-outside-top-level]

    fake_app = _FakeApp()
    manager = MagicMock(spec=VersionControlJobManager)
    manager.submit = AsyncMock(return_value={"job_id": "queued"})
    implementation = AsyncMock(return_value={"status": "planned", "plan": {"plan_sha256": "reviewed"}})
    monkeypatch.setattr(tool_module, operation, implementation)
    tool_module.register(cast("FastMCP", fake_app), job_manager=manager)
    ctx = MagicMock(spec=Context)
    ctx.info = AsyncMock()
    kwargs: dict[str, Any] = (
        {"fleet": EdgeFleet(id="fleet")}
        if operation == "create_edge_fleet"
        else {"source_server": "source", "ruleset_id": "rollout", "overwrite": False}
    )
    await fake_app.tools[operation](ctx, server="target", **kwargs)
    manager.submit.assert_not_awaited()
    result = await fake_app.tools[operation](ctx, server="target", **kwargs, dry_run=False, expected_plan_sha256="reviewed")
    assert result == {"job_id": "queued"}
    assert manager.submit.await_args is not None
    call = manager.submit.await_args.kwargs
    assert call["operation"] == operation
    assert call["server"] == "target"
    assert call["expected_plan_sha256"] == "reviewed"
    implementation.reset_mock()
    await call["runner"]()
    implementation.assert_awaited_once_with("target", **kwargs, dry_run=False, expected_plan_sha256="reviewed")


async def test_fleet_review_ignores_runtime_node_counts(leaders: dict[str, _EdgeHarness]) -> None:
    """Ordinary node-count changes cannot invalidate a no-op fleet creation review."""
    target = leaders["target"]
    target.states = deepcopy(leaders["source"].states)
    fleet = EdgeFleet(id="child", inherits="parent")
    before = await edge.create_edge_fleet("target", fleet=fleet)
    target.states[ProductsCore.EDGE, "parent"]["workerCount"] = 100
    target.states[ProductsCore.EDGE, "child"]["workerCount"] = 100
    after = await edge.create_edge_fleet("target", fleet=fleet)
    assert before["plan"]["plan_sha256"] == after["plan"]["plan_sha256"]


async def test_fleet_only_manifest_does_not_require_source_fleets(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fleet declarations can provision an empty target independently of source config objects."""
    loaded = _loaded()
    loaded = loaded.model_copy(update={"manifest": loaded.manifest.model_copy(update={"content": [], "fleet_mappings": []})})

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)
    leaders["source"].client.groups.list_async.side_effect = AssertionError("source fleet inventory must not be read")
    state = ManifestStateStore()
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=state)
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=state, job_context=cast("JobContext", _JobContext())
    )
    assert result["status"] == "completed"
    receipt = state.get_receipt(receipt_sha256=result["apply_receipt_sha256"])
    assert set(receipt["targets"]["target"]["leader"]) == {edge.FLEET_FILE}
    assert leaders["target"].events == ["fleet:parent", "fleet:child"]


async def _partial_manifest_apply(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, state: ManifestStateStore
) -> tuple[LoadedConfigManifest, dict[str, Any], _JobContext]:
    """Create a parent then fail before its child on one of two Leaders."""
    loaded = _loaded()
    loaded.manifest.targets.append("peer")
    leaders["peer"] = _EdgeHarness()

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=state)
    target = leaders["target"]

    async def _fail_child(*, id: str, **kwargs: Any) -> _Counted:  # ruff: ignore[builtin-parameter-shadowing, any-type]
        if id == "child":
            message = "temporary create failure"
            raise RuntimeError(message)
        return await target._create(id=id, **kwargs)

    target.client.groups.create_async.side_effect = _fail_child
    context = _JobContext("partial-apply")
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=state, job_context=cast("JobContext", context)
    )
    assert result["status"] == "partial_failure", context.details
    assert context.details["target"]["receipt_groups"]["child"] == {"missing": True}
    assert context.details["target"]["created_fleets"] == ["parent"]
    assert context.details["peer"]["status"] == "applied"
    target.client.groups.create_async.side_effect = target._create
    return loaded, plan, context


@pytest.mark.parametrize("retry_mode", ["resume", "new_plan"])
async def test_manifest_partial_apply_retry_owns_only_recorded_changes(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, tmp_path: Path, retry_mode: str
) -> None:
    """A restarted MCP can finish a partial apply without rejecting its own new parent."""
    database = tmp_path / "manifest.sqlite3"
    store = ManifestStateStore(database)
    _, plan, first = await _partial_manifest_apply(leaders, monkeypatch, store)
    store.close()
    store = ManifestStateStore(database)
    if retry_mode == "new_plan":
        plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
        assert plan["blocked_target_count"] == 0, plan
        assert all(target["prior_apply_guard"]["matched"] for target in plan["targets"])
    context = _JobContext("retry-apply")
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml",
        expected_plan_sha256=plan["plan_sha256"],
        state_store=store,
        job_context=cast("JobContext", context),
        resume_details=first.details if retry_mode == "resume" else None,
    )
    assert result["status"] == "completed", context.details
    for name in ("target", "peer"):
        assert leaders[name].events == ["fleet:parent", "fleet:child", "destination:child/out", "mapping:rollout"]
        assert context.details[name]["created_fleets"] == ["child", "parent"]
    if retry_mode == "resume":
        assert context.details["peer"]["status"] == "resumed_completed"
    validity = await manifests.check_manifest_receipt_validity(
        "edge.yaml", apply_job_id=context.job_id, apply_receipt_sha256=None, state_store=store
    )
    assert validity["status"] == "valid", validity
    deploy = await manifests.plan_manifest_commit_deploy(
        "edge.yaml", apply_job_id=context.job_id, apply_receipt_sha256=None, message="finish", push=False, state_store=store
    )
    assert deploy["blocked_target_count"] == 0, deploy
    # Replanning a completed apply before deployment must also preserve its ownership.
    repeat = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
    assert repeat["blocked_target_count"] == 0, repeat
    assert all(target["summary"]["create"] == 0 for target in repeat["targets"])


async def test_manifest_resume_keeps_the_reviewed_mapping_route(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A partial apply receipt cannot authorize a route change after a restart."""
    store = ManifestStateStore()
    _, plan, first = await _partial_manifest_apply(leaders, monkeypatch, store)
    target = leaders["target"]
    target.config.fleet_mapping_path = "/admin/products/edge/mappings"
    events = target.events.copy()
    context = _JobContext("route-drift")
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml",
        expected_plan_sha256=plan["plan_sha256"],
        state_store=store,
        job_context=cast("JobContext", context),
        resume_details=first.details,
    )
    assert result["skipped_targets"] == ["target"]
    assert "mapping" in context.details["target"]["blocked_reasons"][0].lower()
    assert target.events == events


@pytest.mark.parametrize("drift", ["leader_file", "group_diff", "commit", "deploy", "missing_created", "conflict", "behind"])
async def test_manifest_retry_still_rejects_foreign_changes(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, drift: str
) -> None:
    """Receipt ownership never excuses intervening writes, version drift, or unsafe Git state."""
    store = ManifestStateStore()
    _, plan, first = await _partial_manifest_apply(leaders, monkeypatch, store)
    target = leaders["target"]
    parent = target.states[ProductsCore.EDGE, "parent"]
    if drift == "leader_file":
        target.states[ProductsCore.EDGE, "unrelated"] = _group_payload("unrelated", product=ProductsCore.EDGE)
    elif drift == "group_diff":
        target.diff_paths_by_group["parent"] = ["local/cribl/foreign.yml"]
    elif drift == "commit":
        parent["git"]["commit"] = "foreign"
    elif drift == "deploy":
        parent["configVersion"] = "foreign"
    elif drift == "missing_created":
        target.states[ProductsCore.EDGE, "child"] = _group_payload("child", product=ProductsCore.EDGE, inherits="parent")
    elif drift == "conflict":
        target.global_conflicts = ["local/cribl/foreign.yml"]
    else:
        target.global_behind = 1
    events = target.events.copy()
    replanned = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
    assert replanned["blocked_target_count"] == 1, replanned
    context = _JobContext("blocked-retry")
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml",
        expected_plan_sha256=plan["plan_sha256"],
        state_store=store,
        job_context=cast("JobContext", context),
        resume_details=first.details,
    )
    assert result["status"] == "partial_skip", context.details
    assert context.details["target"]["blocked_reasons"]
    assert target.events == events


@pytest.mark.parametrize("push", [False, True])
async def test_cluster_manifest_fields_receipts_order_and_per_leader_push(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, *, push: bool
) -> None:
    """One manifest handles 12 fleets on 22 Leaders without group copies or push sweeps."""
    loaded = _loaded()
    loaded.manifest.targets[:] = [f"leader-{index:02d}" for index in range(22)]
    loaded.manifest.fleets[:] = [
        EdgeFleet(
            id=f"fleet-{index:02d}",
            inherits=f"fleet-{index - 1:02d}" if index else None,
            isSearch=False,
            streamtags=["cluster", f"tag-{index}"],
        )
        for index in range(12)
    ]
    loaded.manifest.content.clear()
    loaded.manifest.fleet_mappings.clear()
    for name in loaded.manifest.targets:
        leaders[name] = _EdgeHarness()

        async def _cached_push(harness: _EdgeHarness = leaders[name], **kwargs: object) -> object:
            result = await harness._push(**kwargs)
            harness.global_ahead = 5  # Cribl 4.18.1 can retain cached ahead after successful push.
            return result

        leaders[name].client.versions.commits.push_async.side_effect = _cached_push

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)
    store = ManifestStateStore()
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
    assert plan["blocked_target_count"] == 0
    context = _JobContext("cluster-apply")
    applied = await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=store, job_context=cast("JobContext", context)
    )
    assert applied["status"] == "completed", context.details
    for name in loaded.manifest.targets:
        for fleet in loaded.manifest.fleets:
            actual = leaders[name].states[ProductsCore.EDGE, fleet.id]
            assert actual["isSearch"] is False
            assert actual["streamtags"] == fleet.streamtags
            assert actual["configVersion"] == "commit-0"
        leaders[name].client.groups.update_async.assert_not_called()
    deploy = await manifests.plan_manifest_commit_deploy(
        "edge.yaml",
        apply_job_id=context.job_id,
        apply_receipt_sha256=None,
        message="cluster rollout",
        push=push,
        state_store=store,
    )
    assert deploy["blocked_target_count"] == 0, deploy
    deployed = await manifests.execute_manifest_commit_deploy(
        "edge.yaml",
        expected_plan_sha256=deploy["plan_sha256"],
        message="cluster rollout",
        push=push,
        state_store=store,
        job_context=cast("JobContext", context),
    )
    assert deployed["status"] == "completed", context.details
    assert deployed["push_summary"]["pushed" if push else "not_requested"] == 22
    assert len(deployed["push_results"]) == 22
    for name in loaded.manifest.targets:
        harness = leaders[name]
        fleet_ids = [fleet.id for fleet in loaded.manifest.fleets]
        assert harness.commit_order == harness.deploy_order == fleet_ids
        # Twelve fleet commits and deployments, then one Leader commit of Leader-level files only.
        assert harness.mutation_order == [
            *(f"commit:{fleet_id}" for fleet_id in fleet_ids),
            *(f"deploy:{fleet_id}" for fleet_id in fleet_ids),
            "leader_commit",
            *(["push"] if push else []),
        ]
        assert harness.events[12:] == [f"leader:{edge.FLEET_FILE}"]
        assert harness.push_count == int(push)
        if push:
            assert context.details[name]["push"]["verification"] == "api_reports_ahead"
            assert context.details[name]["push"]["remote_sync_verified"] is False


async def test_manifest_pushes_only_successful_leaders_and_preserves_peer_failures(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deployment and push failures stay local to their Leader and need no separate push sweep."""
    loaded = _loaded()
    loaded.manifest.targets[:] = ["target", "deploy-fails", "push-fails"]
    leaders["deploy-fails"] = _EdgeHarness()
    leaders["push-fails"] = _EdgeHarness()

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)
    state = ManifestStateStore()
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=state)
    context = _JobContext()
    await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=state, job_context=cast("JobContext", context)
    )
    deploy = await manifests.plan_manifest_commit_deploy(
        "edge.yaml", apply_job_id=context.job_id, apply_receipt_sha256=None, message="rollout", push=True, state_store=state
    )
    leaders["deploy-fails"].deploy_error_for = "parent"
    leaders["push-fails"].push_error = RuntimeError("remote rejected")
    result = await manifests.execute_manifest_commit_deploy(
        "edge.yaml",
        expected_plan_sha256=deploy["plan_sha256"],
        message="rollout",
        push=True,
        state_store=state,
        job_context=cast("JobContext", context),
    )
    assert result["status"] == "partial_failure", context.details
    # Every Leader still closes with its own Leader commit and push, including the one whose
    # deployment failed: the fleet commits it already made must not be left unpushed.
    assert result["push_summary"] == {"pushed": 2, "failed": 1, "not_attempted": 0, "not_requested": 0, "noop": 0}
    assert "initial_push_summary" not in result
    assert leaders["target"].push_count == 1
    leaders["deploy-fails"].client.versions.commits.push_async.assert_awaited_once()
    leaders["push-fails"].client.versions.commits.push_async.assert_awaited_once()
    assert context.details["deploy-fails"]["errors"][0]["phase"] == "deploy"
    assert context.details["deploy-fails"]["leader_commit"]["status"] == "committed"
    assert leaders["deploy-fails"].mutation_order[-2:] == ["leader_commit", "push"]
    # A failed push comes after deployment, so it never blocks or undoes one.
    assert context.details["push-fails"]["errors"] == [
        {"phase": "push", "error": {"type": "RuntimeError", "message": "remote rejected"}}
    ]
    assert leaders["push-fails"].deploy_order == ["parent", "child"]
    assert context.details["push-fails"]["leader_commit"]["status"] == "committed"
    assert context.details["target"]["status"] == "completed"


@pytest.mark.parametrize("drift", ["commit", "dirty", "behind", "conflict"])
async def test_manifest_retry_does_not_own_external_parent(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch, drift: str
) -> None:
    """Creating a child in a receipt never grants ownership of its existing ancestor."""
    loaded = _loaded()
    loaded.manifest.fleets[:] = [EdgeFleet(id="child", inherits="parent")]
    target = leaders["target"]
    target.states[ProductsCore.EDGE, "parent"] = deepcopy(leaders["source"].states[ProductsCore.EDGE, "parent"])

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)
    store = ManifestStateStore()
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
    context = _JobContext()
    await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=store, job_context=cast("JobContext", context)
    )
    if drift == "commit":
        target.states[ProductsCore.EDGE, "parent"]["git"]["commit"] = "undeployed"
    elif drift == "dirty":
        target.states[ProductsCore.EDGE, "parent"]["git"]["localChanges"] = 1
    else:

        async def _status(**kwargs: Any) -> _Counted:  # ruff: ignore[any-type]
            result = await target._status(**kwargs)
            if str(kwargs.get("server_url", "")).endswith("/parent"):
                result.items[0].payload.update({"behind": 1} if drift == "behind" else {"conflicted": ["conflict"]})
            return result

        target.client.versions.statuses.get_async.side_effect = _status
    repeated = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
    assert repeated["blocked_target_count"] == 1, repeated
    assert any("Parent fleet 'parent'" in reason for reason in repeated["targets"][0]["blocked_reasons"])


async def test_skipped_retry_preserves_receipt_for_later_recovery(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A temporarily unsafe Git state must not erase ownership needed by a later retry."""
    store = ManifestStateStore()
    _, plan, first = await _partial_manifest_apply(leaders, monkeypatch, store)
    leaders["target"].global_behind = 1
    skipped = _JobContext("skipped")
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml",
        expected_plan_sha256=plan["plan_sha256"],
        state_store=store,
        job_context=cast("JobContext", skipped),
        resume_details=first.details,
    )
    assert result["status"] == "partial_skip"
    assert skipped.details["target"]["receipt_groups"] == first.details["target"]["receipt_groups"]
    leaders["target"].global_behind = 0
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
    assert plan["blocked_target_count"] == 0, plan
    recovered = _JobContext("recovered")
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=store, job_context=cast("JobContext", recovered)
    )
    assert result["status"] == "completed", recovered.details
    assert leaders["target"].events.count("fleet:parent") == 1


async def test_receipt_owned_existing_parent_changes_are_retryable(
    leaders: dict[str, _EdgeHarness], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A receipt may own copied parent content without claiming the parent was newly created."""
    loaded = _loaded()
    loaded.manifest.content[:] = [ManifestContent(group="parent", kind="destinations", items=["out"])]
    source, target = leaders["source"], leaders["target"]
    source.destinations["parent/out"] = {"id": "out", "type": "devnull"}
    target.states = deepcopy(source.states)

    def _load(_path: str) -> LoadedConfigManifest:
        return loaded

    monkeypatch.setattr(manifests, "load_config_manifest", _load)

    create = target._create_destination

    def _create_destination(group: str, payload: dict[str, Any]) -> None:
        create(group, payload)
        target.states[ProductsCore.EDGE, "parent"]["git"]["localChanges"] = 1

    monkeypatch.setattr(target, "_create_destination", _create_destination)
    store = ManifestStateStore()
    plan = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
    context = _JobContext()
    result = await manifests.execute_config_manifest_replication(
        "edge.yaml", expected_plan_sha256=plan["plan_sha256"], state_store=store, job_context=cast("JobContext", context)
    )
    assert result["status"] == "completed", context.details
    assert context.details["target"]["created_fleets"] == []
    repeated = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
    assert repeated["blocked_target_count"] == 0, repeated
    # Committing it outside the receipt still invalidates the new plan.
    target.states[ProductsCore.EDGE, "parent"]["git"]["commit"] = "foreign"
    stale = await manifests.plan_config_manifest_replication("edge.yaml", state_store=store)
    assert stale["blocked_target_count"] == 1, stale


def test_edge_fleet_accepts_aliases_and_field_names_and_forbids_extras() -> None:
    """EdgeFleet should validate both camelCase aliases and snake_case names while serializing aliases."""
    from_alias = EdgeFleet.model_validate(
        {
            "id": "edge-prod",
            "workerRemoteAccess": True,
            "isSearch": False,
            "streamtags": ["prod"],
        }
    )
    from_name = EdgeFleet.model_validate(
        {
            "id": "edge-prod",
            "worker_remote_access": True,
            "is_search": False,
            "streamtags": ["prod"],
        }
    )

    assert from_alias == from_name
    assert from_alias.worker_remote_access is True
    assert from_alias.is_search is False
    expected_payload = {
        "id": "edge-prod",
        "workerRemoteAccess": True,
        "isSearch": False,
        "streamtags": ["prod"],
        "type": "edge",
    }
    assert from_alias.payload() == expected_payload
    assert from_name.payload() == expected_payload

    with pytest.raises(ValidationError):
        EdgeFleet.model_validate({"id": "edge-prod", "unknownField": True})


async def test_default_mapping_uses_full_diff_until_file_exists(leaders: dict[str, _EdgeHarness]) -> None:
    """Do not query Cribl with an absent pathspec. Verify the new file after creation."""
    target = leaders["target"]
    target.global_extra_paths = ["local/cribl/unrelated.yml"]
    before = await edge.leader_file_snapshot("target", [edge.MAPPING_FILE])
    assert before[edge.MAPPING_FILE] == {"diff_sha256": canonical_json_digest([]), "file_count": 0}
    assert target.client.versions.commits.diff_async.await_args.kwargs["filename"] is None
    target.mapping_dirty = True
    target.mappings["rollout"] = _mapping("parent")
    after = await edge.leader_file_snapshot("target", [edge.MAPPING_FILE])
    assert target.client.versions.commits.diff_async.await_args.kwargs["filename"] == edge.MAPPING_FILE
    assert after[edge.MAPPING_FILE]["file_count"] == 1
    assert before[edge.MAPPING_FILE] != after[edge.MAPPING_FILE]


@pytest.mark.parametrize("failure", ["partial_status", "empty_result", "missing_diff", "wrong_count"])
async def test_default_mapping_requires_positive_evidence_of_a_clean_file(
    leaders: dict[str, _EdgeHarness], failure: str
) -> None:
    """Only a complete status and an actual full diff can establish absence."""
    versions = leaders["target"].client.versions
    if failure == "partial_status":
        versions.statuses.get_async = AsyncMock(return_value=_Counted({"current": "main"}))
    else:
        response = {
            "empty_result": _Counted(),
            "missing_diff": _Counted({}),
            "wrong_count": _Counted({"diffJson": []}, count=2),
        }[failure]
        versions.commits.diff_async = AsyncMock(return_value=response)
    with pytest.raises(ValueError, match="unavailable"):
        await edge.leader_file_snapshot("target", [edge.MAPPING_FILE])


@pytest.mark.parametrize("failure", ["no_status", "unavailable", "incomplete", "missing"])
async def test_mapping_snapshot_requires_complete_evidence(leaders: dict[str, _EdgeHarness], failure: str) -> None:
    """A missing diff for a pending mapping must block a receipt, even beyond the path preview."""
    target = leaders["target"]
    target.global_extra_paths = [f"local/cribl/a-{i}.yml" for i in range(30)]
    target.mapping_dirty = True
    if failure == "no_status":
        target.client.versions.statuses.get_async = AsyncMock(return_value=_Counted())
    elif failure == "unavailable":
        target.client.versions.commits.diff_async = AsyncMock(side_effect=RuntimeError("Git unavailable"))
    else:
        files = [{**target._diff_file("fleet-mappings"), "isTooBig": True}] if failure == "incomplete" else []
        target.client.versions.commits.diff_async = AsyncMock(return_value=_Counted({"diffJson": files}))
    with pytest.raises((ValueError, RuntimeError), match=r"unavailable|complete"):
        await edge.leader_file_snapshot("target", [edge.MAPPING_FILE])


async def test_write_leader_item_reuses_fleet_index_and_verifies_with_single_get(
    leaders: dict[str, _EdgeHarness],
) -> None:
    """Passing fleet_index avoids full fleet_inventory calls and verifies creations via single-item get."""
    target = leaders["target"]
    fleet_index: dict[str, dict[str, Any]] = {}
    fleets = [EdgeFleet(id="root-fleet").payload(), EdgeFleet(id="child-fleet", inherits="root-fleet").payload()]

    async with edge.connect_to_server("target") as resolved:
        actions = [await edge.write_leader_item(resolved, "fleets", item, fleet_index=fleet_index) for item in fleets]
        repeat = [await edge.write_leader_item(resolved, "fleets", item, fleet_index=fleet_index) for item in fleets]

    assert actions == ["created", "created"]
    assert repeat == ["noop", "noop"]
    assert set(fleet_index) == {"root-fleet", "child-fleet"}
    target.client.groups.list_async.assert_not_awaited()
    assert target.client.groups.get_async.await_count == 2
    assert [call.kwargs["id"] for call in target.client.groups.get_async.await_args_list] == ["root-fleet", "child-fleet"]


async def test_multi_fleet_manifest_plan_validate_and_write_reuse_inventory(
    leaders: dict[str, _EdgeHarness],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Planning, validation, and fleet creation issue O(1) fleet_inventory calls instead of O(F)."""
    fleets = [EdgeFleet(id="fleet-0"), *(EdgeFleet(id=f"fleet-{idx}", inherits="fleet-0") for idx in range(1, 6))]
    manifest = ConfigManifest.model_construct(
        schema_=1,
        wave="multi-fleet",
        source=ManifestSource(server="source", product="edge"),
        targets=["target"],
        fleets=fleets,
        fleet_mappings=[],
        content=[],
    )
    loaded = LoadedConfigManifest.model_construct(
        manifest=manifest,
        path=Path("/safe/multi-fleet.yaml"),
        relative_path="multi-fleet.yaml",
        file_sha256="file",
        manifest_sha256="manifest",
    )
    monkeypatch.setattr(manifests, "load_config_manifest", lambda _path: loaded)

    original_inventory = edge.fleet_inventory
    inventory_calls = 0

    async def _counted_inventory(resolved: ResolvedControlPlane) -> list[dict[str, Any]]:
        nonlocal inventory_calls
        inventory_calls += 1
        return await original_inventory(resolved)

    monkeypatch.setattr(edge, "fleet_inventory", _counted_inventory)
    state = ManifestStateStore()

    plan = await manifests.plan_config_manifest_replication("multi-fleet.yaml", state_store=state)
    assert plan["targets"][0]["summary"]["create"] == 6
    assert inventory_calls == 1

    inventory_calls = 0
    validation = await manifests.validate_config_manifest("multi-fleet.yaml", detail_scope="all")
    assert validation["targets"][0]["summary"]["create"] == 6
    assert inventory_calls == 1

    inventory_calls = 0
    verified_fleet_ids: list[str] = []
    original_get_resource = edge.get_resource

    async def _counted_get_resource(client: Any, kind: Any, *, item_id: str, **kwargs: Any) -> dict[str, Any]:  # ruff: ignore[any-type]
        if kind == "groups":
            verified_fleet_ids.append(item_id)
        return await original_get_resource(client, kind, item_id=item_id, **kwargs)

    monkeypatch.setattr(edge, "get_resource", _counted_get_resource)
    snapshot = await manifests._source_snapshot(loaded)
    monkeypatch.setattr(manifests, "_fleet_receipt_snapshot", AsyncMock(return_value={}))
    detail = await manifests._write_target("target", loaded=loaded, source_snapshot=snapshot)
    assert detail["summary"]["created"] == 6
    assert inventory_calls == 1
    assert verified_fleet_ids == ["fleet-0", "fleet-1", "fleet-2", "fleet-3", "fleet-4", "fleet-5"]
