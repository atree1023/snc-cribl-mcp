"""Content-sensitive lookup validation, copy planning, and post-write checks."""

import asyncio
import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from cribl_control_plane.models.security import Security

from snc_cribl_mcp.operations import sync
from snc_cribl_mcp.operations.common import DEFAULT_MAX_CONCURRENCY
from snc_cribl_mcp.operations.semantic_diff import semantic_validation_from_sync_result


class _Lookups:
    def __init__(self) -> None:
        self.source = {"active.csv": b"k\n\xff\n", "unrelated.csv": b"other"}
        self.target = {"active.csv": b"k\n2\n", "unrelated.csv": b"other", "target-only.csv": b"other"}
        self.modified = 1
        self.calls: list[tuple[str, str]] = []
        self.uploads: list[bytes] = []
        self.patches: list[dict[str, Any]] = []
        self.missing_content = False
        self.corrupt = False
        self.peak = self.active = 0

    async def handle(self, request: httpx.Request) -> httpx.Response:
        """Serve metadata separately from the raw lookup bytes."""
        source = request.url.host == "source.invalid"
        values = self.source if source else self.target
        path = request.url.path.split("/system/lookups")[-1].strip("/")
        if request.method == "GET" and path.endswith("/content"):
            assert request.url.params.get("raw") == "1"
            name = path.removesuffix("/content")
            self.calls.append(("source" if source else "target", name))
            self.active += 1
            self.peak = max(self.peak, self.active)
            try:
                await asyncio.sleep(0.001)
                if self.missing_content and not source and name == "active.csv":
                    return httpx.Response(404)
                return httpx.Response(200, content=values[name], headers={"Content-Type": "text/csv"})
            finally:
                self.active -= 1
        if request.method == "PUT":
            assert not source
            self.uploads.append(request.content)
            return httpx.Response(200, json={"filename": "new.tmp"})
        if request.method == "PATCH":
            assert not source
            self.patches.append(json.loads(request.content))
            self.target[path] = b"k\n3\n" if self.corrupt else self.uploads[-1]
        if path and path not in values:
            return httpx.Response(404)
        items = [
            {
                "id": name,
                "size": len(body),
                "modified": self.modified if source else 42,
                "version": "a" if source else "b",
                "description": "portable",
            }
            for name, body in values.items()
            if not path or name == path
        ]
        return httpx.Response(200, json={"items": items, "count": len(items)})


@pytest.fixture
async def lookups(monkeypatch: pytest.MonkeyPatch) -> AsyncGenerator[_Lookups]:
    """Use the real HTTP operations with an in-memory transport only."""
    store = _Lookups()
    async with httpx.AsyncClient(transport=httpx.MockTransport(store.handle)) as client:

        def _leader(name: str) -> SimpleNamespace:
            sdk = SimpleNamespace(server_url=f"https://{name}.invalid/api/v1", async_client=client)
            return SimpleNamespace(
                server_name=name,
                config=SimpleNamespace(timeout_ms=1000),
                security=Security(bearer_auth="mock"),
                client=SimpleNamespace(sdk_configuration=sdk),
            )

        @asynccontextmanager
        async def _pair(source: str, target: str) -> AsyncGenerator[tuple[SimpleNamespace, SimpleNamespace]]:
            yield _leader(source), _leader(target)

        monkeypatch.setattr(sync, "connect_server_pair", _pair)
        yield store


@pytest.mark.parametrize("single", [True, False])
async def test_lookup_validation_and_planning_use_content_and_filter_before_downloading(
    lookups: _Lookups, *, single: bool
) -> None:
    """Changing bytes but neither length nor metadata invalidates a plan. Timestamps do not."""
    selection: dict[str, Any] = {"item_id": "active.csv"} if single else {"item_pattern": "active*"}
    result = await sync.validate_resource_sync(
        "lookups", "source", "target", group_id="default", include_payloads=True, **selection
    )
    assert result["items"][0]["differing_paths"] == ["content_sha256"]
    assert "_content" not in json.dumps(result)
    assert semantic_validation_from_sync_result("lookups", result)["semantic_in_sync"] is False

    async def _plan() -> dict[str, Any]:
        return await sync.copy_resource_config("lookups", "source", "target", group_id="default", dry_run=True, **selection)

    plan = await _plan()
    assert plan["planned_updated_count"] == 1
    lookups.modified = 999
    assert (await _plan())["plan_sha256"] == plan["plan_sha256"]
    lookups.target["active.csv"] = b"k\n4\n"
    with pytest.raises(ValueError, match="stale"):
        await sync.copy_resource_config(
            "lookups", "source", "target", group_id="default", expected_plan_sha256=plan["plan_sha256"], **selection
        )
    assert not lookups.uploads
    lookups.target["active.csv"] = lookups.source["active.csv"]
    assert (await _plan())["planned_skipped_count"] == 1
    assert set(lookups.calls) == {("source", "active.csv"), ("target", "active.csv")}


@pytest.mark.parametrize("single", [False, True])
@pytest.mark.parametrize("corrupt", [False, True])
async def test_lookup_post_write_validation_reads_back_the_bytes(lookups: _Lookups, *, single: bool, corrupt: bool) -> None:
    """Preserve non-UTF-8 bytes and detect same-size corruption on the server."""
    lookups.corrupt = corrupt
    selection: dict[str, Any] = {"item_id": "active.csv"} if single else {"item_pattern": "active*"}
    result = await sync.copy_resource_config("lookups", "source", "target", group_id="default", **selection)
    assert lookups.uploads == [lookups.source["active.csv"]]
    assert lookups.patches == [{"id": "active.csv", "description": "portable", "fileInfo": {"filename": "new.tmp"}}]
    assert result["items"][0]["validation"]["status"] == ("different" if corrupt else "in_sync")
    assert lookups.calls.count(("target", "active.csv")) == 2
    assert len(lookups.calls) == 3


async def test_missing_lookup_body_does_not_authorize_create(lookups: _Lookups) -> None:
    """A content 404 after a successful metadata read is an inspection failure."""
    lookups.missing_content = True
    plan = await sync.copy_resource_config(
        "lookups", "source", "target", group_id="default", item_id="active.csv", dry_run=True
    )
    assert plan["failed_count"] == 1
    assert plan["planned_count"] == 0
    assert not lookups.uploads
    batch = await sync.copy_resource_config("lookups", "source", "target", group_id="default", dry_run=True)
    assert batch["failed_count"] == 1
    assert batch["planned_skipped_count"] == 1
    assert batch["planned_count"] == 0


async def test_lookup_comparison_bounds_both_leaders_together(lookups: _Lookups) -> None:
    """The per-call limit applies across both sides of a large lookup comparison."""
    lookups.source = {f"file{i}.csv": b"data" for i in range(20)}
    lookups.target = dict(lookups.source)
    result = await sync.validate_resource_sync("lookups", "source", "target", group_id="default")
    assert result["in_sync"] is True
    assert len(lookups.calls) == 40
    assert 1 < lookups.peak <= DEFAULT_MAX_CONCURRENCY
