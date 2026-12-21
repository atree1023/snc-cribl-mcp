"""Opt-in fixtures for isolated job scheduling and collector orchestration tests."""

from unittest.mock import MagicMock

import pytest

from snc_cribl_mcp import config
from snc_cribl_mcp.operations import destinations, sources


@pytest.fixture
def job_servers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve job labels without reading an operator's config or credentials."""
    names = ("prod", "test", "other", "one", "leader-a", "leader-b", "target", "default")
    monkeypatch.setattr(config, "_load_config_sections", lambda: ({}, {name: {} for name in names}))


@pytest.fixture
def connector_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide per-client list stubs to orchestration tests. HTTP contracts use MockTransport separately."""

    async def _collect(client: MagicMock, *, kind: str, server_url: str, timeout_ms: int) -> object:
        return await getattr(client, kind).list_async(server_url=server_url, timeout_ms=timeout_ms)

    monkeypatch.setattr(sources, "collect_connectors", _collect)
    monkeypatch.setattr(destinations, "collect_connectors", _collect)
