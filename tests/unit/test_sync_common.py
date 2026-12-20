"""Unit tests for shared sync tool helpers."""

import pytest

from snc_cribl_mcp.tools.sync_common import validate_group_scope

_GROUPS_REJECT_MSG = (
    "source_group and target_group only apply to sources, destinations, pipelines, and routes, "
    "plus breakers, lookups, and variables."
)
_SOURCE_GROUP_REQUIRED_MSG = (
    "source_group is required for sources, destinations, pipelines, routes, breakers, lookups, and variables."
)


@pytest.mark.parametrize(
    ("resource_kind", "source_group", "target_group"),
    [
        ("groups", None, None),
        ("sources", "default", None),
        ("destinations", "default", "target-group"),
        ("pipelines", "edge-a", "edge-b"),
        ("routes", "default", None),
        ("breakers", "default", None),
        ("lookups", "default", "other"),
        ("variables", "default", None),
    ],
)
def test_validate_group_scope_accepts_valid_combinations(
    resource_kind: str,
    source_group: str | None,
    target_group: str | None,
) -> None:
    """Valid product-scoped and group-scoped selector combinations should pass."""
    validate_group_scope(resource_kind, source_group=source_group, target_group=target_group)


@pytest.mark.parametrize(
    ("source_group", "target_group"),
    [
        ("default", None),
        (None, "target-group"),
        ("default", "target-group"),
    ],
)
def test_validate_group_scope_rejects_group_selectors_for_groups(
    source_group: str | None,
    target_group: str | None,
) -> None:
    """Product-scoped groups should reject source_group and target_group with exact message."""
    with pytest.raises(ValueError, match=f"^{_GROUPS_REJECT_MSG}$"):
        validate_group_scope("groups", source_group=source_group, target_group=target_group)


@pytest.mark.parametrize(
    ("resource_kind", "target_group"),
    [
        ("sources", None),
        ("destinations", "target-group"),
        ("pipelines", None),
        ("routes", None),
        ("breakers", None),
        ("lookups", "target-group"),
        ("variables", None),
    ],
)
def test_validate_group_scope_requires_source_group_for_group_scoped_resources(
    resource_kind: str,
    target_group: str | None,
) -> None:
    """Group-scoped resource kinds should require source_group with exact message."""
    with pytest.raises(ValueError, match=f"^{_SOURCE_GROUP_REQUIRED_MSG}$"):
        validate_group_scope(resource_kind, source_group=None, target_group=target_group)
