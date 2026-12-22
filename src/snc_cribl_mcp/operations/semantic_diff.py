"""Semantic config comparison helpers.

The comparison here intentionally separates functional drift from differences
that identify a specific leader, datacenter, or runtime revision.
"""

from collections.abc import Iterator
from typing import Any, cast

from ..models.json_types import JsonValue
from .common import join_path
from .config_objects import ConfigObjectKind
from .redaction import REDACTED_VALUE

_MAX_DIFFERENCES = 100
_IDENTITY_LEAVES = {
    "_id",
    "guid",
    "groupid",
    "id",
    "instanceid",
    "uid",
    "uuid",
}
_ENDPOINT_LEAVES = {
    "address",
    "addresses",
    "endpoint",
    "endpoints",
    "host",
    "hostname",
    "hosts",
    "server",
    "servers",
    "url",
    "urls",
}
_TLS_IDENTITY_LEAVES = {
    "ca",
    "capath",
    "cert",
    "certpath",
    "key",
    "keypath",
    "passphrase",
    "secret",
    "token",
}
_VOLATILE_LEAVES = {
    "commit",
    "created",
    "createdat",
    "hash",
    "lastupdate",
    "modified",
    "modifiedat",
    "revision",
    "timestamp",
    "updated",
    "updatedat",
    "version",
}


def _indexed_path(prefix: str, index: int) -> str:
    return f"{prefix}[{index}]" if prefix else f"[{index}]"


def _path_leaf(path: str) -> str:
    leaf = path.rsplit(".", maxsplit=1)[-1]
    return leaf.split("[", maxsplit=1)[0].casefold()


def _path_contains_function_id(path: str) -> bool:
    return ".functions[" in path and _path_leaf(path) == "id"


def _classify_difference(path: str) -> tuple[str, str]:
    leaf = _path_leaf(path)
    category = "functional"
    reason = "functional configuration"
    if _path_contains_function_id(path):
        return category, reason
    if leaf in _VOLATILE_LEAVES:
        category = "volatile"
        reason = "volatile metadata"
    elif leaf in _IDENTITY_LEAVES:
        category = "identity"
        reason = "object identity"
    elif leaf in _ENDPOINT_LEAVES:
        category = "identity"
        reason = "environment hostname" if leaf in {"host", "hostname", "hosts"} else "environment endpoint list"
    elif leaf in _TLS_IDENTITY_LEAVES:
        category = "identity"
        reason = "environment credential reference"
    return category, reason


def _diff_paths(source: JsonValue, target: JsonValue, *, prefix: str = "") -> Iterator[str]:
    """Walk the entire object even when the preview fills up."""
    if source == target:
        return
    if isinstance(source, dict) and isinstance(target, dict):
        for key in sorted(source.keys() | target.keys()):
            child = join_path(prefix, key)
            if key not in source or key not in target:
                yield child
            else:
                yield from _diff_paths(source[key], target[key], prefix=child)
    elif isinstance(source, list) and isinstance(target, list):
        for index, (left, right) in enumerate(zip(source, target, strict=False)):
            yield from _diff_paths(left, right, prefix=_indexed_path(prefix, index))
        if len(source) != len(target):
            yield join_path(prefix, "length")
    else:
        yield prefix or "$"


def compare_config_objects(
    kind: ConfigObjectKind,
    source: dict[str, Any],
    target: dict[str, Any],
) -> dict[str, Any]:
    """Classify every change, prioritizing functional examples in the bounded preview."""
    counts = {"functional": 0, "identity": 0, "volatile": 0}
    examples: dict[str, list[dict[str, str]]] = {category: [] for category in counts}
    for path in _diff_paths(source, target):
        category, reason = _classify_difference(path)
        counts[category] += 1
        if counts[category] <= _MAX_DIFFERENCES:
            examples[category].append({"path": path, "reason": reason})

    remaining = _MAX_DIFFERENCES
    for preview in examples.values():
        del preview[remaining:]
        remaining -= len(preview)
    total = sum(counts.values())
    return {
        "kind": kind,
        "status": "functional_difference" if counts["functional"] else "functionally_equivalent",
        "functional_differences": examples["functional"],
        "identity_differences": examples["identity"],
        "volatile_differences": examples["volatile"],
        "difference_count": total,
        "difference_counts": counts,
        "differences_truncated": total > _MAX_DIFFERENCES,
    }


def _contains_redaction(value: JsonValue) -> bool:
    """Recognize incomplete inputs when adapting a strict response without a canonical comparison."""
    if isinstance(value, dict):
        return any(_contains_redaction(child) for child in value.values())
    if isinstance(value, list):
        return any(_contains_redaction(child) for child in value)
    return value == REDACTED_VALUE


def _semantic_item_from_sync_item(kind: ConfigObjectKind, item: dict[str, Any]) -> dict[str, Any]:
    item_id = str(item.get("item_id", ""))
    if item.get("status") == "in_sync":
        return {
            "item_id": item_id,
            "sync_status": "in_sync",
            "semantic_status": "functionally_equivalent",
            "functional_differences": [],
            "identity_differences": [],
            "volatile_differences": [],
        }

    comparison = item.get("semantic_comparison")
    if comparison is None:
        source = item.get("source")
        target = item.get("target")
        if isinstance(source, dict) and isinstance(target, dict) and not _contains_redaction([source, target]):
            comparison = compare_config_objects(kind, cast("dict[str, Any]", source), cast("dict[str, Any]", target))
    if comparison is not None:
        return {
            "item_id": item_id,
            "sync_status": item.get("status"),
            "semantic_status": comparison["status"],
            "difference_counts": comparison["difference_counts"],
            "differences_truncated": comparison["differences_truncated"],
            "functional_differences": comparison["functional_differences"],
            "identity_differences": comparison["identity_differences"],
            "volatile_differences": comparison["volatile_differences"],
        }

    sync_status = str(item.get("status", "unknown"))
    result: dict[str, Any] = {
        "item_id": item_id,
        "sync_status": sync_status,
        "semantic_status": sync_status,
        "functional_differences": [],
        "identity_differences": [],
        "volatile_differences": [],
    }
    if sync_status == "different":
        result["semantic_status"] = "not_evaluated"
        result["warnings"] = ["Source and target payloads were not available for semantic comparison."]
    return result


def _omitted_item_count(sync_result: dict[str, Any]) -> int:
    omitted = sync_result.get("omitted_item_count", 0)
    return omitted if isinstance(omitted, int) and omitted > 0 else 0


def _sync_response_was_truncated(sync_result: dict[str, Any]) -> bool:
    return sync_result.get("response_truncated") is True or _omitted_item_count(sync_result) > 0


def _semantic_in_sync(sync_result: dict[str, Any], items: list[dict[str, Any]]) -> bool:
    if sync_result.get("in_sync") is True:
        return True
    if _sync_response_was_truncated(sync_result):
        return False
    return all(item["semantic_status"] == "functionally_equivalent" for item in items)


def _semantic_warnings(sync_result: dict[str, Any]) -> list[str]:
    warnings: list[str] = [warning for warning in sync_result.get("warnings", []) if isinstance(warning, str)]
    omitted_count = _omitted_item_count(sync_result)
    if omitted_count and sync_result.get("in_sync") is not True:
        warnings.append(
            f"Semantic validation was incomplete because {omitted_count} item result(s) were omitted from the sync response."
        )
    return warnings


def semantic_validation_from_sync_result(kind: ConfigObjectKind, sync_result: dict[str, Any]) -> dict[str, Any]:
    """Convert byte-level sync validation output into semantic validation output."""
    items = [
        _semantic_item_from_sync_item(kind, cast("dict[str, Any]", item))
        for item in sync_result.get("items", [])
        if isinstance(item, dict)
    ]
    warnings = _semantic_warnings(sync_result)
    missing_on_source = sum(item["semantic_status"] == "missing_on_source" for item in items)
    missing_on_target = sum(item["semantic_status"] == "missing_on_target" for item in items)
    not_evaluated = sum(item["semantic_status"] == "not_evaluated" for item in items)
    if not_evaluated:
        warnings.append(f"Semantic validation was incomplete because {not_evaluated} item(s) lacked comparison payloads.")
    classified_statuses = {
        "functionally_equivalent",
        "functional_difference",
        "missing_on_source",
        "missing_on_target",
        "not_evaluated",
    }
    unavailable = sum(item["semantic_status"] not in classified_statuses for item in items)
    result: dict[str, Any] = {
        **{key: value for key, value in sync_result.items() if key not in {"in_sync", "items", "counts", "warnings"}},
        "semantic_evaluation_complete": not (not_evaluated or unavailable or _sync_response_was_truncated(sync_result)),
        "semantic_in_sync": _semantic_in_sync(sync_result, items),
        "semantic_counts": {
            "functionally_equivalent": sum(item["semantic_status"] == "functionally_equivalent" for item in items),
            "functional_difference": sum(item["semantic_status"] == "functional_difference" for item in items),
            "missing_on_source": missing_on_source,
            "missing_on_target": missing_on_target,
            "missing": missing_on_source + missing_on_target,
            "not_evaluated": not_evaluated,
            "unavailable": unavailable,
        },
        "items": items,
    }
    if warnings:
        result["warnings"] = warnings
    return result


__all__ = ["compare_config_objects", "semantic_validation_from_sync_result"]
