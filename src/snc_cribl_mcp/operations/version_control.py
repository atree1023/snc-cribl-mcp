"""Cribl configuration version-control and deployment workflows.

The helpers in this module deliberately separate read-only planning from
mutation.  Every mutating workflow can first return a content-addressed plan;
the caller then supplies that plan hash to guard against configuration drift
between review and execution.
"""

import asyncio
import inspect
import re
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from itertools import starmap
from typing import Any, Literal, Protocol, cast
from urllib.parse import urlsplit, urlunsplit

from cribl_control_plane.errors import CriblControlPlaneError
from cribl_control_plane.models.productscore import ProductsCore

from ..client.cribl_client import ResolvedControlPlane, connect_to_server
from ..models.json_types import canonical_json_digest
from . import leader_git
from .common import (
    HTTP_NOT_FOUND,
    build_bounded_error_payload,
    collect_paginated_sdk_response_items,
    counted_sdk_response_count,
    counted_sdk_response_items,
    encode_path_segment,
    gather_bounded,
    validate_path_segment,
)
from .common import normalize_group_text as _optional_text
from .git_diff import bounded_diff

type CompareTo = Literal["deployed", "head"]
type ProductScope = Literal["all", "edge", "stream"]
type FleetProgressCallback = Callable[[dict[str, Any]], Awaitable[None]]

_PRODUCTS: tuple[ProductsCore, ...] = (ProductsCore.STREAM, ProductsCore.EDGE)
_DEFAULT_READ_CONCURRENCY = 8
_GROUP_GIT_FIELDS = "git.commit,git.localChanges"
_MAX_SUMMARY_PATHS = 100
_MAX_STATUS_PATHS = 25
_MAX_GIT_PATH_CHARS = 1024
_GIT_PATHSPEC_METACHARS = "*?[]:\\"
_LEADER_METADATA_PATH = "local/cribl/groups.yml"
# Abbreviated through full SHA-1/SHA-256 object names.
_GIT_HASH = re.compile(r"[0-9a-f]{7,64}")
_WORKFLOW = ["commit_groups", "deploy_groups", "commit_leader", "push"]


class _ModelLike(Protocol):
    """Protocol for SDK response models used by serialization helpers."""

    def model_dump(self, **kwargs: object) -> object:
        """Return a JSON-compatible representation."""


def _field_value(payload: dict[str, Any], *names: str) -> object:
    """Return the first non-null field value while preserving zero and false."""
    for name in names:
        value = payload.get(name)
        if value is not None:
            return value
    return None


@dataclass(frozen=True, slots=True)
class GroupTarget:
    """Resolved Stream worker group or Edge fleet deployment target."""

    product: ProductsCore
    group_id: str
    name: str | None = None
    description: str | None = None
    inherits: str | None = None
    config_version: str | None = None
    committed_version: str | None = None
    local_changes: int | None = None
    worker_count: int | None = None
    deploying_worker_count: int | None = None
    incompatible_worker_count: int | None = None
    failed_worker_count: int | None = None

    @classmethod
    def from_payload(cls, product: ProductsCore, payload: dict[str, Any]) -> GroupTarget:
        """Build a deployment target from a serialized SDK group response."""
        group_id = _optional_text(payload.get("id"))
        if group_id is None:
            msg = f"A {product.value} group/fleet response did not include an id."
            raise ValueError(msg)

        git = payload.get("git")
        git_payload = cast("dict[str, Any]", git) if isinstance(git, dict) else {}
        return cls(
            product=product,
            group_id=group_id,
            name=_optional_text(payload.get("name")),
            description=_optional_text(payload.get("description")),
            inherits=_optional_text(payload.get("inherits")),
            config_version=_optional_text(_field_value(payload, "configVersion", "config_version")),
            committed_version=_optional_text(git_payload.get("commit")),
            local_changes=_optional_int(_field_value(git_payload, "localChanges", "local_changes")),
            worker_count=_optional_int(_field_value(payload, "workerCount", "worker_count")),
            deploying_worker_count=_optional_int(_field_value(payload, "deployingWorkerCount", "deploying_worker_count")),
            incompatible_worker_count=_optional_int(
                _field_value(payload, "incompatibleWorkerCount", "incompatible_worker_count")
            ),
            failed_worker_count=_optional_int(_field_value(payload, "failedWorkerCount", "failed_worker_count")),
        )

    def as_dict(self) -> dict[str, Any]:
        """Return stable JSON metadata for plans and responses."""
        return {
            "product": self.product.value,
            "id": self.group_id,
            "name": self.name,
            "description": self.description,
            "inherits": self.inherits,
            "committed_version": self.committed_version,
            "deployed_version": self.config_version,
            "local_changes": self.local_changes,
            "worker_count": self.worker_count,
            "deploying_worker_count": self.deploying_worker_count,
            "incompatible_worker_count": self.incompatible_worker_count,
            "failed_worker_count": self.failed_worker_count,
        }


def _target_ref(target: GroupTarget) -> dict[str, str | None]:
    """Return compact target identity for plans and mutation results."""
    return {
        "product": target.product.value,
        "id": target.group_id,
        "name": target.name,
        "inherits": target.inherits,
    }


def _optional_int(value: object) -> int | None:
    """Return an integer for numeric SDK fields when possible."""
    if value is None or isinstance(value, bool) or not isinstance(value, int | float | str):
        return None
    try:
        return int(value)
    except TypeError, ValueError:
        return None


def _serialize_model(value: object) -> dict[str, Any]:
    """Serialize one SDK model into a JSON-compatible dictionary."""
    model_dump = getattr(value, "model_dump", None)
    if not callable(model_dump):
        if isinstance(value, dict):
            return cast("dict[str, Any]", value)
        msg = f"Expected an SDK model response, received {type(value).__name__}."
        raise TypeError(msg)

    payload = cast(
        "_ModelLike",
        value,
    ).model_dump(mode="json", by_alias=True, exclude_none=True)
    if not isinstance(payload, dict):
        msg = f"Expected an SDK model dictionary, received {type(payload).__name__}."
        raise TypeError(msg)
    return cast("dict[str, Any]", payload)


def _serialize_counted_response(response: object) -> dict[str, Any]:
    """Serialize a counted SDK response without assuming generated model types."""
    raw_items = counted_sdk_response_items(response, context="version-control SDK response")
    items = [_serialize_model(item) for item in raw_items]
    count = counted_sdk_response_count(response)
    return {
        "count": len(items) if count is None else count,
        "items": items,
    }


async def _serialize_paginated_counted_response(response: object) -> dict[str, Any]:
    """Serialize every page from a counted SDK list response."""
    raw_items, count = await collect_paginated_sdk_response_items(
        response,
        context="version-control SDK response",
    )
    items = [_serialize_model(item) for item in raw_items]
    return {
        "count": len(items) if count is None else max(count, len(items)),
        "items": items,
    }


def _first_counted_item(response: object) -> dict[str, Any] | None:
    """Return the first serialized item in a counted SDK response."""
    payload = _serialize_counted_response(response)
    items = cast("list[dict[str, Any]]", payload["items"])
    return items[0] if items else None


def _same_version(left: str | None, right: str | None) -> bool:
    """Return whether two Cribl version strings name the same Git commit.

    Cribl abbreviates a group's ``git.commit`` but echoes ``configVersion`` exactly as
    it was deployed, and a Leader-scoped commit returns a full hash. One commit can
    therefore appear in both forms. Comparing them as plain strings reports a
    deployed group as permanently pending, so genuine hashes compare by prefix.
    """
    if left is None or right is None:
        return False
    if left == right:
        return True
    shorter, longer = sorted((left.casefold(), right.casefold()), key=len)
    return bool(_GIT_HASH.fullmatch(shorter) and _GIT_HASH.fullmatch(longer)) and longer.startswith(shorter)


def _selected_products(scope: ProductScope) -> tuple[ProductsCore, ...]:
    """Map a tool-facing product scope to SDK product values."""
    if scope == "all":
        return _PRODUCTS
    if scope == "stream":
        return (ProductsCore.STREAM,)
    if scope == "edge":
        return (ProductsCore.EDGE,)
    msg = "product must be exactly 'all', 'stream', or 'edge'."
    raise ValueError(msg)


def _group_server_url(base_url: str, group_id: str) -> str:
    """Return the Cribl group/fleet-scoped API base URL."""
    return f"{base_url.rstrip('/')}/m/{encode_path_segment(group_id, field_name='group_id')}"


async def _list_product_targets(
    resolved: ResolvedControlPlane,
    product: ProductsCore,
) -> list[GroupTarget]:
    """List groups/fleets for one product with Git and deployment metadata."""
    try:
        response = await resolved.client.groups.list_async(
            product=product,
            fields=_GROUP_GIT_FIELDS,
            timeout_ms=resolved.config.timeout_ms,
        )
    except CriblControlPlaneError as exc:
        if exc.status_code == HTTP_NOT_FOUND:
            return []
        raise
    serialized = await _serialize_paginated_counted_response(response)
    return [
        GroupTarget.from_payload(product, payload)
        for payload in cast("list[dict[str, Any]]", serialized["items"])
        if not (
            product == ProductsCore.STREAM
            and (
                payload.get("isSearch") is True
                or _optional_text(payload.get("type")) in {"lake_access", "local_search", "search"}
            )
        )
    ]


async def _list_targets(
    resolved: ResolvedControlPlane,
    products: tuple[ProductsCore, ...],
) -> list[GroupTarget]:
    """List groups/fleets with Git and deployment metadata."""
    if not products:
        return []
    if len(products) == 1:
        return await _list_product_targets(resolved, products[0])
    batches = await asyncio.gather(*(_list_product_targets(resolved, product) for product in products))
    return [target for batch in batches for target in batch]


def _target_matches(target: GroupTarget, selector: str, *, case_sensitive: bool) -> bool:
    """Return whether a selector matches a target id, name, or description."""
    expected = selector if case_sensitive else selector.casefold()
    for candidate in (target.group_id, target.name, target.description):
        if candidate is None:
            continue
        actual = candidate if case_sensitive else candidate.casefold()
        if actual == expected:
            return True
    return False


def _resolve_target_from_list(targets: list[GroupTarget], selector: str) -> GroupTarget:
    """Resolve a unique target by id, name, or description."""
    normalized = selector.strip()
    if not normalized:
        msg = "Group/fleet selectors must not be blank."
        raise ValueError(msg)

    for case_sensitive in (True, False):
        matched = [target for target in targets if _target_matches(target, normalized, case_sensitive=case_sensitive)]
        if len(matched) == 1:
            return matched[0]
        if len(matched) > 1:
            ids = ", ".join(sorted(target.group_id for target in matched))
            msg = f"Group/fleet selector '{selector}' matched multiple targets: {ids}."
            raise ValueError(msg)

    available = ", ".join(sorted(target.group_id for target in targets)) or "none"
    msg = f"Could not resolve group/fleet selector '{selector}'. Available ids: {available}."
    raise ValueError(msg)


async def _refresh_target(
    resolved: ResolvedControlPlane,
    target: GroupTarget,
) -> GroupTarget:
    """Refresh one already-resolved target's Git and deployment metadata directly."""
    response = await resolved.client.groups.get_async(
        product=target.product,
        id=validate_path_segment(target.group_id, field_name="group_id"),
        fields=_GROUP_GIT_FIELDS,
        timeout_ms=resolved.config.timeout_ms,
    )
    payload = _first_counted_item(response)
    return target if payload is None else GroupTarget.from_payload(target.product, payload)


async def _get_target(
    resolved: ResolvedControlPlane,
    *,
    product: ProductsCore,
    selector: str,
) -> GroupTarget:
    """Resolve and refresh one target's Git and deployment metadata."""
    targets = await _list_targets(resolved, (product,))
    selected = _resolve_target_from_list(targets, selector)
    return await _refresh_target(resolved, selected)


def _status_changed_paths(status: dict[str, Any]) -> list[str]:  # ruff: ignore[complex-structure]
    """Return every changed path represented by a Cribl Git status response."""
    paths: set[str] = set()
    for field in ("conflicted", "created", "deleted", "modified", "not_added", "notAdded", "staged"):
        values = status.get(field)
        if isinstance(values, list):
            paths.update(str(value) for value in cast("list[object]", values) if value is not None)

    files = status.get("files")
    if isinstance(files, list):
        for item_value in cast("list[object]", files):
            if isinstance(item_value, dict):
                item = cast("dict[str, object]", item_value)
                path = _optional_text(item.get("path"))
                if path is not None:
                    paths.add(path)

    renamed = status.get("renamed")
    if isinstance(renamed, list):
        for item_value in cast("list[object]", renamed):
            if not isinstance(item_value, dict):
                continue
            item = cast("dict[str, object]", item_value)
            for field in ("from", "from_", "to"):
                path = _optional_text(item.get(field))
                if path is not None:
                    paths.add(path)
    return sorted(paths)


def _filtered_status_paths(
    status: dict[str, Any],
    *,
    ignore_groups_yml: bool = False,
) -> tuple[list[str], list[str], list[str]]:
    """Return filtered changed paths, conflicted paths, and ignored metadata paths."""
    changed_paths = _status_changed_paths(status)
    conflicts = status.get("conflicted")
    conflicted = sorted(str(item) for item in cast("list[object]", conflicts)) if isinstance(conflicts, list) else []
    ignored = [_LEADER_METADATA_PATH] if ignore_groups_yml and _LEADER_METADATA_PATH in changed_paths else []
    # A conflict still needs resolution even when ordinary metadata edits are ignored.
    changed_paths = [path for path in changed_paths if path not in ignored or path in conflicted]
    return changed_paths, conflicted, ignored


def _status_summary(status: dict[str, Any], *, ignore_groups_yml: bool = False) -> dict[str, Any]:
    """Build a compact, stable summary from a Git status item."""
    changed_paths, conflicted, ignored = _filtered_status_paths(status, ignore_groups_yml=ignore_groups_yml)
    return {
        "branch": _optional_text(status.get("current")),
        "ahead": _optional_int(status.get("ahead")) or 0,
        "behind": _optional_int(status.get("behind")) or 0,
        "clean": not changed_paths,
        "changed_count": len(changed_paths),
        "changed_paths": changed_paths[:_MAX_STATUS_PATHS],
        "changed_paths_truncated": len(changed_paths) > _MAX_STATUS_PATHS,
        "changed_paths_sha256": canonical_json_digest(changed_paths),
        "conflicted": conflicted[:_MAX_STATUS_PATHS],
        "conflict_count": len(conflicted),
        "conflicts_truncated": len(conflicted) > _MAX_STATUS_PATHS,
        "conflicts_sha256": canonical_json_digest(conflicted),
        "ignored_paths": ignored,
    }


def _compact_git_status(
    status: dict[str, Any],
    *,
    include_change_metadata: bool = True,
) -> dict[str, Any]:
    """Return safety-relevant Git state without repeating changed path previews."""
    excluded = {"changed_paths", "changed_paths_truncated"}
    if not include_change_metadata:
        excluded.update({"changed_count", "changed_paths_sha256"})
    return {key: value for key, value in status.items() if key not in excluded}


def _target_status_snapshot(target: GroupTarget, git_status: dict[str, Any]) -> dict[str, Any]:
    """Return target metadata aligned with the same Git-status snapshot."""
    snapshot = target.as_dict()
    snapshot["local_changes"] = git_status["local_changes"]
    return snapshot


def _plan_change_summary(
    git_status: dict[str, Any],
    pending_diff: dict[str, Any],
    *,
    files: list[str] | None = None,
) -> dict[str, Any]:
    """Return one bounded changed-path preview and complete drift digests for a plan."""
    selected_files = set(files) if files is not None else None
    diff_summary = _diff_summary(cast("dict[str, Any]", pending_diff["payload"]), files=selected_files)
    if selected_files is None:
        changed_count = int(git_status["changed_count"])
        changed_paths = cast("list[str]", git_status["changed_paths"])
        changed_paths_truncated = bool(git_status["changed_paths_truncated"])
        changed_paths_sha256 = git_status["changed_paths_sha256"]
    else:
        changed_paths = cast("list[str]", diff_summary["paths"])
        changed_count = int(diff_summary["path_count"])
        changed_paths_truncated = bool(diff_summary["paths_truncated"])
        changed_paths_sha256 = diff_summary["paths_sha256"]
    return {
        "changed_count": changed_count,
        "changed_paths": changed_paths[:_MAX_STATUS_PATHS],
        "changed_paths_truncated": changed_paths_truncated or len(changed_paths) > _MAX_STATUS_PATHS,
        "changed_paths_sha256": changed_paths_sha256,
        "pending_diff_sha256": pending_diff["sha256"],
        "file_count": diff_summary["file_count"],
        "added_lines": diff_summary["added_lines"],
        "deleted_lines": diff_summary["deleted_lines"],
        "binary_file_count": diff_summary["binary_file_count"],
        "too_big_file_count": diff_summary["too_big_file_count"],
    }


def _execution_change_counts_from_plan_summary(plan_summary: dict[str, Any]) -> dict[str, Any]:
    """Return change counts from a plan change summary without path previews."""
    return {
        key: value
        for key, value in plan_summary.items()
        if key not in {"changed_paths", "changed_paths_truncated", "changed_paths_sha256", "pending_diff_sha256"}
    }


def _execution_change_counts(
    git_status: dict[str, Any],
    pending_diff: dict[str, Any],
) -> dict[str, Any]:
    """Return change counts for execution results without path previews."""
    return _execution_change_counts_from_plan_summary(_plan_change_summary(git_status, pending_diff))


async def _group_status_raw(resolved: ResolvedControlPlane, group_id: str) -> dict[str, Any]:
    """Retrieve the raw scoped Git status payload for one group or fleet."""
    response = await resolved.client.versions.statuses.get_async(
        server_url=_group_server_url(resolved.config.base_url_str, group_id),
        timeout_ms=resolved.config.timeout_ms,
    )
    return _first_counted_item(response) or {}


async def _group_status_from_raw(
    resolved: ResolvedControlPlane,
    target: GroupTarget,
    status: dict[str, Any],
) -> tuple[dict[str, Any], set[str]]:
    """Combine a raw scoped Git status payload with deployment metadata and untruncated changed paths."""
    changed_paths, _, _ = _filtered_status_paths(status, ignore_groups_yml=True)
    summary = _status_summary(status, ignore_groups_yml=True)
    committed_version = target.committed_version
    if committed_version is None:
        history = await resolved.client.versions.commits.list_async(
            limit=1,
            offset=0,
            server_url=_group_server_url(resolved.config.base_url_str, target.group_id),
            timeout_ms=resolved.config.timeout_ms,
        )
        latest = _first_counted_item(history) or {}
        committed_version = _optional_text(latest.get("hash"))

    summary.update(
        {
            "committed_version": committed_version,
            "deployed_version": target.config_version,
            "deployment_pending": bool(committed_version) and not _same_version(committed_version, target.config_version),
            # Group inventory and Git status are separate Cribl calls and can race
            # with an in-flight commit. Keep the public status payload internally
            # coherent by deriving this value from the same status response as
            # clean, changed_count, and changed_paths.
            "local_changes": summary["changed_count"],
            "worker_count": target.worker_count,
            "deploying_worker_count": target.deploying_worker_count,
            "incompatible_worker_count": target.incompatible_worker_count,
        }
    )
    return summary, set(changed_paths)


async def _group_status_with_paths(
    resolved: ResolvedControlPlane,
    target: GroupTarget,
) -> tuple[dict[str, Any], set[str]]:
    """Retrieve full scoped Git status, deployment metadata, and untruncated changed paths."""
    status = await _group_status_raw(resolved, target.group_id)
    return await _group_status_from_raw(resolved, target, status)


async def _group_status(resolved: ResolvedControlPlane, target: GroupTarget) -> dict[str, Any]:
    """Retrieve full scoped Git status and combine it with deployment metadata."""
    summary, _ = await _group_status_with_paths(resolved, target)
    return summary


def _diff_files(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten file-level diff objects from a counted diff response."""
    files: list[dict[str, Any]] = []
    items = payload.get("items")
    if not isinstance(items, list):
        return files
    for item_value in cast("list[object]", items):
        if not isinstance(item_value, dict):
            continue
        item = cast("dict[str, object]", item_value)
        diff_json = item.get("diffJson") or item.get("diff_json")
        if isinstance(diff_json, list):
            files.extend(
                cast(
                    "list[dict[str, Any]]",
                    [entry for entry in cast("list[object]", diff_json) if isinstance(entry, dict)],
                )
            )
    return files


def _diff_file_paths(file: dict[str, Any]) -> set[str]:
    """Return the repository paths one diff entry touches, excluding the null side of an add or delete."""
    names = {_optional_text(file.get(key)) for key in ("oldName", "newName", "old_name", "new_name")}
    return {name for name in names if name is not None and name != "/dev/null"}


def _scoped_diff_payload(response: object, filename: str | None, *, require_full: bool = False) -> dict[str, Any]:
    """Filter before hashing or paging, including either side of a rename."""
    payload = _serialize_counted_response(response)
    if filename is None:
        return payload
    if require_full:
        # An empty repository diff has an explicit diffJson=[] result. A missing
        # result cannot establish that a default-only mapping has no pending file.
        items = payload["items"]
        if (
            not items
            or payload["count"] != len(items)
            or any(not isinstance(item.get("diffJson", item.get("diff_json")), list) for item in items)
        ):
            msg = "A complete Leader Git diff was unavailable for the requested file."
            raise ValueError(msg)
    # A Cribl filename query for an untracked path can include unrelated changes.
    files = [file for file in _diff_files(payload) if filename in _diff_file_paths(file)]
    return {"count": 1, "items": [{"diffJson": files}]}


def _diff_summary(payload: dict[str, Any], *, files: set[str] | None = None) -> dict[str, Any]:
    """Summarize a potentially large Cribl diff without returning line bodies."""
    diff_files = _diff_files(payload)
    if files is not None:
        diff_files = [item for item in diff_files if _diff_file_paths(item) & files]
    paths: list[str] = []
    for item in diff_files:
        path = _optional_text(item.get("newName") or item.get("new_name") or item.get("oldName") or item.get("old_name"))
        if path == "/dev/null":
            path = _optional_text(item.get("oldName") or item.get("old_name"))
        if path is not None:
            paths.append(path)
    return {
        "file_count": len(diff_files),
        "added_lines": sum(_optional_int(item.get("addedLines") or item.get("added_lines")) or 0 for item in diff_files),
        "deleted_lines": sum(_optional_int(item.get("deletedLines") or item.get("deleted_lines")) or 0 for item in diff_files),
        "binary_file_count": sum(bool(item.get("isBinary") or item.get("is_binary")) for item in diff_files),
        "too_big_file_count": sum(bool(item.get("isTooBig") or item.get("is_too_big")) for item in diff_files),
        "paths": paths[:_MAX_SUMMARY_PATHS],
        "path_count": len(paths),
        "paths_truncated": len(paths) > _MAX_SUMMARY_PATHS,
        "paths_sha256": canonical_json_digest(paths),
    }


async def _fetch_diff(
    resolved: ResolvedControlPlane,
    target: GroupTarget,
    *,
    commit: str | None = None,
    filename: str | None = None,
) -> dict[str, Any]:
    """Retrieve and serialize a scoped Git diff."""
    response = await resolved.client.versions.commits.diff_async(
        commit=commit,
        filename=filename,
        diff_line_limit=0,
        server_url=_group_server_url(resolved.config.base_url_str, target.group_id),
        timeout_ms=resolved.config.timeout_ms,
    )
    payload = _scoped_diff_payload(response, filename)
    files = _diff_files(payload)
    return {
        "payload": payload,
        "sha256": canonical_json_digest(files),
        "summary": _diff_summary(payload),
    }


async def _global_status_raw(resolved: ResolvedControlPlane) -> dict[str, Any]:
    """Return the raw Leader repository Git status dictionary."""
    response = await resolved.client.versions.statuses.get_async(timeout_ms=resolved.config.timeout_ms)
    return _first_counted_item(response) or {}


def _global_status_from_raw(raw_status: dict[str, Any]) -> dict[str, Any]:
    """Summarize a raw Leader repository Git status dictionary."""
    summary = _status_summary(raw_status, ignore_groups_yml=True)
    summary["deployment_metadata_changed"] = _LEADER_METADATA_PATH in _status_changed_paths(raw_status)
    return summary


async def _global_status(resolved: ResolvedControlPlane, *, filename: str | None = None) -> dict[str, Any]:
    """Return the Leader repository Git status summary."""
    raw = await _global_status_raw(resolved)
    status = _global_status_from_raw(raw)
    if filename is not None:
        # The public changed_paths preview can omit this file, including groups.yml.
        pending = filename in _status_changed_paths(raw)
        if not pending and not isinstance(raw.get("files"), list):
            msg = "Leader Git status was unavailable for the requested file."
            raise ValueError(msg)
        status["file_pending"] = pending
    return status


def _safe_remote(remote: str) -> str:
    """Remove URL credentials from a configured Git remote before returning it."""
    try:
        parsed = urlsplit(remote)
    except ValueError:
        return "configured"
    if not parsed.scheme or not parsed.hostname:
        return "configured"
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        return "configured"
    if port is not None:
        host = f"{host}:{port}"
    return urlunsplit((parsed.scheme, host, parsed.path, "", ""))


async def _git_info(resolved: ResolvedControlPlane) -> dict[str, Any]:
    """Return non-secret Leader Git integration metadata."""
    response = await resolved.client.versions.configs.get_async(timeout_ms=resolved.config.timeout_ms)
    item = _first_counted_item(response) or {}
    remote = _optional_text(item.get("remote"))
    remote_configured = remote is not None and remote.casefold() not in {"false", "none"}
    return {
        "versioning": bool(item.get("versioning")),
        "remote_configured": remote_configured,
        "remote": _safe_remote(remote) if remote_configured and remote is not None else None,
    }


def _leader_metadata_paths(status: dict[str, Any]) -> list[str]:
    """Return changed Leader files that record deployed group versions."""
    return [_LEADER_METADATA_PATH] if bool(status.get("deployment_metadata_changed")) else []


def _target_sort_key(target: GroupTarget) -> tuple[str, str]:
    """Return a deterministic target ordering key."""
    return str(target.product.value), target.group_id


def _deployment_order(targets: list[GroupTarget]) -> list[GroupTarget]:
    """Order Stream groups deterministically and Edge fleets parent-before-child."""
    stream_targets = sorted((target for target in targets if target.product == ProductsCore.STREAM), key=_target_sort_key)
    edge_targets = [target for target in targets if target.product == ProductsCore.EDGE]
    by_id = {target.group_id: target for target in edge_targets}
    children: dict[str, list[str]] = {group_id: [] for group_id in by_id}
    indegree: dict[str, int] = dict.fromkeys(by_id, 0)

    for target in edge_targets:
        if target.inherits is None:
            continue
        if target.inherits not in by_id:
            msg = f"Edge fleet '{target.group_id}' inherits from unknown fleet '{target.inherits}'."
            raise ValueError(msg)
        children[target.inherits].append(target.group_id)
        indegree[target.group_id] += 1

    ready = sorted(group_id for group_id, degree in indegree.items() if degree == 0)
    edge_order: list[GroupTarget] = []
    while ready:
        group_id = ready.pop(0)
        edge_order.append(by_id[group_id])
        for child in sorted(children[group_id]):
            indegree[child] -= 1
            if indegree[child] == 0:
                ready.append(child)
                ready.sort()

    if len(edge_order) != len(edge_targets):
        cycle = ", ".join(sorted(group_id for group_id, degree in indegree.items() if degree > 0))
        msg = f"Edge fleet inheritance contains a cycle involving: {cycle}."
        raise ValueError(msg)
    return [*stream_targets, *edge_order]


def _manifest_target_closure(targets: list[GroupTarget], groups: list[str] | None) -> list[GroupTarget]:
    """Select requested targets plus Edge descendants affected through inheritance."""
    if groups is None:
        return targets
    if not groups:
        msg = "groups must contain at least one group or fleet selector."
        raise ValueError(msg)

    selected = {_resolve_target_from_list(targets, selector).group_id for selector in groups}
    by_id = {target.group_id: target for target in targets}

    def _is_selected_or_descendant(target: GroupTarget) -> bool:
        if target.group_id in selected:
            return True
        if target.product != ProductsCore.EDGE:
            return False
        seen = {target.group_id}
        parent_id = target.inherits
        while parent_id is not None and parent_id not in seen:
            if parent_id in selected:
                return True
            seen.add(parent_id)
            parent = by_id.get(parent_id)
            parent_id = parent.inherits if parent is not None else None
        return False

    return [target for target in targets if _is_selected_or_descendant(target)]


def _blocked_edge_ancestor(
    target: GroupTarget,
    *,
    edge_targets: dict[str, GroupTarget],
    blocked_ids: set[str],
) -> str | None:
    """Return the closest failed/skipped Edge ancestor, if one exists."""
    parent_id = target.inherits
    while target.product == ProductsCore.EDGE and parent_id is not None:
        if parent_id in blocked_ids:
            return parent_id
        parent = edge_targets.get(parent_id)
        parent_id = parent.inherits if parent is not None else None
    return None


async def _walk_edge_ancestors(
    target: GroupTarget,
    *,
    edge_targets: dict[str, GroupTarget],
    load_status: Callable[[GroupTarget], Awaitable[dict[str, Any] | Exception] | dict[str, Any] | Exception],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Walk one Edge target's parent chain and collect ancestor snapshots and blockers."""
    ancestors: list[dict[str, Any]] = []
    blocked_reasons: list[str] = []
    seen = {target.group_id}
    parent_id: str | None = target.inherits
    while parent_id is not None:
        if parent_id in seen:
            blocked_reasons.append(f"Edge fleet inheritance contains a cycle involving '{parent_id}'.")
            break
        seen.add(parent_id)
        parent = edge_targets.get(parent_id)
        if parent is None:
            blocked_reasons.append(
                f"Cannot inspect Edge ancestor '{parent_id}'; deploy the parent chain before targeting '{target.group_id}'."
            )
            break
        loaded = load_status(parent)
        outcome = await loaded if inspect.isawaitable(loaded) else loaded
        if isinstance(outcome, Exception):
            ancestors.append({"target": _target_ref(parent), "status": "error", "error": build_bounded_error_payload(outcome)})
            blocked_reasons.append(
                f"Cannot verify Edge ancestor '{parent_id}'; deploy the parent chain before targeting '{target.group_id}'."
            )
            break

        ancestors.append({"target": _target_ref(parent), "status": "ok", "git": _compact_git_status(outcome)})
        if not bool(outcome["clean"]) or bool(outcome["local_changes"]) or bool(outcome["deployment_pending"]):
            blocked_reasons.append(
                f"Edge ancestor '{parent_id}' has pending configuration; commit and deploy the parent chain first."
            )
        parent_id = parent.inherits

    ancestors.reverse()
    return ancestors, blocked_reasons


def _collect_external_edge_ancestors(
    external_targets: list[GroupTarget],
    *,
    edge_targets: dict[str, GroupTarget],
) -> dict[str, GroupTarget]:
    """Collect unique external Edge ancestors referenced by the selected subtrees."""
    unique_ancestors: dict[str, GroupTarget] = {}
    for target in external_targets:
        seen = {target.group_id}
        parent_id: str | None = target.inherits
        while parent_id is not None and parent_id not in seen:
            seen.add(parent_id)
            parent = edge_targets.get(parent_id)
            if parent is None:
                break
            unique_ancestors.setdefault(parent_id, parent)
            parent_id = parent.inherits
    return unique_ancestors


async def _edge_ancestor_preflight(
    resolved: ResolvedControlPlane,
    target: GroupTarget,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Inspect a targeted subfleet's ancestors and require them to be settled first."""
    if target.product != ProductsCore.EDGE or target.inherits is None:
        return [], []

    edge_targets = {item.group_id: item for item in await _list_targets(resolved, (ProductsCore.EDGE,))}

    async def _load_status(parent: GroupTarget) -> dict[str, Any] | Exception:
        try:
            return await _group_status(resolved, parent)
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - return a reviewable blocked plan
            return exc

    return await _walk_edge_ancestors(target, edge_targets=edge_targets, load_status=_load_status)


async def _manifest_ancestor_preflight(
    resolved: ResolvedControlPlane,
    *,
    targets: list[GroupTarget],
    inventory: list[GroupTarget],
    semaphore: asyncio.Semaphore | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Guard ancestors outside the selected subtrees without adding them to deployment scope."""
    edge_targets = {target.group_id: target for target in inventory if target.product == ProductsCore.EDGE}
    selected_ids = {target.group_id for target in targets if target.product == ProductsCore.EDGE}
    external_targets = [
        target
        for target in targets
        if target.product == ProductsCore.EDGE and target.inherits is not None and target.inherits not in selected_ids
    ]
    unique_ancestors = _collect_external_edge_ancestors(external_targets, edge_targets=edge_targets)

    async def _fetch_ancestor_status(parent: GroupTarget) -> tuple[str, dict[str, Any] | Exception]:
        try:
            status = await _group_status(resolved, parent)
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - return a reviewable blocked plan
            return parent.group_id, exc
        return parent.group_id, status

    fetched_statuses = dict(
        await gather_bounded(
            (_fetch_ancestor_status(parent) for parent in unique_ancestors.values()),
            max_concurrency=_DEFAULT_READ_CONCURRENCY,
            semaphore=semaphore,
        )
    )

    ancestors: dict[str, dict[str, Any]] = {}
    blocked_reasons: list[str] = []
    for target in external_targets:
        if target.inherits in ancestors:
            continue
        inspected, target_blocks = await _walk_edge_ancestors(
            target,
            edge_targets=edge_targets,
            load_status=lambda parent: fetched_statuses[parent.group_id],
        )
        blocked_reasons.extend(target_blocks)
        for ancestor in inspected:
            ancestors[str(ancestor["target"]["id"])] = ancestor
    return [ancestors[target.group_id] for target in edge_targets.values() if target.group_id in ancestors], blocked_reasons


def _leader_git_blocked_reasons(
    leader_status: dict[str, Any],
    git_info: dict[str, Any] | None,
    *,
    check_conflict: bool,
    check_push: bool,
    require_versioning: bool = False,
) -> list[str]:
    """Return canonical Leader Git preflight blockers for mutation or push plans."""
    reasons: list[str] = []
    if check_conflict and leader_status["conflicted"]:
        reasons.append("The Leader Git working tree contains conflicts.")
    if (require_versioning or check_push) and git_info is not None and not git_info["versioning"]:
        reasons.append("Git versioning is disabled for this Cribl Leader.")
    if check_push and git_info is not None and not git_info["remote_configured"]:
        reasons.append("No remote Git repository is configured for this Cribl Leader.")
    if check_push and leader_status["behind"]:
        reasons.append("The Leader branch is behind its remote; reconcile it before pushing.")
    return reasons


def _validate_message(message: str) -> str:
    """Return a stripped commit message or reject a blank value."""
    normalized = message.strip()
    if not normalized:
        msg = "Commit messages must not be blank."
        raise ValueError(msg)
    return normalized


def _commit_hash(response_payload: dict[str, Any]) -> str | None:
    """Extract the created commit hash from a counted commit response."""
    items = response_payload.get("items")
    if not isinstance(items, list) or not items:
        return None
    first = cast("list[object]", items)[0]
    if not isinstance(first, dict):
        return None
    return _optional_text(cast("dict[str, object]", first).get("commit"))


def _first_response_item(response_payload: dict[str, Any]) -> dict[str, Any]:
    """Return the first item from an already serialized counted response."""
    items = response_payload.get("items")
    if not isinstance(items, list) or not items:
        return {}
    first = cast("list[object]", items)[0]
    return cast("dict[str, Any]", first) if isinstance(first, dict) else {}


def _commit_result_summary(
    response_payload: dict[str, Any],
    *,
    version: str,
    changes: dict[str, Any],
) -> dict[str, Any]:
    """Summarize a commit response without returning affected path arrays."""
    item = _first_response_item(response_payload)
    files_value = item.get("files")
    files = cast("dict[str, Any]", files_value) if isinstance(files_value, dict) else {}
    file_counts: dict[str, int] = {}
    for change_type in ("created", "modified", "deleted", "renamed"):
        changed = files.get(change_type)
        file_counts[change_type] = len(cast("list[object]", changed)) if isinstance(changed, list) else 0
    return {
        "version": version,
        "branch": _optional_text(item.get("branch")),
        "line_changes": {
            # Create-commit responses can intermittently omit deletions, so
            # audit counts read from the immediately preceding reviewed,
            # drift-checked pending diff.
            "total": int(changes["added_lines"]) + int(changes["deleted_lines"]),
            "insertions": int(changes["added_lines"]),
            "deletions": int(changes["deleted_lines"]),
        },
        "file_changes": {
            **file_counts,
            "total": sum(file_counts.values()),
        },
    }


def _rollout_summary(target: GroupTarget) -> dict[str, int | None]:
    """Return aggregate rollout counts available from the group/fleet response."""
    updated: int | None = None
    counts = (target.worker_count, target.deploying_worker_count, target.incompatible_worker_count)
    if all(value is not None for value in counts):
        total, deploying, incompatible = cast("tuple[int, int, int]", counts)
        updated = max(total - deploying - incompatible - (target.failed_worker_count or 0), 0)
    return {
        "total": target.worker_count,
        "updated": updated,
        "deploying": target.deploying_worker_count,
        "failed": target.failed_worker_count,
        "incompatible": target.incompatible_worker_count,
    }


def _push_result(*, requested: bool, pushed: bool = False, attempted: bool = False) -> dict[str, Any]:
    """Return a stable push outcome without the raw SDK response."""
    status = "not_requested"
    if requested:
        status = "pushed" if pushed else "failed" if attempted else "not_attempted"
    return {
        "requested": requested,
        "status": status,
    }


async def _create_group_commit(
    resolved: ResolvedControlPlane,
    target: GroupTarget,
    *,
    message: str,
    effective: bool,
    files: list[str] | None,
) -> tuple[str, dict[str, Any]]:
    """Commit pending changes for one scoped group/fleet."""
    selected_files = validate_group_commit_files(files)
    response = await resolved.client.versions.commits.create_async(
        message=message,
        effective=effective,
        files=selected_files,
        server_url=_group_server_url(resolved.config.base_url_str, target.group_id),
        timeout_ms=resolved.config.timeout_ms,
    )
    payload = _serialize_counted_response(response)
    version = _commit_hash(payload)
    if version is None:
        msg = f"Cribl did not return a commit hash after committing {target.product.value} target '{target.group_id}'."
        raise RuntimeError(msg)
    return version, payload


async def _deploy_version(
    resolved: ResolvedControlPlane,
    target: GroupTarget,
    version: str,
) -> dict[str, Any]:
    """Deploy one immutable commit version to a group/fleet."""
    response = await resolved.client.groups.deploy_async(
        product=target.product,
        id=validate_path_segment(target.group_id, field_name="group_id"),
        version=version,
        timeout_ms=resolved.config.timeout_ms,
    )
    return _serialize_counted_response(response)


async def _commit_leader_metadata(resolved: ResolvedControlPlane, *, message: str) -> dict[str, Any]:
    """Commit only Leader group-version metadata produced by deployment."""
    status = await _global_status(resolved)
    files = _leader_metadata_paths(status)
    if not files:
        return {
            "status": "noop",
            "message": "Deployment did not leave uncommitted Leader groups.yml metadata.",
            "files": [],
        }
    response = await resolved.client.versions.commits.create_async(
        message=message,
        files=files,
        timeout_ms=resolved.config.timeout_ms,
    )
    payload = _serialize_counted_response(response)
    return {
        "status": "committed",
        "files": files,
        "commit": _commit_hash(payload),
    }


async def _push(resolved: ResolvedControlPlane) -> None:
    """Push committed Leader configuration changes to the configured remote."""
    # The SDK validates the HTTP response and returns CountedString, not model
    # items. Its output is unused; serialization must not turn success into failure.
    await resolved.client.versions.commits.push_async(timeout_ms=resolved.config.timeout_ms)


async def _push_with_readback(resolved: ResolvedControlPlane) -> dict[str, Any]:
    """Record API push success separately from possibly cached Leader Git status."""
    await _push(resolved)
    result: dict[str, Any] = {
        **_push_result(requested=True, pushed=True),
        "remote_sync_verified": False,
        "verification_source": "leader_api",
    }
    try:
        status = await _global_status(resolved)
        result["leader_git"] = {key: status[key] for key in ("ahead", "behind", "conflict_count")}
        if status["behind"] or status["conflict_count"]:
            result["verification"] = "api_reports_divergence"
        elif status["ahead"]:
            result["verification"] = "api_reports_ahead"
        else:
            result["verification"] = "api_reports_synced"
        result["note"] = "The push API succeeded. Leader Git status may be cached; it does not independently verify the remote."
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - failed observation must not turn a successful push into a failed mutation
        result["verification"] = "unavailable"
        result["verification_error"] = build_bounded_error_payload(exc)
    return result


async def _guard_predeploy_leader_state(resolved: ResolvedControlPlane) -> dict[str, Any]:
    """Recheck Leader state immediately before deployment begins."""
    status = await _global_status(resolved)
    reasons: list[str] = []
    if status["conflicted"]:
        reasons.append("The Leader Git working tree contains conflicts.")
    if reasons:
        msg = "Pre-deployment state check failed: " + " ".join(reasons)
        raise RuntimeError(msg)
    return status


async def collect_group_git_status(
    server: str | None = None,
    *,
    product: ProductScope = "all",
    group: str | None = None,
) -> dict[str, Any]:
    """Collect scoped Git and deployment status for one or all groups/fleets."""
    products = _selected_products(product)
    if group is not None and len(products) != 1:
        msg = "product must be 'stream' or 'edge' when group is provided."
        raise ValueError(msg)

    async with connect_to_server(server) as resolved:
        targets = await _list_targets(resolved, products)
        if group is not None:
            targets = [_resolve_target_from_list(targets, group)]

        ordered_targets = sorted(targets, key=_target_sort_key)

        async def _read_status(target: GroupTarget) -> dict[str, Any]:
            try:
                status = await _group_status(resolved, target)
            except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - preserve partial inventory results
                return {"target": target.as_dict(), "status": "error", "error": build_bounded_error_payload(exc)}
            return {"target": _target_status_snapshot(target, status), "status": "ok", "git": status}

        results = await gather_bounded(
            (_read_status(target) for target in ordered_targets),
            max_concurrency=max(1, _DEFAULT_READ_CONCURRENCY),
        )

        return {
            "server": resolved.server_name,
            "base_url": resolved.config.base_url_str,
            "product": product,
            "count": len(results),
            "targets": results,
        }


async def collect_group_git_diff(
    server: str | None,
    *,
    product: ProductsCore,
    group: str,
    compare_to: CompareTo = "deployed",
    filename: str | None = None,
    diff_line_limit: int = 1000,
    line_offset: int = 0,
) -> dict[str, Any]:
    """Return a group/fleet diff plus a full pending-diff drift guard."""
    if diff_line_limit < 0 or line_offset < 0:
        msg = "diff_line_limit and line_offset must be zero or greater."
        raise ValueError(msg)
    if compare_to not in {"deployed", "head"}:
        msg = "compare_to must be exactly 'deployed' or 'head'."
        raise ValueError(msg)
    validated_filename = validate_group_diff_filename(filename)

    async with connect_to_server(server) as resolved:
        target = await _get_target(resolved, product=product, selector=group)
        status = await _group_status(resolved, target)
        warning: str | None = None
        comparison_commit: str | None = None
        if compare_to == "deployed":
            comparison_commit = target.config_version
            if comparison_commit is None:
                warning = "The target has no deployed configVersion; the diff falls back to HEAD."

        comparison = await _fetch_diff(
            resolved,
            target,
            commit=comparison_commit,
            filename=validated_filename,
        )
        pending = comparison
        if comparison_commit is not None or validated_filename is not None:
            pending = await _fetch_diff(resolved, target)

        diff, page = bounded_diff(_diff_files(comparison["payload"]), line_limit=diff_line_limit, line_offset=line_offset)

        return {
            "server": resolved.server_name,
            "target": _target_status_snapshot(target, status),
            "git": status,
            "compare_to": compare_to,
            "comparison_commit": comparison_commit or status.get("committed_version"),
            "warning": warning,
            "diff_sha256": comparison["sha256"],
            "pending_diff_sha256": pending["sha256"],
            "summary": comparison["summary"],
            "diff": diff,
            "diff_page": page,
        }


def _resolve_group_selectors(
    targets: list[GroupTarget],
    selectors: list[str],
    *,
    capture_errors: bool,
) -> tuple[list[tuple[str, GroupTarget]], dict[str, dict[str, Any]]]:
    """Resolve group selectors against a target list, optionally capturing per-selector errors."""
    resolved_targets: list[tuple[str, GroupTarget]] = []
    errors: dict[str, dict[str, Any]] = {}
    for selector in selectors:
        try:
            resolved_targets.append((selector, _resolve_target_from_list(targets, selector)))
        except Exception as exc:
            if not capture_errors:
                raise
            errors[selector] = {"error": build_bounded_error_payload(exc)}
    return resolved_targets, errors


async def _collect_group_pending_diffs_resolved(
    resolved: ResolvedControlPlane,
    *,
    product: ProductsCore,
    groups: list[str],
    capture_errors: bool,
) -> dict[str, dict[str, Any]]:
    """List product targets once and fetch pending diffs concurrently on an active session."""
    unique_groups = list(dict.fromkeys(groups))
    if not unique_groups:
        return {}
    try:
        targets = await _list_targets(resolved, (product,))
    except Exception as exc:
        if not capture_errors:
            raise
        error = build_bounded_error_payload(exc)
        return {selector: {"error": error} for selector in unique_groups}

    resolved_targets, outcomes = _resolve_group_selectors(targets, unique_groups, capture_errors=capture_errors)

    async def _read_diff(selector: str, target: GroupTarget) -> tuple[str, dict[str, Any]]:
        try:
            diff = await _fetch_diff(resolved, target)
        except Exception as exc:
            if not capture_errors:
                raise
            return selector, {"error": build_bounded_error_payload(exc)}
        return selector, {"pending_diff_sha256": diff["sha256"], "summary": diff["summary"]}

    if resolved_targets:
        fetched = await gather_bounded(
            starmap(_read_diff, resolved_targets),
            max_concurrency=_DEFAULT_READ_CONCURRENCY,
        )
        outcomes.update(fetched)
    return {selector: outcomes[selector] for selector in unique_groups}


async def collect_group_pending_diffs(
    server: str | None,
    *,
    product: ProductsCore,
    groups: list[str],
    resolved: ResolvedControlPlane | None = None,
    capture_errors: bool = False,
) -> dict[str, dict[str, Any]]:
    """Collect pending-diff digests and summaries for multiple groups on one Leader session."""
    if not groups:
        return {}
    if resolved is None:
        async with connect_to_server(server) as active:
            return await _collect_group_pending_diffs_resolved(
                active,
                product=product,
                groups=groups,
                capture_errors=capture_errors,
            )
    return await _collect_group_pending_diffs_resolved(
        resolved,
        product=product,
        groups=groups,
        capture_errors=capture_errors,
    )


async def _collect_leader_git_diff(
    resolved: ResolvedControlPlane,
    *,
    diff_line_limit: int = 1000,
    filename: str = _LEADER_METADATA_PATH,
    line_offset: int = 0,
) -> dict[str, Any]:
    """Return a bounded Leader file diff on an active Leader session."""
    filename = validate_leader_diff_filename(filename)
    if diff_line_limit < 0 or line_offset < 0:
        msg = "diff_line_limit and line_offset must be zero or greater."
        raise ValueError(msg)
    status = await _global_status(resolved, filename=filename)
    # A default-only ruleset can have no file on disk. Asking Cribl for that
    # pathspec returns HTTP 500. Check a full diff when status has no such
    # change, then apply the same exact-path filter as for pending files.
    scoped = status.get("file_pending") or filename == _LEADER_METADATA_PATH
    response = await resolved.client.versions.commits.diff_async(
        filename=filename if scoped else None,
        diff_line_limit=0,
        timeout_ms=resolved.config.timeout_ms,
    )
    payload = _scoped_diff_payload(response, filename, require_full=not scoped)
    files = _diff_files(payload)
    diff_sha256 = canonical_json_digest(files)
    diff, page = bounded_diff(files, line_limit=diff_line_limit, line_offset=line_offset)
    return {
        "server": resolved.server_name,
        "scope": "leader",
        "filename": filename,
        "git": status,
        "diff_sha256": diff_sha256,
        "summary": _diff_summary(payload),
        "diff": diff,
        "diff_page": page,
    }


async def collect_leader_git_diff(
    server: str | None,
    *,
    diff_line_limit: int = 1000,
    filename: str = _LEADER_METADATA_PATH,
    line_offset: int = 0,
) -> dict[str, Any]:
    """Return a bounded Leader file diff, defaulting to deployment metadata."""
    filename = validate_leader_diff_filename(filename)
    if diff_line_limit < 0 or line_offset < 0:
        msg = "diff_line_limit and line_offset must be zero or greater."
        raise ValueError(msg)
    async with connect_to_server(server) as resolved:
        return await _collect_leader_git_diff(
            resolved,
            diff_line_limit=diff_line_limit,
            filename=filename,
            line_offset=line_offset,
        )


def _missing_group_file_reasons(
    target: GroupTarget,
    selected_files: list[str] | None,
    status_paths: set[str],
    pending_diff: dict[str, Any],
) -> list[str]:
    """Return blocking reasons for requested group commit files absent from pending changes."""
    if selected_files is None:
        return []
    diff_paths = {
        path
        for diff_file in _diff_files(cast("dict[str, Any]", pending_diff["payload"]))
        for path in _diff_file_paths(diff_file)
    }
    pending_paths = status_paths | diff_paths
    reasons: list[str] = []
    for path in selected_files:
        if path in pending_paths:
            continue
        if any(pending.startswith(f"{path}/") for pending in pending_paths):
            reasons.append(f"'{path}' is a directory; select individual pending files.")
        else:
            reasons.append(
                f"Requested file '{path}' is not in the pending changes for {target.product.value} target '{target.group_id}'."
            )
    return reasons


async def _build_group_plan(
    resolved: ResolvedControlPlane,
    target: GroupTarget,
    *,
    message: str,
    files: list[str] | None,
    effective: bool,
    push: bool,
    deploy: bool = True,
) -> dict[str, Any]:
    """Build a mutation plan for one group/fleet."""
    selected_files = validate_group_commit_files(files)
    git_status, status_paths = await _group_status_with_paths(resolved, target)
    pending_diff = await _fetch_diff(resolved, target)
    has_pending = (
        not bool(git_status["clean"]) or bool(pending_diff["summary"]["file_count"]) or bool(git_status["local_changes"])
    )
    committed_version = _optional_text(git_status.get("committed_version"))
    deployed_version = _optional_text(git_status.get("deployed_version"))
    action = "noop"
    if has_pending:
        action = "commit_and_deploy" if deploy else "commit"
    elif deploy and committed_version is not None and not _same_version(committed_version, deployed_version):
        action = "deploy"

    blocked_reasons = _missing_group_file_reasons(target, selected_files, status_paths, pending_diff)
    if git_status["conflicted"]:
        blocked_reasons.append("The group/fleet Git working tree contains conflicts.")
    leader_status = await _global_status(resolved)
    git_info = await _git_info(resolved) if push and action != "noop" else None
    blocked_reasons.extend(
        _leader_git_blocked_reasons(
            leader_status,
            git_info,
            check_conflict=action != "noop",
            check_push=push and action != "noop",
        )
    )
    edge_ancestors: list[dict[str, Any]] = []
    if action != "noop" and (deploy or effective):
        edge_ancestors, ancestor_blocks = await _edge_ancestor_preflight(resolved, target)
        blocked_reasons.extend(ancestor_blocks)

    plan_body = {
        "target": _target_ref(target),
        "action": action,
        "message": message,
        "files": selected_files,
        "effective": effective,
        "push": push,
        "git": _compact_git_status(git_status, include_change_metadata=False),
        "changes": _plan_change_summary(git_status, pending_diff, files=selected_files),
        "leader_git": _compact_git_status(leader_status),
        "leader_blocked_paths": [],
        "git_integration": git_info,
        "edge_ancestors": edge_ancestors,
        "blocked_reasons": blocked_reasons,
    }
    return {**plan_body, "plan_sha256": canonical_json_digest(plan_body)}


def _validate_execution_plan(plan: dict[str, Any], expected_plan_sha256: str | None) -> None:
    """Require an exact reviewed plan before any mutation."""
    actual = str(plan["plan_sha256"])
    if expected_plan_sha256 is None:
        msg = "expected_plan_sha256 is required when dry_run=false. Run the workflow with dry_run=true first."
        raise ValueError(msg)
    if expected_plan_sha256 != actual:
        msg = f"The reviewed plan is stale (expected {expected_plan_sha256}, current {actual}). Review a new dry-run plan."
        raise ValueError(msg)
    blocked = plan.get("blocked_reasons")
    if isinstance(blocked, list) and blocked:
        msg = "Deployment plan is blocked: " + " ".join(str(reason) for reason in cast("list[object]", blocked))
        raise ValueError(msg)


def _gate_execution_plan(
    plan: dict[str, Any],
    *,
    dry_run: bool,
    expected_plan_sha256: str | None,
    noop_extra: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Return a dry-run or noop response, or validate the plan for execution."""
    if dry_run:
        return {"status": "planned", "dry_run": True, "plan": plan}
    _validate_execution_plan(plan, expected_plan_sha256)
    if plan["action"] == "noop":
        return {
            "status": "noop",
            "dry_run": False,
            "action": "noop",
            "executed_plan_sha256": plan["plan_sha256"],
            "push": _push_result(requested=False),
            **(noop_extra or {}),
        }
    return None


@asynccontextmanager
async def _prepare_group_mutation(
    server: str | None,
    *,
    product: ProductsCore,
    group: str,
    message: str,
    files: list[str] | None,
    effective: bool,
    push: bool,
    deploy: bool,
) -> AsyncGenerator[tuple[ResolvedControlPlane, GroupTarget, dict[str, Any], str, list[str] | None]]:
    """Validate group commit inputs, connect to the server, and build the group plan."""
    normalized_message = _validate_message(message)
    selected_files = validate_group_commit_files(files)
    async with connect_to_server(server) as resolved:
        target = await _get_target(resolved, product=product, selector=group)
        plan = await _build_group_plan(
            resolved,
            target,
            message=normalized_message,
            files=selected_files,
            effective=effective,
            push=push,
            deploy=deploy,
        )
        yield resolved, target, plan, normalized_message, selected_files


def validate_relative_git_path(path: str, *, scope: Literal["group", "leader"] = "group") -> str:
    """Validate one literal relative Git path for group or Leader operations."""
    parts = path.split("/")
    invalid = (
        not path
        or not path.strip()
        or len(path) > _MAX_GIT_PATH_CHARS
        or not path.isprintable()
        or any(char in path for char in _GIT_PATHSPEC_METACHARS)
        or any(part in {"", ".", ".."} or part.casefold() == ".git" or part.startswith("-") for part in parts)
        or (scope == "leader" and parts[0] == "groups")
    )
    if invalid:
        if scope == "leader":
            msg = (
                "Use explicit relative Leader file paths; group paths, directories, traversal segments, '.git' paths, "
                "leading dashes, and Git pathspecs are not allowed."
            )
        else:
            msg = (
                "Use explicit relative file paths; traversal segments, '.git' paths, leading dashes, and Git pathspecs "
                "are not allowed."
            )
        raise ValueError(msg)
    return path


def validate_group_diff_filename(filename: str | None) -> str | None:
    """Validate an optional group/fleet diff filename."""
    if filename is None:
        return None
    return validate_relative_git_path(filename, scope="group")


def validate_group_commit_files(files: list[str] | None) -> list[str] | None:
    """Validate and deduplicate an optional group/fleet commit file list."""
    if files is None:
        return None
    if not files or len(files) > _MAX_SUMMARY_PATHS:
        msg = (
            f"Select between 1 and {_MAX_SUMMARY_PATHS} explicit relative file paths, "
            "or omit files to commit all pending changes."
        )
        raise ValueError(msg)
    return sorted({validate_relative_git_path(path, scope="group") for path in files})


_SENSITIVE_LEADER_EXACT_PATHS = frozenset({"local/cribl/auth", "local/cribl/git.yml"})
_SENSITIVE_LEADER_PREFIXES = ("local/cribl/auth/", "local/cribl/secrets")
_SENSITIVE_LEADER_EXTENSIONS = (".pem", ".key", ".p12", ".pfx", ".jks")


def _is_sensitive_leader_path(path: str) -> bool:
    """Return true when a Leader path targets auth, secrets, Git credentials, or key material."""
    normalized = path.casefold()
    return (
        normalized in _SENSITIVE_LEADER_EXACT_PATHS
        or normalized.startswith(_SENSITIVE_LEADER_PREFIXES)
        or normalized.endswith(_SENSITIVE_LEADER_EXTENSIONS)
    )


def validate_leader_diff_filename(filename: str) -> str:
    """Validate one explicit non-sensitive Leader diff filename."""
    validated = validate_relative_git_path(filename, scope="leader")
    if _is_sensitive_leader_path(validated):
        msg = "Sensitive Leader auth, secrets, and credential files cannot be diffed over MCP."
        raise ValueError(msg)
    return validated


def validate_leader_commit_files(files: list[str]) -> list[str]:
    """Require explicit literal Leader paths, never a broad Git pathspec."""
    if not files or len(files) > _MAX_SUMMARY_PATHS:
        msg = f"Select between 1 and {_MAX_SUMMARY_PATHS} explicit Leader file paths."
        raise ValueError(msg)
    return sorted({validate_relative_git_path(path, scope="leader") for path in files})


def _validate_leader_files(files: list[str]) -> list[str]:
    """Require explicit literal Leader paths, never a broad Git pathspec."""
    return validate_leader_commit_files(files)


async def _fetch_leader_diffs_by_path(
    resolved: ResolvedControlPlane, pending_files: list[str]
) -> dict[str, list[dict[str, Any]]]:
    """Fetch one global Leader diff and index entries by pending path in memory."""
    entries: dict[str, list[dict[str, Any]]] = {path: [] for path in pending_files}
    if not pending_files:
        return entries
    # One global diff, filtered in memory: Cribl's filename filter also returns
    # unrelated tracked files when the requested file is untracked.
    diff_response = await resolved.client.versions.commits.diff_async(diff_line_limit=0, timeout_ms=resolved.config.timeout_ms)
    for file in _diff_files(_serialize_counted_response(diff_response)):
        for path in _diff_file_paths(file):
            if path in entries:
                entries[path].append(file)
    return entries


async def _build_leader_commit_plan(
    resolved: ResolvedControlPlane, *, message: str, files: list[str], push: bool
) -> dict[str, Any]:
    """Review exact pending Leader files and hash their complete contents."""
    response = await resolved.client.versions.statuses.get_async(timeout_ms=resolved.config.timeout_ms)
    raw_status = _first_counted_item(response) or {}
    status = _status_summary(raw_status)
    changed_paths = set(_status_changed_paths(raw_status))
    pending_files = [path for path in files if path in changed_paths]
    diff_files: dict[str, dict[str, Any]] = {}
    # Exact status membership excludes directory pathspecs, even without globs.
    blocked = [
        f"'{path}' is a directory; select individual changed files."
        for path in files
        if path not in changed_paths and any(changed.startswith(f"{path}/") for changed in changed_paths)
    ]
    selected_entries = await _fetch_leader_diffs_by_path(resolved, pending_files)
    for path in pending_files:
        selected_diff = selected_entries[path]
        if not selected_diff:
            blocked.append(f"No diff was returned for pending Leader file '{path}'; its content cannot be reviewed.")
        for file in selected_diff:
            if _diff_file_paths(file) - set(files):
                blocked.append("A selected diff includes another path; select both sides of a Leader rename.")
            if file.get("isTooBig") or file.get("is_too_big"):
                blocked.append("A selected Leader diff is incomplete; its full content is required for review.")
            diff_files[canonical_json_digest(file)] = file
    payload = {"items": [{"diffJson": list(diff_files.values())}]}
    pending = {"payload": payload, "sha256": canonical_json_digest(list(diff_files.values()))}
    git_info = await _git_info(resolved)
    blocked.extend(
        _leader_git_blocked_reasons(
            status,
            git_info,
            check_conflict=True,
            check_push=bool(push and pending_files),
            require_versioning=True,
        )
    )
    body = {
        "server": resolved.server_name,
        "scope": "leader",
        "action": "commit" if pending_files else "noop",
        "message": message,
        "files": files,
        "pending_files": pending_files,
        "push": push,
        "leader_git": _compact_git_status(status),
        "git_integration": git_info,
        "changes": _plan_change_summary(status, pending, files=pending_files),
        "blocked_reasons": list(dict.fromkeys(blocked)),
    }
    return {**body, "plan_sha256": canonical_json_digest(body)}


async def commit_leader_config(
    server: str | None,
    *,
    message: str,
    files: list[str],
    push: bool = False,
    dry_run: bool = True,
    expected_plan_sha256: str | None = None,
) -> dict[str, Any]:
    """Plan or commit explicitly selected Leader files without deploying groups."""
    selected = _validate_leader_files(files)
    normalized_message = _validate_message(message)
    async with connect_to_server(server) as resolved:
        plan = await _build_leader_commit_plan(resolved, message=normalized_message, files=selected, push=push)
        gated = _gate_execution_plan(
            plan,
            dry_run=dry_run,
            expected_plan_sha256=expected_plan_sha256,
            noop_extra={"scope": "leader", "completed_steps": []},
        )
        if gated is not None:
            return gated
        response = await resolved.client.versions.commits.create_async(
            message=normalized_message,
            files=plan["pending_files"],
            timeout_ms=resolved.config.timeout_ms,
        )
        payload = _serialize_counted_response(response)
        version = _commit_hash(payload)
        if version is None:
            msg = "Cribl did not return a commit hash after committing the selected Leader files."
            raise RuntimeError(msg)
        result: dict[str, Any] = {
            "status": "committed",
            "dry_run": False,
            "scope": "leader",
            "action": plan["action"],
            "executed_plan_sha256": plan["plan_sha256"],
            "commit": _commit_result_summary(payload, version=version, changes=plan["changes"]),
            "push": _push_result(requested=False),
            "completed_steps": ["leader_commit"],
        }
        try:
            if push:
                await _push(resolved)
                result["completed_steps"].append("push")
            result["push"] = _push_result(requested=push, pushed=push)
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - the Leader commit already succeeded
            result.update(
                status="partial_failure",
                error=build_bounded_error_payload(exc),
                push=_push_result(requested=True, attempted=True),
            )
        return result


def _validate_runtime_target_drift(
    target: GroupTarget,
    *,
    pending_sha256: object,
    initial_sha256: object,
    changed_ancestor: str | None,
) -> None:
    """Reject mid-workflow target drift unless it came from an earlier Edge parent commit."""
    if pending_sha256 == initial_sha256 or changed_ancestor is not None:
        return
    msg = (
        f"Configuration for {target.product.value} target '{target.group_id}' changed during execution; "
        "review a new dry-run plan."
    )
    raise RuntimeError(msg)


async def commit_group_config(
    server: str | None,
    *,
    product: ProductsCore,
    group: str,
    message: str,
    files: list[str] | None = None,
    effective: bool = True,
    push: bool = False,
    dry_run: bool = True,
    expected_plan_sha256: str | None = None,
) -> dict[str, Any]:
    """Plan or commit one group/fleet without deploying it."""
    async with _prepare_group_mutation(
        server,
        product=product,
        group=group,
        message=message,
        files=files,
        effective=effective,
        push=push,
        deploy=False,
    ) as (resolved, target, plan, normalized_message, selected_files):
        gated = _gate_execution_plan(plan, dry_run=dry_run, expected_plan_sha256=expected_plan_sha256)
        if gated is not None:
            return gated

        version, response = await _create_group_commit(
            resolved,
            target,
            message=normalized_message,
            effective=effective,
            files=selected_files,
        )
        try:
            if push:
                await _push(resolved)
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - the commit already succeeded
            return {
                "status": "partial_failure",
                "dry_run": False,
                "action": plan["action"],
                "executed_plan_sha256": plan["plan_sha256"],
                "commit": _commit_result_summary(
                    response,
                    version=version,
                    changes=cast("dict[str, Any]", plan["changes"]),
                ),
                "push": _push_result(requested=True, attempted=True),
                "completed_steps": ["group_commit"],
                "error": build_bounded_error_payload(exc),
            }
        return {
            "status": "committed",
            "dry_run": False,
            "action": plan["action"],
            "executed_plan_sha256": plan["plan_sha256"],
            "commit": _commit_result_summary(
                response,
                version=version,
                changes=cast("dict[str, Any]", plan["changes"]),
            ),
            "push": _push_result(requested=push, pushed=push),
            "completed_steps": ["group_commit", *(["push"] if push else [])],
        }


async def _deploy_and_finalize(
    resolved: ResolvedControlPlane,
    target: GroupTarget,
    *,
    version: str,
    leader_message: str,
    push: bool,
) -> dict[str, Any]:
    """Deploy one version, commit Leader metadata, and optionally push."""
    completed_steps: list[str] = []
    leader_commit: dict[str, Any] | None = None
    push_attempted = False
    try:
        await _guard_predeploy_leader_state(resolved)
        await _deploy_version(resolved, target, version)
        completed_steps.append("deploy")
        leader_commit = await _commit_leader_metadata(resolved, message=leader_message)
        completed_steps.append("leader_commit")
        if push:
            push_attempted = True
            await _push(resolved)
            completed_steps.append("push")
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - return recovery details after irreversible steps
        return {
            "status": "partial_failure" if completed_steps else "failed",
            "version": version,
            "completed_steps": completed_steps,
            "leader_commit": leader_commit,
            "push": _push_result(requested=push, pushed="push" in completed_steps, attempted=push_attempted),
            "error": build_bounded_error_payload(exc),
        }

    try:
        refreshed = await _get_target(resolved, product=target.product, selector=target.group_id)
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - deployment and finalization already succeeded
        return {
            "status": "partial_failure",
            "version": version,
            "completed_steps": completed_steps,
            "leader_commit": leader_commit,
            "push": _push_result(requested=push, pushed="push" in completed_steps, attempted=push_attempted),
            "control_plane_version_confirmed": None,
            "rollout": _rollout_summary(target),
            "error": build_bounded_error_payload(exc),
        }
    return {
        "status": "deployed",
        "version": version,
        "completed_steps": completed_steps,
        "leader_commit": leader_commit,
        "push": _push_result(requested=push, pushed="push" in completed_steps, attempted=push_attempted),
        "committed_version": refreshed.committed_version,
        "deployed_version": refreshed.config_version,
        "rollout": _rollout_summary(refreshed),
        "control_plane_version_confirmed": _same_version(refreshed.config_version, version),
    }


async def deploy_group_config(
    server: str | None,
    *,
    product: ProductsCore,
    group: str,
    version: str,
    push: bool = False,
    dry_run: bool = True,
    expected_plan_sha256: str | None = None,
) -> dict[str, Any]:
    """Plan or deploy an explicit existing commit to one group/fleet."""
    normalized_version = _optional_text(version)
    if normalized_version is None:
        msg = "version must be a non-empty commit hash."
        raise ValueError(msg)

    async with connect_to_server(server) as resolved:
        target = await _get_target(resolved, product=product, selector=group)
        leader_status = await _global_status(resolved)
        action = "noop" if _same_version(target.config_version, normalized_version) else "deploy"
        git_info = await _git_info(resolved) if push and action == "deploy" else None
        blocked_reasons = _leader_git_blocked_reasons(
            leader_status,
            git_info,
            check_conflict=action == "deploy",
            check_push=push and action == "deploy",
        )
        edge_ancestors: list[dict[str, Any]] = []
        if action == "deploy":
            edge_ancestors, ancestor_blocks = await _edge_ancestor_preflight(resolved, target)
            blocked_reasons.extend(ancestor_blocks)
        plan_body = {
            "target": _target_ref(target),
            "action": action,
            "version": normalized_version,
            "push": push,
            "leader_git": _compact_git_status(leader_status),
            "git_integration": git_info,
            "edge_ancestors": edge_ancestors,
            "blocked_reasons": blocked_reasons,
        }
        plan = {**plan_body, "plan_sha256": canonical_json_digest(plan_body)}
        gated = _gate_execution_plan(
            plan,
            dry_run=dry_run,
            expected_plan_sha256=expected_plan_sha256,
            noop_extra={"version": normalized_version},
        )
        if gated is not None:
            return gated
        result = await _deploy_and_finalize(
            resolved,
            target,
            version=normalized_version,
            leader_message=f"Sync deployed {product.value} group/fleet {target.group_id} at {normalized_version[:12]}",
            push=push,
        )
        return {
            "dry_run": False,
            "action": plan["action"],
            "executed_plan_sha256": plan["plan_sha256"],
            **result,
        }


async def commit_and_deploy_group(
    server: str | None,
    *,
    product: ProductsCore,
    group: str,
    message: str,
    files: list[str] | None = None,
    effective: bool = True,
    push: bool = False,
    dry_run: bool = True,
    expected_plan_sha256: str | None = None,
) -> dict[str, Any]:
    """Plan or commit and deploy one Stream group or Edge fleet."""
    async with _prepare_group_mutation(
        server,
        product=product,
        group=group,
        message=message,
        files=files,
        effective=effective,
        push=push,
        deploy=True,
    ) as (resolved, target, plan, normalized_message, selected_files):
        gated = _gate_execution_plan(plan, dry_run=dry_run, expected_plan_sha256=expected_plan_sha256)
        if gated is not None:
            return gated

        commit_response: dict[str, Any] | None = None
        version = _optional_text(cast("dict[str, Any]", plan["git"]).get("committed_version"))
        completed_steps: list[str] = []
        if plan["action"] == "commit_and_deploy":
            try:
                version, commit_response = await _create_group_commit(
                    resolved,
                    target,
                    message=normalized_message,
                    effective=effective,
                    files=selected_files,
                )
                completed_steps.append("group_commit")
            except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - return a stable workflow failure payload
                return {
                    "status": "failed",
                    "dry_run": False,
                    "action": plan["action"],
                    "executed_plan_sha256": plan["plan_sha256"],
                    "push": _push_result(requested=False),
                    "completed_steps": completed_steps,
                    "error": build_bounded_error_payload(exc),
                }

        if version is None:
            return {
                "status": "failed",
                "dry_run": False,
                "action": plan["action"],
                "executed_plan_sha256": plan["plan_sha256"],
                "push": _push_result(requested=False),
                "completed_steps": completed_steps,
                "error": {"type": "RuntimeError", "message": "No committed version is available to deploy."},
            }

        finalized = await _deploy_and_finalize(
            resolved,
            target,
            version=version,
            leader_message=f"Sync deployed {product.value} group/fleet {target.group_id}: {normalized_message}",
            push=push,
        )
        finalized_steps = cast("list[str]", finalized.get("completed_steps", []))
        result = {
            "dry_run": False,
            "action": plan["action"],
            "executed_plan_sha256": plan["plan_sha256"],
            **finalized,
            "completed_steps": [*completed_steps, *finalized_steps],
        }
        if commit_response is not None:
            result["commit"] = _commit_result_summary(
                commit_response,
                version=version,
                changes=cast("dict[str, Any]", plan["changes"]),
            )
        return result


def _all_target_plan_action(
    target: GroupTarget,
    *,
    has_pending: bool,
    committed: str | None,
    deployed: str | None,
    edge_targets: dict[str, GroupTarget],
    planned_edge_commits: set[str],
) -> tuple[str, str | None]:
    """Return one target's planned action and inheritance trigger."""
    if has_pending:
        if target.product == ProductsCore.EDGE:
            planned_edge_commits.add(target.group_id)
        return "commit_and_deploy", None
    if committed is not None and not _same_version(committed, deployed):
        return "deploy", None
    if target.product != ProductsCore.EDGE:
        return "noop", None
    ancestor = _blocked_edge_ancestor(
        target,
        edge_targets=edge_targets,
        blocked_ids=planned_edge_commits,
    )
    return ("deploy_inherited", ancestor) if ancestor is not None else ("noop", None)


async def _build_all_plan(
    resolved: ResolvedControlPlane,
    *,
    product: ProductScope,
    message: str,
    effective: bool,
    push: bool,
    stop_on_error: bool,
    groups: list[str] | None = None,
) -> tuple[dict[str, Any], list[GroupTarget], dict[str, str]]:
    """Build a deterministic plan for every selected deployment target.

    Returns the plan, its ordered targets, and the reviewed per-file Leader digests
    that the closing Leader commit is checked against.
    """
    # Validate and order the complete hierarchy before restricting mutation scope.
    # An unchanged ancestor can be absent from the manifest, but not from the graph.
    products = _selected_products(product)

    async def _optional_git_info() -> dict[str, Any] | None:
        return await _git_info(resolved) if push else None

    listed_targets, raw_leader_status, git_info = await asyncio.gather(
        _list_targets(resolved, products),
        _global_status_raw(resolved),
        _optional_git_info(),
    )
    all_targets = _deployment_order(listed_targets)
    targets = [] if groups == [] else _manifest_target_closure(all_targets, groups)
    leader_status = _global_status_from_raw(raw_leader_status)

    semaphore = asyncio.Semaphore(_DEFAULT_READ_CONCURRENCY)

    async def _read_target(target: GroupTarget) -> tuple[dict[str, Any], dict[str, Any]]:
        git_status, pending = await gather_bounded(
            (_group_status(resolved, target), _fetch_diff(resolved, target)),
            semaphore=semaphore,
        )
        return git_status, pending

    (edge_ancestors, blocked_reasons), target_reads = await asyncio.gather(
        _manifest_ancestor_preflight(resolved, targets=targets, inventory=all_targets, semaphore=semaphore),
        asyncio.gather(*(_read_target(target) for target in targets)),
    )

    target_plans: list[dict[str, Any]] = []
    edge_targets = {target.group_id: target for target in targets if target.product == ProductsCore.EDGE}
    planned_edge_commits: set[str] = set()
    for target, (git_status, pending) in zip(targets, target_reads, strict=True):
        has_pending = (
            not bool(git_status["clean"]) or bool(pending["summary"]["file_count"]) or bool(git_status["local_changes"])
        )
        committed = _optional_text(git_status.get("committed_version"))
        deployed = _optional_text(git_status.get("deployed_version"))
        action, inherited_deploy_from = _all_target_plan_action(
            target,
            has_pending=has_pending,
            committed=committed,
            deployed=deployed,
            edge_targets=edge_targets,
            planned_edge_commits=planned_edge_commits,
        )
        conflicts = cast("list[str]", git_status["conflicted"])
        if conflicts:
            blocked_reasons.append(f"{target.product.value} target '{target.group_id}' contains Git conflicts.")
        target_plans.append(
            {
                "target": _target_ref(target),
                "action": action,
                "inherited_deploy_from": inherited_deploy_from,
                "git": _compact_git_status(git_status, include_change_metadata=False),
                "changes": _plan_change_summary(git_status, pending),
                "commit_message": f"{message} [{target.product.value}:{target.group_id}]",
            }
        )

    # Groups and fleets go first; the Leader is reviewed here but committed last.
    deploy_planned = any(target_plan["action"] != "noop" for target_plan in target_plans)
    leader_plan, reviewed_leader_files = await leader_git.plan_leader_commit(
        resolved,
        deploy_planned=deploy_planned,
        raw_status=raw_leader_status,
    )
    blocked_reasons.extend(cast("list[str]", leader_plan.pop("blocked_reasons")))
    has_actions = deploy_planned or leader_plan["action"] == "commit"
    push_action = "push" if push and (has_actions or bool(leader_status["ahead"])) else "noop"
    blocked_reasons.extend(
        _leader_git_blocked_reasons(
            leader_status,
            git_info,
            check_conflict=has_actions or push_action == "push",
            check_push=push_action == "push",
        )
    )

    plan_body = {
        "product": product,
        "message": message,
        "effective": effective,
        "push": push,
        "push_action": push_action,
        "stop_on_error": stop_on_error,
        "workflow": _WORKFLOW,
        "requested_groups": sorted(groups) if groups is not None else None,
        "edge_ancestors": edge_ancestors,
        "leader_git": _compact_git_status(leader_status),
        "git_integration": git_info,
        "targets": target_plans,
        "leader_commit": leader_plan,
        "blocked_reasons": list(dict.fromkeys(blocked_reasons)),
    }
    return {**plan_body, "plan_sha256": canonical_json_digest(plan_body)}, targets, reviewed_leader_files


@dataclass(frozen=True, slots=True)
class PreparedAllPlan:
    """Validated commit-and-deploy-all plan ready for inspection or direct execution."""

    plan: dict[str, Any]
    targets: list[GroupTarget]
    reviewed_leader_files: dict[str, str]
    message: str
    effective: bool
    push: bool
    stop_on_error: bool
    pending_diff_digests: dict[str, str]


async def prepare_commit_and_deploy_all(
    resolved: ResolvedControlPlane,
    *,
    message: str,
    product: ProductScope = "all",
    effective: bool = True,
    push: bool = False,
    stop_on_error: bool = True,
    groups: list[str] | None = None,
) -> PreparedAllPlan:
    """Build a commit-and-deploy-all plan on an active session for inspection or execution."""
    normalized_message = _validate_message(message)
    plan, targets, reviewed_leader_files = await _build_all_plan(
        resolved,
        product=product,
        message=normalized_message,
        effective=effective,
        push=push,
        stop_on_error=stop_on_error,
        groups=groups,
    )
    pending_diff_digests = {
        target.group_id: str(cast("dict[str, Any]", target_plan["changes"])["pending_diff_sha256"])
        for target, target_plan in zip(targets, cast("list[dict[str, Any]]", plan["targets"]), strict=True)
    }
    return PreparedAllPlan(
        plan=plan,
        targets=targets,
        reviewed_leader_files=reviewed_leader_files,
        message=normalized_message,
        effective=effective,
        push=push,
        stop_on_error=stop_on_error,
        pending_diff_digests=pending_diff_digests,
    )


async def execute_prepared_commit_and_deploy_all(  # ruff: ignore[complex-structure, too-many-branches, too-many-statements]
    resolved: ResolvedControlPlane,
    prepared: PreparedAllPlan,
    *,
    expected_plan_sha256: str | None,
    progress_callback: FleetProgressCallback | None = None,
    event_callback: FleetProgressCallback | None = None,
) -> dict[str, Any]:
    """Execute a previously prepared commit-and-deploy-all plan without rebuilding it."""

    async def _event(event: str, **detail: object) -> None:
        if event_callback is not None:
            await event_callback({"event": event, **detail})

    plan = prepared.plan
    targets = prepared.targets
    reviewed_leader_files = prepared.reviewed_leader_files
    normalized_message = prepared.message
    effective = prepared.effective
    push = prepared.push
    stop_on_error = prepared.stop_on_error

    await _event("planned", targets=[_target_ref(target) for target in targets])
    _validate_execution_plan(plan, expected_plan_sha256)
    commit_results: list[dict[str, Any]] = []
    deploy_candidates: dict[tuple[ProductsCore, str], tuple[GroupTarget, str]] = {}
    errors: list[dict[str, Any]] = []
    edge_targets = {target.group_id: target for target in targets if target.product == ProductsCore.EDGE}
    blocked_edge_commits: set[str] = set()
    committed_edge_ids: set[str] = set()
    reported_targets: set[tuple[ProductsCore, str]] = set()

    async def _report_target(target: GroupTarget, *, phase: str, status: str) -> None:
        key = (target.product, target.group_id)
        if key in reported_targets:
            return
        reported_targets.add(key)
        detail = {"product": target.product.value, "group": target.group_id, "phase": phase, "status": status}
        if progress_callback is not None:
            await progress_callback(detail)
        await _event("target_complete", **detail)

    initial_target_plans = {
        (target.product, target.group_id): target_plan
        for target, target_plan in zip(
            targets,
            cast("list[dict[str, Any]]", plan["targets"]),
            strict=True,
        )
    }

    for planned_target in targets:
        await _event(
            "running", product=planned_target.product.value, group=planned_target.group_id, phase="commit", status="running"
        )
        blocked_by = _blocked_edge_ancestor(
            planned_target,
            edge_targets=edge_targets,
            blocked_ids=blocked_edge_commits,
        )
        if blocked_by is not None:
            blocked_edge_commits.add(planned_target.group_id)
            commit_results.append(
                {
                    "target": _target_ref(planned_target),
                    "status": "skipped_dependency",
                    "blocked_by": blocked_by,
                }
            )
            await _report_target(planned_target, phase="commit", status="skipped_dependency")
            continue
        initial_target_plan = initial_target_plans[planned_target.product, planned_target.group_id]
        changed_ancestor = _blocked_edge_ancestor(
            planned_target,
            edge_targets=edge_targets,
            blocked_ids=committed_edge_ids,
        )
        if initial_target_plan["action"] == "noop" and changed_ancestor is None:
            initial_git = cast("dict[str, Any]", initial_target_plan["git"])
            initial_changes = cast("dict[str, Any]", initial_target_plan["changes"])
            commit_results.append(
                {
                    "target": _target_ref(planned_target),
                    "status": "noop",
                    "version": _optional_text(initial_git.get("committed_version")),
                    "commit": None,
                    "changes": {
                        **_execution_change_counts_from_plan_summary(initial_changes),
                        "changed_after_parent_commit": False,
                    },
                }
            )
            await _report_target(planned_target, phase="commit", status="noop")
            continue
        try:
            target, pending, raw_status = await asyncio.gather(
                _refresh_target(resolved, planned_target),
                _fetch_diff(resolved, planned_target),
                _group_status_raw(resolved, planned_target.group_id),
            )
            git_status, _ = await _group_status_from_raw(resolved, target, raw_status)
            initial_changes = cast("dict[str, Any]", initial_target_plan["changes"])
            _validate_runtime_target_drift(
                target,
                pending_sha256=pending["sha256"],
                initial_sha256=initial_changes["pending_diff_sha256"],
                changed_ancestor=changed_ancestor,
            )
            has_pending = (
                not bool(git_status["clean"]) or bool(pending["summary"]["file_count"]) or bool(git_status["local_changes"])
            )
            version = _optional_text(git_status.get("committed_version"))
            response: dict[str, Any] | None = None
            action = "noop"
            if has_pending:
                action = "committed"
                version, response = await _create_group_commit(
                    resolved,
                    target,
                    message=f"{normalized_message} [{target.product.value}:{target.group_id}]",
                    effective=effective,
                    files=None,
                )
                if target.product == ProductsCore.EDGE:
                    committed_edge_ids.add(target.group_id)
            if version is not None and not _same_version(version, target.config_version):
                deploy_candidates[target.product, target.group_id] = (target, version)
            execution_changes = _execution_change_counts(git_status, pending)
            commit_results.append(
                {
                    "target": _target_ref(target),
                    "status": action,
                    "version": version,
                    "commit": (
                        _commit_result_summary(response, version=version, changes=execution_changes)
                        if response is not None and version is not None
                        else None
                    ),
                    "changes": {
                        **execution_changes,
                        "changed_after_parent_commit": changed_ancestor is not None,
                    },
                }
            )
            if (target.product, target.group_id) not in deploy_candidates:
                await _report_target(target, phase="commit", status=action)
            else:
                await _event(
                    "running", product=target.product.value, group=target.group_id, phase="commit", status="awaiting_deploy"
                )
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - all-target workflow reports per-target failures
            error = {
                "phase": "commit",
                "target": _target_ref(planned_target),
                "error": build_bounded_error_payload(exc),
            }
            errors.append(error)
            commit_results.append({"target": _target_ref(planned_target), "status": "failed", **error})
            if planned_target.product == ProductsCore.EDGE:
                blocked_edge_commits.add(planned_target.group_id)
            await _report_target(planned_target, phase="commit", status="failed")
            if stop_on_error:
                break

    deploy_results: list[dict[str, Any]] = []
    blocked_edge_deployments = set(blocked_edge_commits)
    deploy_allowed = not errors or not stop_on_error
    if deploy_allowed and deploy_candidates:
        try:
            await _guard_predeploy_leader_state(resolved)
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - no deployment has started
            errors.append({"phase": "predeploy", "error": build_bounded_error_payload(exc)})
            deploy_allowed = False
    if deploy_allowed:
        deployed_for_verification: list[tuple[GroupTarget, str, dict[str, Any]]] = []
        for planned_target in targets:
            candidate = deploy_candidates.get((planned_target.product, planned_target.group_id))
            if candidate is None:
                continue
            target, version = candidate
            await _event("running", product=target.product.value, group=target.group_id, phase="deploy", status="running")
            blocked_by = _blocked_edge_ancestor(
                target,
                edge_targets=edge_targets,
                blocked_ids=blocked_edge_deployments,
            )
            if blocked_by is not None:
                blocked_edge_deployments.add(target.group_id)
                deploy_results.append(
                    {
                        "target": _target_ref(target),
                        "status": "skipped_dependency",
                        "version": version,
                        "blocked_by": blocked_by,
                    }
                )
                await _report_target(target, phase="deploy", status="skipped_dependency")
                continue
            try:
                await _deploy_version(resolved, target, version)
            except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - preserve earlier successful deployments
                error = {"phase": "deploy", "target": _target_ref(target), "error": build_bounded_error_payload(exc)}
                errors.append(error)
                deploy_results.append({"status": "failed", "version": version, **error})
                if target.product == ProductsCore.EDGE:
                    blocked_edge_deployments.add(target.group_id)
                await _report_target(target, phase="deploy", status="failed")
                if stop_on_error:
                    break
                continue

            deployment_result: dict[str, Any] = {
                "target": _target_ref(target),
                "status": "deployed",
                "version": version,
                "control_plane_version_confirmed": None,
                "rollout": _rollout_summary(target),
            }
            deploy_results.append(deployment_result)
            deployed_for_verification.append((target, version, deployment_result))

        if deployed_for_verification:

            async def _verify_deployed(target: GroupTarget) -> GroupTarget | Exception:
                try:
                    return await _refresh_target(resolved, target)
                except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - the deployment already succeeded
                    return exc

            verifications = await gather_bounded(
                (_verify_deployed(target) for target, _, _ in deployed_for_verification),
                max_concurrency=_DEFAULT_READ_CONCURRENCY,
            )
            for (target, version, deployment_result), outcome in zip(
                deployed_for_verification,
                verifications,
                strict=True,
            ):
                if isinstance(outcome, Exception):
                    error = {
                        "phase": "verify",
                        "target": _target_ref(target),
                        "error": build_bounded_error_payload(outcome),
                    }
                    errors.append(error)
                    deployment_result["verification_error"] = error["error"]
                else:
                    deployment_result.update(
                        {
                            "committed_version": outcome.committed_version,
                            "deployed_version": outcome.config_version,
                            "rollout": _rollout_summary(outcome),
                            "control_plane_version_confirmed": _same_version(outcome.config_version, version),
                        }
                    )
                await _report_target(
                    target,
                    phase="verify" if deployment_result.get("verification_error") is not None else "deploy",
                    status="failed" if deployment_result.get("verification_error") is not None else "deployed",
                )

    # Finalization always runs, including after a partial failure. A Leader commit
    # and a push only record what is already live; skipping them is what leaves a
    # Leader with uncommitted deployment metadata or unpushed commits.
    leader_commit: dict[str, Any] | None = None
    await _event("phase", phase="leader_commit")
    try:
        leader_commit = await leader_git.commit_leader_changes(
            resolved,
            message=f"{normalized_message} [leader]",
            reviewed=reviewed_leader_files,
        )
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - group commits and deployments already occurred
        errors.append({"phase": "leader_commit", "error": build_bounded_error_payload(exc)})

    push_result = _push_result(requested=push)
    if push:
        committed = any(result.get("status") == "committed" for result in commit_results) or (
            leader_commit is not None and leader_commit["status"] == "committed"
        )
        if committed or bool(cast("dict[str, Any]", plan["leader_git"])["ahead"]):
            await _event("phase", phase="push")
            push_result = _push_result(requested=True, attempted=True)
            try:
                push_result = await _push_with_readback(resolved)
            except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - commits/deployments already occurred
                errors.append({"phase": "push", "error": build_bounded_error_payload(exc)})
        else:
            push_result = {"requested": True, "status": "noop"}

    for target in targets:
        await _report_target(target, phase="workflow", status="not_started")

    status = "completed" if not errors else "partial_failure" if commit_results or deploy_results else "failed"
    result = {
        "status": status,
        "dry_run": False,
        "action": "commit_and_deploy_all",
        "executed_plan_sha256": plan["plan_sha256"],
        "summary": {
            "target_count": len(targets),
            "committed": sum(result.get("status") == "committed" for result in commit_results),
            "deployed": sum(result.get("status") == "deployed" for result in deploy_results),
            "skipped_dependency": sum(
                result.get("status") == "skipped_dependency" for result in [*commit_results, *deploy_results]
            ),
            "failed": len(errors),
        },
        "commit_results": commit_results,
        "deploy_results": deploy_results,
        "leader_commit": leader_commit,
        "push": push_result,
        "errors": errors,
    }
    await _event(
        "finished",
        status=status,
        summary=result["summary"],
        errors=errors,
        leader_commit=leader_commit,
        push=result["push"],
    )
    return result


async def commit_and_deploy_all(
    server: str | None,
    *,
    message: str,
    product: ProductScope = "all",
    effective: bool = True,
    push: bool = False,
    stop_on_error: bool = True,
    dry_run: bool = True,
    expected_plan_sha256: str | None = None,
    groups: list[str] | None = None,
    progress_callback: FleetProgressCallback | None = None,
    event_callback: FleetProgressCallback | None = None,
) -> dict[str, Any]:
    """Plan or commit and deploy all selected groups in safe dependency order.

    The workflow is always: commit each group/fleet, deploy each group/fleet, commit
    the Leader, push. ``groups`` restricts the first two steps to those targets plus
    their Edge descendants; an empty list selects none.
    """
    async with connect_to_server(server) as resolved:
        prepared = await prepare_commit_and_deploy_all(
            resolved,
            message=message,
            product=product,
            effective=effective,
            push=push,
            stop_on_error=stop_on_error,
            groups=groups,
        )
        if dry_run:
            return {"status": "planned", "dry_run": True, "plan": prepared.plan}
        return await execute_prepared_commit_and_deploy_all(
            resolved,
            prepared,
            expected_plan_sha256=expected_plan_sha256,
            progress_callback=progress_callback,
            event_callback=event_callback,
        )


async def push_config_git(
    server: str | None,
    *,
    dry_run: bool = True,
    expected_plan_sha256: str | None = None,
) -> dict[str, Any]:
    """Plan or push committed Cribl configuration changes to its remote."""
    async with connect_to_server(server) as resolved:
        info = await _git_info(resolved)
        status = await _global_status(resolved)
        action = "push" if status["ahead"] else "noop"
        blocked_reasons = _leader_git_blocked_reasons(
            status,
            info,
            check_conflict=action == "push",
            check_push=action == "push",
        )
        plan_body = {
            "action": action,
            "git_integration": info,
            "leader_git": _compact_git_status(status),
            "blocked_reasons": blocked_reasons,
        }
        plan = {**plan_body, "plan_sha256": canonical_json_digest(plan_body)}
        gated = _gate_execution_plan(plan, dry_run=dry_run, expected_plan_sha256=expected_plan_sha256)
        if gated is not None:
            return gated
        push_readback = await _push_with_readback(resolved)
        return {
            "status": "pushed",
            "dry_run": False,
            "action": "push",
            "executed_plan_sha256": plan["plan_sha256"],
            "push": push_readback,
        }


__all__ = [
    "CompareTo",
    "ProductScope",
    "collect_group_git_diff",
    "collect_group_git_status",
    "collect_leader_git_diff",
    "commit_and_deploy_all",
    "commit_and_deploy_group",
    "commit_group_config",
    "commit_leader_config",
    "deploy_group_config",
    "push_config_git",
]
