"""Parallel, review-gated configuration-manifest workflows."""

import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any, Literal, Protocol, cast

from cribl_control_plane.models.productscore import ProductsCore

from ..client.cribl_client import ResolvedControlPlane, connect_to_server
from ..models.config_manifest import ConfigManifest, DriftPolicy, LoadedConfigManifest, load_config_manifest
from ..models.edge_fleet import ordered_fleets
from ..models.json_types import canonical_json_digest
from . import edge_provisioning as edge
from .common import build_bounded_error_payload, gather_bounded
from .manifest_state import ManifestStateStore
from .redaction import sanitize_exception_message
from .resource_actions import (
    ResourceKind,
    append_resource,
    canonicalize_resource_item,
    create_resource,
    get_resource,
    get_resource_spec,
    update_resource,
)
from .semantic_diff import compare_config_objects
from .sync import (
    _compare_items,
    _copy_plan_snapshot,
    _maybe_get_item,
    _semantic_change_summary,
)
from .version_control import (
    GroupTarget,
    PreparedAllPlan,
    _deployment_order,
    _fetch_diff,
    _global_status,
    _group_status,
    _list_targets,
    _manifest_target_closure,
    _resolve_target_from_list,
    _target_status_snapshot,
    collect_group_pending_diffs,
    execute_prepared_commit_and_deploy_all,
    prepare_commit_and_deploy_all,
)
from .version_control_jobs import JobContext

type SnapshotItem = dict[str, Any]
type ValidationDetailScope = Literal["all", "differences"]
type WorkProgressCallback = Callable[[str, int], Awaitable[None]]
type MapProgressCallback = Callable[[str, str, dict[str, Any] | None], Awaitable[None]]


class _ProgressUpdater(Protocol):
    """Protocol for locked manifest job progress updates."""

    async def __call__(self, **changes: object) -> None:
        """Apply incremental counter or field updates and publish a progress snapshot."""


def _make_progress_updater(progress: dict[str, Any], job_context: JobContext) -> _ProgressUpdater:
    """Create a locked async progress updater bound to a progress dict and job context."""
    progress_lock = asyncio.Lock()

    async def _update_progress(**changes: object) -> None:
        async with progress_lock:
            for key, value in changes.items():
                if isinstance(value, int) and isinstance(progress.get(key), int):
                    progress[key] = int(progress[key]) + value
                else:
                    progress[key] = value
            job_context.update_progress(dict(progress))

    return _update_progress


def _build_manifest_execution_summary(
    results: dict[str, dict[str, Any]],
    *,
    operation: str,
    manifest_path: str,
    executed_plan_sha256: str,
    apply_receipt_sha256: object,
    skipped_statuses: set[str] | frozenset[str],
    ok_statuses: set[str] | frozenset[str],
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the bounded completion summary payload for a manifest execution job."""
    skipped_targets = [target for target, detail in results.items() if detail.get("status") in skipped_statuses]
    non_failed_statuses = ok_statuses | skipped_statuses
    failed_targets = [target for target, detail in results.items() if detail.get("status") not in non_failed_statuses]
    completed = len(results) - len(skipped_targets) - len(failed_targets)
    return {
        "status": "partial_failure" if failed_targets else "partial_skip" if skipped_targets else "completed",
        "operation": operation,
        "manifest_path": manifest_path,
        "executed_plan_sha256": executed_plan_sha256,
        "apply_receipt_sha256": apply_receipt_sha256,
        **(extra or {}),
        "summary": {
            "target_count": len(results),
            "completed": completed,
            "skipped": len(skipped_targets),
            "failed": len(failed_targets),
        },
        "skipped_targets": skipped_targets,
        "failed_targets": failed_targets,
        "detail_with": "get_config_deployment_job(job_id, target)",
    }


_CONTENT_ORDER = {
    "variables": 0,
    "breakers": 1,
    "lookups": 2,
    "destinations": 3,
    "pipelines": 4,
    "sources": 5,
    "routes": 6,
}
_MAX_RESPONSE_DETAILS = 25
_MAX_VALIDATION_DETAILS = 100
_MAX_ACTION_ITEM_PREVIEW = 25
_MAX_CONCURRENCY = 10
_DEFAULT_READ_CONCURRENCY = 8


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _product(manifest: ConfigManifest) -> ProductsCore:
    return ProductsCore.EDGE if manifest.source.product == "edge" else ProductsCore.STREAM


def resolve_manifest_concurrency(manifest: ConfigManifest, override: int | None) -> int:
    """Resolve a tool override or the manifest's configured target concurrency."""
    effective = manifest.options.concurrency if override is None else override
    if effective < 1 or effective > _MAX_CONCURRENCY:
        msg = f"concurrency must be between 1 and {_MAX_CONCURRENCY}."
        raise ValueError(msg)
    return effective


def _ordered_content(
    manifest: ConfigManifest,
    *,
    group_order: dict[str, int] | None = None,
) -> list[tuple[str, ResourceKind, list[str]]]:
    order = group_order or {}
    return [
        (entry.group, cast("ResourceKind", entry.kind), sorted(entry.items))
        for entry in sorted(
            manifest.content,
            key=lambda value: (order.get(value.group, len(order)), value.group, _CONTENT_ORDER[value.kind]),
        )
    ]


def _leader_snapshot_item(kind: str, item: dict[str, Any]) -> SnapshotItem:
    """Represent a Leader resource in the common ordered item stream."""
    return {
        "group": "@leader",
        "group_id": "@leader",
        "kind": kind,
        "item_id": item["id"],
        "source_sha256": canonical_json_digest(item),
        "item": item,
    }


def _manifest_leader_files(manifest: ConfigManifest) -> list[str]:
    return edge.leader_files(fleets=bool(manifest.fleets), mappings=bool(manifest.fleet_mappings))


def _index_fleets(inventory: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Index a target Leader's Edge fleet inventory by fleet id."""
    return {str(item["id"]): item for item in inventory}


async def _read_snapshot_item(
    target: ResolvedControlPlane,
    snapshot_item: SnapshotItem,
    *,
    fleet_index: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    kind = str(snapshot_item["kind"])
    item_id = str(snapshot_item["item_id"])
    if kind == "fleets":
        if fleet_index is not None:
            return fleet_index.get(item_id)
        return next((item for item in await edge.fleet_inventory(target) if item["id"] == item_id), None)
    if kind == "fleet_mappings":
        return await edge.read_mapping(target, item_id)
    return await _maybe_get_item(
        target,
        cast("ResourceKind", kind),
        item_id=item_id,
        group_id=str(snapshot_item["group_id"]),
        hydrate_lookup_content=kind == "lookups",
    )


async def _source_snapshot(loaded: LoadedConfigManifest) -> dict[str, Any]:
    """Read every source object once and return one content-addressed snapshot."""
    manifest = loaded.manifest
    product = _product(manifest)
    items: list[SnapshotItem] = [_leader_snapshot_item("fleets", fleet.payload()) for fleet in ordered_fleets(manifest.fleets)]
    groups: dict[str, str] = {}
    async with connect_to_server(manifest.source.server) as source:
        inventory = await _list_targets(source, (product,)) if manifest.content else []
        for group in sorted({entry.group for entry in manifest.content}):
            groups[group] = _resolve_target_from_list(inventory, group).group_id
        deployment_order = _deployment_order(inventory)
        id_order = {target.group_id: index for index, target in enumerate(deployment_order)}
        group_order = {selector: id_order[group_id] for selector, group_id in groups.items()}

        async def _read_content(group: str, group_id: str, kind: ResourceKind, item_id: str) -> SnapshotItem:
            item = await get_resource(
                source.client,
                kind,
                item_id=item_id,
                timeout_ms=source.config.timeout_ms,
                group_id=group_id,
                security=await source.get_security(),
                hydrate_lookup_content=kind == "lookups",
            )
            return {
                "group": group,
                "group_id": group_id,
                "kind": kind,
                "item_id": item_id,
                "source_sha256": canonical_json_digest(_copy_plan_snapshot(kind, item)),
                "item": item,
            }

        async def _read_mapping(ruleset_id: str) -> SnapshotItem:
            mapping = await edge.read_mapping(source, ruleset_id)
            if mapping is None:
                msg = f"Source fleet mapping ruleset '{ruleset_id}' does not exist."
                raise ValueError(msg)
            return _leader_snapshot_item("fleet_mappings", mapping)

        read_tasks = [
            *(
                _read_content(group, groups[group], kind, item_id)
                for group, kind, item_ids in _ordered_content(manifest, group_order=group_order)
                for item_id in item_ids
            ),
            *(_read_mapping(ruleset_id) for ruleset_id in sorted(manifest.fleet_mappings)),
        ]
        items.extend(await gather_bounded(read_tasks, max_concurrency=_DEFAULT_READ_CONCURRENCY))
    groups.update({fleet.id: fleet.id for fleet in manifest.fleets})
    stable = [
        {key: value for key, value in item.items() if key != "item"}
        for item in sorted(
            items, key=lambda value: (str(value["group_id"]), _CONTENT_ORDER.get(str(value["kind"]), -1), str(value["item_id"]))
        )
    ]
    snapshot_sha256 = canonical_json_digest({"groups": groups, "items": stable})
    return {"groups": groups, "items": items, "snapshot_sha256": snapshot_sha256}


def _intent(loaded: LoadedConfigManifest, source_snapshot: dict[str, Any]) -> dict[str, Any]:
    body = {
        "schema": 1,
        "manifest_path": loaded.relative_path,
        "manifest_sha256": loaded.manifest_sha256,
        "source_snapshot_sha256": source_snapshot["snapshot_sha256"],
    }
    return {**body, "intent_sha256": canonical_json_digest(body)}


def _group_git_state(
    target: GroupTarget,
    status: dict[str, Any],
    pending: dict[str, Any],
    *,
    receipt_groups: dict[str, Any] | None,
) -> tuple[dict[str, Any], list[str]]:
    """Build one group's safety-relevant Git snapshot and preflight blockers."""
    state = {
        "group_id": target.group_id,
        "clean": status["clean"],
        "behind": status["behind"],
        "conflict_count": status["conflict_count"],
        "changed_paths_sha256": status["changed_paths_sha256"],
        "pending_diff_sha256": pending["sha256"],
        "incompatible_worker_count": target.incompatible_worker_count,
    }
    guarded = receipt_groups is not None and pending["sha256"] == receipt_groups.get(target.group_id, {}).get(
        "pending_diff_sha256"
    )
    blocked: list[str] = []
    if not status["clean"] and not guarded:
        blocked.append(f"Group/fleet '{target.group_id}' has pending configuration changes.")
    if receipt_groups is not None and not guarded:
        blocked.append(f"Group/fleet '{target.group_id}' changed during receipt revalidation.")
    if status["behind"]:
        blocked.append(f"Group/fleet '{target.group_id}' is behind its configured Git remote.")
    if status["conflict_count"]:
        blocked.append(f"Group/fleet '{target.group_id}' contains Git conflicts.")
    return state, blocked


def _resolve_git_entries(
    inventory: list[GroupTarget],
    groups: dict[str, str],
    *,
    declared_fleets: set[str] | None,
) -> tuple[list[tuple[str, str, str, GroupTarget | None]], list[GroupTarget]]:
    """Classify manifest groups against target inventory in deterministic selector order."""
    inventory_ids = {target.group_id for target in inventory}
    declared = declared_fleets or set()
    entries: list[tuple[str, str, str, GroupTarget | None]] = []
    resolved_targets: list[GroupTarget] = []
    for selector, expected_group_id in sorted(groups.items()):
        if expected_group_id in declared and expected_group_id not in inventory_ids:
            entries.append(("missing", selector, expected_group_id, None))
            continue
        target = _resolve_target_from_list(inventory, selector)
        if target.group_id != expected_group_id:
            entries.append(("mismatch", selector, expected_group_id, target))
            continue
        entries.append(("check", selector, expected_group_id, target))
        resolved_targets.append(target)
    return entries, resolved_targets


async def _target_git_snapshot(
    resolved: ResolvedControlPlane,
    *,
    product: ProductsCore,
    groups: dict[str, str],
    declared_fleets: set[str] | None = None,
    receipt_groups: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Return safety-relevant Git state and preflight blockers for manifest groups."""
    inventory = await _list_targets(resolved, (product,))
    entries, resolved_targets = _resolve_git_entries(inventory, groups, declared_fleets=declared_fleets)
    git: dict[str, Any] = {}
    blocked: list[str] = []

    read_semaphore = asyncio.Semaphore(_DEFAULT_READ_CONCURRENCY)

    async def _read_group_git(target: GroupTarget) -> tuple[dict[str, Any], dict[str, Any]]:
        status, pending = await gather_bounded(
            (_group_status(resolved, target), _fetch_diff(resolved, target)),
            semaphore=read_semaphore,
        )
        return status, pending

    async def _read_leader_git() -> dict[str, Any]:
        async with read_semaphore:
            return await _global_status(resolved)

    group_reads, leader = await asyncio.gather(
        asyncio.gather(*(_read_group_git(target) for target in resolved_targets)),
        _read_leader_git(),
    )
    read_iter = iter(group_reads)
    for kind, selector, expected_group_id, target in entries:
        if kind == "missing":
            git[selector] = {"group_id": expected_group_id, "missing": True}
        elif kind == "mismatch" and target is not None:
            blocked.append(
                f"Group selector '{selector}' resolved to '{target.group_id}', but the source resolved to "
                f"'{expected_group_id}'."
            )
        elif target is not None:
            status, pending = next(read_iter)
            git[selector], group_blocked = _group_git_state(target, status, pending, receipt_groups=receipt_groups)
            blocked.extend(group_blocked)
    if leader["conflict_count"]:
        blocked.append("The Leader Git working tree contains conflicts.")
    if leader["behind"]:
        blocked.append("The Leader Git branch is behind its configured remote.")
    return {"groups": git, "leader_behind": leader["behind"], "leader_conflict_count": leader["conflict_count"]}, blocked


async def _provisioning_git_preflight(
    target: ResolvedControlPlane,
    manifest: ConfigManifest,
    snapshot: dict[str, Any],
    git: dict[str, Any],
    *,
    receipt_target: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]] | None, list[str]]:
    if not _manifest_leader_files(manifest):
        return None, []
    inventory, blocked, guard = await edge.provision_preflight(
        target,
        fleets=manifest.fleets,
        mappings=[entry["item"] for entry in snapshot["items"] if entry["kind"] == "fleet_mappings"],
        receipt_owned_fleets=set(receipt_target.get("created_fleets", [])) if receipt_target else None,
        receipt_guarded_groups=set(receipt_target.get("groups", {})) if receipt_target else None,
    )
    git["provisioning"] = guard
    git["leader_files"] = await edge.leader_file_snapshot(
        target.server_name,
        _manifest_leader_files(manifest),
        resolved=target,
    )
    blocked.extend(
        f"Leader file '{filename}' already has pending changes."
        for filename, state in git["leader_files"].items()
        if state["file_count"] and receipt_target is None
    )
    if receipt_target is not None:
        blocked.extend(
            f"Leader file '{filename}' changed during receipt revalidation."
            for filename, state in git["leader_files"].items()
            if state != receipt_target.get("leader", {}).get(filename)
        )
    return inventory, blocked


def _leader_plan_item(snapshot_item: SnapshotItem, target_item: dict[str, Any] | None, *, overwrite: bool) -> dict[str, Any]:
    kind = str(snapshot_item["kind"])
    action = (
        "create"
        if target_item is None
        else ("noop" if edge.leader_item_matches(kind, snapshot_item["item"], target_item) else "update")
    )
    if kind == "fleet_mappings" and target_item is not None and not overwrite:
        action = "skip_existing"
    return {
        **{key: value for key, value in snapshot_item.items() if key != "item"},
        "action": action,
        "target_sha256": edge.leader_item_digest(kind, snapshot_item["item"], target_item),
        "target_active": bool(target_item and target_item.get("active")) if kind == "fleet_mappings" else None,
    }


async def _plan_snapshot_item(
    target: ResolvedControlPlane,
    snapshot_item: SnapshotItem,
    *,
    manifest: ConfigManifest,
    missing_groups: set[str],
    fleet_index: dict[str, dict[str, Any]] | None,
) -> tuple[dict[str, Any], str | None]:
    """Inspect one snapshot item on a target Leader and return its plan row plus optional blocker."""
    group_id = str(snapshot_item["group_id"])
    kind = cast("ResourceKind", snapshot_item["kind"])
    item_id = str(snapshot_item["item_id"])
    source_item = cast("dict[str, Any]", snapshot_item["item"])
    try:
        if str(snapshot_item["kind"]) in edge.LEADER_KINDS:
            target_item = (
                await _read_snapshot_item(target, snapshot_item, fleet_index=fleet_index)
                if fleet_index is not None
                else await _read_snapshot_item(target, snapshot_item)
            )
            return _leader_plan_item(snapshot_item, target_item, overwrite=manifest.options.overwrite), None
        target_item = (
            None
            if group_id in missing_groups
            else (
                await _read_snapshot_item(target, snapshot_item, fleet_index=fleet_index)
                if fleet_index is not None
                else await _read_snapshot_item(target, snapshot_item)
            )
        )
        if group_id in missing_groups and kind == "routes":
            target_item = cast("dict[str, Any]", {"id": item_id, "routes": [], "comments": [], "groups": {}})
        spec = get_resource_spec(kind)
        reason: str | None = None
        if target_item is None:
            if spec.supports("create"):
                action = "create"
            else:
                action = "unsupported"
                reason = f"{group_id}/{kind}/{item_id} is missing and cannot be created."
        elif not manifest.options.overwrite:
            action = "skip_existing"
        elif kind == "routes" and manifest.options.append_routes:
            action = "append"
        else:
            comparison = _compare_items(kind, item_id, source_item, target_item)
            action = "noop" if comparison["status"] == "in_sync" else "update"
        plan_item: dict[str, Any] = {
            "group": snapshot_item["group"],
            "group_id": group_id,
            "kind": kind,
            "item_id": item_id,
            "action": action,
            "source_sha256": snapshot_item["source_sha256"],
            "target_sha256": (
                canonical_json_digest(_copy_plan_snapshot(kind, target_item)) if target_item is not None else None
            ),
        }
        if action == "update" and target_item is not None:
            plan_item["semantic_changes"] = _semantic_change_summary(kind, source_item, target_item)
    except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - retain per-item planning failures
        return (
            {
                "group": snapshot_item["group"],
                "group_id": group_id,
                "kind": kind,
                "item_id": item_id,
                "action": "failed",
                "source_sha256": snapshot_item["source_sha256"],
                "error": build_bounded_error_payload(exc),
            },
            f"Could not inspect {group_id}/{kind}/{item_id}: {sanitize_exception_message(exc)}",
        )
    else:
        return plan_item, reason


async def _target_replication_plan(
    target_server: str,
    *,
    loaded: LoadedConfigManifest,
    source_snapshot: dict[str, Any],
    receipt_target: dict[str, Any] | None = None,
    reviewed_target: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one target's complete drift-guarded replication plan."""
    manifest = loaded.manifest
    product = _product(manifest)
    plan_items: list[dict[str, Any]] = []
    blocked: list[str] = []
    async with connect_to_server(target_server) as target:
        # Resume can accept receipt-owned changes to the target digest. It must
        # still use the mapping API selected when the operator reviewed the plan.
        if manifest.fleet_mappings and reviewed_target is not None:
            reviewed_path = reviewed_target.get("git", {}).get("provisioning", {}).get("fleet_mapping_path")
            if reviewed_path != target.config.fleet_mapping_path:
                msg = "The target Edge mapping route changed or was absent from the reviewed plan. Create a new dry-run plan."
                raise ValueError(msg)
        receipt_reasons = (
            await _receipt_drift(
                target_server,
                loaded=loaded,
                receipt_target=receipt_target,
                allow_partial=True,
                resolved=target,
            )
            if receipt_target
            else []
        )
        guarded_receipt = receipt_target if receipt_target and not receipt_reasons else None
        git, git_blocked = await _target_git_snapshot(
            target,
            product=product,
            groups=cast("dict[str, str]", source_snapshot["groups"]),
            receipt_groups=guarded_receipt.get("groups", {}) if guarded_receipt else None,
            **({"declared_fleets": {fleet.id for fleet in manifest.fleets}} if manifest.fleets else {}),
        )
        blocked.extend(git_blocked)
        preflight_inventory, preflight_blocked = await _provisioning_git_preflight(
            target, manifest, source_snapshot, git, receipt_target=guarded_receipt
        )
        blocked.extend(preflight_blocked)
        if receipt_target:
            git["receipt_guard"] = {"matched": guarded_receipt is not None, "reasons": receipt_reasons}
            if blocked:
                blocked.extend(receipt_reasons)
        missing_groups = {state["group_id"] for state in git["groups"].values() if state.get("missing")}
        snapshot_items = cast("list[SnapshotItem]", source_snapshot["items"])
        fleet_index: dict[str, dict[str, Any]] | None = None
        if preflight_inventory is not None:
            fleet_index = _index_fleets(preflight_inventory)
        elif any(str(item["kind"]) == "fleets" for item in snapshot_items):
            fleet_index = _index_fleets(await edge.fleet_inventory(target))

        inspected = await gather_bounded(
            (
                _plan_snapshot_item(
                    target,
                    snapshot_item,
                    manifest=manifest,
                    missing_groups=missing_groups,
                    fleet_index=fleet_index,
                )
                for snapshot_item in snapshot_items
            ),
            max_concurrency=_DEFAULT_READ_CONCURRENCY,
        )
        for plan_item, reason in inspected:
            if reason is not None:
                blocked.append(reason)
            plan_items.append(plan_item)

    digest_body = {"server": target_server, "git": git, "items": plan_items, "blocked_reasons": blocked}
    return {**digest_body, "target_plan_sha256": canonical_json_digest(digest_body)}


async def _bounded_map(
    values: list[str],
    *,
    concurrency: int,
    operation: Callable[[str], Awaitable[dict[str, Any]]],
    progress_callback: MapProgressCallback | None = None,
) -> list[dict[str, Any]]:
    async def _one(value: str) -> dict[str, Any]:
        if progress_callback is not None:
            await progress_callback("started", value, None)
        try:
            result = await operation(value)
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - aggregate operations preserve partial target results
            error = build_bounded_error_payload(exc)
            body = {"server": value, "blocked_reasons": [error["message"]], "error": error}
            result = {**body, "target_plan_sha256": canonical_json_digest(body)}
        if progress_callback is not None:
            await progress_callback("completed", value, result)
        return result

    return await gather_bounded((_one(value) for value in values), max_concurrency=concurrency)


async def collect_manifest_git_status(
    manifest_path: str, *, concurrency: int | None = None, target: str | None = None
) -> dict[str, Any]:
    """Read Leader and selected group/fleet Git status across a manifest in one call."""
    loaded = load_config_manifest(manifest_path)
    manifest = loaded.manifest
    servers = sorted(manifest.targets)
    if target is not None:
        if target not in servers:
            msg = f"Target '{target}' is not present in the manifest."
            raise ValueError(msg)
        servers = [target]

    async def _collect(server: str) -> dict[str, Any]:
        async with connect_to_server(server) as resolved:
            leader = await _global_status(resolved)
            inventory = await _list_targets(resolved, (_product(manifest),))
            selectors = manifest.deployment_groups
            selected = []
            results: list[dict[str, Any]] = []
            for selector in selectors:
                try:
                    selected.append(_resolve_target_from_list(inventory, selector))
                except ValueError as exc:
                    results.append({"group": selector, "status": "error", "error": build_bounded_error_payload(exc)})
            # Include descendants affected by inherited configuration; a mappings-only
            # manifest has no group scope and must not expand to the entire inventory.
            # Order the complete hierarchy before restricting it: a selected subfleet's
            # parent is outside the closure, so ordering the closure alone would report
            # that existing parent as an unknown fleet.
            targets = (
                _manifest_target_closure(_deployment_order(inventory), [item.group_id for item in selected]) if selected else []
            )

            async def _read_target_status(item: GroupTarget) -> dict[str, Any]:
                try:
                    status = await _group_status(resolved, item)
                except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - preserve other groups and Leaders
                    return {"target": item.as_dict(), "status": "error", "error": build_bounded_error_payload(exc)}
                return {"target": _target_status_snapshot(item, status), "status": "ok", "git": status}

            results.extend(
                await gather_bounded(
                    (_read_target_status(item) for item in targets),
                    max_concurrency=_DEFAULT_READ_CONCURRENCY,
                )
            )
            return {
                "server": server,
                "status": "partial_failure" if any(row["status"] == "error" for row in results) else "ok",
                "leader_git": leader,
                "count": len(results),
                "targets": results,
            }

    results = await _bounded_map(servers, concurrency=resolve_manifest_concurrency(manifest, concurrency), operation=_collect)
    for result in results:
        if "error" in result:
            result["status"] = "error"
    failed = sum(result["status"] != "ok" for result in results)
    return {
        "operation": "get_manifest_git_status",
        "manifest_path": loaded.relative_path,
        "status": "ok" if not failed else "partial_failure",
        "summary": {"leader_count": len(results), "leaders_ok": len(results) - failed, "leaders_failed": failed},
        "targets": results,
    }


def _public_action_items(items: list[dict[str, Any]], actions: set[str]) -> dict[str, Any]:
    """Return bounded item identities plus a complete digest for one action bucket."""
    identities = [
        {
            "group": item.get("group"),
            "group_id": item.get("group_id"),
            "kind": item.get("kind"),
            "item_id": item.get("item_id"),
        }
        for item in items
        if item.get("action") in actions
    ]
    return {
        "count": len(identities),
        "items": identities[:_MAX_ACTION_ITEM_PREVIEW],
        "items_truncated": len(identities) > _MAX_ACTION_ITEM_PREVIEW,
        "items_sha256": canonical_json_digest(identities),
    }


def _public_apply_order(source_snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Describe the actual dependency-aware content-block order used by replication."""
    blocks: list[dict[str, Any]] = []
    for item in cast("list[SnapshotItem]", source_snapshot["items"]):
        key = (str(item["group"]), str(item["group_id"]), str(item["kind"]))
        if not blocks or tuple(blocks[-1][field] for field in ("group", "group_id", "kind")) != key:
            blocks.append(
                {
                    "sequence": len(blocks) + 1,
                    "group": key[0],
                    "group_id": key[1],
                    "kind": key[2],
                    "item_ids": [],
                }
            )
        cast("list[str]", blocks[-1]["item_ids"]).append(str(item["item_id"]))
    for block in blocks:
        item_ids = cast("list[str]", block.pop("item_ids"))
        block.update(
            {
                "item_count": len(item_ids),
                "item_ids": item_ids[:_MAX_ACTION_ITEM_PREVIEW],
                "item_ids_truncated": len(item_ids) > _MAX_ACTION_ITEM_PREVIEW,
                "item_ids_sha256": canonical_json_digest(item_ids),
            }
        )
    return blocks


def _public_replication_plan(
    *,
    loaded: LoadedConfigManifest,
    intent: dict[str, Any],
    target_plans: list[dict[str, Any]],
    source_snapshot: dict[str, Any],
    plan_sha256: str,
    concurrency: int,
) -> dict[str, Any]:
    targets: list[dict[str, Any]] = []
    for plan in target_plans:
        items = cast("list[dict[str, Any]]", plan.get("items", []))
        blocked_reasons = cast("list[str]", plan.get("blocked_reasons", []))
        action_items = {
            "create": _public_action_items(items, {"create"}),
            "update": _public_action_items(items, {"update"}),
            "append": _public_action_items(items, {"append"}),
            "noop": _public_action_items(items, {"noop", "skip_existing"}),
            "failed": _public_action_items(items, {"failed", "unsupported"}),
        }
        targets.append(
            {
                "server": plan["server"],
                "target_plan_sha256": plan["target_plan_sha256"],
                "blocked_reason_count": len(blocked_reasons),
                "blocked_reasons": blocked_reasons[:_MAX_RESPONSE_DETAILS],
                "blocked_reasons_truncated": len(blocked_reasons) > _MAX_RESPONSE_DETAILS,
                "summary": {action: detail["count"] for action, detail in action_items.items()},
                "action_items": action_items,
                "active_ruleset_updates": sum(
                    item.get("kind") == "fleet_mappings" and bool(item.get("target_active")) and item.get("action") == "update"
                    for item in items
                ),
                "dynamic_mapping_expressions": plan.get("git", {})
                .get("provisioning", {})
                .get("dynamic_mapping_expressions", 0),
                "provisioning_guard": plan.get("git", {}).get("provisioning"),
                "prior_apply_guard": (
                    {
                        "matched": plan["git"]["receipt_guard"]["matched"],
                        "reasons": plan["git"]["receipt_guard"]["reasons"][:_MAX_RESPONSE_DETAILS],
                    }
                    if plan.get("git", {}).get("receipt_guard")
                    else None
                ),
            }
        )
    return {
        "status": "planned",
        "dry_run": True,
        "operation": "replicate_config_manifest",
        "manifest_path": loaded.relative_path,
        "wave": loaded.manifest.wave,
        "source_server": loaded.manifest.source.server,
        "product": loaded.manifest.source.product,
        "concurrency": concurrency,
        **intent,
        "plan_sha256": plan_sha256,
        "target_count": len(targets),
        "blocked_target_count": sum(bool(target["blocked_reasons"]) for target in targets),
        "apply_order": _public_apply_order(source_snapshot),
        "targets": targets,
    }


async def plan_config_manifest_replication(
    manifest_path: str,
    *,
    state_store: ManifestStateStore,
    concurrency: int | None = None,
) -> dict[str, Any]:
    """Build and durably store a multi-target replication plan."""
    loaded = load_config_manifest(manifest_path)
    source_snapshot = await _source_snapshot(loaded)
    intent = _intent(loaded, source_snapshot)
    effective_concurrency = resolve_manifest_concurrency(loaded.manifest, concurrency)
    prior_receipt = (
        await state_store.alatest_receipt(manifest_path=loaded.relative_path, intent_sha256=str(intent["intent_sha256"]))
        if _manifest_leader_files(loaded.manifest)
        else None
    )

    async def _plan(target: str) -> dict[str, Any]:
        return await _target_replication_plan(
            target,
            loaded=loaded,
            source_snapshot=source_snapshot,
            receipt_target=prior_receipt.get("targets", {}).get(target) if prior_receipt else None,
        )

    target_plans = await _bounded_map(
        loaded.manifest.targets,
        concurrency=effective_concurrency,
        operation=_plan,
    )
    plan_body = {
        "operation": "replicate_config_manifest",
        "manifest_path": loaded.relative_path,
        "intent": intent,
        "prior_receipt_sha256": prior_receipt["receipt_sha256"] if prior_receipt else None,
        "targets": target_plans,
    }
    plan_sha256 = canonical_json_digest(plan_body)
    stored = {
        **plan_body,
        "plan_sha256": plan_sha256,
        "created_at": _now(),
    }
    await state_store.asave_plan(
        plan_sha256=plan_sha256,
        operation="replicate_config_manifest",
        intent_sha256=str(intent["intent_sha256"]),
        manifest_path=loaded.relative_path,
        created_at=str(stored["created_at"]),
        payload=stored,
    )
    return _public_replication_plan(
        loaded=loaded,
        intent=intent,
        target_plans=target_plans,
        source_snapshot=source_snapshot,
        plan_sha256=plan_sha256,
        concurrency=effective_concurrency,
    )


async def _fleet_receipt_snapshot(
    target_server: str,
    manifest: ConfigManifest,
    *,
    resolved: ResolvedControlPlane | None = None,
) -> dict[str, Any]:
    """Guard declared fleet existence, settings and target-local deployment versions."""
    if not manifest.fleets:
        return {}
    if resolved is None:
        async with connect_to_server(target_server) as active:
            inventory = {str(item["id"]): item for item in await edge.fleet_inventory(active)}
    else:
        inventory = {str(item["id"]): item for item in await edge.fleet_inventory(resolved)}
    states: dict[str, Any] = {}
    for fleet in manifest.fleets:
        item = inventory.get(fleet.id)
        states[fleet.id] = (
            {
                "settings_sha256": edge.leader_item_digest("fleets", fleet.payload(), item),
                "committed_version": item.get("git", {}).get("commit"),
                "deployed_version": item.get("configVersion"),
            }
            if item is not None
            else {"missing": True}
        )
    return states


async def _write_target(  # ruff: ignore[complex-structure, too-many-branches, too-many-statements]
    target_server: str,
    *,
    loaded: LoadedConfigManifest,
    source_snapshot: dict[str, Any],
    progress_callback: WorkProgressCallback | None = None,
    receipt_target: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Apply one already-reviewed source snapshot to a target leader."""
    manifest = loaded.manifest
    results: list[dict[str, Any]] = []
    created_fleets: set[str] = set(receipt_target.get("created_fleets", [])) if receipt_target else set()
    async with connect_to_server(target_server) as target:
        fleet_index: dict[str, dict[str, Any]] | None = None
        for snapshot_item in cast("list[SnapshotItem]", source_snapshot["items"]):
            kind = cast("ResourceKind", snapshot_item["kind"])
            item_id = str(snapshot_item["item_id"])
            group_id = str(snapshot_item["group_id"])
            source_item = cast("dict[str, Any]", snapshot_item["item"])
            try:
                if str(snapshot_item["kind"]) in edge.LEADER_KINDS:
                    if str(kind) == "fleets" and fleet_index is None:
                        fleet_index = _index_fleets(await edge.fleet_inventory(target))
                    action = await edge.write_leader_item(
                        target,
                        kind,
                        source_item,
                        overwrite=manifest.options.overwrite,
                        fleet_index=fleet_index if str(kind) == "fleets" else None,
                    )
                    if str(kind) == "fleets" and action == "created":
                        created_fleets.add(item_id)
                    results.append({"group_id": group_id, "kind": kind, "item_id": item_id, "action": action})
                    if progress_callback is not None:
                        await progress_callback(action, 1)
                    continue
                target_item = await _maybe_get_item(
                    target,
                    kind,
                    item_id=item_id,
                    group_id=group_id,
                    hydrate_lookup_content=kind == "lookups",
                )
                if target_item is None:
                    if not get_resource_spec(kind).supports("create"):
                        msg = f"Missing target item cannot be created for kind '{kind}'."
                        raise ValueError(msg)  # ruff: ignore[raise-within-try]
                    await create_resource(
                        target.client,
                        kind,
                        item=source_item,
                        timeout_ms=target.config.timeout_ms,
                        group_id=group_id,
                        security=await target.get_security(),
                    )
                    action = "created"
                elif not manifest.options.overwrite:
                    action = "skipped_existing"
                elif kind == "routes" and manifest.options.append_routes:
                    await append_resource(
                        target.client,
                        kind,
                        item_id=item_id,
                        item=source_item,
                        timeout_ms=target.config.timeout_ms,
                        group_id=group_id,
                        security=await target.get_security(),
                    )
                    action = "appended"
                elif _compare_items(kind, item_id, source_item, target_item)["status"] == "in_sync":
                    action = "noop"
                else:
                    await update_resource(
                        target.client,
                        kind,
                        item_id=item_id,
                        item=source_item,
                        timeout_ms=target.config.timeout_ms,
                        group_id=group_id,
                        security=await target.get_security(),
                    )
                    action = "updated"
                if action not in {"noop", "skipped_existing"}:
                    persisted = await _maybe_get_item(
                        target,
                        kind,
                        item_id=item_id,
                        group_id=group_id,
                        hydrate_lookup_content=kind == "lookups",
                    )
                    in_sync = (
                        action == "appended" or _compare_items(kind, item_id, source_item, persisted)["status"] == "in_sync"
                    )
                    if not in_sync:
                        msg = "Post-write validation did not match the reviewed source snapshot."
                        raise RuntimeError(msg)  # ruff: ignore[raise-within-try]
                results.append({"group_id": group_id, "kind": kind, "item_id": item_id, "action": action})
                if progress_callback is not None:
                    await progress_callback(action, 1)
            except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - stop this target at the first dependency failure
                results.append(
                    {
                        "group_id": group_id,
                        "kind": kind,
                        "item_id": item_id,
                        "action": "failed",
                        "error": build_bounded_error_payload(exc),
                    }
                )
                if progress_callback is not None:
                    await progress_callback("failed", 1)
                break

        skipped = max(len(cast("list[SnapshotItem]", source_snapshot["items"])) - len(results), 0)
        if skipped and progress_callback is not None:
            await progress_callback("skipped", skipped)

        try:
            receipt_fleets = await _fleet_receipt_snapshot(target_server, manifest, resolved=target)
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - fail closed if ownership cannot be recorded
            receipt_fleets = {"error": build_bounded_error_payload(exc)}
        ordered_group_ids = sorted(set(cast("dict[str, str]", source_snapshot["groups"]).values()))
        groups_to_diff = [group_id for group_id in ordered_group_ids if not receipt_fleets.get(group_id, {}).get("missing")]
        group_diffs = await collect_group_pending_diffs(
            target_server,
            product=_product(manifest),
            groups=groups_to_diff,
            resolved=target,
            capture_errors=True,
        )
        receipt_groups: dict[str, dict[str, Any]] = {}
        for group_id in ordered_group_ids:
            if receipt_fleets.get(group_id, {}).get("missing"):
                receipt_groups[group_id] = {"missing": True}
            elif "error" in group_diffs[group_id]:
                receipt_groups[group_id] = {"error": group_diffs[group_id]["error"]}
            else:
                diff = group_diffs[group_id]
                receipt_groups[group_id] = {
                    "pending_diff_sha256": diff["pending_diff_sha256"],
                    "changed_paths_sha256": diff["summary"]["paths_sha256"],
                    "file_count": diff["summary"]["file_count"],
                }

        receipt_leader: dict[str, Any] = {}
        try:
            receipt_leader = await edge.leader_file_snapshot(
                target_server,
                _manifest_leader_files(manifest),
                resolved=target,
            )
            mapping_written = any(
                result["kind"] == "fleet_mappings" and result["action"] in {"created", "updated"} for result in results
            )
            if mapping_written and not receipt_leader[edge.MAPPING_FILE]["file_count"]:
                msg = f"Mapping write produced no reviewable change to '{edge.MAPPING_FILE}'."
                raise ValueError(msg)  # ruff: ignore[raise-within-try]
        except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - an incomplete receipt must never authorize commits
            receipt_leader = {"error": build_bounded_error_payload(exc)}
    failed = sum(result["action"] == "failed" for result in results) + int("error" in receipt_leader)
    receipt_failed = sum("error" in value for value in receipt_groups.values()) + int("error" in receipt_fleets)
    return {
        "server": target_server,
        "status": "applied" if not failed and not receipt_failed else "partial_failure",
        "summary": {
            "created": sum(result["action"] == "created" for result in results),
            "updated": sum(result["action"] == "updated" for result in results),
            "appended": sum(result["action"] == "appended" for result in results),
            "noop": sum(result["action"] in {"noop", "skipped_existing"} for result in results),
            "skipped": skipped,
            "failed": failed + receipt_failed,
        },
        "failures": [result for result in results if result["action"] == "failed"],
        "receipt_groups": receipt_groups,
        "receipt_leader": receipt_leader,
        "receipt_fleets": receipt_fleets,
        "created_fleets": sorted(created_fleets),
    }


def _expected_target_plans(stored_plan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    targets = cast("list[dict[str, Any]]", stored_plan.get("targets", []))
    return {str(target["server"]): target for target in targets}


def _detail_receipt(detail: dict[str, Any]) -> dict[str, Any]:
    """Use the same ownership contract for durable job details and apply receipts."""
    return {
        "status": detail.get("status"),
        "apply_status": detail.get("receipt_status", detail.get("status")),
        "summary": detail.get("summary"),
        "groups": detail.get("receipt_groups", {}),
        "leader": detail.get("receipt_leader", {}),
        "fleets": detail.get("receipt_fleets", {}),
        "created_fleets": detail.get("created_fleets", []),
    }


async def execute_config_manifest_replication(  # ruff: ignore[complex-structure, too-many-statements]
    manifest_path: str,
    *,
    expected_plan_sha256: str,
    state_store: ManifestStateStore,
    job_context: JobContext,
    concurrency: int | None = None,
    on_drift: DriftPolicy | None = None,
    resume_details: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute a reviewed replication plan and emit a durable apply receipt."""
    stored = await state_store.aget_plan(expected_plan_sha256, operation="replicate_config_manifest")
    loaded = load_config_manifest(manifest_path)
    if stored.get("manifest_path") != loaded.relative_path:
        msg = "The reviewed plan belongs to a different manifest path."
        raise ValueError(msg)
    effective_concurrency = resolve_manifest_concurrency(loaded.manifest, concurrency)
    item_count = loaded.manifest.item_count
    progress: dict[str, Any] = {
        "unit": "items",
        "total": item_count * len(loaded.manifest.targets),
        "completed": 0,
        "failed": 0,
        "skipped": 0,
        "running": 0,
        "target_total": len(loaded.manifest.targets),
        "targets_completed": 0,
        "targets_failed": 0,
        "targets_skipped": 0,
        "concurrency": effective_concurrency,
        "phase": "snapshotting_source",
        "source_running": 1,
        "revalidation_total": len(loaded.manifest.targets),
        "revalidated": 0,
        "revalidation_running": 0,
        "revalidation_failed": 0,
    }
    update_progress = _make_progress_updater(progress, job_context)
    job_context.update_progress(dict(progress))
    source_snapshot = await _source_snapshot(loaded)
    progress["source_running"] = 0
    current_intent = _intent(loaded, source_snapshot)
    stored_intent = cast("dict[str, Any]", stored["intent"])
    if current_intent["intent_sha256"] != stored_intent["intent_sha256"]:
        msg = "The manifest or source configuration changed after review; create a new dry-run plan."
        raise ValueError(msg)

    expected_targets = _expected_target_plans(stored)
    drift_policy = on_drift or loaded.manifest.options.on_drift
    prior = resume_details or {}
    stored_receipt = (
        await state_store.aget_receipt(receipt_sha256=stored["prior_receipt_sha256"])
        if stored.get("prior_receipt_sha256")
        else {}
    )
    receipts = {**stored_receipt.get("targets", {}), **{target: _detail_receipt(detail) for target, detail in prior.items()}}
    progress["phase"] = "revalidating"
    job_context.update_progress(dict(progress))

    async def _plan(target: str) -> dict[str, Any]:
        return await _target_replication_plan(
            target,
            loaded=loaded,
            source_snapshot=source_snapshot,
            receipt_target=receipts.get(target),
            reviewed_target=expected_targets.get(target, {}),
        )

    async def _revalidation_progress(event: str, _target: str, result: dict[str, Any] | None) -> None:
        if event == "started":
            await update_progress(running=1, revalidation_running=1)
        else:
            await update_progress(
                running=-1,
                revalidation_running=-1,
                revalidated=1,
                revalidation_failed=int(result is not None and "error" in result),
            )

    current_plans = await _bounded_map(
        loaded.manifest.targets,
        concurrency=effective_concurrency,
        operation=_plan,
        progress_callback=_revalidation_progress,
    )
    progress["phase"] = "applying"
    job_context.update_progress(dict(progress))
    receipt_safe = {
        str(plan["server"])
        for plan in current_plans
        if plan.get("git", {}).get("receipt_guard", {}).get("matched") and not plan.get("blocked_reasons")
    }
    resume_safe = receipt_safe & prior.keys()
    drifted = {
        str(plan["server"]): plan
        for plan in current_plans
        if bool(plan.get("blocked_reasons"))
        or (
            str(plan["server"]) not in resume_safe
            and str(plan.get("target_plan_sha256"))
            != str(expected_targets.get(str(plan["server"]), {}).get("target_plan_sha256"))
        )
    }
    if drifted and drift_policy == "abort":
        msg = f"Replication aborted because {len(drifted)} target plan(s) drifted after review."
        raise ValueError(msg)

    completed_prior = {
        server for server, detail in prior.items() if detail.get("status") in {"applied", "noop", "resumed_completed"}
    }
    results: dict[str, dict[str, Any]] = {}
    semaphore = asyncio.Semaphore(effective_concurrency)

    async def _apply(target: str) -> None:
        if target in completed_prior and target in resume_safe:
            detail = {**prior[target], "status": "resumed_completed", "resumed_from_prior_job": True}
            await update_progress(completed=item_count)
        elif target in drifted:
            previous_receipt = receipts.get(target, {})
            detail = {
                **prior.get(target, {}),
                "server": target,
                "status": "skipped_drift",
                "receipt_status": previous_receipt.get("apply_status", previous_receipt.get("status")),
                "receipt_groups": previous_receipt.get("groups", {}),
                "receipt_leader": previous_receipt.get("leader", {}),
                "receipt_fleets": previous_receipt.get("fleets", {}),
                "created_fleets": previous_receipt.get("created_fleets", []),
                "expected_target_plan_sha256": expected_targets.get(target, {}).get("target_plan_sha256"),
                "current_target_plan_sha256": drifted[target].get("target_plan_sha256"),
                "blocked_reasons": drifted[target].get("blocked_reasons", [])[:_MAX_RESPONSE_DETAILS],
            }
            await update_progress(completed=item_count, skipped=item_count)
        else:
            async with semaphore:
                await update_progress(running=1, phase="applying")
                job_context.set_target_detail(target, {"server": target, "status": "running"})

                async def _item_progress(action: str, count: int) -> None:
                    changes: dict[str, int | str] = {"completed": count}
                    if action == "failed":
                        changes["failed"] = count
                    elif action == "skipped":
                        changes["skipped"] = count
                    await update_progress(**changes)

                try:
                    detail = await _write_target(
                        target,
                        loaded=loaded,
                        source_snapshot=source_snapshot,
                        progress_callback=_item_progress,
                        receipt_target=receipts.get(target) if target in receipt_safe else None,
                    )
                finally:
                    await update_progress(running=-1)
        results[target] = detail
        job_context.set_target_detail(target, detail)
        target_skipped = detail.get("status") == "skipped_drift"
        target_failed = detail.get("status") not in {"applied", "noop", "resumed_completed", "skipped_drift"}
        await update_progress(
            targets_completed=1,
            targets_failed=int(target_failed),
            targets_skipped=int(target_skipped),
        )

    await asyncio.gather(*(_apply(target) for target in loaded.manifest.targets))
    receipt_targets = {target: _detail_receipt(detail) for target, detail in sorted(results.items())}
    receipt_body = {
        "operation": "replicate_config_manifest",
        "job_id": job_context.job_id,
        "manifest_path": loaded.relative_path,
        "manifest_sha256": loaded.manifest_sha256,
        "intent_sha256": current_intent["intent_sha256"],
        "source_snapshot_sha256": source_snapshot["snapshot_sha256"],
        "created_at": _now(),
        "targets": receipt_targets,
    }
    receipt_sha256 = canonical_json_digest(receipt_body)
    receipt = {**receipt_body, "receipt_sha256": receipt_sha256}
    await state_store.asave_receipt(
        receipt_sha256=receipt_sha256,
        job_id=job_context.job_id,
        intent_sha256=str(current_intent["intent_sha256"]),
        manifest_path=loaded.relative_path,
        created_at=str(receipt_body["created_at"]),
        payload=receipt,
    )
    return _build_manifest_execution_summary(
        results,
        operation="replicate_config_manifest",
        manifest_path=loaded.relative_path,
        executed_plan_sha256=expected_plan_sha256,
        apply_receipt_sha256=receipt_sha256,
        skipped_statuses={"skipped_drift"},
        ok_statuses={"applied", "noop", "resumed_completed"},
    )


def _validate_detail_page(*, offset: int, limit: int, detail_scope: ValidationDetailScope) -> None:
    """Validate bounded manifest-validation detail controls."""
    if offset < 0:
        msg = "offset must be at least 0."
        raise ValueError(msg)
    if limit < 1 or limit > _MAX_VALIDATION_DETAILS:
        msg = f"limit must be between 1 and {_MAX_VALIDATION_DETAILS}."
        raise ValueError(msg)
    if detail_scope not in {"all", "differences"}:
        msg = "detail_scope must be 'differences' or 'all'."
        raise ValueError(msg)


async def validate_config_manifest(
    manifest_path: str,
    *,
    concurrency: int | None = None,
    target: str | None = None,
    offset: int = 0,
    limit: int = _MAX_RESPONSE_DETAILS,
    detail_scope: ValidationDetailScope = "differences",
) -> dict[str, Any]:
    """Semantically validate manifest items with bounded, pageable detail."""
    loaded = load_config_manifest(manifest_path)
    snapshot = await _source_snapshot(loaded)
    effective_concurrency = resolve_manifest_concurrency(loaded.manifest, concurrency)
    _validate_detail_page(offset=offset, limit=limit, detail_scope=detail_scope)
    targets = loaded.manifest.targets
    if target is not None:
        normalized_target = target.strip()
        if normalized_target not in targets:
            msg = f"Target '{normalized_target}' is not present in manifest '{loaded.relative_path}'."
            raise ValueError(msg)
        targets = [normalized_target]

    async def _validate(target_server: str) -> dict[str, Any]:
        async with connect_to_server(target_server) as resolved_target:
            snapshot_items = cast("list[SnapshotItem]", snapshot["items"])
            fleet_index = (
                _index_fleets(await edge.fleet_inventory(resolved_target))
                if any(str(source["kind"]) == "fleets" for source in snapshot_items)
                else None
            )

            async def _validate_item(source: SnapshotItem) -> dict[str, Any]:
                kind = cast("ResourceKind", source["kind"])
                target_item = (
                    await _read_snapshot_item(resolved_target, source, fleet_index=fleet_index)
                    if fleet_index is not None
                    else await _read_snapshot_item(resolved_target, source)
                )
                if kind in edge.LEADER_KINDS:
                    matches = edge.leader_item_matches(kind, source["item"], target_item)
                    return {
                        "group_id": source["group_id"],
                        "kind": kind,
                        "item_id": source["item_id"],
                        "status": "in_sync" if matches else "missing" if target_item is None else "functional_difference",
                        "action": "noop" if matches else "create" if target_item is None else "update",
                    }
                if target_item is None:
                    return {
                        "group_id": source["group_id"],
                        "kind": kind,
                        "item_id": source["item_id"],
                        "status": "missing",
                        "action": "create" if get_resource_spec(kind).supports("create") else "unsupported",
                    }
                source_payload = canonicalize_resource_item(kind, cast("dict[str, Any]", source["item"]))
                target_payload = canonicalize_resource_item(kind, target_item)
                source_payload.pop("status", None)
                target_payload.pop("status", None)
                comparison = compare_config_objects(kind, source_payload, target_payload)
                action = "update" if comparison["status"] == "functional_difference" else "noop"
                return {
                    "group_id": source["group_id"],
                    "kind": kind,
                    "item_id": source["item_id"],
                    "status": comparison["status"],
                    "action": action,
                    "functional_difference_count": comparison["difference_counts"]["functional"],
                    "identity_difference_count": comparison["difference_counts"]["identity"],
                    "volatile_difference_count": comparison["difference_counts"]["volatile"],
                }

            items = await gather_bounded(
                (_validate_item(source) for source in snapshot_items),
                max_concurrency=_DEFAULT_READ_CONCURRENCY,
            )
        create = sum(item["action"] == "create" for item in items)
        update = sum(item["action"] == "update" for item in items)
        noop = sum(item["action"] == "noop" for item in items)
        unsupported = sum(item["action"] == "unsupported" for item in items)
        blocking = create + update + unsupported
        differences = [
            item
            for item in items
            if item["action"] != "noop"
            or int(item.get("identity_difference_count", 0)) > 0
            or int(item.get("volatile_difference_count", 0)) > 0
        ]
        detail_items = items if detail_scope == "all" else differences
        page = detail_items[offset : offset + limit]
        next_offset = offset + len(page) if offset + len(page) < len(detail_items) else None
        previous_offset = max(offset - limit, 0) if offset > 0 else None
        details_truncated = offset > 0 or next_offset is not None
        detail_key = "items" if detail_scope == "all" else "differences"
        result = {
            "server": target_server,
            "status": "in_sync" if blocking == 0 else "different",
            "summary": {
                "item_count": len(items),
                "create": create,
                "update": update,
                "noop": noop,
                "unsupported": unsupported,
                "missing": create + unsupported,
                "functional_differences": update,
                "functionally_equivalent": noop,
                "functional_or_missing": blocking,
                "identity_differences": sum(int(item.get("identity_difference_count", 0)) for item in items),
                "volatile_differences": sum(int(item.get("volatile_difference_count", 0)) for item in items),
            },
            "detail_scope": detail_scope,
            "detail_count": len(detail_items),
            "detail_offset": offset,
            "detail_limit": limit,
            "next_offset": next_offset,
            "previous_offset": previous_offset,
            "details_truncated": details_truncated,
            detail_key: page,
        }
        if detail_scope == "differences":
            result.update(
                {
                    "difference_count": len(detail_items),
                    "differences_offset": offset,
                    "differences_limit": limit,
                    "differences_next_offset": next_offset,
                    "differences_previous_offset": previous_offset,
                    "differences_truncated": details_truncated,
                }
            )
        return result

    target_results = await _bounded_map(targets, concurrency=effective_concurrency, operation=_validate)
    failed = [target_result for target_result in target_results if target_result.get("status") != "in_sync"]
    return {
        "status": "in_sync" if not failed else "different",
        "operation": "validate_config_manifest",
        "manifest_path": loaded.relative_path,
        "manifest_sha256": loaded.manifest_sha256,
        "source_snapshot_sha256": snapshot["snapshot_sha256"],
        "concurrency": effective_concurrency,
        "target_filter": target,
        "detail_scope": detail_scope,
        "offset": offset,
        "limit": limit,
        "target_count": len(target_results),
        "in_sync_count": len(target_results) - len(failed),
        "different_or_failed_count": len(failed),
        "targets": target_results,
    }


async def _receipt_drift_checks(
    target_server: str,
    *,
    loaded: LoadedConfigManifest,
    receipt_target: dict[str, Any],
    allow_partial: bool,
    resolved: ResolvedControlPlane | None,
    prefetched_group_diffs: dict[str, str] | None,
) -> list[str]:
    """Run receipt drift checks, using ``resolved`` for any network reads needed."""
    reasons: list[str] = []
    groups = cast("dict[str, dict[str, Any]]", receipt_target.get("groups", {}))
    expected_fleets = receipt_target.get("fleets", {})
    need_fleets = bool(expected_fleets or (allow_partial and loaded.manifest.fleets))
    if need_fleets:
        current_fleets = await _fleet_receipt_snapshot(target_server, loaded.manifest, resolved=resolved)
        reasons.extend(
            f"Fleet '{fleet.id}' changed after replication or lacks an ownership guard."
            for fleet in loaded.manifest.fleets
            if current_fleets.get(fleet.id) != expected_fleets.get(fleet.id) or fleet.id not in groups
        )

    groups_to_fetch = [
        group_id
        for group_id, expected in groups.items()
        if "error" not in expected
        and not expected.get("missing")
        and (prefetched_group_diffs is None or group_id not in prefetched_group_diffs)
    ]
    fetched_diffs = (
        await collect_group_pending_diffs(
            target_server,
            product=_product(loaded.manifest),
            groups=groups_to_fetch,
            resolved=resolved,
        )
        if groups_to_fetch
        else {}
    )
    for group_id, expected in groups.items():
        if "error" in expected:
            reasons.append(f"The apply receipt could not guard group/fleet '{group_id}'.")
        elif expected.get("missing"):
            if not allow_partial or expected_fleets.get(group_id) != {"missing": True}:
                reasons.append(f"Group/fleet '{group_id}' is missing from the apply receipt.")
        else:
            current_sha256 = (
                prefetched_group_diffs[group_id]
                if prefetched_group_diffs is not None and group_id in prefetched_group_diffs
                else fetched_diffs[group_id]["pending_diff_sha256"]
            )
            if current_sha256 != expected.get("pending_diff_sha256"):
                reasons.append(f"Group/fleet '{group_id}' changed after manifest replication.")

    files = _manifest_leader_files(loaded.manifest)
    if files:
        expected_leader = receipt_target.get("leader", {})
        current_leader = await edge.leader_file_snapshot(target_server, files, resolved=resolved)
        reasons.extend(
            f"Leader file '{filename}' changed after manifest replication or lacks a receipt guard."
            for filename in files
            if current_leader.get(filename) != expected_leader.get(filename)
        )
    return reasons


async def _receipt_drift(
    target_server: str,
    *,
    loaded: LoadedConfigManifest,
    receipt_target: dict[str, Any],
    allow_partial: bool = False,
    resolved: ResolvedControlPlane | None = None,
    prefetched_group_diffs: dict[str, str] | None = None,
) -> list[str]:
    """Verify current group diffs still exactly match an apply receipt."""
    reasons: list[str] = []
    groups = cast("dict[str, dict[str, Any]]", receipt_target.get("groups", {}))
    allowed_statuses = {"applied", "noop", "resumed_completed"}
    if allow_partial:
        allowed_statuses.add("partial_failure")
    receipt_status = (
        receipt_target.get("apply_status", receipt_target.get("status")) if allow_partial else receipt_target.get("status")
    )
    if receipt_status not in allowed_statuses:
        reasons.append("The apply receipt does not record this target as successfully applied.")
    if loaded.manifest.content and not groups:
        reasons.append("The apply receipt lacks group/fleet diff guards.")

    expected_fleets = receipt_target.get("fleets", {})
    need_network = bool(
        expected_fleets
        or (allow_partial and loaded.manifest.fleets)
        or _manifest_leader_files(loaded.manifest)
        or any(
            "error" not in expected
            and not expected.get("missing")
            and (prefetched_group_diffs is None or group_id not in prefetched_group_diffs)
            for group_id, expected in groups.items()
        )
    )
    if resolved is None and need_network:
        async with connect_to_server(target_server) as active:
            reasons.extend(
                await _receipt_drift_checks(
                    target_server,
                    loaded=loaded,
                    receipt_target=receipt_target,
                    allow_partial=allow_partial,
                    resolved=active,
                    prefetched_group_diffs=prefetched_group_diffs,
                )
            )
    else:
        reasons.extend(
            await _receipt_drift_checks(
                target_server,
                loaded=loaded,
                receipt_target=receipt_target,
                allow_partial=allow_partial,
                resolved=resolved,
                prefetched_group_diffs=prefetched_group_diffs,
            )
        )
    return reasons


async def check_manifest_receipt_validity(
    manifest_path: str,
    *,
    apply_job_id: str | None,
    apply_receipt_sha256: str | None,
    state_store: ManifestStateStore,
    concurrency: int | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    """Check whether an apply receipt still authorizes commit/deploy without mutating configuration."""
    loaded = load_config_manifest(manifest_path)
    receipt = await state_store.aget_receipt(receipt_sha256=apply_receipt_sha256, job_id=apply_job_id)
    receipt_targets = cast("dict[str, dict[str, Any]]", receipt.get("targets", {}))
    selected_targets = sorted(receipt_targets)
    if target is not None:
        normalized_target = target.strip()
        if normalized_target not in receipt_targets:
            msg = f"Target '{normalized_target}' is not present in the apply receipt."
            raise ValueError(msg)
        selected_targets = [normalized_target]
    effective_concurrency = resolve_manifest_concurrency(loaded.manifest, concurrency)
    manifest_reasons: list[str] = []
    if receipt.get("manifest_path") != loaded.relative_path:
        manifest_reasons.append("The apply receipt belongs to a different manifest path.")
    if receipt.get("manifest_sha256") != loaded.manifest_sha256:
        manifest_reasons.append("The manifest content changed after the apply receipt was created.")

    async def _check(target_server: str) -> dict[str, Any]:
        reasons = list(manifest_reasons)
        if not reasons:
            reasons.extend(
                await _receipt_drift(
                    target_server,
                    loaded=loaded,
                    receipt_target=receipt_targets[target_server],
                )
            )
        return {
            "server": target_server,
            "status": "valid" if not reasons else "stale",
            "reason_count": len(reasons),
            "reasons": reasons[:_MAX_RESPONSE_DETAILS],
            "reasons_truncated": len(reasons) > _MAX_RESPONSE_DETAILS,
        }

    target_results = await _bounded_map(selected_targets, concurrency=effective_concurrency, operation=_check)
    for result in target_results:
        if "error" in result:
            result["status"] = "error"
    valid_count = sum(result.get("status") == "valid" for result in target_results)
    stale_count = sum(result.get("status") == "stale" for result in target_results)
    error_count = len(target_results) - valid_count - stale_count
    return {
        "status": "valid" if valid_count == len(target_results) else "stale" if error_count == 0 else "error",
        "operation": "check_manifest_receipt_validity",
        "manifest_path": loaded.relative_path,
        "manifest_sha256": loaded.manifest_sha256,
        "apply_receipt_sha256": receipt["receipt_sha256"],
        "target_filter": target,
        "summary": {
            "target_count": len(target_results),
            "valid": valid_count,
            "stale": stale_count,
            "error": error_count,
        },
        "targets": target_results,
    }


_UNSET_INNER_PLAN_SHA256 = object()


async def _preflight_commit_deploy_resolved(
    resolved: ResolvedControlPlane,
    target: str,
    *,
    loaded: LoadedConfigManifest,
    receipt_target: dict[str, Any],
    message: str,
    push: bool,
    groups: list[str],
    expected_inner_plan_sha256: object,
) -> tuple[PreparedAllPlan, list[str]]:
    """Build the inner plan and verify receipt drift on one active Leader session."""
    prepared = await prepare_commit_and_deploy_all(
        resolved,
        message=message,
        product=loaded.manifest.source.product,
        effective=True,
        push=push,
        stop_on_error=True,
        groups=groups,
    )
    blocked = list(
        await _receipt_drift(
            target,
            loaded=loaded,
            receipt_target=receipt_target,
            resolved=resolved,
            prefetched_group_diffs=prepared.pending_diff_digests,
        )
    )
    inner_plan = prepared.plan
    blocked.extend(cast("list[str]", inner_plan.get("blocked_reasons", [])))
    if expected_inner_plan_sha256 is not _UNSET_INNER_PLAN_SHA256 and inner_plan["plan_sha256"] != expected_inner_plan_sha256:
        blocked.append("The target commit/deploy plan changed after review.")
    return prepared, list(dict.fromkeys(blocked))


async def _preflight_commit_deploy_target(
    target: str,
    *,
    loaded: LoadedConfigManifest,
    receipt_target: dict[str, Any],
    message: str,
    push: bool,
    groups: list[str],
    expected_inner_plan_sha256: object = _UNSET_INNER_PLAN_SHA256,
    resolved: ResolvedControlPlane | None = None,
) -> tuple[PreparedAllPlan, list[str]]:
    """Run receipt drift checks and dry-run commit/deploy planning for one target leader."""
    if resolved is None:
        async with connect_to_server(target) as active:
            return await _preflight_commit_deploy_resolved(
                active,
                target,
                loaded=loaded,
                receipt_target=receipt_target,
                message=message,
                push=push,
                groups=groups,
                expected_inner_plan_sha256=expected_inner_plan_sha256,
            )
    return await _preflight_commit_deploy_resolved(
        resolved,
        target,
        loaded=loaded,
        receipt_target=receipt_target,
        message=message,
        push=push,
        groups=groups,
        expected_inner_plan_sha256=expected_inner_plan_sha256,
    )


async def plan_manifest_commit_deploy(
    manifest_path: str,
    *,
    apply_job_id: str | None,
    apply_receipt_sha256: str | None,
    message: str,
    push: bool,
    state_store: ManifestStateStore,
    concurrency: int | None = None,
) -> dict[str, Any]:
    """Build and store a receipt-gated commit/deploy plan for all applied targets."""
    loaded = load_config_manifest(manifest_path)
    receipt = await state_store.aget_receipt(receipt_sha256=apply_receipt_sha256, job_id=apply_job_id)
    if receipt.get("manifest_path") != loaded.relative_path or receipt.get("manifest_sha256") != loaded.manifest_sha256:
        msg = "The apply receipt does not match the current manifest."
        raise ValueError(msg)
    receipt_targets = cast("dict[str, dict[str, Any]]", receipt.get("targets", {}))
    groups = loaded.manifest.deployment_groups
    effective_concurrency = resolve_manifest_concurrency(loaded.manifest, concurrency)

    async def _plan(target: str) -> dict[str, Any]:
        prepared, blocked = await _preflight_commit_deploy_target(
            target,
            loaded=loaded,
            receipt_target=receipt_targets.get(target, {}),
            message=message,
            push=push,
            groups=groups,
        )
        inner_plan = prepared.plan
        body = {
            "server": target,
            "receipt_sha256": receipt["receipt_sha256"],
            "inner_plan_sha256": inner_plan["plan_sha256"],
            # Groups/fleets are committed and deployed first; the Leader commit and push close the run.
            "workflow": inner_plan["workflow"],
            "leader_commit": inner_plan["leader_commit"],
            "push_action": inner_plan["push_action"],
            "blocked_reasons": blocked,
            "summary": {
                "target_count": len(cast("list[dict[str, Any]]", inner_plan["targets"])),
                "actions": [item["action"] for item in cast("list[dict[str, Any]]", inner_plan["targets"])],
            },
            "ordered_actions": [
                {
                    "sequence": index,
                    "product": cast("dict[str, Any]", item["target"])["product"],
                    "group": cast("dict[str, Any]", item["target"])["id"],
                    "action": item["action"],
                    "inherited_deploy_from": item.get("inherited_deploy_from"),
                }
                for index, item in enumerate(cast("list[dict[str, Any]]", inner_plan["targets"]), start=1)
            ],
        }
        return {**body, "target_plan_sha256": canonical_json_digest(body)}

    target_plans = await _bounded_map(list(receipt_targets), concurrency=effective_concurrency, operation=_plan)
    body = {
        "operation": "commit_and_deploy_manifest",
        "manifest_path": loaded.relative_path,
        "manifest_sha256": loaded.manifest_sha256,
        "receipt_sha256": receipt["receipt_sha256"],
        "message": message,
        "push": push,
        "concurrency": effective_concurrency,
        "groups": groups,
        "targets": [
            {
                **plan,
                "blocked_reason_count": len(cast("list[str]", plan.get("blocked_reasons", []))),
                "blocked_reasons": cast("list[str]", plan.get("blocked_reasons", []))[:_MAX_RESPONSE_DETAILS],
                "blocked_reasons_truncated": len(cast("list[str]", plan.get("blocked_reasons", []))) > _MAX_RESPONSE_DETAILS,
            }
            for plan in target_plans
        ],
    }
    plan_sha256 = canonical_json_digest(body)
    stored = {**body, "plan_sha256": plan_sha256, "created_at": _now()}
    await state_store.asave_plan(
        plan_sha256=plan_sha256,
        operation="commit_and_deploy_manifest",
        intent_sha256=str(receipt["intent_sha256"]),
        manifest_path=loaded.relative_path,
        created_at=str(stored["created_at"]),
        payload=stored,
    )
    return {
        "status": "planned",
        "dry_run": True,
        "operation": "commit_and_deploy_manifest",
        "manifest_path": loaded.relative_path,
        "apply_receipt_sha256": receipt["receipt_sha256"],
        "plan_sha256": plan_sha256,
        "concurrency": effective_concurrency,
        "target_count": len(target_plans),
        "blocked_target_count": sum(bool(plan.get("blocked_reasons")) for plan in target_plans),
        "targets": target_plans,
    }


async def _run_prepared_commit_deploy(
    resolved: ResolvedControlPlane,
    target: str,
    prepared: PreparedAllPlan,
    *,
    push: bool,
    progress_callback: Callable[[dict[str, Any]], Awaitable[None]],
) -> dict[str, Any]:
    """Execute a validated prepared plan on an active session and format the target detail."""
    result = await execute_prepared_commit_and_deploy_all(
        resolved,
        prepared,
        expected_plan_sha256=str(prepared.plan["plan_sha256"]),
        progress_callback=progress_callback,
    )
    if not push and cast("dict[str, Any]", result.get("push", {})).get("requested") is True:
        msg = "The inner workflow attempted a Git push even though push=false."
        raise RuntimeError(msg)
    return {
        "server": target,
        "status": "completed" if result["status"] == "completed" else result["status"],
        "summary": result["summary"],
        "push": result["push"],
        "errors": result["errors"],
        "leader_commit": result.get("leader_commit"),
    }


async def execute_manifest_commit_deploy(  # ruff: ignore[complex-structure, too-many-statements]
    manifest_path: str,
    *,
    expected_plan_sha256: str,
    message: str,
    push: bool,
    state_store: ManifestStateStore,
    job_context: JobContext,
    concurrency: int | None = None,
    on_drift: DriftPolicy = "skip",
    resume_details: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Commit and deploy receipt-guarded changes to target leaders in parallel."""
    stored = await state_store.aget_plan(expected_plan_sha256, operation="commit_and_deploy_manifest")
    loaded = load_config_manifest(manifest_path)
    if stored.get("manifest_path") != loaded.relative_path or stored.get("manifest_sha256") != loaded.manifest_sha256:
        msg = "The reviewed commit/deploy plan does not match the current manifest."
        raise ValueError(msg)
    if stored.get("message") != message or bool(stored.get("push")) != push:
        msg = "The commit message or push option changed after review."
        raise ValueError(msg)
    receipt = await state_store.aget_receipt(receipt_sha256=str(stored["receipt_sha256"]))
    expected = _expected_target_plans(stored)
    groups = cast("list[str]", stored["groups"])
    targets = sorted(expected)
    fleet_counts = {
        target: int(cast("dict[str, Any]", expected[target].get("summary", {})).get("target_count", 0)) for target in targets
    }
    effective_concurrency = resolve_manifest_concurrency(loaded.manifest, concurrency)
    prior = resume_details or {}
    results: dict[str, dict[str, Any]] = {}
    semaphore = asyncio.Semaphore(effective_concurrency)
    progress: dict[str, Any] = {
        "unit": "fleets",
        "total": sum(fleet_counts.values()),
        "completed": 0,
        "failed": 0,
        "skipped": 0,
        "running": 0,
        "leader_total": len(targets),
        "leaders_completed": 0,
        "leaders_failed": 0,
        "leaders_skipped": 0,
        "concurrency": effective_concurrency,
        "phase": "executing",
    }
    update_progress = _make_progress_updater(progress, job_context)
    job_context.update_progress(dict(progress))
    prepared_plans: dict[str, PreparedAllPlan] = {}

    async def _execute(target: str) -> None:
        if prior.get(target, {}).get("status") == "completed":
            detail = {**prior[target], "status": "resumed_completed", "resumed_from_prior_job": True}
            await update_progress(completed=fleet_counts[target])
        else:
            async with semaphore:
                await update_progress(running=1, current_server=target)
                job_context.set_target_detail(target, {"server": target, "status": "running"})
                fleet_completed = 0

                async def _fleet_progress(fleet: dict[str, Any]) -> None:
                    nonlocal fleet_completed
                    fleet_status = str(fleet.get("status"))
                    skipped = fleet_status.startswith("skipped") or fleet_status == "not_started"
                    failed = fleet_status == "failed"
                    fleet_completed += 1
                    await update_progress(
                        completed=1,
                        skipped=int(skipped),
                        failed=int(failed),
                        current_server=target,
                        current_product=fleet.get("product"),
                        current_group=fleet.get("group"),
                        current_phase=fleet.get("phase"),
                    )

                try:
                    async with connect_to_server(target) as resolved:
                        prepared = prepared_plans.get(target)
                        blocked: list[str] = []
                        if prepared is None:
                            prepared, blocked = await _preflight_commit_deploy_target(
                                target,
                                loaded=loaded,
                                receipt_target=cast("dict[str, Any]", receipt["targets"].get(target, {})),
                                message=message,
                                push=push,
                                groups=groups,
                                expected_inner_plan_sha256=expected[target].get("inner_plan_sha256"),
                                resolved=resolved,
                            )
                        if blocked:
                            detail = {
                                "server": target,
                                "status": "blocked" if on_drift == "abort" else "skipped_drift",
                                "blocked_reasons": blocked,
                            }
                            await update_progress(completed=fleet_counts[target], skipped=fleet_counts[target])
                        else:
                            detail = await _run_prepared_commit_deploy(
                                resolved,
                                target,
                                prepared,
                                push=push,
                                progress_callback=_fleet_progress,
                            )
                except Exception as exc:  # ruff: ignore[catch-exception-or-base-exception] - preserve one leader failure without aborting peer leaders
                    detail = {"server": target, "status": "failed", "error": build_bounded_error_payload(exc)}
                    remaining = max(fleet_counts[target] - fleet_completed, 0)
                    await update_progress(completed=remaining, failed=remaining)
                finally:
                    await update_progress(running=-1)
        results[target] = detail
        job_context.set_target_detail(target, detail)
        skipped = detail.get("status") in {"blocked", "skipped_drift"}
        failed = detail.get("status") not in {"completed", "resumed_completed", "blocked", "skipped_drift"}
        await update_progress(
            leaders_completed=1,
            leaders_skipped=int(skipped),
            leaders_failed=int(failed),
        )

    if on_drift == "abort":
        # Validate all receipt, Leader, and group/fleet guards before the first mutation.
        async def _abort_preflight(target: str) -> dict[str, Any]:
            prepared, reasons = await _preflight_commit_deploy_target(
                target,
                loaded=loaded,
                receipt_target=cast("dict[str, Any]", receipt["targets"].get(target, {})),
                message=message,
                push=push,
                groups=groups,
                expected_inner_plan_sha256=expected[target].get("inner_plan_sha256"),
            )
            if not reasons:
                prepared_plans[target] = prepared
            return {"server": target, "blocked_reasons": reasons}

        preflight = await _bounded_map(targets, concurrency=effective_concurrency, operation=_abort_preflight)
        if any(result.get("blocked_reasons") or result.get("error") for result in preflight):
            by_target = {str(result["server"]): result for result in preflight}
            for target in targets:
                reasons = cast("list[str]", by_target[target].get("blocked_reasons", []))
                detail = {
                    "server": target,
                    "status": "blocked" if reasons else "not_started_abort",
                    "blocked_reasons": reasons,
                }
                if "error" in by_target[target]:
                    detail["error"] = by_target[target]["error"]
                results[target] = detail
                job_context.set_target_detail(target, detail)
            await update_progress(
                completed=sum(fleet_counts.values()),
                skipped=sum(fleet_counts.values()),
                leaders_completed=len(targets),
                leaders_skipped=len(targets),
                phase="aborted_preflight",
            )
            return {
                "status": "blocked",
                "operation": "commit_and_deploy_manifest",
                "manifest_path": loaded.relative_path,
                "executed_plan_sha256": expected_plan_sha256,
                "apply_receipt_sha256": stored["receipt_sha256"],
                "push_requested": push,
                "summary": {"target_count": len(targets), "completed": 0, "skipped": len(targets), "failed": 0},
                "skipped_targets": targets,
                "failed_targets": [],
                "detail_with": "get_config_deployment_job(job_id, target)",
            }
    await asyncio.gather(*(_execute(target) for target in targets))
    pushes = [
        {
            "server": target,
            "status": detail.get("push", {}).get("status", "not_attempted" if push else "not_requested"),
            **{key: detail["push"][key] for key in ("verification", "remote_sync_verified") if key in detail.get("push", {})},
        }
        for target, detail in sorted(results.items())
    ]
    return _build_manifest_execution_summary(
        results,
        operation="commit_and_deploy_manifest",
        manifest_path=loaded.relative_path,
        executed_plan_sha256=expected_plan_sha256,
        apply_receipt_sha256=stored["receipt_sha256"],
        skipped_statuses={"blocked", "skipped_drift", "not_started_abort"},
        ok_statuses={"completed", "resumed_completed"},
        extra={
            "push_requested": push,
            "push_results": pushes[:_MAX_RESPONSE_DETAILS],
            "push_results_truncated": len(pushes) > _MAX_RESPONSE_DETAILS,
            "push_summary": {
                status: sum(item["status"] == status for item in pushes)
                for status in ("pushed", "failed", "not_attempted", "not_requested", "noop")
            },
        },
    )


__all__ = [
    "ValidationDetailScope",
    "check_manifest_receipt_validity",
    "collect_manifest_git_status",
    "execute_config_manifest_replication",
    "execute_manifest_commit_deploy",
    "plan_config_manifest_replication",
    "plan_manifest_commit_deploy",
    "resolve_manifest_concurrency",
    "validate_config_manifest",
]
