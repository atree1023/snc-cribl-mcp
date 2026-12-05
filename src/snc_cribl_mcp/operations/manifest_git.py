"""Leader-first Git orchestration for receipt-gated manifest deployments."""

from __future__ import annotations

from typing import Any, cast

from ..client.cribl_client import ResolvedControlPlane
from . import version_control as vc


async def plan_leader_commit(resolved: ResolvedControlPlane, *, message: str) -> dict[str, Any]:
    """Guard all pending Leader files with a complete global diff and explicit file list."""
    response = await resolved.client.versions.statuses.get_async(timeout_ms=resolved.config.timeout_ms)
    raw = vc._first_counted_item(response) or {}
    paths = vc._status_changed_paths(raw)
    status = vc._status_summary(raw)
    response = await resolved.client.versions.commits.diff_async(diff_line_limit=0, timeout_ms=resolved.config.timeout_ms)
    payload = vc._serialize_counted_response(response)
    files = vc._diff_files(payload)
    diff_paths = {
        str(file[key])
        for file in files
        for key in ("newName", "oldName", "new_name", "old_name")
        if file.get(key) and file[key] != "/dev/null"
    }

    blocked: list[str] = []
    if set(paths) != diff_paths:
        blocked.append("Leader status and complete diff paths disagree; all pending files must be reviewable.")
    if any(file.get("isTooBig") or file.get("is_too_big") for file in files):
        blocked.append("The Leader diff is incomplete; all pending changes must be reviewable.")
    if status["conflict_count"]:
        blocked.append("The Leader Git working tree contains conflicts.")
    pending = {"payload": payload, "sha256": vc._canonical_digest(files)}
    return {
        "scope": "all_pending_leader_changes",
        "action": "commit" if paths else "noop",
        "message": message,
        "files": paths,
        "changes": vc._plan_change_summary(status, pending),
        "blocked_reasons": blocked,
    }


async def add_leader_first_plan(resolved: ResolvedControlPlane, plan: dict[str, Any]) -> None:
    """Add global commit guards and both push phases to the scoped deployment plan."""
    initial = await plan_leader_commit(resolved, message=plan["message"])
    plan["initial_leader_commit"] = initial
    plan["blocked_reasons"].extend(initial["blocked_reasons"])
    info = plan["git_integration"] or await vc._git_info(resolved)
    if not info["versioning"]:
        plan["blocked_reasons"].append("Git versioning is disabled for this Cribl Leader.")
    if plan["push"]:
        if not info["remote_configured"]:
            plan["blocked_reasons"].append("No remote Git repository is configured for this Cribl Leader.")
        if plan["leader_git"]["behind"]:
            plan["blocked_reasons"].append("The Leader branch is behind its remote; reconcile it before pushing.")
    initial_push = plan["push"] and (initial["action"] == "commit" or bool(plan["leader_git"]["ahead"]))
    plan["initial_push_action"] = "push" if initial_push else "noop"
    if initial_push:
        plan["push_action"] = "push"
    for target in plan["targets"]:
        if target["action"] == "commit_and_deploy":
            target["action"] = "deploy"
    plan["workflow"] = ["initial_leader_commit", "initial_push", "deploy", "final_leader_commit", "final_push"]


async def execute_leader_first(  # ruff: ignore[complex-structure, too-many-statements, too-many-branches, too-many-locals]
    resolved: ResolvedControlPlane,
    *,
    plan: dict[str, Any],
    targets: list[vc.GroupTarget],
    progress_callback: vc.FleetProgressCallback | None,
    event_callback: vc.FleetProgressCallback | None,
) -> dict[str, Any]:
    """Commit/push globally, deploy selected immutable versions, then commit/push metadata."""
    errors: list[dict[str, Any]] = []
    deployments: list[dict[str, Any]] = []
    initial_commit: dict[str, Any] = {"status": "noop"}
    final_commit: dict[str, Any] | None = None
    initial_push = vc._push_result(requested=bool(plan["push"]))
    final_push = vc._push_result(requested=bool(plan["push"]))
    reported: set[str] = set()
    leader_plan = cast("dict[str, Any]", plan["initial_leader_commit"])
    initial_version: str | None = None

    async def _event(event: str, **detail: object) -> None:
        if event_callback is not None:
            await event_callback({"event": event, **detail})

    async def _report(target: vc.GroupTarget, *, phase: str, status: str) -> None:
        key = f"{target.product.value}:{target.group_id}"
        if key in reported:
            return
        reported.add(key)
        detail = {"product": target.product.value, "group": target.group_id, "phase": phase, "status": status}
        if progress_callback is not None:
            await progress_callback(detail)
        await _event("target_complete", **detail)

    phase = "initial_leader_commit"
    try:
        await _event("phase", phase=phase)
        if leader_plan["action"] == "commit":
            # Never pass an empty file list: it means an unbounded commit to Cribl.
            files = cast("list[str]", leader_plan["files"])
            if not files:
                msg = "Initial Leader commit has no reviewed files."
                raise RuntimeError(msg)  # ruff: ignore[raise-within-try]
            response = await resolved.client.versions.commits.create_async(
                message=plan["message"], files=files, timeout_ms=resolved.config.timeout_ms
            )
            payload = vc._serialize_counted_response(response)
            initial_version = vc._commit_hash(payload)
            if initial_version is None:
                msg = "Cribl did not return a commit hash for the initial Leader commit."
                raise RuntimeError(msg)  # ruff: ignore[raise-within-try]
            initial_commit = {
                "status": "committed",
                "commit": vc._commit_result_summary(payload, version=initial_version, changes=leader_plan["changes"]),
            }
        phase = "initial_push"
        await _event("phase", phase=phase)
        if plan["initial_push_action"] == "push":
            initial_push = vc._push_result(requested=True, attempted=True)
            initial_push = await vc._push_with_readback(resolved)
        elif plan["push"]:
            initial_push = {"requested": True, "status": "noop"}

        # Any edit arriving after the reviewed global commit must not hitch a ride
        # on a later group commit. This workflow only deploys immutable versions.
        phase = "predeploy"
        for target in targets:
            current = await vc._get_target(resolved, product=target.product, selector=target.group_id)
            status = await vc._group_status(resolved, current)
            if (
                not status["clean"]
                or status["conflict_count"]
                or status["behind"]
                or current.inherits != target.inherits
                or current.config_version != target.config_version
            ):
                msg = f"Group/fleet '{target.group_id}' changed after the initial Leader commit."
                raise RuntimeError(msg)  # ruff: ignore[raise-within-try]
        await vc._guard_predeploy_leader_state(resolved)
    except Exception as exc:  # ruff: ignore[blind-except] - retain committed state and stop before deployment
        errors.append({"phase": phase, "error": vc._error_payload(exc)})

    if not errors:
        for target, target_plan in zip(targets, plan["targets"], strict=True):
            if target_plan["action"] == "noop":
                await _report(target, phase="deploy", status="noop")
                continue
            version = initial_version or vc._optional_text(target_plan["git"].get("committed_version"))
            await _event("running", product=target.product.value, group=target.group_id, phase="deploy", status="running")
            try:
                if version is None:
                    msg = f"No immutable commit is available for '{target.group_id}'."
                    raise RuntimeError(msg)  # ruff: ignore[raise-within-try]
                await vc._deploy_version(resolved, target, version)
                deployment: dict[str, Any] = {
                    "target": vc._target_ref(target),
                    "status": "deployed",
                    "version": version,
                    "control_plane_version_confirmed": None,
                }
                deployments.append(deployment)
                refreshed = await vc._get_target(resolved, product=target.product, selector=target.group_id)
                deployment.update(
                    deployed_version=refreshed.config_version,
                    control_plane_version_confirmed=refreshed.config_version == version,
                    rollout=vc._rollout_summary(refreshed),
                )
                await _report(target, phase="deploy", status="deployed")
            except Exception as exc:  # ruff: ignore[blind-except] - finalize metadata for any completed deployments
                errors.append({"phase": "deploy", "target": vc._target_ref(target), "error": vc._error_payload(exc)})
                await _report(target, phase="deploy", status="failed")
                break

        # Also clean up pre-existing deployment metadata when the initial commit
        # was a noop. Finalization runs after partial deployment success as well.
        await _event("phase", phase="final_leader_commit")
        try:
            final_commit = await vc._commit_leader_metadata(
                resolved, message=f"Sync deployed group/fleet versions: {plan['message']}"
            )
            if plan["push"] and final_commit["status"] == "committed":
                await _event("phase", phase="final_push")
                final_push = vc._push_result(requested=True, attempted=True)
                final_push = await vc._push_with_readback(resolved)
            elif plan["push"]:
                final_push = {"requested": True, "status": "noop"}
        except Exception as exc:  # ruff: ignore[blind-except] - preserve successful deployments
            errors.append(
                {
                    "phase": "final_push" if final_push["status"] == "failed" else "final_leader_commit",
                    "error": vc._error_payload(exc),
                }
            )

    for target in targets:
        await _report(target, phase="workflow", status="not_started")
    status = "completed" if not errors else "partial_failure"
    result = {
        "status": status,
        "dry_run": False,
        "action": "commit_and_deploy_manifest",
        "executed_plan_sha256": plan["plan_sha256"],
        "summary": {
            "target_count": len(targets),
            "committed": int(initial_version is not None),
            "deployed": len(deployments),
            "failed": len(errors),
        },
        "initial_leader_commit": initial_commit,
        "initial_push": initial_push,
        "leader_commit": final_commit,
        "final_push": final_push,
        "push": final_push if initial_push["status"] != "failed" else initial_push,
        "commit_results": [],
        "deploy_results": deployments,
        "errors": errors,
    }
    await _event("finished", status=status, summary=result["summary"], errors=errors, push=result["push"])
    return result
