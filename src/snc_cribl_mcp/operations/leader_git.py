"""Leader-level Git review and finalization shared by the commit/deploy workflows.

Every commit/deploy workflow ends the same way. Groups and fleets are committed and
deployed first, each with the hash of its own group-scoped commit. Only then are the
changes pending at Leader scope committed, and the result pushed.

Group and fleet files (``groups/<id>/...``) never belong in the Leader commit. A
Leader-scoped commit returns a full-length hash that is not the group's own version, so
deploying it leaves ``configVersion`` permanently different from the group's
``git.commit``. It would also commit the pending edits of groups that are not being
deployed.
"""

from typing import Any, cast

from ..client.cribl_client import ResolvedControlPlane
from ..models.json_types import canonical_json_digest
from . import version_control as vc

_GROUP_PATH_PREFIX = "groups/"
_MAX_PREVIEW_PATHS = 25


def is_leader_path(path: str) -> bool:
    """Return whether a repository path belongs to the Leader rather than to a group or fleet."""
    return not path.startswith(_GROUP_PATH_PREFIX)


async def pending_leader_files(
    resolved: ResolvedControlPlane,
    *,
    raw_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read pending Leader-level files with one complete diff digest per reviewable file.

    ``groups.yml`` is reported separately and never digested: deployments rewrite it, so
    its content cannot be pinned by a review. A digest of ``None`` marks a pending file
    whose content Cribl did not return in the diff, so it cannot be reviewed.
    """
    if raw_status is None:
        response = await resolved.client.versions.statuses.get_async(timeout_ms=resolved.config.timeout_ms)
        raw = vc._first_counted_item(response) or {}
    else:
        raw = raw_status
    pending = [path for path in vc._status_changed_paths(raw) if is_leader_path(path)]
    paths = [path for path in pending if path != vc._LEADER_METADATA_PATH]
    entries: dict[str, list[dict[str, Any]]] = {path: [] for path in paths}
    if paths:
        # One global diff, filtered here: Cribl's filename filter also returns unrelated
        # tracked files when the requested file is untracked.
        response = await resolved.client.versions.commits.diff_async(diff_line_limit=0, timeout_ms=resolved.config.timeout_ms)
        for file in vc._diff_files(vc._serialize_counted_response(response)):
            for path in vc._diff_file_paths(file):
                if path in entries:
                    entries[path].append(file)
    files = [file for path in paths for file in entries[path]]
    return {
        "paths": paths,
        "metadata_pending": vc._LEADER_METADATA_PATH in pending,
        "digests": {path: canonical_json_digest(entries[path]) if entries[path] else None for path in paths},
        "added_lines": sum(vc._optional_int(file.get("addedLines") or file.get("added_lines")) or 0 for file in files),
        "deleted_lines": sum(vc._optional_int(file.get("deletedLines") or file.get("deleted_lines")) or 0 for file in files),
        "incomplete": sorted(
            {path for path in paths for file in entries[path] if file.get("isTooBig") or file.get("is_too_big")}
        ),
    }


def _preview(paths: list[str]) -> dict[str, Any]:
    """Return a bounded path preview with its complete count."""
    return {
        "file_count": len(paths),
        "files": paths[:_MAX_PREVIEW_PATHS],
        "files_truncated": len(paths) > _MAX_PREVIEW_PATHS,
    }


async def plan_leader_commit(
    resolved: ResolvedControlPlane,
    *,
    deploy_planned: bool,
    raw_status: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Review every pending Leader-level file for the commit that follows deployment.

    Returns the public plan section and the private per-file digests that execution
    uses to commit only content that is unchanged since this review.
    """
    pending = await pending_leader_files(resolved, raw_status=raw_status)
    paths = cast("list[str]", pending["paths"])
    digests = cast("dict[str, str | None]", pending["digests"])
    reviewed = {path: digest for path, digest in digests.items() if digest is not None}
    blocked: list[str] = []
    unreviewable = [path for path in paths if digests[path] is None]
    if unreviewable:
        blocked.append(
            f"Cribl returned no diff for {len(unreviewable)} pending Leader file(s), starting with "
            f"'{unreviewable[0]}'; all pending Leader changes must be reviewable."
        )
    if pending["incomplete"]:
        blocked.append("The Leader diff is incomplete; all pending Leader changes must be reviewable.")
    metadata_pending = bool(pending["metadata_pending"])
    plan = {
        "scope": "leader_level_files",
        # Deployment rewrites groups.yml, so a planned deployment always implies a Leader commit.
        "action": "commit" if paths or metadata_pending or deploy_planned else "noop",
        **_preview(paths),
        # Complete content guard: a change to any reviewed Leader file invalidates the plan.
        "files_sha256": canonical_json_digest(sorted(digests.items())),
        "added_lines": pending["added_lines"],
        "deleted_lines": pending["deleted_lines"],
        # Always committed with the reviewed files, and deliberately outside the digest.
        "deployment_metadata_path": vc._LEADER_METADATA_PATH,
        "deployment_metadata_pending": metadata_pending,
        "blocked_reasons": blocked,
    }
    return plan, reviewed


async def commit_leader_changes(resolved: ResolvedControlPlane, *, message: str, reviewed: dict[str, str]) -> dict[str, Any]:
    """Commit deployment metadata and every reviewed Leader file that is unchanged since review.

    ``groups.yml`` is always included when pending because the deployments just performed
    are what changed it. Any other Leader file is committed only if its diff still matches
    the reviewed digest. Files that appeared or changed after review stay uncommitted and
    are reported, never swept in.
    """
    pending = await pending_leader_files(resolved)
    paths = cast("list[str]", pending["paths"])
    digests = cast("dict[str, str | None]", pending["digests"])
    unchanged = [path for path in paths if digests[path] is not None and reviewed.get(path) == digests[path]]
    left_pending = [path for path in paths if path not in unchanged]
    files = sorted([*unchanged, *([vc._LEADER_METADATA_PATH] if pending["metadata_pending"] else [])])
    result: dict[str, Any] = {"status": "noop", **_preview([])}
    if files:
        # An explicit file list is mandatory: an omitted list commits everything pending,
        # including the group/fleet files this commit must never contain.
        response = await resolved.client.versions.commits.create_async(
            message=message, files=files, timeout_ms=resolved.config.timeout_ms
        )
        payload = vc._serialize_counted_response(response)
        result = {"status": "committed", "commit": vc._commit_hash(payload), **_preview(files)}
    if left_pending:
        result["left_pending"] = {
            **_preview(left_pending),
            "reason": "Changed or created after the plan was reviewed; review and commit with commit_leader_config.",
        }
    return result


__all__ = ["commit_leader_changes", "is_leader_path", "pending_leader_files", "plan_leader_commit"]
