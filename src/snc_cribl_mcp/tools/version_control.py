"""MCP tools for Cribl configuration commits, deployments, and Git push."""

from collections.abc import Awaitable, Callable
from typing import Any

from fastmcp import Context, FastMCP

from ..config import resolve_server_name
from ..operations.version_control import (
    validate_group_commit_files,
    validate_group_diff_filename,
    validate_leader_commit_files,
    validate_leader_diff_filename,
)
from ..operations.version_control_jobs import JobContext, VersionControlJobManager
from ..operations.version_control_progress import FleetJobProgress
from .params import (
    CommitEffective,
    CommitFiles,
    CommitMessage,
    CompareToParam,
    DeployProductScope,
    DeployVersion,
    DiffFilename,
    DiffLineLimit,
    DiffLineOffset,
    DryRun,
    ExpectedPlanSha256,
    GroupCommitEffective,
    GroupProduct,
    GroupSelector,
    JobId,
    JobListLimit,
    JobTarget,
    JobWaitSeconds,
    LeaderDiffFilename,
    LeaderFiles,
    Push,
    Server,
    StatusGroupSelector,
    StatusProductScope,
    StopOnError,
    WorkflowPush,
)
from .sync_common import parse_product

type VersionControlFunc = Callable[..., Awaitable[dict[str, Any]]]

_PLAN_GUIDANCE = (
    "This mutation defaults to dry_run=true. Review the returned plan and pass its plan_sha256 as "
    "expected_plan_sha256 with dry_run=false; execution stops if Git or deployment state drifted. "
    "Execution returns a job_id immediately; poll get_config_deployment_job for the bounded final result."
)


def register(  # ruff: ignore[complex-structure]
    app: FastMCP,
    *,
    status_impl: VersionControlFunc,
    diff_impl: VersionControlFunc,
    leader_diff_impl: VersionControlFunc,
    commit_impl: VersionControlFunc,
    leader_commit_impl: VersionControlFunc,
    deploy_impl: VersionControlFunc,
    commit_deploy_impl: VersionControlFunc,
    commit_deploy_all_impl: VersionControlFunc,
    push_impl: VersionControlFunc,
    job_manager: VersionControlJobManager,
) -> None:
    """Register Cribl Git and deployment workflow tools."""

    async def _plan_or_submit(
        *,
        operation: str,
        server: str | None,
        dry_run: bool,
        expected_plan_sha256: str | None,
        impl: VersionControlFunc,
        **kwargs: object,
    ) -> dict[str, Any]:
        """Run review plans inline and mutations in the isolated job worker."""
        if dry_run:
            return await impl(
                server,
                **kwargs,
                dry_run=True,
                expected_plan_sha256=expected_plan_sha256,
            )

        async def _runner() -> dict[str, Any]:
            return await impl(
                server,
                **kwargs,
                dry_run=False,
                expected_plan_sha256=expected_plan_sha256,
            )

        return await job_manager.submit(
            operation=operation,
            server=server,
            expected_plan_sha256=expected_plan_sha256,
            runner=_runner,
        )

    @app.tool(
        name="get_group_git_status",
        description=(
            "Get Git working-tree and deployment status for Stream worker groups and Edge fleets. Returns branch, "
            "ahead/behind counts, conflicts, changed paths, committed and deployed versions, and rollout node counts. "
            "Ordinary local/cribl/groups.yml changes are ignored in clean/dirty counts; conflicts remain visible. "
            "Use product='all' with no group to inspect every target; specify product and group for one target."
        ),
        annotations={
            "title": "Get group and fleet Git status",
            "readOnlyHint": True,
            "idempotentHint": True,
        },
    )
    async def get_group_git_status(
        ctx: Context,
        server: Server = None,
        product: StatusProductScope = "all",
        group: StatusGroupSelector = None,
    ) -> dict[str, Any]:
        """Get group/fleet Git status and deployed configuration versions."""
        await ctx.info("Getting Cribl group and fleet Git and deployment status.")
        return await status_impl(server, product=product, group=group)

    @app.tool(
        name="get_group_git_diff",
        description=(
            "Get a Stream worker group or Edge fleet configuration diff. compare_to='deployed' compares the current "
            "working configuration with the active configVersion for deployment sanity review; compare_to='head' "
            "shows only pending uncommitted changes. The response includes a full pending_diff_sha256 drift guard. "
            "diff_line_limit bounds returned hunk lines across all files. Responses also have byte/file caps. "
            "Use diff_page.next_line_offset as line_offset to continue, or filename for one file. "
            "diff_line_limit=0 removes only the line cap. Returned hunk lines redact secrets with [REDACTED], "
            "while diff_sha256, pending_diff_sha256, and summaries cover the full unredacted diff."
        ),
        annotations={
            "title": "Get group or fleet Git diff",
            "readOnlyHint": True,
            "idempotentHint": True,
        },
    )
    async def get_group_git_diff(
        ctx: Context,
        group: GroupSelector,
        product: GroupProduct = "stream",
        server: Server = None,
        compare_to: CompareToParam = "deployed",
        filename: DiffFilename = None,
        diff_line_limit: DiffLineLimit = 1000,
        line_offset: DiffLineOffset = 0,
    ) -> dict[str, Any]:
        """Get a group/fleet diff with [REDACTED] hunk lines and full unredacted diff_sha256/pending_diff_sha256 hashes."""
        validated_filename = validate_group_diff_filename(filename)
        await ctx.info(f"Getting the Cribl {product} configuration diff for '{group}'.")
        return await diff_impl(
            server,
            product=parse_product(product),
            group=group,
            compare_to=compare_to,
            filename=validated_filename,
            diff_line_limit=diff_line_limit,
            line_offset=line_offset,
        )

    @app.tool(
        name="get_leader_git_diff",
        description=(
            "Get a Leader-scoped file diff; filename defaults to local/cribl/groups.yml, which records deployments. "
            "Use this when a commit/deploy plan reports pre-existing Leader deployment-metadata changes; group-scoped "
            "diffs intentionally cannot inspect this file. Sensitive Leader auth, secrets, Git credential, and key "
            "files are blocked. diff_line_limit bounds returned hunk lines locally; byte/file caps also apply, even "
            "with diff_line_limit=0. Use diff_page.next_line_offset as line_offset to continue. Returned hunk lines "
            "redact secrets with [REDACTED], while diff_sha256 and summaries cover the full unredacted diff."
        ),
        annotations={
            "title": "Get Leader deployment metadata diff",
            "readOnlyHint": True,
            "idempotentHint": True,
        },
    )
    async def get_leader_git_diff(
        ctx: Context,
        server: Server = None,
        diff_line_limit: DiffLineLimit = 1000,
        filename: LeaderDiffFilename = "local/cribl/groups.yml",
        line_offset: DiffLineOffset = 0,
    ) -> dict[str, Any]:
        """Get a bounded diff of one non-sensitive Leader file with [REDACTED] hunk lines and unredacted diff_sha256.

        Blocks sensitive Leader auth, secrets, Git credential, and key files.
        """
        validated_filename = validate_leader_diff_filename(filename)
        await ctx.info("Getting the Cribl Leader deployment-metadata diff.")
        return await leader_diff_impl(
            server,
            diff_line_limit=diff_line_limit,
            filename=validated_filename,
            line_offset=line_offset,
        )

    @app.tool(
        name="get_config_deployment_job",
        description=(
            "Get the current state and bounded result of an asynchronous Cribl replication, commit, deploy, or Git "
            "push job. Pass target with job_id for one target's durable detail; a Leader target that has not started "
            "returns a pending detail instead of an error, while fleet targets exist only after planning records them. "
            "Pollers must inspect progress.unit: manifest replication uses items, "
            "while commit/deploy-all uses fleets. completed counts terminal fleets, including failed/skipped/noop; "
            "inspect succeeded, noop, failed, skipped and leaders_failed for the outcome. total is null until planning "
            "finishes. Use target=<server returned at submission> for Leader detail (the configured Leader name; "
            "omitting server selects the first configured Leader) or "
            "target='edge:<fleet-id>'/'stream:<group-id>' for fleet detail. "
            "Pass the job_id returned by a mutation execution for its final result, or omit job_id to list recent "
            "jobs. Job state, progress, target detail, and resumable request metadata survive MCP process restarts."
            " Active jobs long-poll for the configured interval (default 60 seconds), returning early on completion. "
            "Use wait_seconds to override; avoid repeated ten-second polling loops."
        ),
        annotations={
            "title": "Get configuration deployment job",
            "readOnlyHint": True,
            "idempotentHint": True,
        },
    )
    async def get_config_deployment_job(
        ctx: Context,
        job_id: JobId = None,
        limit: JobListLimit = 20,
        target: JobTarget = None,
        wait_seconds: JobWaitSeconds = None,
    ) -> dict[str, Any]:
        """Get one deployment job or list recent jobs."""
        await ctx.info("Getting Cribl configuration deployment job status.")
        wait = job_manager.poll_interval() if wait_seconds is None and job_id is not None else (wait_seconds or 0)
        return await job_manager.get(job_id=job_id, limit=limit, target=target, wait_seconds=wait)

    @app.tool(
        name="commit_group_config",
        description=(
            "Commit pending configuration changes for one Stream worker group or Edge fleet without deploying them. "
            "Optionally restrict the commit to selected relative file paths and push committed changes to the "
            f"configured remote. {_PLAN_GUIDANCE}"
        ),
        annotations={
            "title": "Commit group or fleet configuration",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    )
    async def commit_group_config(
        ctx: Context,
        group: GroupSelector,
        message: CommitMessage,
        product: GroupProduct = "stream",
        server: Server = None,
        files: CommitFiles = None,
        *,
        effective: GroupCommitEffective = True,
        push: Push = False,
        dry_run: DryRun = True,
        expected_plan_sha256: ExpectedPlanSha256 = None,
    ) -> dict[str, Any]:
        """Plan or commit one group/fleet configuration."""
        validated_files = validate_group_commit_files(files)
        await ctx.info(f"Planning or committing Cribl {product} configuration for '{group}'.")
        return await _plan_or_submit(
            operation="commit_group_config",
            server=server,
            dry_run=dry_run,
            expected_plan_sha256=expected_plan_sha256,
            impl=commit_impl,
            product=parse_product(product),
            group=group,
            message=message,
            files=validated_files,
            effective=effective,
            push=push,
        )

    @app.tool(
        name="commit_leader_config",
        description=(
            "Commit explicitly selected pending Leader files without deploying groups/fleets. "
            "Use files=['local/cribl/groups.yml'] to resolve reviewed deployment-metadata changes, or select other "
            "individual Leader files inspected with get_leader_git_diff(filename=...). "
            "Group paths, directories and wildcard pathspecs are rejected. Push is optional and defaults to false. "
            f"{_PLAN_GUIDANCE}"
        ),
        annotations={
            "title": "Commit Leader configuration",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    )
    async def commit_leader_config(
        ctx: Context,
        message: CommitMessage,
        files: LeaderFiles,
        server: Server = None,
        *,
        push: Push = False,
        dry_run: DryRun = True,
        expected_plan_sha256: ExpectedPlanSha256 = None,
    ) -> dict[str, Any]:
        """Plan or commit selected Leader files with a full drift guard."""
        validated_files = validate_leader_commit_files(files)
        await ctx.info("Planning or committing selected Cribl Leader configuration files.")
        return await _plan_or_submit(
            operation="commit_leader_config",
            server=server,
            dry_run=dry_run,
            expected_plan_sha256=expected_plan_sha256,
            impl=leader_commit_impl,
            message=message,
            files=validated_files,
            push=push,
        )

    @app.tool(
        name="deploy_group_config",
        description=(
            "Deploy an explicit existing commit hash to one Stream worker group or Edge fleet. This can deploy a "
            "previous version for a controlled rollback. The workflow commits only deployment metadata in the "
            f"Leader groups.yml afterward and can optionally push. {_PLAN_GUIDANCE}"
        ),
        annotations={
            "title": "Deploy group or fleet commit",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    )
    async def deploy_group_config(
        ctx: Context,
        group: GroupSelector,
        version: DeployVersion,
        product: GroupProduct = "stream",
        server: Server = None,
        *,
        push: Push = False,
        dry_run: DryRun = True,
        expected_plan_sha256: ExpectedPlanSha256 = None,
    ) -> dict[str, Any]:
        """Plan or deploy an explicit group/fleet configuration version."""
        await ctx.info(f"Planning or deploying Cribl {product} version '{version}' to '{group}'.")
        return await _plan_or_submit(
            operation="deploy_group_config",
            server=server,
            dry_run=dry_run,
            expected_plan_sha256=expected_plan_sha256,
            impl=deploy_impl,
            product=parse_product(product),
            group=group,
            version=version,
            push=push,
        )

    @app.tool(
        name="commit_and_deploy_group",
        description=(
            "Commit pending changes and deploy the resulting immutable commit to one Stream worker group or Edge "
            "fleet. If the working tree is clean but committed changes are not active, deploys the current committed "
            "version. Commits Leader deployment metadata afterward and can optionally push. "
            f"{_PLAN_GUIDANCE}"
        ),
        annotations={
            "title": "Commit and deploy group or fleet",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    )
    async def commit_and_deploy_group(
        ctx: Context,
        group: GroupSelector,
        message: CommitMessage,
        product: GroupProduct = "stream",
        server: Server = None,
        files: CommitFiles = None,
        *,
        effective: CommitEffective = True,
        push: Push = False,
        dry_run: DryRun = True,
        expected_plan_sha256: ExpectedPlanSha256 = None,
    ) -> dict[str, Any]:
        """Plan or commit and deploy one group/fleet."""
        validated_files = validate_group_commit_files(files)
        await ctx.info(f"Planning or committing and deploying Cribl {product} target '{group}'.")
        return await _plan_or_submit(
            operation="commit_and_deploy_group",
            server=server,
            dry_run=dry_run,
            expected_plan_sha256=expected_plan_sha256,
            impl=commit_deploy_impl,
            product=parse_product(product),
            group=group,
            message=message,
            files=validated_files,
            effective=effective,
            push=push,
        )

    @app.tool(
        name="commit_and_deploy_all",
        description=(
            "Commit and deploy all selected Stream worker groups and/or Edge fleets, then commit the Leader and push. "
            "The order is fixed: commit each group/fleet that has pending changes, deploy each at its own commit, "
            "commit the Leader, push. The Leader commit holds deployment metadata (local/cribl/groups.yml) plus every "
            "pending Leader-level file reviewed in the plan, never group or fleet files. "
            "Edge fleets are committed and deployed in parent-before-descendant order, with each descendant "
            "re-evaluated after its parent commit so inherited changes are captured. Clean descendants affected by a "
            "planned ancestor commit are reported as deploy_inherited. The Leader commit and the push still run after "
            "a partial failure so live changes are not left uncommitted or unpushed; Leader files that changed after "
            "review are left pending and reported under leader_commit.left_pending. push defaults to true. "
            f"{_PLAN_GUIDANCE}"
        ),
        annotations={
            "title": "Commit and deploy all groups and fleets",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    )
    async def commit_and_deploy_all(
        ctx: Context,
        message: CommitMessage,
        server: Server = None,
        product: DeployProductScope = "all",
        *,
        effective: CommitEffective = True,
        push: WorkflowPush = True,
        stop_on_error: StopOnError = True,
        dry_run: DryRun = True,
        expected_plan_sha256: ExpectedPlanSha256 = None,
    ) -> dict[str, Any]:
        """Plan or commit and deploy all selected targets."""
        await ctx.info(f"Planning or committing and deploying all Cribl {product} targets.")
        kwargs = {
            "message": message,
            "product": product,
            "effective": effective,
            "push": push,
            "stop_on_error": stop_on_error,
            "expected_plan_sha256": expected_plan_sha256,
        }
        if dry_run:
            return await commit_deploy_all_impl(server, **kwargs, dry_run=True)

        leader = resolve_server_name(server)

        async def _runner(context: JobContext) -> dict[str, Any]:
            reporter = FleetJobProgress(context, leader)
            try:
                return await commit_deploy_all_impl(leader, **kwargs, dry_run=False, event_callback=reporter.event)
            except Exception as exc:
                reporter.fail(exc)
                raise

        return await job_manager.submit_aggregate(
            operation="commit_and_deploy_all",
            servers=(leader,),
            expected_plan_sha256=expected_plan_sha256,
            runner=_runner,
            initial_progress={
                "unit": "fleets",
                "total": None,
                "completed": 0,
                "failed": 0,
                "skipped": 0,
                "noop": 0,
                "succeeded": 0,
                "running": 0,
                "phase": "queued",
            },
        )

    @app.tool(
        name="push_config_git",
        description=(
            "Push already committed Cribl configuration changes from the Leader repository to its configured remote. "
            "The preflight blocks missing remotes, conflicts, and branches behind their remote. "
            f"{_PLAN_GUIDANCE}"
        ),
        annotations={
            "title": "Push Cribl configuration Git repository",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    )
    async def push_config_git(
        ctx: Context,
        server: Server = None,
        *,
        dry_run: DryRun = True,
        expected_plan_sha256: ExpectedPlanSha256 = None,
    ) -> dict[str, Any]:
        """Plan or push the configured Cribl Git remote."""
        await ctx.info("Planning or pushing the Cribl configuration Git repository.")
        return await _plan_or_submit(
            operation="push_config_git",
            server=server,
            dry_run=dry_run,
            expected_plan_sha256=expected_plan_sha256,
            impl=push_impl,
        )


__all__ = ["register"]
