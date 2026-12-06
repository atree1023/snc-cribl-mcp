# SNC Cribl MCP

MCP server providing tools to query Cribl Stream and Edge deployments. Uses FastMCP 4 and the cribl-control-plane SDK.

> **For Claude Code users:** See `CLAUDE.md` for detailed guidance on architecture decisions, workflows, and patterns.

## Quick Start

```bash
uv sync                                    # install dependencies
uv run snc-cribl-mcp                       # run server
uv run pytest                              # run tests
```

## Dev Environment

- **Package manager:** uv
- **Virtual env:** `.venv/` (created by `uv sync`)
- **Entry point:** `src/snc_cribl_mcp/server.py`
- **Python version:** 3.15+

## Build & Test

```bash
# Tests
uv run pytest                             # all tests
uv run pytest --cov=src/snc_cribl_mcp     # with coverage
uv run pytest tests/unit/test_server.py   # specific file

# Quality checks (run all before committing)
uv run ruff format                         # format
uv run ruff check --fix                    # lint and auto-fix
uv run ty check                             # type check
```

## Code Style

- Python 3.15+ with complete type hints
- Ruff: line length 128 (see `pyproject.toml` for full config)
- Astral ty: check `src` and `tests`; warnings fail the check
- Docstrings: Google style
- Async/await for all I/O operations
- Pydantic for data models

## Documentation Resources

Before writing code:

2. **Cribl API:** Refer to the [Cribl API reference](https://docs.cribl.io/cribl-as-code/api/) for available endpoints (prefer SDK over direct calls)
5. **All:** Use the Context7 and Exa tools to search for the latest library documentation and examples
6. **All:** Inspect the installed packages in `.venv/` rather than relying on memory

**Critical SDK notes:**

- "On-prem", "onprem", and "customer managed" are equivalent terms
- Distributed environments require `/m/{group_id}/` URL scoping
- Pack management tools support distributed scoping with `product` plus `group`; resolve the group selector before calling SDK Pack methods with `server_url`.
- SDK 0.14 paginated list responses carry counted collections under `response.result`; shared response helpers must accept wrapped and legacy direct counted shapes, exhaust `response.next()`, and reject unknown shapes instead of returning silent empty results.
- SDK 0.14 has incomplete pipeline function schemas that can discard nested config (for example, `local_search_datatype_schema_mapper`). Keep group and Pack pipeline reads and pipeline writes on the lossless `operations/pipeline_api.py` HTTP path, using the SDK-owned client and bearer security. Preserve every page, arbitrary fields, and explicit null values; do not restore generated pipeline serialization without round-trip contract tests.
- SDK 0.14 fixes the routing-table id inside its request models (`routes.get_async()` takes no `id`, `update_async` has no `id_param`, `append_async` has no `id`), and its route-group model has no `disabled` field. Keep routes on the direct HTTP transport in `operations/resource_actions.py` (`GET`/`PATCH /m/{group}/routes/default`, `POST .../routes/default/append`): a routes update replaces the whole table, so an SDK round trip silently re-enables a disabled route group. Route comparison treats absent `comments`/`groups` as empty and compares every other stored field. `list_routes`, `get_config_objects`, and `cribl://routes` read the same endpoint through `collect_items_via_http`, so `collect_product_routes` takes `security` like the breaker, lookup, and variable collectors.
- SDK `versions.commits.push_async` returns `CountedString` with string items. Await the SDK call and propagate errors; do not pass its response through model-item serialization or expose raw push output.
- The `cribl-control-plane` SDK is a Preview feature, and generated minor releases can contain breaking model and response changes. `pyproject.toml` allows `>=0.14.0`; when `uv.lock` moves to a new SDK minor line, give it the same contract and live-tool validation pass before relying on it.
- `copy_resource_config` defaults to `dry_run=true` and requires the returned `plan_sha256` as `expected_plan_sha256` for exposed execution. Its drift digest excludes runtime-only status metadata while preserving write-relevant config state. Semantically identical targets are skipped; real updates include bounded added/changed/removed config-path summaries.
- Git diff reads enforce a local total line budget plus a 256 KB/100-file response cap; `line_offset` follows `diff_page.next_line_offset`. Full hashes and summaries are computed before clipping. `get_leader_git_diff` accepts an explicit Leader `filename`.
- `commit_leader_config` requires explicit individual Leader `files`, defaults to dry-run and no push, and guards complete selected-file diffs plus Git state. Never pass an empty or omitted file list to a Leader commit.
- Standalone `commit_and_deploy_all` jobs report durable fleet progress and Leader/fleet detail. Terminal `completed` includes success, noop, failed and skipped fleets; check outcome counters and `leaders_failed`. Preserve the manifest callback contract of one terminal report per fleet.
- Version-control mutations default to `dry_run=true` and require the returned `plan_sha256` as `expected_plan_sha256` for execution. Group/fleet commits and diffs are scoped under `/m/{group_id}`; deploy the immutable hash of that group-scoped commit. The single-group tools then commit only `local/cribl/groups.yml` at Leader scope.
- Commit/deploy order is fixed and shared by `commit_and_deploy_all` and `commit_and_deploy_manifest` (`operations/leader_git.py` holds the Leader half): commit each selected group/fleet with pending changes, deploy each at its own group-scoped commit, commit the Leader, push. Never deploy the hash of a Leader-scoped commit and never put `groups/...` paths in a Leader commit: Cribl reports a group's `git.commit` as a 7-character hash and a Leader commit as a 40-character hash, so deploying the Leader hash leaves `configVersion` permanently different from `git.commit`, and a Leader commit without an explicit Leader-only file list also commits other groups' edits without deploying them. Groups/fleets outside the selection keep their pending edits untouched.
- Compare versions with `_same_version` (hash-prefix aware), never with `==`: `configVersion` can hold either hash length for the same commit.
- The closing Leader commit holds `local/cribl/groups.yml` when pending (never digest-guarded, because deployment rewrites it) plus every pending Leader-level file whose per-file diff digest still matches the reviewed plan. Files that changed or appeared after review stay uncommitted and are reported as `leader_commit.left_pending`. A pending Leader file with no or incomplete diff blocks the plan.
- The Leader commit and the push always run, including after a partial failure: they only record what is already live, and skipping them is what leaves a Leader with uncommitted deployment metadata or unpushed commits. Single-group tools (`deploy_group_config`, `commit_and_deploy_group`) keep `push=false` by default and commit only `groups.yml`.
- Cribl's `/version/diff?filename=` for an untracked file also returns unrelated tracked files; filter diff entries by path instead of trusting the filter.
- Mutation execution returns a durable `job_id`; poll `get_config_deployment_job` for its bounded final result or add `target` for per-target detail. Targets that have not started return `pending`. SQLite-backed jobs survive process restarts as `interrupted`, run off the MCP event loop, and are serialized per configured server so status/diff reads remain responsive.
- `create_edge_fleet` creates Edge fleets/subfleets using typed creation fields; `inherits` is an exact parent ID. `replicate_fleet_mapping_ruleset` uses Leader `/fleet-mappings` (GET, POST create, PATCH update), preserves rule order and target activation, and creates inactive copies. Both default to dry-run, require the reviewed hash, and execute in durable jobs. Schema-1 manifests support `fleets` declarations and `fleet_mappings` IDs; apply fleets before content and mappings last. Guard complete Leader-file diffs in receipts. Manifest commit/deploy follows the shared groups-first workflow: commit and deploy the selected fleets at their own commits, then commit the reviewed Leader-level files and push. Mappings-only manifests must never deploy unrelated fleets.
- Multi-leader manifests are strict schema-1 YAML loaded only beneath `manifest_root`. `write_manifest` validates and persists agent-generated YAML; `delete_manifest` performs digest-guarded cleanup. Replication plans expose bounded item identities and dependency order; execution reports item-level progress plus revalidation counters and separates skipped from failed targets. `validate_config_manifest` has pageable difference/all-item detail with create/update/noop splits and treats environment identity drift as non-blocking. `check_manifest_receipt_validity` provides read-only receipt preflight. `commit_and_deploy_manifest` requires a durable apply receipt, includes affected Edge descendants, reports fleet-level progress, and applies drift skip policy to Leader blockers.
- Review plans return one capped changed-path preview and complete drift digests. Mutation results must not return full plans, diffs, path arrays, or raw SDK commit/deployment payloads.
- Fleet declarations accept `isSearch` and `streamtags`, never deployment state (`configVersion`, `lookupDeployments`). Manifest retries may reuse only same-intent receipts whose complete diffs, fleet existence, and target-local versions still match. Only receipt-created parents may bypass undeployed-state blockers; conflicts, behind state, and external ancestors remain guarded. Successful manifest pushes report API readback separately from push success because Cribl may cache ahead counts; never claim independently verified remote sync from that readback.
- Commit/deploy-all workflows must process Edge parents before descendants, plan clean descendants of an ancestor commit as `deploy_inherited`, and re-evaluate each descendant after its parent commit so inherited changes are captured. Commit line counts must come from the reviewed pre-commit diff because SDK 0.11 commit summaries can lose deletions. Treat node rollout convergence as a follow-up status check, not part of the completed job's deployment guarantee.
- Targeted Edge subfleet mutations must preflight the ancestor chain and block while any parent has uncommitted or undeployed configuration. Manifest commit/deploy must validate the full hierarchy before selecting affected subtrees, keeping external ancestors outside mutation scope and including their preflight state in the plan digest.
- Fleet provisioning must request `git.commit,git.localChanges` on target inventory reads. Do not substitute full commit-history hashes for Cribl's short fleet `configVersion` when checking parent readiness. Missing projected commit metadata blocks as unavailable. Keep `ahead` informational, expose signal-specific blockers and bounded parent diagnostics, and distinguish existing fleets from planned creations.

## File Structure

```text
src/snc_cribl_mcp/
├── server.py              # FastMCP app, entry point
├── config.py              # Environment config loading
├── prompts.py             # MCP prompt definitions
├── resources.py           # MCP resource definitions
├── client/                # Token management, client factory
├── models/                # Pydantic models (collectors, pipeline functions)
├── operations/            # Business logic for Cribl API
└── tools/                 # MCP tool registrations

tests/unit/                # pytest tests
```

## MCP Capabilities

**Tools:** get_leader_overview, get_edge_info, create_edge_fleet, replicate_fleet_mapping_ruleset, list_groups, list_sources, list_destinations, list_pipelines, list_routes, list_breakers, list_lookups, list_variables, list_packs, get_pack, install_pack, upload_pack, update_pack, delete_pack, get_config_objects, validate_config_objects, copy_resource_config, validate_resource_sync, sync_user, replicate_group_config, validate_group_config, replicate_system_settings, validate_system_settings, write_manifest, delete_manifest, replicate_config_manifest, validate_config_manifest, check_manifest_receipt_validity, commit_and_deploy_manifest, get_manifest_git_status, get_group_git_status, get_group_git_diff, get_leader_git_diff, get_config_deployment_job, commit_group_config, commit_leader_config, deploy_group_config, commit_and_deploy_group, commit_and_deploy_all, push_config_git

**Resources:** cribl://groups, cribl://sources, cribl://destinations, cribl://pipelines, cribl://routes, cribl://breakers, cribl://lookups, cribl://variables, cribl://packs

**Prompts:** Summarize Cribl Configuration, Find Broken Sources, Analyze Pipeline, Troubleshoot Destination

**Subset sync:** `copy_resource_config`, `validate_resource_sync`, and `validate_config_objects` support item ID filters with `item_pattern` wildcard boolean expressions such as `oodp-* but not oodp-source-*`, `item_regex`, exclude filters, and `case_sensitive`. Copy calls default to `dry_run=true`; return the exact `plan_sha256` as `expected_plan_sha256` with `dry_run=false` to execute.

## Common Workflows

### Add New Tool

1. Create `src/snc_cribl_mcp/operations/<resource>.py`
2. Create `src/snc_cribl_mcp/tools/list_<resource>.py` (follow `list_sources.py` pattern); type every parameter with a
   described alias from `tools/params.py`
3. Register in `server.py` `_register_capabilities()`
4. Add `tests/unit/test_<resource>.py`
5. Run: `uv run ruff format && uv run ruff check --fix && uv run ty check && uv run pytest`

### Update Dependencies

```bash
uv add package-name           # runtime dependency
uv add --dev package-name     # dev dependency
uv sync                       # sync lockfile
```

## Definition of Done

- [ ] All tests pass (`uv run pytest`)
- [ ] Type check passes (`uv run ty check`)
- [ ] Lint passes (`uv run ruff check`)
- [ ] Test coverage ≥80%
- [ ] Docstrings reflect implementation
- [ ] README.md/CLAUDE.md/AGENTS.md updated if needed

## Manifest operational controls

- `get_config_deployment_job` long-polls active jobs using `[defaults].job_poll_interval_seconds` (60 by default), overridden by `SNC_CRIBL_JOB_POLL_INTERVAL_SECONDS` or per-call `wait_seconds` (0-300). Completion returns early; 0 is immediate. Set the client tool timeout above the wait and avoid ten-second polling loops.
- `get_manifest_git_status` reads all target Leaders and selected groups/fleets (including affected descendants) with bounded concurrency and partial errors. It excludes the source and never expands a mappings-only manifest to unrelated fleets.
- Ordinary `local/cribl/groups.yml` changes are ignored for clean/dirty status and uncommitted-change blockers. Conflicts remain visible. Complete receipt and mutation-diff guards are preserved.
- `commit_and_deploy_manifest` and `commit_and_deploy_all` default to `push=true` and share one fixed order per Leader: commit the selected groups/fleets (plus affected Edge descendants), deploy each at its own commit, commit the Leader, push. `push=false` skips the push. The Leader commit and the push close every run, including after a partial failure. Report one `leader_commit` and one `push` outcome per Leader; never claim node convergence or independently verified remote sync.
