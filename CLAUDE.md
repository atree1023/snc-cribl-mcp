# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

MCP server exposing Cribl deployment metadata through tools. Uses FastMCP 4 and the cribl-control-plane SDK.

**Key components:**

- Forty-four tools: get_leader_overview, get_edge_info, create_edge_fleet, replicate_fleet_mapping_ruleset, list_groups, list_sources, list_destinations, list_pipelines, list_routes, list_breakers, list_lookups, list_variables, list_packs, get_pack, install_pack, upload_pack, update_pack, delete_pack, get_config_objects, validate_config_objects, copy_resource_config, validate_resource_sync, sync_user, replicate_group_config, validate_group_config, replicate_system_settings, validate_system_settings, write_manifest, delete_manifest, replicate_config_manifest, validate_config_manifest, check_manifest_receipt_validity, commit_and_deploy_manifest, get_manifest_git_status, get_group_git_status, get_group_git_diff, get_leader_git_diff, get_config_deployment_job, commit_group_config, commit_leader_config, deploy_group_config, commit_and_deploy_group, commit_and_deploy_all, push_config_git
- Nine resources mirroring read-oriented tools (cribl://groups, cribl://sources, cribl://destinations, cribl://pipelines, cribl://routes, cribl://breakers, cribl://lookups, cribl://variables, cribl://packs)
- Four prompts for common Cribl workflows
- Token-based authentication with automatic refresh

## Before Making Changes

**Always do these first:**

1. Run `uv run ruff check` to see current lint status
2. Run `uv run ty check` to see current type errors
3. Run `uv run pytest` to establish baseline test status
4. Read the specific module you're modifying and its tests

**When working with external libraries:**

- Inspect the actual installed package in `.venv/` rather than relying on memory

## Commands

```bash
# Development
uv run snc-cribl-mcp                       # run server via console script
uv run python -m snc_cribl_mcp.server      # run server via module

# Testing (run in this order before committing)
uv run pytest                              # all tests
uv run pytest tests/unit/test_server.py   # single file
uv run pytest --cov=src/snc_cribl_mcp     # with coverage report
# Note: pytest is configured with --cov-fail-under=80, so `uv run pytest`
# FAILS if total coverage drops below 80% (it is a gate, not just a report).

# Quality (run all three before committing)
uv run ruff format                         # format first
uv run ruff check --fix                    # then fix lint issues
uv run ty check                             # then type check
```

## Architecture Decisions

**Why three layers?**

- **Client** (`client/`): Isolates authentication complexity; token refresh happens here
- **Operations** (`operations/`): Contains all Cribl API logic; makes testing easier
- **Tools** (`tools/`): Thin wrappers that register MCP tools; keeps FastMCP coupling minimal

**Why two collection patterns?**

- `collect_items_via_sdk`: Use when SDK method exists and returns complete data
- `collect_items_via_http`: Use when SDK method is missing OR when SDK validation drops fields

**Why `extra="allow"` on Pydantic models?**

- Cribl adds fields frequently; strict validation would break on API upgrades
- We preserve unknown fields for forward compatibility

**Per-group scoping:**

- Distributed Cribl requires `/m/{group_id}/` in URLs
- Always pass `server_url=f"{base}/m/{group_id}"` to SDK client factory
- Pack tools support both leader-level and distributed use. When `group` is provided, resolve it against the requested `product` (`stream` or `edge`) and pass `server_url=f"{base}/m/{resolved_group_id}"` to the SDK Pack methods.
- `get_pack` is the single Pack inspection surface: without `kind`, it returns a bounded summary of Pack metadata, sources, destinations, pipelines, routes, settings, and knowledge; with a concrete `kind`, `object_id`, and `detail`, it drills into a Pack section or object. Use `cursor` and `limit` only with concrete section/category kinds.
- Prefer SDK Pack subresources for `sources`, `destinations`, and `routes`; use read-only direct HTTP against `/p/{pack}/...` for Pack knowledge/settings categories that are missing from the installed SDK.
- SDK 0.14 list responses can wrap counted payloads under `result`; exhaust `next()` through the shared pagination helper for top-level Packs, Pack subresources, nodes, groups, and version-control target discovery.
- SDK 0.14 has incomplete pipeline function schemas that can discard nested config (for example, `local_search_datatype_schema_mapper`). Keep group and Pack pipeline reads and pipeline writes on the lossless `operations/pipeline_api.py` HTTP path, using the SDK-owned client and bearer security. Preserve every page, arbitrary fields, and explicit null values; do not restore generated pipeline serialization without round-trip contract tests.
- SDK 0.14 fixes the routing-table id inside its request models (`routes.get_async()` takes no `id`, `update_async` has no `id_param`, `append_async` has no `id`), and its route-group model has no `disabled` field. Keep routes on the direct HTTP transport in `operations/resource_actions.py` (`GET`/`PATCH /m/{group}/routes/default`, `POST .../routes/default/append`): a routes update replaces the whole table, so an SDK round trip silently re-enables a disabled route group. Route comparison treats absent `comments`/`groups` as empty and compares every other stored field. `list_routes`, `get_config_objects`, and `cribl://routes` read the same endpoint through `collect_items_via_http`, so `collect_product_routes` takes `security` like the breaker, lookup, and variable collectors.
- SDK `versions.commits.push_async` returns `CountedString` with string items. Successful completion of the SDK call signals push success; preserve raised errors and discard the unused raw output without model-item serialization.
- Manifest/all-target and standalone pushes return one post-push API status observation separately from mutation success. Cached ahead counts or failed observations do not trigger retries or imply push failure. `remote_sync_verified=false` reflects that this is not an independent remote check.
- The `cribl-control-plane` SDK is a Preview feature, and generated minor releases can contain breaking model and response changes. `pyproject.toml` allows `>=0.14.0`; when `uv.lock` moves to a new SDK minor line, give it the same contract and live-tool validation pass before relying on it.

**Consolidated config object tooling:**

- `get_config_objects` is the preferred read path for broad queries because it returns bounded summaries, cursors, and optional dependency references.
- `get_leader_overview` is the compact operational summary path for leader health, Cribl version, Stream/Edge node counts, active groups/fleets, and source/destination runtime status. It retries transient per-group status reads with bounded backoff and distinguishes exhausted transient failures from permanent errors. It uses SDK surfaces where available and direct `/system/info` HTTP only for leader version until the Python SDK exposes that endpoint.
- `get_edge_info` is the Edge teleport path. It resolves the leader from the three-letter datacenter token in hosts such as `cribl01.fra0` when `server` is omitted, resolves the Edge node GUID via SDK node inventory, then calls direct HTTP under `/w/{nodeId}` for undocumented teleport endpoints.
- `validate_config_objects` wraps the existing sync validation path with semantic comparison so environment identity differences are visible but non-blocking. Group-scoped reads explicitly report `config_scope: effective`; semantic counts split true missing objects from response-limited `not_evaluated` objects.
- Keep using SDK-backed collectors when available; use direct HTTP collectors for unsupported SDK endpoints such as breakers, lookups, and variables, and for routes, where the SDK model drops a stored field.
- Semantic validation should preserve target-local identity values such as hostnames, endpoint server lists, generated IDs, credential references, and volatile metadata.

**Cross-leader mutation workflows:**

- `sync_user` can create or replicate local users. Cribl user reads do not expose passwords, so creation requires an explicit `password`, a `password_env`, or one of the tool's `.env`/environment fallback names. Never return password values in tool responses.
- `copy_resource_config`, `validate_resource_sync`, and `validate_config_objects` support item ID subset selection with `item_pattern` wildcard boolean expressions such as `oodp-* but not oodp-source-*`, `item_regex`, explicit exclude filters, and `case_sensitive`. Copy calls default to `dry_run=true`; execute only by returning the exact `plan_sha256` as `expected_plan_sha256` with `dry_run=false`. Semantically identical targets are skipped, and real copy updates report bounded added/changed/removed config paths so SDK key-order normalization does not obscure review.
- `replicate_group_config` and `validate_group_config` are the high-level group/fleet workflows. They cover group/fleet settings plus variables, breakers, lookups, destinations, pipelines, sources, and routes.
- `replicate_system_settings` and `validate_system_settings` operate on global Cribl system settings from the Global Settings page. They intentionally use direct `/system/settings/conf` HTTP because the installed SDK can reject valid live payloads where disabled SSL settings omit certificate fields.
- `create_edge_fleet` creates Edge fleets/subfleets using typed creation fields; `inherits` is an exact parent ID. `replicate_fleet_mapping_ruleset` uses Leader `/fleet-mappings` (GET, POST create, PATCH update), preserves rule order and target activation, and creates inactive copies. Both default to dry-run, require the reviewed hash, and execute in durable jobs. Schema-1 manifests support `fleets` declarations and `fleet_mappings` IDs; apply fleets before content and mappings last. Guard complete Leader-file diffs in receipts. Manifest commit/deploy follows the shared groups-first workflow: commit and deploy the selected fleets at their own commits, then commit the reviewed Leader-level files and push. Mappings-only manifests must never deploy unrelated fleets.
- Fleet declarations support `isSearch` and `streamtags`; preserve false/empty values and reject deployment state such as `configVersion` and `lookupDeployments`. For same-intent manifest retries, pin the prior receipt in the reviewed plan and revalidate full diffs, missing fleets, and target-local versions. Only receipt-created parents may bypass undeployed-state blockers. External ancestors and unsafe Git state remain blockers even when receipt diffs match.
- Schema-1 YAML manifests live beneath the configured `manifest_root`, contain only configured leader names and explicit group/kind/item IDs, and reject aliases, duplicate keys, unknown fields, path escapes, and arbitrary inline resource payloads (typed fleet declarations are supported). `write_manifest` closes the sandboxed-agent authoring loop with validate-before-write and explicit overwrite protection; `delete_manifest` provides digest-guarded cleanup. Replication plans include bounded item identities per action and dependency-aware order. `replicate_config_manifest` snapshots the source once, uses manifest concurrency unless explicitly overridden, reports item-level work and revalidation counters, distinguishes skips from failures, and emits a durable apply receipt. `check_manifest_receipt_validity` detects stale receipts without mutation. `validate_config_manifest` ignores identity-only drift, splits create/update/noop counts, and pages difference or all-item detail. `commit_and_deploy_manifest` requires the receipt, commits and deploys only manifest groups plus affected Edge descendants, then commits the reviewed Leader-level files, applies drift skip policy to Leader blockers, and reports fleet-level progress.
- Git diff reads enforce a local total line budget plus a 256 KB/100-file response cap; `line_offset` follows `diff_page.next_line_offset`. Full hashes and summaries are computed before clipping. `get_leader_git_diff` accepts an explicit Leader `filename`.
- `commit_leader_config` requires explicit individual Leader `files`, defaults to dry-run and no push, and guards complete selected-file diffs plus Git state. Never pass an empty or omitted file list to a Leader commit.
- Standalone `commit_and_deploy_all` jobs report durable fleet progress and Leader/fleet detail. Terminal `completed` includes success, noop, failed and skipped fleets; check outcome counters and `leaders_failed`. Preserve the manifest callback contract of one terminal report per fleet.
- Version-control mutations always default to a dry-run. Execute only by returning the plan's exact `plan_sha256` as `expected_plan_sha256`; the implementation recomputes the plan and rejects state drift.
- Mutation executions run in a worker-thread job and return immediately with a `job_id`; poll `get_config_deployment_job` for the bounded final result or request one target's detail. Jobs and resumable request metadata are persisted in SQLite, restored as `interrupted` after a process restart, retained in a bounded registry, and serialized per configured server.
- Review plans return one capped changed-path preview plus complete path/diff digests. Execution results must not embed full plans, diffs, changed-path arrays, or raw SDK commit/deployment responses; use `get_group_git_diff` for scoped drill-down and `get_leader_git_diff` for `local/cribl/groups.yml`.
- Group/fleet commits and diffs use a group-scoped SDK client. Deployments use the immutable hash of that group-scoped commit; the single-group tools then commit only `local/cribl/groups.yml` at Leader scope to record the active deployment version.
- Commit/deploy order is fixed and shared by `commit_and_deploy_all` and `commit_and_deploy_manifest` (`operations/leader_git.py` holds the Leader half): commit each selected group/fleet with pending changes, deploy each at its own group-scoped commit, commit the Leader, push. Never deploy the hash of a Leader-scoped commit and never put `groups/...` paths in a Leader commit: Cribl reports a group's `git.commit` as a 7-character hash and a Leader commit as a 40-character hash, so deploying the Leader hash leaves `configVersion` permanently different from `git.commit`, and a Leader commit without an explicit Leader-only file list also commits other groups' edits without deploying them. Groups/fleets outside the selection keep their pending edits untouched.
- Compare versions with `_same_version` (hash-prefix aware), never with `==`: `configVersion` can hold either hash length for the same commit.
- The closing Leader commit holds `local/cribl/groups.yml` when pending (never digest-guarded, because deployment rewrites it) plus every pending Leader-level file whose per-file diff digest still matches the reviewed plan. Files that changed or appeared after review stay uncommitted and are reported as `leader_commit.left_pending`. A pending Leader file with no or incomplete diff blocks the plan.
- The Leader commit and the push always run, including after a partial failure: they only record what is already live, and skipping them is what leaves a Leader with uncommitted deployment metadata or unpushed commits. Single-group tools (`deploy_group_config`, `commit_and_deploy_group`) keep `push=false` by default and commit only `groups.yml`.
- Cribl's `/version/diff?filename=` for an untracked file also returns unrelated tracked files; filter diff entries by path instead of trusting the filter.
- `commit_and_deploy_all` commits every selected target before starting deployments. Edge targets are topologically ordered parent-first; clean descendants of a planned ancestor commit use `deploy_inherited`, and descendants are re-evaluated after each parent commit so inherited changes are included. Commit audit line counts come from the drift-checked pre-commit diff rather than the SDK commit summary. A commit failure with `stop_on_error` still stops before any deployment.
- Targeted Edge subfleet mutations inspect their ancestor chain and block while any parent has uncommitted or undeployed configuration. Manifest commit/deploy validates the full fleet hierarchy before selecting affected subtrees; external ancestors remain read-only preflight dependencies whose state is included in the plan digest.
- Fleet provisioning requests `git.commit,git.localChanges` on target inventory reads, matching the status tools. Unprojected inventory omits `git.commit`; history returns a full hash while `configVersion` is abbreviated, causing false undeployed-parent blocks. Missing projected commits block as unavailable. Keep unpushed `ahead` informational and return signal-specific blockers, bounded parent snapshots with complete digests, and separate existing/planned fleet counts.
- Deployment completion confirms the Leader's `configVersion`, not immediate convergence of every worker/Edge node; preserve and report rollout node counts for follow-up status checks.

## Adding a New Tool

Follow this checklist:

1. **Create operations function** in `src/snc_cribl_mcp/operations/<resource>.py`
   - Make it async
   - Accept: client factory, product, timeout_ms, ctx
   - Return: list of serialized items or error response dict

2. **Create tool registration** in `src/snc_cribl_mcp/tools/list_<resource>.py`
   - Import `ToolConfig` and `generic_list_tool` from `tools/common.py`
   - Define `register(app, deps)` function using `@app.tool()` decorator
   - Reference `tools/list_sources.py` as the canonical example
   - Type every parameter with a described alias from `tools/params.py` (add one when none fits); the description is the
     only parameter documentation a client model sees, and `test_tool_param_descriptions.py` fails without it

3. **Register the tool** in `src/snc_cribl_mcp/server.py`
   - Add import in the tools section
   - Call `register()` in `_register_capabilities()`

4. **Add tests** in `tests/unit/test_<resource>.py`
   - Test successful collection with mocked HTTP responses
   - Test error handling (validation errors, timeouts)
   - Test edge cases (empty responses, missing fields)

5. **Verify before committing:**

   ```bash
   uv run ruff format && uv run ruff check --fix && uv run ty check && uv run pytest
   ```

## Error Handling Patterns

**SDK validation errors** (when API response doesn't match SDK schema):

- Caught in `collect_items_via_sdk()` and `collect_items_via_http()`
- Returns structured dict with `status: "validation_error"`, affected object info
- Repeated field/cause pairs are collapsed into one entry with `occurrence_count`
- Leader overview can recover raw counted node items while retaining compact schema warnings
- Never raises to caller; always returns gracefully

**Authentication errors:**

- TokenManager handles refresh automatically
- If token refresh fails, operation fails with clear error message

**Timeout handling:**

- All operations accept `timeout_ms` parameter
- Default: 10000ms (from `config.toml` defaults or per-server overrides)

## Testing Patterns

- Use `pytest-asyncio` (mode=auto configured in pyproject.toml)
- Use `pytest-httpx` to mock all Cribl API calls
- Never make real HTTP calls in tests
- `MagicMock`/`AsyncMock` SDK clients accept any keyword argument, so they cannot see a generated SDK release rename or drop one. Cover SDK-backed call paths with a contract test that autospecs the installed SDK component (`create_autospec(client.<component>)`), as `test_resource_actions.py` does for the generic CRUD layer.
- Place tests in `tests/unit/test_<module>.py` mirroring source structure

**Example mock pattern:**

```python
@pytest.mark.asyncio
async def test_collect_sources(httpx_mock):
    httpx_mock.add_response(
        url="https://cribl.example.com/api/v1/m/default/system/inputs",
        json={"items": [{"id": "syslog:in_syslog", "type": "syslog"}]},
    )
    # ... test logic
```

## Configuration

Configuration file (`config.toml`) loaded by `src/snc_cribl_mcp/config.py`:

- `config.toml` must live at the repository root.
- `[defaults]` provides shared values that are overridden per server section.
- Each server section name (for example, `[golden.oak]`) is the server name used in tool calls.
- When no server is provided, the first non-`[defaults]` section is used as the default.
- `url` is used as the base URL and auto-appends `/api/v1` if missing.
- Cribl.Cloud URLs (ending in `.cribl.cloud`) require `client_id`/`client_secret`.
- On-prem URLs ultimately require a resolved `username`/`password`, but `username` defaults to the local macOS user and
  `password` defaults to the configured `keychain_name` from `[defaults]` or the server section before per-server env
  fallbacks such as `GOLDEN_OAK_PASS`. If `keychain_name` is omitted, the macOS Keychain service defaults to
  `snc-cribl-mcp:<server-name>`.
- `${VAR}` placeholders in `config.toml` expand using `.env` or environment variables and take precedence when set
  explicitly.
- Logging remains controlled via the `LOG_LEVEL` environment variable.
- `[defaults].manifest_root` (or `SNC_CRIBL_MANIFEST_ROOT`) selects the safe YAML manifest root. `SNC_CRIBL_STATE_DATABASE` overrides the default `.snc-cribl-mcp/state.sqlite3` durable job/plan/receipt database.

## File Locations

When you need to find something:

- **Tool definitions**: `src/snc_cribl_mcp/tools/*.py` (list tools are `list_*.py`; non-list tools include `packs.py`, `edge_info.py`, `leader_overview.py`, `group_sync.py`, `config_manifest.py`, `version_control.py`, `system_settings.py`, `users.py`, `get_config_objects.py`, `copy_resource_config.py`, `validate_config_objects.py`, `validate_resource_sync.py`)
- **API logic**: `src/snc_cribl_mcp/operations/*.py`
- **Pydantic models**: `src/snc_cribl_mcp/models/`
- **Tests**: `tests/unit/test_*.py`

## Manifest operational controls

- `get_config_deployment_job` long-polls active jobs using `[defaults].job_poll_interval_seconds` (60 by default), overridden by `SNC_CRIBL_JOB_POLL_INTERVAL_SECONDS` or per-call `wait_seconds` (0-300). Completion returns early; 0 is immediate. Set the client tool timeout above the wait and avoid ten-second polling loops.
- `get_manifest_git_status` reads all target Leaders and selected groups/fleets (including affected descendants) with bounded concurrency and partial errors. It excludes the source and never expands a mappings-only manifest to unrelated fleets.
- Ordinary `local/cribl/groups.yml` changes are ignored for clean/dirty status and uncommitted-change blockers. Conflicts remain visible. Complete receipt and mutation-diff guards are preserved.
- `commit_and_deploy_manifest` and `commit_and_deploy_all` default to `push=true` and share one fixed order per Leader: commit the selected groups/fleets (plus affected Edge descendants), deploy each at its own commit, commit the Leader, push. `push=false` skips the push. The Leader commit and the push close every run, including after a partial failure. Report one `leader_commit` and one `push` outcome per Leader; never claim node convergence or independently verified remote sync.
