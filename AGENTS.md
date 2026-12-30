# SNC Cribl MCP

MCP server providing tools to query Cribl Stream and Edge deployments. Uses FastMCP 4 and the cribl-control-plane SDK.

> **For Claude Code users:** See `CLAUDE.md` for detailed guidance on architecture decisions, workflows, and patterns.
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

# Offline Cribl API release review (see README, Reviewing Cribl API changes)
uv run python -m scripts.cribl_spec_diff --history 10
uv run python -m scripts.cribl_spec_diff --since-report docs/last-reviewed.json --markdown docs/next.md --json docs/next.json
# For a first review, replace --since-report and its path with --base <last-reviewed-spec-commit>.
# Inspect the suggested callers and tests, including coverage gaps. Keep scripts/cribl_spec_diff/impact.py in sync with routes.

# Testing (run in this order before committing)
uv run pytest                              # all tests
uv run pytest tests/unit/test_server.py   # single file
uv run pytest --cov=src/snc_cribl_mcp     # with coverage report
# Note: pytest is configured with --cov-fail-under=80, so `uv run pytest`
# FAILS if total coverage drops below 80% (it is a gate, not just a report).

# Quality (run all before committing)
uv run ruff format                         # format first
uv run ruff check --fix                    # then fix lint issues
uv run ty check                            # then type check
uv run python scripts/check_dead_code.py   # AST reachability gate (also run by uv run pytest)
# pyproject's ruff `ignore` uses rule names, not codes; after a ruff upgrade, check them for renames (0.17 renamed 12).
# Ruff `flake8-tidy-imports` bans `from __future__ import annotations` (`pyproject.toml` banned-api) because Python 3.15+ evaluates annotations lazily by default (PEP 649 / PEP 749).
# `scripts/check_dead_code.py` walks `src/snc_cribl_mcp/` from `snc_cribl_mcp.server:main` without importing or scanning `tests/`; any orphaned module, unreachable top-level function, class, type alias, variable, or unused `__all__` re-export fails `uv run pytest` unless allowlisted in `TEST_HOOK_ALLOWLIST`.
```

## Architecture Decisions

**Why three layers?**

- **Client** (`client/`): Isolates authentication complexity, token refresh, and shared event-loop-scoped `httpx.AsyncClient` pooling (`client/http_pool.py`)
- **Operations** (`operations/`): Contains all Cribl API logic; makes testing easier. Route direct JSON HTTP calls through `direct_request_json` and `request_resolved_json` (`operations/common.py`) so they reuse the SDK-owned `httpx.AsyncClient` with bearer auth headers and configured timeouts.
- **Tools** (`tools/`): Thin wrappers that register MCP tools; keeps FastMCP coupling minimal. Resolve per-request dependencies with `resolve_tool_deps_async` (`tools/common.py`) and `CriblConfig.resolve_async` (`config.py`) so config file reads, local username lookup, and OS keyring IPC run off the event loop via `asyncio.to_thread`.

**Why two collection patterns?**

- `collect_items_via_sdk`: Use when SDK method exists and returns complete data
- `collect_items_via_http`: Use when SDK method is missing OR when SDK validation drops fields

**Pydantic model policies:**

- Use `extra="forbid"` on strict schema models (`ManifestSource`, `ManifestContent`, `ManifestOptions`, and `ConfigManifest` in `models/config_manifest.py`, and `EdgeFleet` in `models/edge_fleet.py`) so invalid or unknown fields fail fast.
- Use `extra="ignore"` on internal configuration and wrapper models (`CriblConfig` explicitly in `config.py`, and `LoadedConfigManifest` and `ConfigResponse` by default).
- Use `ConfigJSON` (`RootModel[dict[str, Any]]` in `operations/lossless_api.py`) for raw Cribl API payloads where arbitrary fields and explicit `null` values must be preserved losslessly without generated SDK model coercion.

**Per-group scoping:**

- Distributed Cribl requires `/m/{group_id}/` in URLs
- Always pass `server_url=f"{base}/m/{group_id}"` to SDK client factory
- Pack tools support both leader-level and distributed use. When `group` is provided, resolve it against the requested `product` (`stream` or `edge`) and pass `server_url=f"{base}/m/{resolved_group_id}"` to the SDK Pack methods.
- `get_pack` returns Pack metadata and bounded summaries of sources, destinations, pipelines, routes, and knowledge. Use a concrete `kind` with `object_id` and `detail` to inspect one object. Use `cursor` and `limit` only with concrete section or category kinds. Keep parent system settings and deprecated AppScope configs out of Pack requests.
- Prefer SDK Pack subresources for `sources`, `destinations`, and `routes`. Use read-only direct HTTP against `/p/{pack}/...` for Pack knowledge categories missing from the installed SDK.
- Pack uploads and remote installs enforce `PackSecurityPolicy` (`operations/packs.py`): local `.crbl` uploads must stay inside `pack_upload_dir`, stay within `max_pack_upload_bytes`, and reject symlinks (`lstat` plus `O_NOFOLLOW`). Remote HTTPS Pack downloads resolve and validate allowlisted hosts/IPs via `_resolve_pinned_download_target`, connect to the pinned IP with explicit `Host` and `sni_hostname`, and reject redirects.
- SDK 0.14 list responses can wrap counted payloads under `result`; exhaust `next()` through the shared pagination helper for top-level Packs, Pack subresources, nodes, groups, and version-control target discovery.
- SDK 0.14–0.15 have incomplete schemas that can discard nested or newer fields (for example, `local_search_datatype_schema_mapper` in pipelines, and OpenTelemetry input or Cribl Lake output fields on regular connectors). Keep group and Pack pipeline reads and pipeline writes on `operations/pipeline_api.py`, and keep regular group source (`/system/inputs`) and destination (`/system/outputs`) reads and writes on `operations/lossless_api.py` (`CONNECTOR_ENDPOINTS`, `collect_connectors`, `request_config`), using the SDK-owned HTTP client (backed by the shared event-loop-scoped `httpx.AsyncClient` pool in `client/http_pool.py`) and bearer security. Preserve every page, arbitrary fields, and explicit null values; do not restore generated serialization without round-trip contract tests. Saved collector jobs (`/lib/jobs`) and Pack source/destination subresources remain on SDK methods.
- SDK 0.14–0.15 fix the routing-table id inside their request models (`routes.get_async()` takes no `id`, `update_async` has no `id_param` and its `id` argument only sets the body field, `append_async` has no `id`), and the route-group model has no `disabled` field. Keep routes on the direct HTTP transport in `operations/resource_actions.py` (`GET`/`PATCH /m/{group}/routes/default`, `POST .../routes/default/append`): a routes update replaces the whole table, so an SDK round trip silently re-enables a disabled route group. Route comparison treats absent `comments`/`groups` as empty and compares every other stored field. `list_routes`, `get_config_objects`, and `cribl://routes` read the same endpoint through `collect_items_via_http`, so `collect_product_routes` takes `security` like the breaker, lookup, and variable collectors.
- SDK `versions.commits.push_async` returns `CountedString` with string items. Successful completion of the SDK call signals push success; preserve raised errors and discard the unused raw output without model-item serialization.
- Manifest/all-target and standalone pushes return one post-push API status observation separately from mutation success. Cached ahead counts or failed observations do not trigger retries or imply push failure. `remote_sync_verified=false` reflects that this is not an independent remote check.
- The `cribl-control-plane` SDK is a Preview feature, and generated minor releases can contain breaking model and response changes. `pyproject.toml` allows `>=0.15.0` (`uv.lock` is gitignored, so that floor is the only committed pin); when the SDK moves to a new minor line, give it the same contract and live-tool validation pass before relying on it.

**Consolidated config object tooling:**

- `get_config_objects` is the preferred read path for broad queries because it returns bounded summaries, cursors, and optional dependency references.
- `get_leader_overview` is the compact operational summary path for leader health, Cribl version, Stream/Edge node counts, active groups/fleets, and source/destination runtime status. It retries transient per-group status reads with bounded backoff and distinguishes exhausted transient failures from permanent errors. It uses SDK surfaces where available and direct `/system/info` HTTP only for leader version until the Python SDK exposes that endpoint.
- `validate_config_objects` wraps the existing sync validation path with semantic comparison so environment identity differences are visible but non-blocking. Group-scoped reads explicitly report `config_scope: effective`; semantic counts split true missing objects from response-limited `not_evaluated` objects.
- Keep using SDK-backed collectors when available (including saved collector jobs and Pack source/destination subresources); use `operations/lossless_api.py` for regular group sources and destinations, `operations/pipeline_api.py` for group and Pack pipelines, and direct HTTP collectors for unsupported SDK endpoints such as breakers, lookups, and variables, and for routes, where the SDK model drops a stored field. Shared HTTP connections flow through the event-loop-scoped `httpx.AsyncClient` pool in `client/http_pool.py`.
- Semantic validation should preserve target-local identity values such as hostnames, endpoint server lists, generated IDs, credential references, and volatile metadata.

**Cross-leader mutation workflows:**

- `sync_user` can create or replicate local users. Cribl user reads do not expose passwords, so creation requires an explicit `password`, a `password_env`, or one of the tool's `.env`/environment fallback names. Never return password values in tool responses.
- `copy_resource_config`, `validate_resource_sync`, and `validate_config_objects` support item ID subset selection with `item_pattern` wildcard boolean expressions such as `oodp-* but not oodp-source-*`, `item_regex`, explicit exclude filters, and `case_sensitive`. Copy calls default to `dry_run=true`; execute only by returning the exact `plan_sha256` as `expected_plan_sha256` with `dry_run=false`. Semantically identical targets are skipped, and real copy updates report bounded added/changed/removed config paths so SDK key-order normalization does not obscure review.
- `replicate_group_config` and `validate_group_config` are the high-level group/fleet workflows. They cover group/fleet settings plus variables, breakers, lookups, destinations, pipelines, sources, and routes.
- `replicate_system_settings` and `validate_system_settings` operate on global Cribl system settings from the Global Settings page. They intentionally use direct `/system/settings/conf` HTTP because the installed SDK can reject valid live payloads where disabled SSL settings omit certificate fields.
- `create_edge_fleet` creates Edge fleets/subfleets using typed creation fields; `inherits` is an exact parent ID. `replicate_fleet_mapping_ruleset` and manifests use the Leader's `fleet_mapping_path` for GET, POST create, and PATCH update. It defaults to `/fleet-mappings`. Only use `/admin/products/edge/mappings` when configured. Include the target path in the reviewed guard and never retry a failed request on another route. Preserve rule order and target activation and create inactive copies. Both default to dry-run, require the reviewed hash, and execute in durable jobs. Schema-1 manifests support `fleets` declarations and `fleet_mappings` IDs. Apply fleets before content and mappings last. Guard complete Leader-file diffs in receipts. Manifest commit/deploy follows the shared groups-first workflow: commit and deploy the selected fleets at their own commits, then commit the reviewed Leader-level files and push. Mappings-only manifests must never deploy unrelated fleets.
- Fleet declarations support `isSearch` and `streamtags`; preserve false/empty values and reject deployment state such as `configVersion` and `lookupDeployments`. For same-intent manifest retries, pin the prior receipt in the reviewed plan and revalidate full diffs, missing fleets, and target-local versions. Only receipt-created parents may bypass undeployed-state blockers. External ancestors and unsafe Git state remain blockers even when receipt diffs match.
- Schema-1 YAML manifests live beneath the configured `manifest_root`, contain only configured leader names and explicit group/kind/item IDs, and reject aliases, duplicate keys, unknown fields, path escapes, and arbitrary inline resource payloads (typed fleet declarations are supported). `write_manifest` closes the sandboxed-agent authoring loop with validate-before-write and explicit overwrite protection; `delete_manifest` provides digest-guarded cleanup. Replication plans include bounded item identities per action and dependency-aware order. `replicate_config_manifest` snapshots the source once, uses manifest concurrency unless explicitly overridden, reports item-level work and revalidation counters, distinguishes skips from failures, and emits a durable apply receipt. `check_manifest_receipt_validity` detects stale receipts without mutation. `validate_config_manifest` ignores identity-only drift, splits create/update/noop counts, and pages difference or all-item detail. `commit_and_deploy_manifest` requires the receipt, commits and deploys only manifest groups plus affected Edge descendants, then commits the reviewed Leader-level files, applies drift skip policy to Leader blockers, and reports fleet-level progress.
- Git diff reads enforce a local total line budget plus a 256 KB/100-file response cap; `line_offset` follows `diff_page.next_line_offset`. Full hashes and summaries are computed before clipping. `get_leader_git_diff` accepts an explicit Leader `filename`.
- `commit_leader_config` requires explicit individual Leader `files`, defaults to dry-run and no push, and guards complete selected-file diffs plus Git state. Never pass an empty or omitted file list to a Leader commit.
- Standalone `commit_and_deploy_all` jobs report durable fleet progress and Leader/fleet detail. Terminal `completed` includes success, noop, failed and skipped fleets; check outcome counters and `leaders_failed`. Preserve the manifest callback contract of one terminal report per fleet.
- Version-control mutations always default to a dry-run. Execute only by returning the plan's exact `plan_sha256` as `expected_plan_sha256`; the implementation recomputes the plan and rejects state drift.
- Mutation executions run in a worker-thread job and return immediately with a `job_id`; poll `get_config_deployment_job` for the bounded final result or request one target's detail. Jobs and resumable request metadata are persisted in SQLite via `SqliteConnectionLifecycle` (`operations/sqlite_state.py`), which enforces WAL mode, POSIX `0o700` state-directory and `0o600` DB/WAL/SHM file permissions, and `weakref.finalize` cleanup while state stores offload SQLite I/O via `asyncio.to_thread`. Jobs are restored as `interrupted` after a process restart, retained in a bounded registry, and serialized per configured server.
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

## Error Handling Patterns

**SDK validation errors** (when API response doesn't match SDK schema):

- Caught in `collect_items_via_sdk()` and `collect_items_via_http()`
- Returns structured dict with `status: "validation_error"`, affected object info
- Repeated field/cause pairs are collapsed into one entry with `occurrence_count`
- Leader overview can recover raw counted node items while retaining compact schema warnings
- Never raises to caller; always returns gracefully

**Secret redaction** (`operations/redaction.py`):

- Use `is_sensitive_field_name`, `redact_sensitive_text`, `redact_sensitive_values`, and `sanitize_persisted_payload` to strip bearer tokens, auth headers, URL credentials, raw HTTP bodies, and secret config fields from tool responses and SQLite state before persistence or reload.

**Exception sanitization** (`operations/validation_errors.py`, `operations/common.py`):

- Format surfaced exceptions through `sanitize_exception_message` (`operations/validation_errors.py`), `exception_detail`, and `build_bounded_error_payload` (`operations/common.py`) so SDK/Pydantic validation errors omit raw `input_value` dumps, HTTP errors return bounded status summaries with redacted JSON bodies only, and errors never leak raw secrets.

**Sensitive Leader path blocking** (`operations/version_control.py`):

- `_is_sensitive_leader_path` (enforced by `validate_leader_diff_filename`) blocks Leader Git diffs targeting `local/cribl/auth`, `local/cribl/auth/...`, `local/cribl/secrets*`, `local/cribl/git.yml`, or `.pem`/`.key`/`.p12`/`.pfx`/`.jks` files.

## Testing Patterns

- Never make real HTTP calls in tests
- `MagicMock`/`AsyncMock` SDK clients accept any keyword argument, so they cannot see a generated SDK release rename or drop one. Cover SDK-backed call paths with a contract test that autospecs the installed SDK component (`create_autospec(client.<component>)`), as `test_resource_actions.py` does for the generic CRUD layer.

## Manifest operational controls

- `get_config_deployment_job` long-polls active jobs using `[defaults].job_poll_interval_seconds` (60 by default), overridden by `SNC_CRIBL_JOB_POLL_INTERVAL_SECONDS` or per-call `wait_seconds` (0-300). Completion returns early; 0 is immediate. Set the client tool timeout above the wait and avoid ten-second polling loops.
- `get_manifest_git_status` reads all target Leaders and selected groups/fleets (including affected descendants) with bounded concurrency and partial errors. It excludes the source and never expands a mappings-only manifest to unrelated fleets.
- Ordinary `local/cribl/groups.yml` changes are ignored for clean/dirty status and uncommitted-change blockers. Conflicts remain visible. Complete receipt and mutation-diff guards are preserved.
- `commit_and_deploy_manifest` and `commit_and_deploy_all` default to `push=true` and share one fixed order per Leader: commit the selected groups/fleets (plus affected Edge descendants), deploy each at its own commit, commit the Leader, push. `push=false` skips the push. The Leader commit and the push close every run, including after a partial failure. Report one `leader_commit` and one `push` outcome per Leader; never claim node convergence or independently verified remote sync.
