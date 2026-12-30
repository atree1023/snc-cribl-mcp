# Changelog

All notable changes to snc-cribl-mcp will be documented in this file.

## In Progress

### Cribl API review, Packs, and Edge mappings — 2026-12-30

- Added an offline OpenAPI comparison with Markdown and JSON reports, affected MCP tools and tests, and optional exit checks. The comparison follows exact reference fragments and flags tighter request constraints.
- Removed `settings`, all `settings.*` kinds, and `knowledge.appscope_configs` from `get_pack`. Pack summaries no longer include `sections.settings`. Pack metadata and the global system settings tools remain available.
- Added per-Leader `fleet_mapping_path` support for `/admin/products/edge/mappings` across standalone replication and manifests. The default remains `/fleet-mappings`. Review a fresh plan before applying mapping changes after this update.

### Cross-Leader validation, copies and deployment jobs — 2026-12-21

- Preserved target deployment and provisioning state on group and fleet updates. Regular source and destination reads and writes now preserve settings omitted by the generated SDK, including OpenTelemetry and Cribl Lake options.
- Compared lookup files by content and portable metadata throughout validation, planning, drift detection and post-write checks. Filtered selections download only the files they need, with bounded concurrency.
- Counted all semantic differences even when the preview fills up. Validation now reports incomplete evaluation when the response budget removes required payloads.
- Scoped Git summaries, digests and diff pages to the exact filename, including renames and deletions. Mapping-only plans can assess default rulesets before a file exists. Incomplete Git evidence and missing changes after a mapping write block manifest receipts.
- Serialized jobs by configured Leader name across omitted and case-variant selectors. Worker loops close their HTTP clients on success and failure.
- Reused group resolution within each whole-group validation and capped overview status requests across products and pages.

### Manifest operations — 2026-12-05

- Added configurable deployment-job long polling: a 60-second default, configuration/environment overrides, per-call `wait_seconds`, and early completion without cancelling background work.
- Added `get_manifest_git_status` to read target Leader and selected group/fleet status with bounded concurrency in one call.
- Excluded ordinary Leader `groups.yml` edits from clean/dirty status and uncommitted-change blockers while retaining conflicts and complete mutation guards.
- Remote push now defaults to enabled for `commit_and_deploy_manifest`.

### Commit/deploy consistency — 2026-12-05

- Fixed commit/deploy workflows leaving Leaders inconsistent. `commit_and_deploy_all` and `commit_and_deploy_manifest` now share one fixed order: commit each selected group/fleet, deploy each at its own commit, commit the Leader, push. The earlier leader-first manifest flow deployed the 40-character hash of a global Leader commit, which never equals a group's 7-character `git.commit`, so groups reported a pending deployment forever; it also committed unrelated groups' edits without deploying them.
- Versions are now compared hash-prefix aware, so a group already deployed at the full form of its commit hash reads as in sync and heals on the next deployment.
- The closing Leader commit holds `local/cribl/groups.yml` plus every pending Leader-level file reviewed in the plan, always with an explicit file list and never a group file. Leader files that change after review are left uncommitted and reported as `leader_commit.left_pending`.
- The Leader commit and push now close every run, including after a partial failure, and a stale `groups.yml` is committed even when nothing needs deploying. Results report one `leader_commit` and one `push` outcome; `initial_*`, `final_*`, `provisioning_leader_commit`, and `initial_push_summary` are gone.
- `commit_and_deploy_all` now defaults to `push=true`; a Leader without a Git remote blocks at plan time unless `push=false`.
- Fixed `commit_leader_config` blocking an untracked Leader file with a misleading rename message: Cribl answers a filename-filtered diff for an untracked file with unrelated tracked files as well.
- Fixed `get_manifest_git_status` failing with "inherits from unknown fleet" when a manifest selects a subfleet without its parent.
- Fixed `get_config_objects` reading every group and fleet before filtering: `group_id` now restricts collection to that group or fleet.

### Route replication — 2026-12-05

- Fixed routes failing with `RoutesSDK.get_async() got an unexpected keyword argument 'id'` in `copy_resource_config` (at `inspect_target`), `replicate_group_config`, `validate_config_manifest`, and `replicate_config_manifest`. SDK 0.14 fixes the routing-table id inside its request models, so the generic `id` and `id_param` arguments no longer bind; route updates and appends carried the same mismatch behind the failing read.
- Routes are now read, replaced, and appended over direct HTTP, like pipelines. The SDK's route-group model has no `disabled` field, so a round trip through it silently re-enabled a disabled route group on the target and hid that difference from validation. Validation and copy plans now compare every stored routing-table field.
- `list_routes`, `get_config_objects`, and the `cribl://routes` resource read the routing table over the same direct HTTP path and now show whether a route group is disabled. Output is unchanged for tables without route groups.
- Added contract tests that run the generic create, read, update, delete, and deploy paths for groups, sources, and destinations against the installed SDK's real method signatures. Plain mocks accept any keyword argument and could not detect this drift.

### Dependency compatibility — 2026-12-05

- Validated FastMCP 4.2.7, cribl-control-plane 0.14.0, Python 3.15.2, Astral ty 1.2.0, and Ruff 0.17.6.
- Preserved pipeline function JSON through group and Pack reads and pipeline writes. SDK 0.14's incomplete function models could silently discard nested configuration. Pipeline review digests now preserve explicit nulls as well.
- Replaced Pyright guidance and suppressions with ty-compatible checks, runtime type narrowing, and explicit test-double annotations. Both source and tests are checked; warnings fail the check.
- Rejected malformed OAuth token responses and non-string group IDs. Isolated retry-sleep mocks from the global asyncio clock.
- Exercised MCP resources through the public client API and added actual SDK HTTP contracts for new LiteLLM and Elastic Serverless connectors.
- Documented Ruff exceptions for concise docstrings and test callbacks, with complexity exceptions limited to existing orchestration modules.
- See [the dependency review](docs/dependency-review-2026-12-05.md) for validation results and boundaries.

### Added

- Added Git status and deployed/pending diff inspection for Stream worker groups and Edge fleets/subfleets.
- Added dry-run-protected group/fleet commit, explicit-version deploy, combined commit/deploy, parent-first deploy-all, and configured-remote push workflows.
- Added plan-digest drift checks, conflict/remote preflights, Leader deployment-metadata commits, partial-failure reporting, and rollout status reporting.
- Added `get_config_deployment_job` for polling non-blocking commit, deployment, and Git push executions.
- Added content-addressed dry-run plans and exact-plan confirmation to `copy_resource_config`; the exposed tool now defaults to `dry_run=true`.

### Fixed

- Bounded large-change review responses to one 25-path preview while retaining complete changed-path and pending-diff digests.
- Removed duplicate changed-path arrays, full reviewed plans, and raw SDK commit/deployment payloads from mutation results.
- Isolated mutation jobs from the MCP event loop and serialized them per configured server so long deployments do not block status and diff tools.
- Updated minimal group listing for the current SDK's counted response wrapper.
- Restored SDK 0.11 group, group-scoped object, Pack, leader-summary, and Git-status reads by normalizing `response.result` wrappers while rejecting unknown response shapes instead of returning silent empty results.
- Applied SDK 0.11 pagination to Pack inventories and version-control target discovery, and consolidated node pagination on the shared strict response normalizer.
- Documented the SDK 0.11 Pack `with_=collectors` expansion so callers can retrieve Pack collector counts without follow-up requests.
- Initially constrained the Preview SDK to the 0.11 compatibility line; the current dependency baseline has been revalidated at 0.14.0.
- Preserved non-empty network error details and removed runtime-only status timestamps from config drift checks.
- Collapsed repeated SDK schema failures into counted error entries so one invalid field across many nodes no longer repeats large `actual_value` payloads.
- Recovered raw node inventory for leader overview when the generated SDK rejects otherwise usable node responses, and recognized SDK snake_case group counts and name-based fleet associations.
- Made `get_config_objects.selector` honor case-insensitive shell wildcards instead of treating `*`, `?`, and character classes as literal text.
- Aligned batch `copy_resource_config(validate_after=true)` with collection validation by comparing source and target list representations after writes.
- Corrected commit audit line counts by sourcing insertions and deletions from the reviewed pre-commit diff instead of the unreliable SDK 0.11 commit summary.
- Marked clean Edge descendants as `deploy_inherited` when an ancestor commit will change their effective configuration, so dry-run target counts reflect deployment blast radius.
- Prevented semantically identical copy updates, including SDK-only YAML key-order normalization, and added bounded added/changed/removed path summaries for real updates.
- Kept `local_changes`, `changed_count`, changed paths, and `clean` coherent by deriving them from one scoped Git-status snapshot.

### Tests

- Added focused unit coverage for Git state serialization, deployed diffs, plan drift, targeted and all-target workflows, Edge inheritance ordering, partial failures, push preflights, and MCP wrappers.
- Added 107-file response-size regression coverage plus blocking-worker, polling, failure, and per-server job serialization tests.
- Added SDK 0.11 wrapper regressions, copy-plan drift-gate coverage, and live plan/execute/validate/cleanup testing against two local Cribl 4.19.2 leaders.
- Ran 58 safe MCP tool calls across both local leaders plus a temporary empty-Pack install/list/get/delete cleanup workflow.
- Added regressions for all four Issue #20 findings and completed a temporary disabled-source plan/copy/inline-validate/standalone-validate/delete workflow across both local leaders.
- Added multi-target deletion-count, inherited-deploy planning, semantic copy-review, no-op key-order, and coherent Git-status regressions for Issue #21.

## [0.3.0] - 2026-05-22

### Added

- Added cross-leader resource copy and validation tools for groups, sources, destinations, pipelines, routes, breakers, lookups, and variables.
- Added consolidated config-object tooling with bounded summaries, cursor-based follow-up reads, optional full payloads, dependency references, and semantic cross-leader validation.
- Added on-prem credential resolution through the local macOS user, macOS Keychain, and per-server environment-variable fallbacks, including configurable `keychain_name` support.
- Added Cribl Pack management tools for listing, inspecting, installing, uploading, updating, and deleting Packs, including distributed group/fleet scoping.
- Expanded `get_pack` into a bounded Pack inspection surface with drill-down support for sources, destinations, pipelines, routes, knowledge categories, and settings categories.
- Added variable discovery, local-user synchronization, full worker-group/fleet replication and validation, and global system-settings replication and validation tools.
- Added local Cribl SDK, API authentication, Cribl product, and FastMCP documentation references for future implementation work.

### Changed

- Refactored pipeline collection to use SDK methods and updated the related test surface.
- Updated the FastMCP integration for 3.x compatibility and constrained the dependency below FastMCP 4.
- Updated the Cribl Control Plane SDK dependency and improved collector/source handling, counted-list response handling, and product-error filtering.
- Improved cross-leader sync behavior for target group resolution, lookup content hydration, no-op update skipping, and environment-identity-aware semantic comparison.
- Reworked repository documentation and examples around local API specs, SDK usage, and agent development guidance.

### Security

- Hardened token caching with secure credential fingerprinting and clearer expired-cache-token failures.
- Improved validation-error redaction for sensitive field names and values.
- Documented the cleartext transport risk for local-user password sync against `http://` on-prem leaders.

### Tests

- Expanded unit coverage across config loading, token management, client security setup, variables, Packs, resource actions, semantic diffing, user sync, group sync, system settings, validation errors, and workflow tool wrappers.

## [0.2.0] - 2026-01-01

### Added

- Now supports both on-prem and cloud authentication using OAuth.
- Added support for multiple leaders. Configure the list of leaders in config.toml and specify the name in the prompt.

## [0.1.1] - 2026-01-27

### Added

- **`pipeline_id` filter for `list_pipelines` tool** — Optional parameter to fetch a specific pipeline by ID instead of all pipelines. When provided, queries `/m/{group}/pipelines/{pipeline_id}` per group and gracefully handles 404s for groups that don't have that pipeline.

### Changed

- `HttpCollectionContext` now supports an optional `item_id` field for single-item fetches
- `generic_list_tool` accepts `collector_kwargs` for forwarding extra parameters to collectors
- Improved 404 error messages to distinguish between "endpoint not found" and "item not found"

## [0.1.0] - 2025-11-27

### Added

- Initial release
- **MCP Tools:**
  - `list_groups` — List all worker groups for Stream and Edge products
  - `list_pipelines` — List configured pipelines with full function configuration
  - `list_routes` — List routing rules across all groups
  - `list_sources` — List data sources including collectors
  - `list_destinations` — List output destinations
  - `list_breakers` — List event breaker rulesets
  - `list_lookups` — List lookup tables
- OAuth2 client credentials authentication with automatic token refresh
- Support for both Cribl Stream and Cribl Edge products
- HTTP-based collection for pipelines, breakers, and lookups to preserve full function config (SDK limitation workaround)
- Comprehensive error handling with graceful degradation for unavailable products
