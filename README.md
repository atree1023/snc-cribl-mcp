# SNC Cribl MCP

[![Python](https://img.shields.io/badge/python-3.15+-blue.svg)](https://www.python.org/downloads/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![uv](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json)](https://github.com/astral-sh/uv)
[![ty](https://img.shields.io/badge/type%20checker-ty-blue)](https://docs.astral.sh/ty/)
[![License: MIT-0](https://img.shields.io/badge/License-MIT--0-green.svg)](https://opensource.org/licenses/MIT-0)

A Model Context Protocol (MCP) server that provides tools for querying Cribl deployments.

![SNC Cribl MCP Architecture](assets/explorer_map_infographic.png)

## Table of Contents

- [What It Does](#what-it-does)
- [Features](#features)
- [Installation](#installation)
- [Configuration](#configuration)
  - [Local State Permissions, Redaction, and Retention](#local-state-permissions-redaction-and-retention)
  - [Pack Security Policy](#pack-security-policy)
- [Usage](#usage)
  - [Running the MCP Server](#running-the-mcp-server)
  - [Available MCP Tools](#available-mcp-tools)
  - [Example Integration with Claude](#example-integration-with-claude)
- [Project Structure](#project-structure)
- [Development](#development)
- [Authentication](#authentication)
- [Contributing](#contributing)
- [License](#license)
- [Support](#support)

## What It Does

This MCP server connects to Cribl Stream and Edge deployments to retrieve and compare metadata about leaders, worker groups, fleets, sources, destinations, pipelines, routes, variables, and Packs. It also supports targeted cross-leader copy and validation workflows for local users, group/fleet contents, and global system settings so AI assistants can help keep multiple leaders aligned without passing entire configs through context.

The server handles authentication with bearer tokens, manages token refresh automatically, and provides a clean JSON interface for exploring your Cribl infrastructure.

## Features

- **Comprehensive Discovery**: List all worker groups (Stream) and fleets (Edge) in your deployment.
- **Configuration Retrieval**:
  - Retrieve configured sources across all products and groups.
  - Retrieve configured destinations across all products and groups.
  - Retrieve configured pipelines across all products and groups, with full function configuration details.
  - Retrieve configured routes across all products and groups.
  - Retrieve configured event breakers across all products and groups.
  - Retrieve configured lookups across all products and groups.
  - Retrieve configured variables across all products and groups.
- **Pack Management**:
  - List and inspect installed Packs.
  - Install Packs from IDs, previously uploaded Pack files (`upload_pack`, the default safe path once `pack_upload_dir` is configured), or allowlisted `https://` / `git+https://` remote URLs.
  - Upload, upgrade, and uninstall Packs through the cribl-control-plane SDK.
- **Cross-Leader Sync Workflows**:
  - Copy supported resources between configured leaders.
  - Validate whether supported resources are in sync between configured leaders.
  - Resolve different source and target group selectors during copy and validation workflows.
  - Select config subsets by wildcard boolean expressions such as `oodp-* but not oodp-source-*`, regular expressions, and explicit exclude filters.
  - Dry-run copy workflows to inspect matched configs and planned create/update/append/skip actions before writing.
  - Create or replicate local users, using explicit or environment-sourced passwords because Cribl does not return passwords from the API.
  - Replicate and validate complete Stream worker groups or Edge fleets, including group/fleet settings, variables, event breakers, lookups, destinations, pipelines, sources, and routes.
  - Replicate and validate global system settings from the Global Settings page.
  - Validate and persist agent-generated manifests beneath the configured safe root without direct filesystem access.
  - Plan, apply, and semantically validate one strict YAML manifest across many configured leaders with bounded parallelism.
  - Snapshot each manifest source item once, emit per-target drift hashes, and require a durable apply receipt before commit/deploy.
- **Git-Safe Commit and Deployment Workflows**:
  - Inspect Git status and compare the current configuration with either the deployed version or the current group/fleet commit.
  - Commit or deploy one Stream worker group, Edge fleet, or subfleet, including controlled deployment of an existing commit for rollback.
  - Commit and deploy all selected targets, ordering Edge parents before descendants and re-evaluating inherited subfleet changes after each parent commit.
  - Push committed configuration to the Leader's configured Git remote with conflict, behind-branch, and drift preflights.
  - Preview every mutation as a dry-run plan and execute only with the matching plan digest.
  - Run reviewed mutations as non-blocking jobs so status and diff tools remain responsive during long deployments.
  - Persist jobs, progress, per-target failure detail, plans, and receipts in SQLite so interrupted manifest work can resume after restart.
  - Keep review and execution responses bounded with one capped changed-path preview, complete drift digests, and compact final results.
- **Strict Schema Models**: Strict (`extra="forbid"`) Pydantic models for YAML configuration manifests and Edge fleet declarations (`config_manifest.py`, `edge_fleet.py`), paired with shared JSON typing and canonical digest helpers (`json_types.py`).
- **Lossless JSON Transport**: Paginated raw-JSON transport (`lossless_api.py`, `pipeline_api.py`) for pipelines and regular group sources and destinations that preserves arbitrary fields and explicit `null` values omitted by generated SDK models.
- **Response Secret Redaction**: Tool and resource responses recursively replace sensitive configuration fields (passwords, tokens, API keys, auth headers, private keys, and secrets) with `[REDACTED]` so callers never receive live credentials in returned payloads.
- **Graceful Error Handling and Sanitization**: SDK validation errors return structured, user-friendly responses with actionable guidance instead of crashing, collapsing repeated errors with the same field and cause into one counted entry. Centralized SDK and HTTP exception sanitization redacts secrets, omits non-JSON response bodies, strips raw validation input dumps, and bounds error message length.
- **Robust Authentication**: Automatic token management and refresh for customer-managed deployments.
- **FastMCP Integration**: Built with [FastMCP 4.x](https://gofastmcp.com) for easy integration with Claude and other AI assistants.
- **Quality Assurance**: Comprehensive unit test coverage with full typing support.

## Installation

**Prerequisites:**

- Python 3.15 or higher
- [uv](https://github.com/astral-sh/uv) package manager (required)
- Access to a Cribl deployment with valid credentials

The server is designed to run from a source checkout. It reads `config.toml` and optional `.env` values from the checkout root, so keep the checkout in place and point your MCP client at that directory.

**Install from source:**

```bash
git clone https://github.com/atree1023/snc-cribl-mcp.git
cd snc-cribl-mcp

# Optional once the release tag exists:
# git checkout v0.3.0

uv sync
cp config.example.toml config.toml
```

Edit `config.toml` with your Cribl leaders, then verify the server starts:

```bash
uv run snc-cribl-mcp
```

For MCP clients, use the checkout path directly with `uv run --directory`; see [Example Integration with Claude](#example-integration-with-claude).

## Configuration

Create a `config.toml` file in the project root with your Cribl server definitions:

```toml
[defaults]
verify_ssl = true
timeout_ms = 10_000
# Optional; default long-poll interval for get_config_deployment_job (0-300 seconds).
job_poll_interval_seconds = 60
oauth_token_url = "https://login.cribl.cloud/oauth/token"
oauth_audience = "https://api.cribl.cloud"
# Optional; unset defaults to <config dir>/manifests. Relative paths resolve against the working directory.
manifest_root = "manifests"
# Optional for on-prem; defaults to snc-cribl-mcp:<server-name>.
# keychain_name = "shared-cribl-login"
# Pack install/upgrade security policy (can also be overridden per server).
# Custom JavaScript functions in Packs are disabled by default.
# allow_custom_pack_functions = false
# Remote https:// and git+https:// Pack source URLs are denied by default; use
# upload_pack as the default safe path. Configure allowed_pack_source_hosts with
# explicit hostnames, *.domain wildcards, IPs, or CIDRs to permit remote sources.
# allowed_pack_source_hosts = ["artifacts.internal.example", "10.20.0.0/16"]
# Allowed base directory for local .crbl uploads via upload_pack (required before
# local Pack uploads are permitted; symlinks are rejected).
# pack_upload_dir = "packs"
# Maximum local .crbl upload size in bytes (default: 100 MiB).
# max_pack_upload_bytes = 104_857_600

[golden.oak]
url = "http://localhost:19000"
# Optional for on-prem; defaults to your local macOS user.
# username = "admin"
# Optional for on-prem; overrides the default Keychain service name.
# keychain_name = "golden-oak-login"

[cribl.cloud]
url = "https://<workspace>-<org>.cribl.cloud"
client_id = "your-client-id"
client_secret = "${CRIBL_CLOUD_SECRET}"
```

For on-prem servers, omit `password` to use the local credential chain:

1. Use the configured `username`, or default to the locally logged-in macOS user.
2. Read the password from the macOS Keychain via Python `keyring`, using service
   `keychain_name` when configured in `[defaults]` or the server section. If omitted, the service defaults to
   `snc-cribl-mcp:<server-name>` and the resolved username. For `[golden.oak]`, the default service is
   `snc-cribl-mcp:golden.oak`. A server-level `keychain_name` overrides `[defaults]`.
3. Fall back to per-server environment variables loaded from `.env` or your shell. For `[golden.oak]`,
   the resolver checks `SNC_CRIBL_MCP_GOLDEN_OAK_PASSWORD`, `CRIBL_GOLDEN_OAK_PASSWORD`,
   `GOLDEN_OAK_PASSWORD`, then `GOLDEN_OAK_PASS`.

To store a local Keychain password:

```bash
uv run keyring set snc-cribl-mcp:golden.oak "$(whoami)"
```

If you use `${VAR}` placeholders, set the values in a `.env` file (or your shell environment). Explicit
placeholder values still take precedence over keychain lookup and must exist when referenced.

When a tool call omits a server name, the first non-`[defaults]` section in `config.toml` is used.

Logging is still controlled via the `LOG_LEVEL` environment variable (default: `INFO`).
Manifest job state defaults to `.snc-cribl-mcp/state.sqlite3`; set `SNC_CRIBL_STATE_DATABASE` to use another durable
SQLite path. Set `SNC_CRIBL_MANIFEST_ROOT` to override `[defaults].manifest_root`, and set
`SNC_CRIBL_JOB_POLL_INTERVAL_SECONDS` to override `[defaults].job_poll_interval_seconds`. Manifests never expand
environment variables and may only be loaded from the configured root.

### Local State Permissions, Redaction, and Retention

- **SQLite permissions** on POSIX hosts (Linux and macOS) are `0o600` for the database and its `-wal` and `-shm` sidecars. The server keeps its default `.snc-cribl-mcp` directory at `0o700` and uses that mode when creating a directory for `SNC_CRIBL_STATE_DATABASE`. Existing custom directories and directories reached through a symlink retain their permissions.
- **Persisted error redaction:** Upstream error payloads (bearer tokens, authorization headers, secret/password/token key-value pairs, embedded URL credentials, and raw HTTP response bodies) are redacted before writing to `manifest_plans`, `manifest_receipts`, `config_jobs`, and `config_job_target_details`, and are also sanitized on reload when restoring legacy rows across restarts.
- **Retention and optional purge controls:** Terminal deployment jobs (`config_jobs` and `config_job_target_details`) are automatically pruned once the bounded history limit (100 jobs) is exceeded. Manifest plans (`manifest_plans`) and apply receipts (`manifest_receipts`) remain on disk to support drift verification and commit/deploy workflows. To purge older rows or reclaim disk space, stop the MCP server and either delete `.snc-cribl-mcp/state.sqlite3*` for a clean reset or prune by timestamp:

```bash
sqlite3 .snc-cribl-mcp/state.sqlite3 "
  DELETE FROM manifest_plans WHERE created_at < datetime('now', '-30 days');
  DELETE FROM manifest_receipts WHERE created_at < datetime('now', '-30 days');
  DELETE FROM config_job_target_details
    WHERE job_id IN (SELECT job_id FROM config_jobs WHERE submitted_at < datetime('now', '-30 days'));
  DELETE FROM config_jobs WHERE submitted_at < datetime('now', '-30 days');
  VACUUM;
"
```

**Configuration Options:**

| Section                   | Key                           | Description                                                                                                                               | Required |
| :------------------------ | :---------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------- | :------- |
| `[defaults]`              | `verify_ssl`                  | Verify SSL certificates                                                                                                                   | No       |
| `[defaults]`              | `timeout_ms`                  | API request timeout in milliseconds                                                                                                       | No       |
| `[defaults]`              | `job_poll_interval_seconds`   | Default long-poll interval in seconds for `get_config_deployment_job` (default: `60`, range: `0`–`300`)                                   | No       |
| `[defaults]`              | `oauth_token_url`             | OAuth token URL for Cribl.Cloud                                                                                                           | No       |
| `[defaults]`              | `oauth_audience`              | OAuth audience for Cribl.Cloud                                                                                                            | No       |
| `[defaults]`              | `keychain_name`               | Shared macOS Keychain service name for on-prem passwords                                                                                  | No       |
| `[defaults]`              | `manifest_root`               | Safe root for YAML configuration manifests                                                                                                | No       |
| `[defaults]` / `[server]` | `allow_custom_pack_functions` | Allow Packs to install or upgrade custom JavaScript functions (default: `false`; can be overridden per server)                            | No       |
| `[defaults]` / `[server]` | `allowed_pack_source_hosts`   | Allowlist of remote Pack source hostnames, `*.domain` wildcards, IPs, or CIDRs (default: `[]`, denies remote URLs; overridable per server) | No       |
| `[defaults]` / `[server]` | `pack_upload_dir`             | Allowed base directory for local `.crbl` uploads via `upload_pack` (default: unset, rejects local uploads; overridable per server)         | No       |
| `[defaults]` / `[server]` | `max_pack_upload_bytes`       | Maximum local `.crbl` upload size in bytes for `upload_pack` (default: `104_857_600` / 100 MiB; overridable per server)                    | No       |
| `[server]`                | `url`                         | Base URL of your Cribl deployment (auto-appends `/api/v1`)                                                                                | Yes      |
| `[server]`                | `username`                    | On-prem username; defaults to local macOS user                                                                                            | No\*     |
| `[server]`                | `password`                    | On-prem password; defaults to Keychain/env lookup                                                                                         | No\*     |
| `[server]`                | `keychain_name`               | Per-server macOS Keychain service name override                                                                                           | No       |
| `[server]`                | `client_id`                   | Cribl.Cloud client ID                                                                                                                     | Yes\*    |
| `[server]`                | `client_secret`               | Cribl.Cloud client secret                                                                                                                 | Yes\*    |

\*Cribl.Cloud URLs (ending in `.cribl.cloud`) require `client_id`/`client_secret`. On-prem URLs ultimately require a
resolved username/password pair, but the password can come from macOS Keychain or a per-server environment fallback.

### Pack Security Policy

Pack uploads (`upload_pack`), installation (`install_pack`), and upgrades (`update_pack`) enforce a default-deny security policy that can be configured in `[defaults]` and overridden per `[server]` section in `config.toml`:

- **Default-deny remote URLs:** When `allowed_pack_source_hosts` is empty (the default), all remote Pack URLs are rejected. Configure `pack_upload_dir` and use `upload_pack` to upload a local `.crbl` file as the default safe path.
- **Local upload confinement (`upload_pack`):** Local Pack uploads fail closed when `pack_upload_dir` is unset. `file_path` must resolve to a regular `.crbl` file inside `pack_upload_dir` (relative paths resolve against `pack_upload_dir`), symlinks and path traversal are rejected, and file size is capped by `max_pack_upload_bytes` (default: 100 MiB / `104_857_600` bytes).
- **Allowlist entries and validation:** `allowed_pack_source_hosts` accepts a list of exact hostnames, `*.domain` wildcards, IP addresses, or CIDR ranges. Entries are normalized (trimmed, lowercased, trailing `.` removed, deduplicated); blank entries and entries containing schemes (`://`), whitespace, or `@` are rejected.
- **Allowed schemes and credential ban:** Only `https://` and `git+https://` remote URLs (or safe uploaded Pack identifiers) are allowed. Any URL with embedded credentials (such as `user:pass@` or `@` in the authority) is rejected.
- **`localhost` block and `git+https://` matching:** `localhost` and `*.localhost` are blocked, and `git+https://` sources require an explicit hostname or `*.domain` wildcard (or IP literal) match in `allowed_pack_source_hosts` rather than DNS-to-IP/CIDR matching. For `https://` hostnames matched via IP/CIDR allowlist entries, every resolved IP must be allowlisted.
- **Unsafe IP range blocking:** Loopback, link-local, unspecified, multicast, and reserved IP ranges (including IPv4-mapped IPv6 addresses, which are unwrapped before range checks) are blocked even for allowlisted hostnames unless explicitly matched by an IP or CIDR entry in `allowed_pack_source_hosts`.
- **MCP-side fetch and IP pinning for `https://` archives:** Allowlisted `https://` Pack archives resolve DNS once, validate every resolved IP, and pin the download connection to the first validated IP while preserving the `Host` header and TLS `sni_hostname` to prevent DNS rebinding. Downloads run on the MCP server host with redirects disabled (`follow_redirects=False`; HTTP 3xx responses are rejected) and a 50 MiB size cap before being uploaded to Cribl.
- **Custom JavaScript functions opt-in:** Custom JavaScript functions in Packs are disabled by default (`allowCustomFunctions` / `allow_custom_functions` defaults to `false`). Passing `true` is rejected unless `allow_custom_pack_functions = true` is configured in `[defaults]` or the target server section.

## Usage

### Running the MCP Server

Start the server directly:

```bash
uv run snc-cribl-mcp
```

Or using the Python module:

```bash
uv run python -m snc_cribl_mcp.server
```

### Available MCP Tools

The server exposes forty-three MCP tools, and also mirrors the read-oriented data as MCP resources (e.g., `cribl://groups`, `cribl://sources`, `cribl://destinations`, `cribl://pipelines`, `cribl://routes`, `cribl://breakers`, `cribl://lookups`, `cribl://variables`, `cribl://packs`). All tool and resource responses redact sensitive fields to `[REDACTED]` (do not copy redacted placeholders back into Cribl as live secrets), and surfaced SDK and HTTP errors pass through centralized secret-redacted, length-bounded sanitization:

#### `get_leader_overview`

Returns a compact operational overview for a configured Cribl leader. Source and destination status requests share a limit of eight in flight across Stream and Edge, including additional pages. Retry delays free the slot for other requests.

- **Returns:** JSON containing leader health, Cribl version, Stream/Edge aggregate node counts, active worker groups and Edge fleets with node counts, and source/destination runtime health summaries for groups or fleets with nodes. Transient per-group network failures are retried with bounded backoff; exhaustion returns `transient_error`, retry metadata, and a non-empty exception type instead of a permanent `error` with a blank message.

#### `list_groups`

Lists all Stream worker groups and Edge fleets from your Cribl deployment.

- **Returns:** JSON containing groups organized by product (Stream and Edge), with metadata including group IDs, names, descriptions, and configuration.

#### `list_sources`

Lists all configured sources across all groups and products, including both regular sources (from `/system/inputs`) and collector sources (from `/lib/jobs`).

- **Returns:** JSON containing sources organized by product and group, including source IDs, types, and configurations. Collector sources (S3, REST, database, etc.) are merged with regular sources per group.

#### `list_destinations`

Lists all configured destinations across all groups and products.

- **Returns:** JSON containing destinations organized by product and group, including destination IDs, types, and configurations.

#### `list_pipelines`

Lists all configured pipelines across all groups and products.

- **Returns:** JSON containing pipelines organized by product and group, including pipeline IDs, names, and configurations.

#### `list_routes`

Lists all configured routes across all groups and products.

- **Returns:** JSON containing each group's routing table organized by product and group: routes with their IDs, names, filters, destinations, and referenced pipelines, plus route groups (including whether a group is disabled) and comments. Read over direct HTTP so no stored field is dropped.

#### `list_breakers`

Lists all configured event breakers across all groups and products.

- **Returns:** JSON containing event breakers organized by product and group, including ruleset IDs, rules, and configurations.

#### `list_lookups`

Lists all configured lookups across all groups and products.

- **Returns:** JSON containing lookups organized by product and group, including lookup IDs, file info, and configurations.

#### `list_variables`

Lists all configured variables across all groups and products.

- **Returns:** JSON containing variables organized by product and group, including variable IDs and configurations.

#### `list_packs`

Lists installed Packs. Optionally pass `with_="inputs"`, `with_="outputs"`, `with_="collectors"`, or a comma-separated combination to include those counts in the same SDK request. For distributed environments, pass `product="stream"` or `product="edge"` and `group="<group id, name, or description>"` to scope the request to `/m/{group}`.

- **Returns:** JSON containing Pack IDs, sources, versions, metadata, and any requested counts.

#### `get_pack`

Gets an installed Pack by ID. Omit `kind` for Pack metadata and bounded summaries of its sources,
destinations, pipelines, routes, and knowledge. Use the same optional `product` and `group` arguments
as `list_packs` for distributed deployments. Use `validate_system_settings` to compare global settings.

- Set `kind` to `sources`, `destinations`, `pipelines`, or `routes` for a single section.
- Use `knowledge` for all categories, or select `knowledge.breakers`, `knowledge.database_connections`,
  `knowledge.functions`, `knowledge.grok`, `knowledge.hmac_functions`, `knowledge.lookups`,
  `knowledge.parsers`, `knowledge.regexes`, `knowledge.samples`, `knowledge.schemas`, or `knowledge.variables`.
- For a concrete section or category, pass `object_id` to fetch one object or `cursor` and `limit` to
  page the results. Use `detail="full"` for full payloads with sensitive values masked as `[REDACTED]`.

#### `install_pack`

Installs a Pack using the SDK Pack request body as JSON: an `id` for an empty Pack, an uploaded source identifier returned by `upload_pack` (the default safe path once `pack_upload_dir` is configured), or an `https://` / `git+https://` remote URL whose host is allowlisted in `allowed_pack_source_hosts`. Remote URLs are rejected by default unless allowlisted; allowlisted `https://` archives are fetched on the MCP server host without following redirects (up to 50 MiB), blocking unsafe IP ranges and pinning connections to a validated IP (preserving `Host` and TLS `sni_hostname` to prevent DNS rebinding), and uploaded before install, while disallowed schemes and embedded credentials are rejected. `allowCustomFunctions` defaults to `false`, and `true` is rejected unless `allow_custom_pack_functions = true` is configured in `config.toml`. See [Pack Security Policy](#pack-security-policy) for full rules.

- **Returns:** JSON containing installed Pack metadata and any warnings returned by Cribl.
- **Distributed scope:** Supports the same optional `product` and `group` arguments as `list_packs`.

#### `upload_pack`

Uploads a local `.crbl` Pack file and returns the uploaded `source` value to pass to `install_pack` or `update_pack`. This is the default safe path when remote Pack URLs are not allowlisted, and fails closed until `pack_upload_dir` is configured in `config.toml`. `file_path` is resolved on the MCP server host (relative paths resolve against `pack_upload_dir`) and must point to a regular `.crbl` file inside `pack_upload_dir`; symlinks and path traversal are rejected, and uploads are capped by `max_pack_upload_bytes` (default: 100 MiB). See [Pack Security Policy](#pack-security-policy).

- **Returns:** JSON containing the uploaded `source` value to pass to `install_pack` or `update_pack`.
- **Distributed scope:** Supports the same optional `product` and `group` arguments as `list_packs`.

#### `update_pack`

Upgrades an installed Pack from an uploaded source identifier returned by `upload_pack` (the default safe path once `pack_upload_dir` is configured), or an `https://` / `git+https://` remote URL whose host is allowlisted in `allowed_pack_source_hosts`. Remote URLs are rejected by default unless allowlisted; allowlisted `https://` archives are fetched on the MCP server host without following redirects (up to 50 MiB), blocking unsafe IP ranges and pinning connections to a validated IP (preserving `Host` and TLS `sni_hostname` to prevent DNS rebinding), and uploaded before upgrade, while disallowed schemes and embedded credentials are rejected. `allow_custom_functions` defaults to `false`, and `true` is rejected unless `allow_custom_pack_functions = true` is configured in `config.toml`. See [Pack Security Policy](#pack-security-policy) for full rules.

- **Returns:** JSON containing the upgraded Pack metadata.
- **Distributed scope:** Supports the same optional `product` and `group` arguments as `list_packs`.

#### `delete_pack`

Uninstalls an installed Pack by Pack ID.

- **Returns:** JSON containing uninstall metadata returned by Cribl.
- **Distributed scope:** Supports the same optional `product` and `group` arguments as `list_packs`.

#### `get_config_objects`

Queries supported config objects through one bounded read tool: groups, sources, destinations, pipelines, routes, breakers, lookups, and variables.

- **Upstream pagination** for regular sources, destinations and pipelines follows Cribl's `totalCount` even when a page is short. A stalled read or inconsistent offset or total fails the collection. Copy plans report failed target inspections so a partial list cannot turn an existing object into a proposed create.
- **Returns:** Compact summaries by default, including product, group, ID, type, enabled state, optional dependency references, truncation state, and a cursor for follow-up calls. Use `detail="full"` with filters such as `selector`, `product`, and `group_id` to retrieve selected payloads without flooding the MCP response. `product` and `group_id` also narrow what is read from Cribl: a `group_id` query reads only that group or fleet, while `selector`, `cursor`, and `limit` narrow only the response. `selector` is case-insensitive; values containing `*`, `?`, or character classes use shell-style wildcard matching, while other values use substring matching.

#### `validate_config_objects`

Semantically compares groups, sources, destinations, pipelines, routes, breakers, lookups, or variables between two configured leaders.

- **Sensitive fields** are compared before redaction. For example, a change to `auth.disabled` is functional drift even though both `auth` blocks are masked in strict validation payloads. Semantic results include paths and classifications without the field values.
- **Large comparisons** classify every difference in each available pair. `difference_counts` contains the full totals. The preview prioritizes functional changes and shows up to 100 examples per object. `differences_truncated` indicates more examples exist.
- **Completeness** is reported separately in `semantic_evaluation_complete`. Removing payloads or examples to fit the response limit preserves the classification and counts for each evaluated pair. If evaluation is incomplete, check `omitted_item_count` and `semantic_counts.not_evaluated` and retry with a smaller selection.
- **Returns:** Functional validation results that classify differences as blocking functional drift, non-blocking environment identity differences, or volatile metadata differences. Hostnames, endpoint server lists, generated IDs, credential references, and timestamps are reported but do not count as functional drift.
- **Subset matching:** Use `item_pattern`, `item_regex`, `exclude_item_pattern`, `exclude_item_regex`, and `case_sensitive` to validate selected config IDs without first listing every object. `item_pattern` and `exclude_item_pattern` allow up to 4096 characters, 256 tokens, and 32 nesting levels; `item_regex` and `exclude_item_regex` allow up to 256 characters and reject nested quantifiers, overlapping quantified alternations, backreferences, and lookarounds.

#### `copy_resource_config`

Copies groups, sources, destinations, pipelines, routes, breakers, lookups, or variables from one configured leader to another.

- **Group and fleet updates** copy portable settings while preserving target deployment versions, worker counters, lookup deployment state and provisioning details.
- **Regular sources and destinations** preserve configuration JSON, including explicit nulls and fields absent from the generated SDK. Writes omit response-only status, provenance, warnings and inheritance metadata.
- **Lookup comparisons** use portable metadata and the SHA-256 digest of the file bytes. A timestamp change alone does not trigger a copy. The tool applies ID filters before downloading files and uses the same comparison for plan review, drift detection and post-copy validation. Returned payloads omit the file contents.
- **Returns:** Dry-run plans describe would-create, would-update, would-append, skip, unsupported, and failed actions and include a content-addressed `plan_sha256`. Semantically identical targets are skipped without an API write; real updates include bounded added, changed, and removed config-path summaries so YAML key-order normalization cannot hide functional drift. Execution results report the matching `executed_plan_sha256` plus created, updated, appended, skipped, unsupported, and failed items. For group-scoped resources, both responses include the requested selectors and resolved group IDs.
- **Safe execution:** The tool defaults to `dry_run=true`. Review the plan, then pass its exact `plan_sha256` as `expected_plan_sha256` with `dry_run=false`. Source or target config drift causes execution to stop before any write.
- **Subset matching:** Use `item_pattern` for wildcard boolean selectors like `oodp-* but not oodp-source-*`, `item_regex` for regex selectors, and the explicit exclude filters (`exclude_item_pattern`, `exclude_item_regex`) to plan or copy only selected IDs. Enforces the same pattern limits (up to 4096 characters, 256 tokens, and 32 nesting levels) and regex limits (up to 256 characters; nested quantifiers, overlapping quantified alternations, backreferences, and lookarounds are rejected) as `validate_config_objects`.
- **Routes:** The routing table (`item_id` `default`) is read, replaced, or appended as one object over direct HTTP, so route groups (including a disabled group), comments, and every stored route field are preserved. `append_routes=true` adds the source routes to the end of the target table instead of replacing it.
- **Post-copy validation:** Batch copies re-list the target scope after all writes and compare the same list representation used by `validate_resource_sync` and `validate_config_objects`, avoiding false drift from list-versus-detail response differences.

#### `validate_resource_sync`

Compares groups, sources, destinations, pipelines, routes, breakers, lookups, or variables between two configured leaders.

- **Returns:** JSON describing whether the selected item or scope is in sync, along with per-item status and differing paths. For group-scoped resources, the response includes both the requested source and target group selectors and the resolved group IDs used on each leader.
- **Subset matching:** Use the same `item_pattern`, `item_regex`, exclude filters, and `case_sensitive` controls—and the same pattern (4096 characters, 256 tokens, 32 nesting levels) and regex (256 characters; rejects nested quantifiers, overlapping quantified alternations, backreferences, and lookarounds) limits—as `copy_resource_config`.

#### `sync_user`

Creates or replicates a local Cribl user on a target leader. When `source_server` is provided, profile fields and roles are copied from the source leader.

- **Password handling:** Cribl does not return user passwords from the API, so pass `password`, pass an allowlisted `password_env`, or provide one of the automatic `.env`/environment fallbacks (`SNC_CRIBL_MCP_USER_<TARGET_SERVER>_<USERNAME>_PASSWORD`, `CRIBL_USER_<TARGET_SERVER>_<USERNAME>_PASSWORD`, `SNC_CRIBL_MCP_USER_<USERNAME>_PASSWORD`, or `CRIBL_USER_<USERNAME>_PASSWORD`). Explicit `password_env` values are restricted to uppercase allowlisted names matching `SNC_CRIBL_MCP_USER_*_PASSWORD` or `CRIBL_USER_*_PASSWORD`; any other environment variable name is rejected before lookup.
- **Transport note:** For on-prem leaders configured with `http://` URLs, password create/update requests are sent over cleartext HTTP. Use HTTPS for production user sync.
- **Returns:** JSON describing whether the target user was created, updated, skipped, or validated. Password values are never returned.

#### `replicate_group_config`

Replicates a complete Stream worker group or Edge fleet between configured leaders.

- **Includes:** Group/fleet settings plus variables, event breakers, lookups, destinations, pipelines, sources, and routes by default.
- **Returns:** JSON describing each replicated section and optional post-copy validation.

#### `validate_group_config`

Validates a complete Stream worker group or Edge fleet between configured leaders. Each validation resolves the source and target selectors once and reuses them across content sections. A later validation or copy resolves them again.

- **Returns:** JSON with group/fleet setting status and per-section sync status for variables, event breakers, lookups, destinations, pipelines, sources, and routes.

#### `replicate_system_settings`

Replicates global Cribl system settings from one configured leader to another.

- **Returns:** JSON describing whether settings were updated, skipped, and optionally validated.

#### `validate_system_settings`

Validates global Cribl system settings between two configured leaders.

- **Returns:** JSON with an in-sync flag and differing setting paths. Use `include_payloads=true` to include full source and target setting payloads with sensitive fields redacted to `[REDACTED]`.

#### `create_edge_fleet`

Creates an Edge fleet or subfleet using the SDK. Pass `fleet: {id: "linux", name: "Linux"}` for a fleet,
or `fleet: {id: "web", inherits: "linux"}` for a subfleet. Optional fields are `name`, `description`, and
`workerRemoteAccess`, `isSearch` (boolean), and `streamtags` (string list). Explicit `false` and empty tag
lists are preserved. `inherits` is an exact parent ID. Existing matching fleets are noops; conflicting
settings, missing parents, cycles, and parents with pending or undeployed changes block creation.

Parent readiness uses the target Leader's explicit `git.commit` and `git.localChanges` metadata.
Unpushed commits (`ahead > 0`) do not block creation. Block reasons name the failing signal and its
values; `plan.guard.parents` includes a bounded readiness preview with a complete drift digest.
`existing_fleet_count` counts current fleets, `planned_create_count` counts new declarations, and
`fleet_count` is their combined total. Manifest replication plans expose the same diagnostics in each
target's `provisioning_guard`.

Use `server`, review the default dry-run's `plan.plan_sha256`, then pass it as `expected_plan_sha256` with
`dry_run=false`. Execution returns a `job_id`; poll `get_config_deployment_job`. Creation leaves changes
uncommitted. Use the normal reviewed Leader-file and fleet commit/deploy workflows to finalize them,
or use a manifest to create a whole hierarchy in one application.

#### `replicate_fleet_mapping_ruleset`

Copies one ruleset with `source_server`, target `server`, and `ruleset_id`. The tool creates missing
rulesets and updates existing ones unless `overwrite=false`. Dry-run, plan-hash confirmation, and job
polling work as for fleet creation.

The tool and manifests use the Leader-level `/fleet-mappings` API by default. If a Leader grants
access to the product-specific Edge API, set `fleet_mapping_path = "/admin/products/edge/mappings"`
in that Leader's `config.toml` section. The two paths are relative to `/api/v1`. Source and target
Leaders can use different paths. Verify access with a known ruleset before switching. Some Leaders
return HTTP 403 on the admin route even when the default route works.

The selected route handles reads, creates, updates, and verification. A failed request never retries
on the other route. Changing the target route requires a fresh plan, including for a resumed job.
For either route, the manifest checks the Leader Git diff for `local/cribl/fleet-mappings.yml`.

Rule order, filters, and destination fleet IDs are functional configuration and are preserved exactly.
Literal destinations must exist on the target (or be declared in the same manifest). Dynamic assignment
expressions are reported in the plan and are never evaluated locally. Existing rulesets retain their
target activation state; new copies are inactive. **Updating an already-active ruleset changes live node
assignment rules during apply**, before a later Git commit. Replication does not activate another ruleset.

#### `write_manifest`

Validates agent-generated YAML against the strict schema and writes it beneath `manifest_root`, closing the workflow for
sandboxed MCP clients that cannot write files directly. The returned `manifest_path` feeds the other manifest tools.
Identical writes are idempotent; replacing different content requires `overwrite=true`. A name without an extension gets
`.yaml` automatically, while absolute/path-traversal escapes and non-YAML extensions are rejected.

#### `delete_manifest`

Deletes a validated manifest beneath `manifest_root` after rollout cleanup. Pass the prior `file_sha256` as
`expected_file_sha256` to refuse deletion when the file changed after inspection. Durable plans, receipts, and job history
are retained.

#### `replicate_config_manifest`

Plans or applies explicit resources from one source leader to every target in a strict YAML manifest, including Edge fleet declarations and Leader mapping rulesets.

- **Safe input:** Manifests are limited to the configured manifest root, 1 MiB, 20 YAML nesting levels, schema version 1, configured server names, explicit item IDs, and known fields. Duplicate YAML keys, aliases, arbitrary inline resource payloads, environment expansion, duplicate targets, and duplicate group/kind sections are rejected.
- **Efficient fan-out:** Source objects are resolved and snapshotted once, then targets run concurrently (manifest `options.concurrency` by default, explicit tool override when supplied; maximum 10). Each target creates declared fleets in parent-first order, copies group content as variables, breakers, lookups, destinations, pipelines, sources, then routes, and copies fleet mapping rulesets last.
- **Safe execution:** Dry-run returns `intent_sha256`, aggregate `plan_sha256`, a `target_plan_sha256` for each leader, bounded item identities for every action bucket, and the dependency-aware `apply_order`. Execution requires the aggregate hash, revalidates each target independently with a visible `revalidated` counter, skips or aborts on drift, and never executes a target with preflight blockers.
- **Returns:** Execution immediately returns a durable `job_id`. Progress uses `unit: items`, counts item work across all targets, and reports active target slots plus the effective concurrency. Drift skips produce `partial_skip` and `skipped_targets`, distinct from real failures. The final bounded result includes an `apply_receipt_sha256`; target detail is retrieved with `get_config_deployment_job(job_id, target)`.

Edge manifests may add `fleets` and `fleet_mappings`. Each list is optional; at least one of `content`,
`fleets`, or `fleet_mappings` must be nonempty. Fleet declarations are typed creation settings; mapping
entries are exact source ruleset IDs. These sections require `source.product: edge`. Existing schema-1
manifests keep their canonical intent hashes.

```yaml
schema: 1
wave: edge-rollout
source: {server: golden.oak, product: edge}
targets: [golden.oak.new]
fleets:
  - {id: linux, name: Linux, isSearch: false, streamtags: [production]}
  - {id: web, inherits: linux, isSearch: false, streamtags: [web]}
content:
  - {group: web, kind: destinations, items: [archive]}
fleet_mappings: [production]
options: {overwrite: true, on_drift: abort}
```

The content objects and mapping ruleset must exist on the source. Fleet declarations create the same IDs
on each target. Apply preflight requires the affected Leader files to have no pre-existing changes.
After applying, the durable receipt guards their complete diffs along with every affected fleet diff.
`commit_and_deploy_manifest` commits and deploys the selected fleets in inheritance order, each at its own commit,
then commits the reviewed Leader-level files and pushes. A manifest containing only `fleet_mappings` does not deploy any fleets.

Set `isSearch` and `streamtags` directly in fleet declarations; no follow-up group copy is needed.
`configVersion`, `git`, and `lookupDeployments` are deployment state and are not creation inputs.
In particular, target deployment versions must not be copied from the source Leader.

After a partial apply, use `resume_job_id` with the original execution parameters, or review a new
dry-run for the same manifest and source snapshot. The new plan reuses the latest matching durable
receipt and reports `prior_apply_guard` per target. Receipts guard complete Leader-file and fleet
diffs, missing fleets, creation ownership, and target-local versions. Matching receipts allow pending
changes produced by the prior apply and undeployed parents it created. External parents, intervening
edits or version changes, Git conflicts, remote-behind state, and unreadable guards still block.
Partial receipts permit retry only; commit/deploy requires successful application. A process interrupted
before its target receipt was captured has no ownership proof and still fails closed.

#### `validate_config_manifest`

Semantically validates every manifest item across all targets in parallel. Hostnames, endpoints, generated identities,
credential references, and volatile metadata are counted but non-blocking; functional differences and missing items fail
the affected target. Fleet inheritance and mapping destinations/order use exact configuration comparisons, not identity elision. Per-target summaries split `create`, `update`, `noop`, and `unsupported`. Difference detail is pageable
with `offset` and `limit`; use `target` to inspect one leader and `detail_scope="all"` to page every item, including noops.

#### `check_manifest_receipt_validity`

Checks whether an apply receipt still matches the current manifest and each guarded group/fleet and Leader-file pending diff without
committing or deploying. Provide exactly one of `apply_job_id` or `apply_receipt_sha256`; use `target` for one leader.

#### `commit_and_deploy_manifest`

Commits and deploys a prior manifest application across its successful target leaders.

- **Receipt gate:** Requires either the replication `apply_job_id` or `apply_receipt_sha256`. Every group diff must still match the durable post-apply receipt before planning and again before execution.
- **Scope:** Commits and deployments are limited to manifest groups/fleets and affected Edge descendants, in parent-first order. Groups and fleets outside the manifest keep their pending edits: they are neither committed nor deployed. The closing Leader commit holds deployment metadata (`local/cribl/groups.yml`) plus every pending Leader-level file reviewed in the plan, and never a `groups/...` file. Mappings-only manifests deploy no fleets. External ancestors must already be committed and deployed.
- **Sequence:** Commit each selected group/fleet → deploy each at its own commit → commit the Leader → remote push. Empty commits and pushes with no pending work are skipped. The Leader commit and the push close every run: after a partial failure they still record what is already live, and the result remains a partial failure. A push failure can never block or undo a deployment.
- **Review contract:** Dry-run and execution use a separate commit/deploy `plan_sha256`. Plans expose the fixed `workflow`, ordered group/fleet actions, the `leader_commit` review (bounded file preview plus a digest over every reviewed Leader file), and the push action. A Leader file that changes after review is left uncommitted and reported under `leader_commit.left_pending`; a pending Leader file whose diff is missing or incomplete blocks the plan. Target Leaders run concurrently. Ordinary `groups.yml` edits do not create an uncommitted-status blocker; receipt and complete mutation-diff guards remain enforced.
- **Progress and outcomes:** Progress uses `unit: fleets`. `on_drift="skip"` skips stale Leaders; skipped Leaders produce `partial_skip`. Per-Leader detail reports one `leader_commit` and one `push` outcome. A failed Leader does not prevent peers from completing.
- **Remote push:** Defaults to `push=true`; `push=false` skips the push. Each push uses the Leader's configured remote, and a Leader without one blocks at plan time unless `push=false`. `push_summary` reports push outcomes across Leaders. API readback may be cached; `remote_sync_verified=false` indicates that it is not an independent remote check.

#### `get_manifest_git_status`

Reads Leader Git status and the groups/fleets selected by an existing schema-1 manifest across all target Leaders in one call:

```json
{"manifest_path": "wave.yaml", "concurrency": 5}
```

Includes affected Edge descendants, partial errors, and per-Leader results. The source Leader is excluded. Use `target` to narrow the result to one manifest target. Mappings-only manifests return Leader status without expanding to unrelated fleets. Ordinary `local/cribl/groups.yml` changes are excluded from clean/dirty counts and reported in `ignored_paths`; conflicts and other paths remain visible.

#### `get_group_git_status`

Reports Git and deployment state for one or all Stream worker groups and Edge fleets/subfleets.

- **Returns:** Branch and ahead/behind state, conflicts, committed and deployed versions, and current rollout node counts. Ordinary `local/cribl/groups.yml` changes are ignored in clean/dirty counts; conflicts remain visible. Changed paths are capped at 25 entries and include `changed_count`, `changed_paths_truncated`, and a digest of the complete path set.

#### `get_group_git_diff`

Shows the configuration diff for one Stream worker group or Edge fleet/subfleet.

- **File selection** matches either side of a rename. The diff, summary, pages and `diff_sha256` include only matching files. The separate `pending_diff_sha256` still covers every pending group change.
- **Baselines:** `compare_to="deployed"` validates the complete pending deployment against the active `configVersion`; `compare_to="head"` shows only uncommitted changes.
- **Returns:** A bounded diff plus hashes (`diff_sha256` and `pending_diff_sha256`) and summaries of the full unredacted diff. `diff_line_limit` is enforced locally across all returned hunk lines, even if Cribl ignores its own limit. `diff_page` reports truncation, total/returned lines, and `next_line_offset`; pass that offset as `line_offset` to continue with the same baseline and filename. Check `diff_sha256` between pages to detect drift.
- **Secret redaction:** Returned hunk lines replace secrets with `[REDACTED]`, covering PEM private key blocks, credentialed URLs, Bearer tokens, and sensitive JSON, YAML, and inline key-value pairs. Both `diff_sha256` and `pending_diff_sha256` cover the full unredacted diff before redaction.
- **Size limits:** Diff pages also cap serialized content at 256 KB and 100 files, and clip exceptionally long strings with `content_truncated=true`. `diff_line_limit=0` removes only the line cap. Use `filename` to narrow large file sets. `upstream_truncated=true` means Cribl did not return a complete diff.

#### `get_leader_git_diff`

Shows a Leader-scoped file diff, defaulting to `local/cribl/groups.yml`, which records deployed group/fleet versions.
Use it when a plan is blocked by pre-existing Leader deployment metadata, or set `filename` to inspect another Leader file before committing it. It uses the same local line/byte limits, `line_offset` continuation, `[REDACTED]` hunk redaction, and full unredacted `diff_sha256` hashing as `get_group_git_diff`.

Sensitive Leader paths are blocked: `local/cribl/auth`, `local/cribl/auth/`, `local/cribl/git.yml`, `local/cribl/secrets`, and `.pem`, `.key`, `.p12`, `.pfx`, and `.jks` files cannot be diffed over MCP.

The tool checks the full status for the requested file. For a default-only fleet mapping that has no pending file, it checks the full Leader diff and returns only exact path matches. Missing or incomplete evidence blocks a mapping receipt. After a mapping write, the manifest also requires a reviewable change to `local/cribl/fleet-mappings.yml`.

#### `get_config_deployment_job`

Waits for or inspects an asynchronous manifest replication, commit, deploy, or Git push execution.

Jobs use the configured Leader name for scheduling and target detail. Omitting the server selects the first configured Leader. Alternate capitalization selects the same job queue. Independent Leaders can run concurrently.

- **Check interval:** With `job_id`, waits up to `[defaults].job_poll_interval_seconds` (60 seconds by default), returning early when the job finishes or fails. `SNC_CRIBL_JOB_POLL_INTERVAL_SECONDS` overrides the setting; per-call `wait_seconds` overrides both (0-300 seconds). Use `wait_seconds=0` for an immediate snapshot. Cancellation or a wait timeout does not cancel the mutation. Set the MCP client's tool timeout above the chosen wait. There is no need for a separate ten-second polling loop.

- **With `job_id`:** Returns queued/running/completed/failed/interrupted state, aggregate progress, and the bounded final result when available. Generic pollers must inspect `progress.unit`: replication uses `items`, while manifest commit/deploy and `commit_and_deploy_all` use `fleets`. Add `target` for durable per-target detail; a known target that has not started returns `status: pending` rather than an error.
- **Without `job_id`:** Lists recent jobs without embedding every final result.
- **Lifetime:** Jobs and resumable request metadata are retained in SQLite across MCP process restarts. A previously running job is restored as `interrupted`; pass it as `resume_job_id` with the exact original parameters to retry unfinished targets.

#### `commit_group_config`

Commits pending changes for one group/fleet without deploying. An optional `files` list restricts the commit, `effective=true` includes inherited Edge configuration, and `push=true` pushes after a successful commit.

#### `commit_leader_config`

Commits explicitly selected pending Leader files without deploying groups/fleets. The required `files` list must name individual relative files; group paths (`groups/...`), directories, wildcards, and Git pathspecs are rejected. Review with `get_leader_git_diff(filename=...)`, then dry-run `commit_leader_config(message=..., files=[...])` and execute with its exact `plan_sha256`. For pending deployment metadata, select `files=["local/cribl/groups.yml"]`.

The plan includes complete selected-file diff and Git-state digests and blocks conflicts. `push` defaults to false; optional pushes also check remote configuration and behind state. Execution returns a durable job and bounded commit summary; an unchanged selection is a no-op. A push failure preserves the successful commit in a `partial_failure` result.

#### `deploy_group_config`

Deploys an explicit existing commit to one group/fleet, enabling a controlled rollback as well as forward deployment. The workflow then commits the resulting Leader deployment metadata and can optionally push it.

#### `commit_and_deploy_group`

Commits and deploys one group/fleet. If its working tree is clean but its current commit is not deployed, the current commit is deployed without creating an empty commit. A targeted Edge subfleet is blocked while any ancestor has pending configuration, preserving parent-first deployment order.

#### `commit_and_deploy_all`

Runs the complete workflow for one Leader in a fixed order: commit every selected group/fleet that has pending changes, deploy each at its own commit, commit the Leader, then push. Edge parents are processed before descendants and each descendant is re-evaluated after its parent commit. The Leader commit holds deployment metadata (`local/cribl/groups.yml`) plus every pending Leader-level file reviewed in the plan (`leader_commit` in the plan), never a `groups/...` file; Leader files that change after review are left uncommitted and reported under `leader_commit.left_pending`. `push` defaults to `true`; pass `push=false` for a Leader without a Git remote. The Leader commit and the push still run after a partial failure, so live changes are not left uncommitted or unpushed. A clean descendant whose effective configuration will change because an ancestor is committed is planned as `deploy_inherited`, so the reviewed plan includes the full deployment blast radius. Use `product="stream"`, `product="edge"`, or `product="all"` to set the scope.

Single-Leader jobs report `unit: fleets` from submission; `total` is null until execution planning discovers the fleet count. Progress includes the current product/group/phase. `completed` counts terminal fleets, including `failed`, `skipped`, and `noop`; `succeeded` counts successful non-no-op work. `leaders_failed` also captures finalization or push failures after fleets succeeded. Poll `target=<server returned at submission>` for Leader detail or `target="edge:<fleet-id>"` / `target="stream:<group-id>"` for one fleet. Counts and details persist after completion and restart. Job `status: completed` means the runner finished; inspect its result status and failure counts for workflow success.

#### `push_config_git`

Pushes already committed Leader configuration to the configured remote. Preflight rejects a missing remote, unresolved conflicts, or a local branch behind its remote.

Local commit/deploy and remote push are separate operations. `push=false` still commits the deployed
versions to the Leader's `local/cribl/groups.yml`; it does not call `/version/push`. A later reviewed
`push_config_git` call pushes the committed repository. `ahead` means local commits waiting to be
pushed; `behind` means remote commits missing locally. These counts come from Cribl's API, not an
independent read of the remote. A stale API count can therefore affect push planning; a clean working
tree or a missing UI Push button is not proof that the remote is synchronized.

All version-control and manifest mutation tools default to `dry_run=true`. Review the plan and diff, then pass the returned `plan_sha256` as `expected_plan_sha256` with `dry_run=false`. The execution call returns an accepted `job_id` immediately; poll `get_config_deployment_job` for completion. Mutations are serialized per configured server while read-only tools remain responsive. `copy_resource_config` uses the same review-and-confirm contract but executes synchronously.

Plans contain a single 25-path preview plus digests over the complete path set and pending diff. Final results omit full plans, diffs, deployment objects, and changed-path arrays; they retain the executed plan digest, action/status, pre-commit-diff line counts, file counts, deployed versions, rollout aggregates, push status, and recovery details. Use `get_group_git_diff` for file-level drill-down. A successful deployment confirms the Leader's active `configVersion`; use the returned rollout counts or a later status call to confirm that every worker or Edge node has converged. The installed Cribl SDK does not expose a failed-node aggregate, so `rollout.failed` remains `null` unless a future API response provides it.

### Example Integration with Claude

Add this server to your Claude desktop app configuration. Use an absolute path to the source checkout that contains `config.toml`:

```json
{
  "mcpServers": {
    "snc-cribl-mcp": {
      "command": "uv",
      "args": [
        "run",
        "--directory",
        "/absolute/path/to/snc-cribl-mcp",
        "snc-cribl-mcp"
      ],
      "env": {
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

## Project Structure

```text
snc-cribl-mcp/
├── src/snc_cribl_mcp/     # Main package (src-layout)
│   ├── client/           # Cribl client, HTTP pooling, and token management
│   │   ├── cribl_client.py   # Control plane client factory
│   │   ├── http_pool.py      # Shared event-loop-scoped httpx.AsyncClient pool
│   │   └── token_manager.py  # Bearer token lifecycle management
│   ├── models/           # Strict Pydantic models and JSON helpers
│   │   ├── config_manifest.py  # Strict models and safe manifest loading
│   │   ├── edge_fleet.py     # Typed creation fields for Edge fleets and subfleets
│   │   └── json_types.py     # Shared JsonValue type and canonical JSON digest helper
│   ├── operations/       # Core business logic
│   │   ├── common.py         # Shared utilities and generic collectors
│   │   ├── groups.py         # Group collection and serialization
│   │   ├── sources.py        # Source collection helpers
│   │   ├── destinations.py   # Destination collection helpers
│   │   ├── pipelines.py      # Pipeline collection helpers
│   │   ├── lossless_api.py   # Paginated JSON transport for pipelines and regular connectors
│   │   ├── pipeline_api.py   # Group and Pack pipeline adapter
│   │   ├── routes.py         # Route collection helpers
│   │   ├── breakers.py       # Event breaker collection helpers
│   │   ├── lookups.py        # Lookup collection helpers
│   │   ├── variables.py      # Variable collection helpers
│   │   ├── users.py          # Local user create/replicate helpers
│   │   ├── group_sync.py     # Whole group/fleet copy and validation helpers
│   │   ├── edge_provisioning.py  # Edge fleet creation and mapping-ruleset replication
│   │   ├── config_manifest.py  # Parallel, review-gated manifest workflows
│   │   ├── manifest_state.py # Durable SQLite manifest plans and apply receipts
│   │   ├── sqlite_state.py   # Shared SQLite connection lifecycle, permissions, and canonical JSON helpers
│   │   ├── git_diff.py       # Bounded, secret-redacted Git diff pagination and size limits
│   │   ├── leader_git.py     # Leader-level Git review and finalization helpers
│   │   ├── leader_overview.py  # Compact leader operational overview builder
│   │   ├── version_control.py # Group/fleet Git commit, deployment, and push workflows
│   │   ├── version_control_jobs.py # Non-blocking mutation execution and polling
│   │   ├── version_control_progress.py # Durable fleet progress tracking for commit/deploy jobs
│   │   ├── system_settings.py # Global system setting sync helpers
│   │   ├── packs.py          # Top-level Pack management helpers
│   │   ├── config_objects.py # Consolidated config object response shaping
│   │   ├── resource_actions.py  # Context-free SDK and HTTP resource operations
│   │   ├── semantic_diff.py  # Functional vs environment identity comparison
│   │   ├── sync.py           # Cross-leader copy and validation helpers
│   │   ├── redaction.py      # Shared recursive secret redaction and persisted-error sanitization helpers
│   │   └── validation_errors.py  # SDK validation error handling and centralized exception sanitization
│   ├── tools/            # MCP tool registrations
│   │   ├── common.py         # Shared tool registration utilities
│   │   ├── params.py         # Described parameter types for MCP tool signatures
│   │   ├── copy_resource_config.py
│   │   ├── list_groups.py
│   │   ├── list_sources.py
│   │   ├── list_destinations.py
│   │   ├── list_pipelines.py
│   │   ├── list_routes.py
│   │   ├── list_breakers.py
│   │   ├── list_lookups.py
│   │   ├── list_variables.py
│   │   ├── users.py
│   │   ├── group_sync.py
│   │   ├── edge_provisioning.py  # Edge fleet creation and ruleset replication tools
│   │   ├── config_manifest.py  # Parallel configuration-manifest tools
│   │   ├── leader_overview.py  # Leader operational overview tool
│   │   ├── version_control.py
│   │   ├── system_settings.py
│   │   ├── packs.py
│   │   ├── get_config_objects.py
│   │   ├── validate_config_objects.py
│   │   ├── sync_common.py
│   │   └── validate_resource_sync.py
│   ├── config.py         # Configuration management
│   ├── resources.py      # MCP resource definitions
│   └── server.py         # FastMCP app entry point
├── scripts/
│   ├── cribl_spec_diff/   # Offline OpenAPI changelog and MCP review plan
│   └── check_dead_code.py # AST entry-point reachability gate
├── tests/
│   └── unit/             # Unit tests with pytest
├── pyproject.toml        # Project dependencies and tool config
├── config.example.toml   # Example Cribl server configuration
├── config.toml           # Local Cribl server configuration (not committed)
└── .env                  # Local configuration (not committed)
```

## Development

`pyproject.toml` declares lower-bound toolchain constraints (including Python `>=3.15`,
FastMCP `>=4.2.10`, `cribl-control-plane>=0.15.0`, Astral `ty>=1.2.0`, and `ruff>=0.17.6`).
`uv sync` installs packages matching those lower-bound constraints; because `.gitignore`
ignores `uv.lock`, `uv sync` resolves compatible newer releases unless a local lockfile
already exists.
Generated SDK minor versions need contract and live-tool validation before adoption.

Group and Pack pipeline reads, pipeline writes and regular group source and destination
operations use the SDK-owned HTTP client and preserve raw JSON. SDK 0.14–0.15 omit some
pipeline function settings. SDK 0.15 also omits OpenTelemetry input and Cribl Lake output
fields. Collection reads follow pagination to exhaustion. Saved collector jobs and Pack
source and destination reads still use their SDK methods.

### Reviewing Cribl API changes

Run the comparison from this repository. It reads Git objects in the sibling
`../cribl-openapi-spec` clone, leaving both checkouts alone. Use `--repo PATH` for
another clone. Update that clone separately when you want newer revisions. The
comparison runs offline and needs no Leader credentials.

```bash
# Find the product build and exact commit for each release or spec correction.
uv run python -m scripts.cribl_spec_diff --history 10

# Quick look at the last change to specs/control-plane.yml.
uv run python -m scripts.cribl_spec_diff

# Review the entire interval since a known baseline, even if several releases passed.
uv run python -m scripts.cribl_spec_diff --base 11cc210 --head 19d764b \
  --markdown docs/cribl-api-4.21.1.md --json docs/cribl-api-4.21.1.json

# After reviewing that report, use its ending commit as the next baseline.
uv run python -m scripts.cribl_spec_diff --since-report docs/cribl-api-4.21.1.json \
  --markdown docs/cribl-api-next.md --json docs/cribl-api-next.json
```

Keep the JSON from the last completed review. Cribl sometimes changes the spec
without changing `info.version`. Without a baseline, the tool uses the previous
commit that touched each selected file and compares it to `HEAD` or `--head`.
`--since-report` reuses the Git revisions and spec selection from the report.
Use a new output path for each review. Generated reports under `docs/` stay local.

- Repeat `--spec control-plane --spec control-plane-v2-full` for separate reports in
  one run. The full v2 spec can flag changes to direct HTTP routes absent from the
  standard spec. Confirm v1 behavior independently. Prefer unexpanded specs because
  resolved files can contain depth limits and omit component definitions.
- Use `--files old.yml new.json` to compare two local OpenAPI 3 documents, including
  uncommitted edits. The default Git mode ignores working tree edits.
- Start with the mapped potential breaks. Check the named modules and SDK methods,
  run the suggested focused tests, and verify any changed runtime assumptions.
  Review shared errors, unmapped changes and routes missing from both specs separately.
  A clean diff cannot detect undocumented server behavior or SDK-only regressions.
- Treat schema findings as prompts for targeted tests. The comparison checks
  common constraints, including types, enums, bounds, and object fields inside
  `allOf` and `oneOf`. It flags changed request patterns conservatively without
  running them. For complex alternatives, test representative payloads against
  both versions. The comparison cannot prove that two schemas accept the same inputs.
- Markdown shows 20 details per section by default. Use `--limit 0` for all rows.
  JSON schema version 1 records provenance, all detected findings with bounded value
  previews, component consumers, per-operation risk, tools, source and test files,
  documentation-only subjects, coverage gaps and warnings.
- By default a successful comparison exits 0. `--fail-on breaking` exits 1 on a
  potential break affecting a mapped operation. `--fail-on review` also includes
  review-level changes. Either gate returns 1 on comparison warnings. Input or
  command errors return 2. A gate still writes the reports before exiting.

The review map in [impact.py](scripts/cribl_spec_diff/impact.py) associates HTTP
methods and path templates with likely callers. Update it when tools or transports
change. Tests check registration names, module and test paths, the direct HTTP
resource registry, Pack categories, and both Edge mapping routes. The full v2 spec covers
`/admin/products/{product}/mappings` and can still omit the three `/fleet-mappings`
operations used by default. Review them independently when validating a release.

### Running Tests

```bash
# Run all tests (includes the AST entry-point reachability gate)
uv run pytest

# Run with coverage
uv run pytest --cov=src/snc_cribl_mcp

# Run specific test file
uv run pytest tests/unit/test_server.py
```

### Code Quality

```bash
# Type checking
uv run ty check

# Linting and formatting
uv run ruff check
uv run ruff format

# Standalone AST entry-point reachability check (also enforced by pytest)
uv run python scripts/check_dead_code.py

# Report all unreachable symbols including pre-existing baselined items
uv run python scripts/check_dead_code.py --no-baseline
```

`ty check` covers `src`, `tests`, and `scripts`, with warnings treated as failures.
Use scoped `# ty: ignore[rule-name]` comments only for deliberate invalid-input tests
or test doubles. Ruff keeps its correctness and security checks enabled; the
explicit exceptions in `pyproject.toml` allow concise Google-style docstrings,
pytest callbacks, and existing workflow orchestration complexity.

#### Dead-Code Reachability Gate and Allowlist Policy

`tests/unit/test_dead_code_reachability.py` runs `scripts/check_dead_code.py` automatically
during `uv run pytest`. Using only the Python standard library `ast` and `tomllib` modules,
it walks `src/snc_cribl_mcp/` starting from the `[project.scripts]` entry point in
`pyproject.toml` (`snc_cribl_mcp.server:main`) without importing `tests/`. Any new orphaned
module or unreachable top-level function, class, type alias, variable, or `__all__` re-export
fails the test with its repo-relative path, line number, and fully qualified symbol name—even if
a unit test imports it.

- **Intentional test-only hooks (`TEST_HOOK_ALLOWLIST`)**: Keep this allowlist minimal and
  reserve it for deliberate test-reset hooks (such as `snc_cribl_mcp.config.clear_config_cache`).
  Add the fully qualified symbol name to `TEST_HOOK_ALLOWLIST` in `scripts/check_dead_code.py`
  with both an inline comment and a non-empty reason string explaining why the hook exists.
- **Pre-existing dead code (`LEGACY_DEAD_CODE_BASELINE`)**: Tracks pre-existing unreachable
  symbols so new dead code is blocked immediately. When you remove or wire up a baselined
  symbol, the gate fails on the stale entry until you remove it from `LEGACY_DEAD_CODE_BASELINE`
  (stale entries in `TEST_HOOK_ALLOWLIST` also fail the gate).
- **CI integration**: Any future CI workflow should run `uv run pytest`, `uv run ty check`,
  and `uv run ruff check` (or invoke `uv run python scripts/check_dead_code.py` directly as
  a dedicated step).

### Adding a New Tool

1. Create the implementation logic in `src/snc_cribl_mcp/operations/`.
2. Create a new tool file in `src/snc_cribl_mcp/tools/` following the existing pattern.
3. Register the tool in `src/snc_cribl_mcp/server.py` in the `_register_capabilities()` function.
4. Add corresponding tests in `tests/unit/`.

## Authentication

The server retrieves bearer tokens automatically based on the configured server type:

- **Cribl.Cloud**: Uses OAuth client credentials (`client_id`/`client_secret`) and refreshes tokens automatically.
- **On-prem**: Uses a resolved `username`/`password` pair to fetch bearer tokens, defaulting to the local macOS user and
  macOS Keychain before falling back to per-server environment variables. It refreshes using the JWT `exp` claim when
  available.

Tokens expire based on your Cribl settings (default: 1 hour on-prem, 24 hours on Cribl.Cloud). For production use, configure TLS and use HTTPS.

## Contributing

Contributions are welcome! Here's how to get started:

1. Fork the repository.
2. Create a feature branch (`git checkout -b feature/amazing-feature`).
3. Make your changes and add tests.
4. Run the test suite (`uv run pytest`).
5. Run type checking and linting (`uv run ty check && uv run ruff check`).
6. Commit your changes with a descriptive message.
7. Push to your branch (`git push origin feature/amazing-feature`).
8. Open a Pull Request.

Please ensure all tests pass and maintain code coverage before submitting a PR.

## License

This project is licensed under the MIT No Attribution License (MIT-0). See the [LICENSE](LICENSE) file for details.

## Support

For issues, questions, or feature requests, please open an issue in the repository.
