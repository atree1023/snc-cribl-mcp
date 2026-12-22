"""MCP tool registration package for the SNC Cribl MCP server.

This package contains FastMCP tool registration modules and shared helpers.
Inspect sibling modules in ``src/snc_cribl_mcp/tools/`` for exact tool names,
parameters, and schemas.

Tool capability categories:
- Leader overview and inventory reads (groups/fleets, sources, destinations,
  pipelines, routes, event breakers, lookups, variables, and bounded config
  object queries)
- Edge provisioning (Edge fleet/subfleet creation and Leader fleet-mapping
  ruleset replication)
- Pack management (listing, inspecting, installing, uploading, upgrading, and
  uninstalling Packs at Leader or group/fleet scope)
- Cross-leader replication and semantic validation (individual resources,
  whole worker groups/Edge fleets, local users, and global system settings)
- Strict YAML manifest workflows (authoring, cleanup, multi-leader apply,
  semantic validation, receipt preflight, and receipt-gated rollout)
- Git version-control and deployment workflows (group/Leader status and diffs,
  targeted or dependency-ordered commits and deployments, remote pushes, and
  asynchronous job polling)
- Shared tool utilities (registration factories, described parameter types, and
  common sync/validation helpers)
"""
