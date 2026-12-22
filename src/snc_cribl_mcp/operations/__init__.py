"""Operational helpers for Cribl read-only inventory and state-changing workflows.

This package contains business logic for both read-only inventory collection and
mutating Cribl API workflows across Stream and Edge deployments. Inspect sibling
modules in ``src/snc_cribl_mcp/operations/`` for exact function names and
signatures.

Capability categories:
- Inventory reads (leader overviews, worker groups and Edge fleets, sources,
  destinations, pipelines, routes, event breakers, lookups, variables, and
  bounded config object queries)
- Direct HTTP and SDK resource CRUD (context-free CRUD using direct HTTP for 7
  of 8 managed resource kinds: sources, destinations, pipelines, routes, event
  breakers, lookups, and variables, plus lossless JSON transport; Cribl Control
  Plane SDK for ``groups``)
- Pack management (listing, inspecting, installing, uploading, upgrading, and
  uninstalling both top-level Leader Packs and distributed worker-group or
  Edge-fleet Packs)
- Edge provisioning (review-gated Edge fleet/subfleet creation and Leader
  fleet-mapping ruleset replication)
- Cross-leader replication and semantic validation (individual resources, whole
  worker groups/Edge fleets, local users, global system settings, and semantic
  diffing)
- Configuration manifests with durable state (parallel review-gated YAML
  manifest workflows with durable plans and apply receipts)
- Git version-control and deployment workflows (bounded diffs, group and Leader
  commits, deployments, remote pushes, and durable asynchronous jobs with fleet
  progress tracking)
- Shared operational utilities (generic SDK and HTTP collectors, pagination,
  serialization, and graceful SDK validation-error handling)
"""
