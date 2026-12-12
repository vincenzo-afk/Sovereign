# Machine-Readable Specs

These files are the **actual contracts**, not illustrations. Load them
directly in your implementation rather than re-typing the shapes
described in prose in `../docs/`.

## `schemas/` — JSON Schema (draft-07) for every object in the system

| File | Object | Used by |
|---|---|---|
| [`schemas/mission-declaration.schema.json`](./schemas/mission-declaration.schema.json) | `MissionDeclaration` | World lifecycle stage 2, `world.mission.declare` |
| [`schemas/world-profile.schema.json`](./schemas/world-profile.schema.json) | `WorldProfile` | World provisioning; see `policies/world-profiles/` for real instances |
| [`schemas/world-state.schema.json`](./schemas/world-state.schema.json) | `WorldState` | The Governor's structured view of the environment |
| [`schemas/decision.schema.json`](./schemas/decision.schema.json) | `Decision` | Every Policy Engine / Governor evaluation |
| [`schemas/capability-token.schema.json`](./schemas/capability-token.schema.json) | `CapabilityToken` | Every active capability grant |
| [`schemas/audit-event.schema.json`](./schemas/audit-event.schema.json) | `AuditEvent` | Every entry in the audit log |
| [`schemas/operation-log-entry.schema.json`](./schemas/operation-log-entry.schema.json) | `OperationLogEntry` | Embedded in `WorldState.recent_operations` |
| [`schemas/handoff-manifest.schema.json`](./schemas/handoff-manifest.schema.json) | `HandoffManifest` | Export/import cross-model resumption |
| [`schemas/mcp-envelope.schema.json`](./schemas/mcp-envelope.schema.json) | MCP request/response envelope | Every MCP capability call |

All files validate as standard JSON Schema draft-07 and can be loaded
with any conforming validator (`ajv`, `jsonschema`, etc.).

## `policies/` — deterministic Policy Engine rules

| File | Governs |
|---|---|
| [`policies/network-policy.yaml`](./policies/network-policy.yaml) | Platform-wide egress rules, hard-blocked ranges (private IPs, metadata endpoint) |
| [`policies/filesystem-policy.yaml`](./policies/filesystem-policy.yaml) | Platform-wide path access rules |
| [`policies/process-policy.yaml`](./policies/process-policy.yaml) | Process creation limits, denied syscalls/operations |
| [`policies/resource-quotas.yaml`](./policies/resource-quotas.yaml) | Platform-maximum resource quotas and overage behavior |
| [`policies/world-profiles/*.yaml`](./policies/world-profiles/) | The four canonical World profiles (React Development, Document Generation, Research, Machine Learning) |

**Rule**: a World profile may further *restrict* the platform-wide
policies; it can never *loosen* them. This mirrors the critical
architectural rule in
[`../docs/05-security-architecture.md`](../docs/05-security-architecture.md)
— the Policy Engine is the actual boundary, and nothing above it
(including a World profile) can widen what it permits.

All YAML files parse as standard YAML 1.1 and can be loaded with any
YAML library.
