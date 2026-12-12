> Part of the [SOVEREIGN specification](../README.md). See [ROADMAP.md](../ROADMAP.md) for the full phase index.

# Phase 3 — Deterministic Policy Engine

**Policy definition**:
- **Policy definition language** — declarative language specifying
  allowed filesystem paths, allowed network destinations, allowed
  capabilities, resource quotas, process restrictions.
- **Policy compiler** — compiles definitions into efficient evaluation
  structures; compiled once, evaluated many times; validates syntax and
  detects conflicts.
- **Request evaluation** — for every request: Is the capability
  permitted by the active policy? Are parameters within allowed ranges?
  Do requested resources exceed quotas? Is the request consistent with
  hard boundaries?
- **Permission scopes** — capability tokens carry explicit permissions
  (read/write/execute/admin); the Policy Engine validates requested
  operations are within scope.
- **Resource quota enforcement** — track consumption per World, enforce
  at request time, deny requests that would exceed quotas, update
  consumption after successful operations.

**Policy enforcement**:
- **Network policy enforcement** — allowed protocols, allowed domains,
  blocked IP ranges, connection limits, bandwidth limits; enforced
  through iptables/nftables and proxy configuration.
- **Filesystem policy enforcement** — allowed/denied paths, file size
  limits, directory depth limits; enforced through mount namespace and
  filesystem permissions.
- **Process policy enforcement** — allowed/blocked commands, process
  count limits, execution timeouts; enforced through seccomp filters and
  rlimits.
- **Audit integration** — log every policy evaluation (request, policy
  applied, result, reasoning); policy decisions recorded before Governor
  analysis.
- **Fail-closed testing** — test that the Policy Engine denies when
  uncertain, denies when policies are missing, denies when resources are
  unavailable. Safety must be the default.

**Exit criteria**: every request from Phase 2 now passes through
deterministic policy evaluation; a full test suite proves fail-closed
behavior under Policy Engine crash/timeout; no AI component exists yet
and the system is already meaningfully secure.
