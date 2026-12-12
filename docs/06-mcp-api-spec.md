> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# MCP & API Specification

### Why MCP is the first-class interface

Raw-shell sandboxes force the model to memorize OS trivia, turn every
shell command into a potential escape vector, and tie the system to
whatever OS/shell semantics happen to be running. SOVEREIGN instead
exposes **structured capability interfaces** — the agent calls
`world.packages.request(name, version)`, never `npm install <name>`.
This eliminates entire vulnerability classes by construction, makes the
system model-agnostic, and makes every request individually auditable
and policy-evaluable.

**Rule for implementers**: never add a generic `execute_shell_command`
capability "for flexibility" — it defeats the entire security model.
`world.process.run` (below) with a structured, validated argument list
is the correct primitive for legitimate command execution.

### Transport & versioning

- **Primary transport**: MCP over JSON-RPC 2.0 (WebSocket for
  interactive sessions, HTTP POST for stateless calls).
- Every request carries a `protocol_version`; breaking changes bump the
  major version; the Gateway rejects unsupported major versions with a
  clear `unsupported_protocol_version` error.
- **Capability schema versioning**: capability interfaces are
  independently versioned from the transport protocol. Agents can use
  new transports with old capabilities, or old transports with new
  capabilities.
- **Backward compatibility**: the platform maintains backward
  compatibility for at least N-1 major capability schema versions.
- **Capability discovery**: agents can query which capability versions
  are available in the current World (see [07 capability marketplace](./07-capability-marketplace.md) §"Capability discovery").
- **Feature flags**: new capabilities roll out gradually — specific
  Worlds, agents, or sessions can be granted beta access without
  affecting production workloads.
- **Deprecation policy**: deprecated capabilities continue functioning
  for a defined grace period (e.g. 6 months); agents receive warnings in
  responses; after the grace period, deprecated capabilities return
  errors with migration instructions.
- **Migration guides**: for breaking changes, detailed guides with
  example v1→v2 code are provided; automated migration tools where
  possible.

### The full MCP capability interface catalog (exact method names)

**Filesystem** (`world.files.*`): `world.files.read`,
`world.files.write`, `world.files.list`, `world.files.delete`.

**Packages** (`world.packages.*`): `world.packages.request(name,
version_spec)`, `world.packages.list()`, `world.packages.remove(name)`.

**Process** (`world.process.*`): `world.process.run(command, args, cwd?,
env?, timeout?)`, `world.process.list()`, `world.process.kill(pid)`.

**Browser** (`world.browser.*`): `world.browser.open()` (controls all
browser networking — see "What MCP prevents" below), navigation,
screenshot, and interaction methods scoped to a `page_id`/session.

**Workspace / lifecycle** (`world.workspace.*`):

| Method | Parameters | Behavior |
|---|---|---|
| `world.workspace.export(options)` | `include_database`, `include_logs`, `compression`, `encryption` | Exports the complete World State into a portable project package. Returns package path, size, and metadata. |
| `world.workspace.import(package_path, options)` | package path, options | Imports a previously exported World State. The Governor reconstructs the environment, reinstalls dependencies, restarts services, provides the handoff manifest. Returns reconstruction status and handoff info. |
| `world.workspace.status()` | — | Retrieves current World status: active capabilities, resource usage, mission progress, recent operations. |
| `world.workspace.snapshot(options)` | `description`, `tags`, `auto_checkpoint_trigger` | Creates a point-in-time snapshot. Returns snapshot ID and metadata. |
| `world.workspace.restore(snapshot_id)` | snapshot ID | Reverts filesystem, processes, and capabilities to the snapshot state. Returns restoration status. |

**Database**, **email**, **network**, **capability** namespaces follow
the same structured-parameter convention (see the per-namespace tables
in the split-file version of this spec, `06-MCP-API-SPEC.md`, for
additional illustrative signatures — `database.provision`,
`database.query`, `email.provision`, `network.http_request`,
`capability.request`, etc.).

### Request/response envelope

```jsonc
// Request
{
  "protocol_version": "1.0",
  "session_id": "sess_...",
  "world_id": "world_...",
  "request_id": "req_...",
  "capability": "packages.request",
  "params": { "name": "lodash", "version_spec": "^4.17.0" }
}

// Response
{
  "request_id": "req_...",
  "status": "ok" | "denied" | "error",
  "result": { "status": "success", "package": "lodash@4.17.21",
              "location": "/workspace/node_modules/lodash",
              "dependencies_installed": 0 },
  "decision": { "policy_result": "PERMITTED", "governor_result": "ALIGNED", "reason": null },
  "audit_reference": "req_12345"
}
```

`status: "denied"` means the Policy Engine or Governor declined the
request (see [04 the governor](./04-the-governor.md) §"Decision protocol") — a normal outcome, not a
transport error. `status: "error"` means something failed mechanically.

### MCP Request/Response flow — nine steps

See [02 architecture overview](./02-architecture-overview.md) for the full nine-step diagram — this is the transport-level view
of the same pipeline, using the canonical `world.packages.request`
example end to end from Agent Request through Audit Completion.

### What MCP prevents — seven vulnerability classes eliminated by design

1. **No raw shell access** — the visiting AI never receives arbitrary
   terminal access; every operation passes through capability
   interfaces the Governor controls; there is no bash, zsh, PowerShell,
   or raw command execution. The agent cannot type `rm -rf /` because
   there is no shell to type into.
2. **No direct OS manipulation** — cannot modify system files, change
   kernel parameters, manipulate process trees, or access host
   resources directly; no interfaces for `sysctl`, `modprobe`, `mount`,
   or `chmod` on system directories.
3. **No unrestricted networking** — network access is scoped, proxied,
   and logged; cannot open arbitrary TCP connections, scan private IP
   ranges, or access metadata endpoints; `world.browser.open()`
   controls all browser networking.
4. **No direct package management** — requests go through
   `world.packages.request()`; the Governor decides how to safely
   provide them; the agent never runs `npm install`, `pip install`,
   `cargo add`, or `apt-get` directly; installation scripts are
   analyzed and sandboxed.
5. **No manual infrastructure configuration** — no configuring reverse
   proxies, DNS records, TLS certificates, database connections, or
   browser profiles; the Governor handles all operational complexity
   through controlled interfaces.
6. **No credential exposure** — API keys, secrets, credentials are
   managed by the Secret Manager; the agent knows a credential exists
   and can use it through interfaces, but never sees its value; secrets
   excluded from exports by default.
7. **No arbitrary process execution** — controlled through
   `world.process.run()`; the Governor analyzes the command before
   execution, monitors runtime behavior, enforces resource limits; the
   agent cannot spawn background processes that evade monitoring.

### REST API, SDKs & operator interfaces

**Agent-facing interfaces**:
- **REST API** — HTTP/REST endpoints mirroring MCP capabilities, for
  agents that cannot use MCP directly or for integration with existing
  systems; JSON request/response, OAuth2 authentication, rate limiting,
  webhook callbacks for async operations.
- **SDK interfaces** — language-specific SDKs for **Python,
  JavaScript/TypeScript, Go, and Rust**; typed interfaces, error
  handling, retry logic, connection management; abstract the transport
  layer.
- **WebSocket real-time** — bi-directional connections for real-time
  updates, streaming process output, live browser interaction, push
  notifications; supports multiple concurrent capability streams over
  one connection.
- **Webhook integration** — external systems register webhooks for
  World events: mission completion, security alerts, resource threshold
  breaches, audit events; enables SIEM/monitoring/automation
  integration.

**Operator & advanced interfaces**:
- **gRPC interface** — high-performance, low-latency, high-throughput;
  streaming, bidirectional communication, strongly typed contracts;
  ideal for enterprise integrations and high-frequency agent
  interactions.
- **CLI interface** — for human operators and scripting: World creation,
  capability management, audit querying, administrative operations;
  connects through the same Gateway as agents but with elevated
  privileges.
- **Administrative API** — separate API for platform operators with
  elevated privileges: World termination, capability revocation, audit
  inspection, policy modification, resource reallocation; isolated from
  the agent-facing API.
- **Model-agnostic design** — all interfaces work with any capable AI
  system; the protocol is standardized, documented, and versioned; new
  model providers integrate without platform changes.

`IMPLEMENTATION CHOICE`: every façade above must translate 1:1 onto the
capability catalog — never introduce a parallel, less-audited code path.
Every façade request still passes through the full nine-step flow.

### Error taxonomy

| `status` | Meaning | Retryable? |
|---|---|---|
| `denied` / `policy_violation` | Policy Engine `PROHIBITED` | No — will always be denied under this World profile |
| `denied` / `mission_misalignment` | Governor `DEVIANT` result | Only after clarifying/updating mission declaration |
| `denied` / `resource_limit` | Quota exhausted | Maybe — after releasing other capabilities |
| `denied` / `requires_confirmation` | Governor `REQUIRE_CONFIRMATION` | Yes — resubmit with confirmation flag |
| `error` / `capability_unavailable` | Not provisioned / profile doesn't include it | No — request via capability discovery first |
| `error` / `unsupported_protocol_version` | Version mismatch | Yes — with a supported version |
| `error` / `internal_fault` | Mechanical failure | Yes, with backoff |
