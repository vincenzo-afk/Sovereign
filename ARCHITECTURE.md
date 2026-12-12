# Architecture at a Glance

Full detail lives in [`docs/02-architecture-overview.md`](./docs/02-architecture-overview.md).
This file is the quick-reference version — read it first, then go deep
on whichever component you're about to implement.

## The eleven components

1. **AI Agent (Visitor)** — supplies intent, enters exclusively through MCP.
2. **MCP (Model Context Protocol)** — the first-class agent interface; exposes capabilities, not infrastructure.
3. **World Gateway** — authentication, rate limiting, request validation, capability routing, session management.
4. **Deterministic Policy Engine** — hard, immutable boundaries. **The actual security boundary.**
5. **Governor** — intelligent governance: mission alignment, risk assessment, structured decisions.
6. **Execution Planner + Deterministic Executor** — the Governor thinks; the Executor executes literally.
7. **Capability Manager (Marketplace)** — provisions, configures, credentials, monitors resources.
8. **World State** — the structured representation of the environment.
9. **Audit Log** — immutable, structured, correlated, signed.
10. **Isolated World (container/microVM)** — kernel-level isolation.
11. **Host Protection Layer** — the final defense.

Deep dive: [`docs/02-architecture-overview.md`](./docs/02-architecture-overview.md),
[`docs/03-the-world.md`](./docs/03-the-world.md),
[`docs/04-the-governor.md`](./docs/04-the-governor.md).

## The nine-step request flow

Every single MCP capability request travels through exactly nine steps —
no request skips any step:

```
1. Agent Request       → structured MCP call, e.g. world.packages.request(...)
2. MCP Transport        → JSON-RPC/WebSocket, HTTP/REST, or gRPC
3. World Gateway        → auth, rate limit, structural validation, initial audit event
4. Policy Evaluation    → deterministic PERMITTED/RESTRICTED/PROHIBITED/REQUIRES_REVIEW
                           (PROHIBITED → denied immediately, Governor never consulted)
5. Governor Analysis    → mission alignment, behavioral history → structured Decision
6. Execution Planning   → Governor emits an exact, structured plan
7. Deterministic Exec   → Executor performs EXACTLY the plan, no improvisation
8. Response Generation  → structured MCP response
9. Audit Completion     → full lifecycle sealed into the audit log
```

Full detail with the canonical `lodash` worked example:
[`docs/02-architecture-overview.md`](./docs/02-architecture-overview.md).

## The critical architectural rule

> **The Governor can allow less than the infrastructure permits, but it
> can never authorize more than the infrastructure permits.**

Five worked examples in [`docs/05-security-architecture.md`](./docs/05-security-architecture.md).
This is the single fact every other security guarantee in this
repository depends on.

## Layered defense (seven layers)

1. Host Protection Layer
2. Virtualization Boundary (container/microVM/VM)
3. Linux Namespaces (PID, network, mount, IPC, UTS, user)
4. Cgroups (CPU, memory, disk I/O, network bandwidth)
5. Seccomp (syscall filtering)
6. Deterministic Policy Engine
7. Governor Reasoning

Full detail: [`docs/05-security-architecture.md`](./docs/05-security-architecture.md).

## Component responsibility matrix

| Component | Owns | Never does |
|---|---|---|
| World Gateway | AuthN, rate limiting, request validation, routing | Security *decisions* about capability content |
| Policy Engine | Hard boundaries: filesystem/network/process/resource policy | Contextual/mission reasoning |
| Governor | Mission alignment, risk assessment, execution planning, assistance | Direct execution, seeing secret values, negotiating its own authority |
| Executor | Literal execution of Governor-issued plans | Interpretation, improvisation, deviation from the plan |
| Capability Manager | Provisioning, credentialing, lifecycle, monitoring | Making security-boundary decisions (defers to Policy Engine) |
| Secret Manager | Credential generation, scoping, injection, revocation | Ever exposing a value to the Governor or the audit log in plaintext |
| Audit System | Immutable structured recording of everything above | Being writable by anything inside a World |
| World Scheduler | Multi-World resource allocation, host selection, preemption | Overriding per-World security policy |

## Reading order for implementers

1. [`docs/03-the-world.md`](./docs/03-the-world.md) — the container everything else lives inside.
2. [`docs/05-security-architecture.md`](./docs/05-security-architecture.md) — build this before anything AI-shaped.
3. [`docs/04-the-governor.md`](./docs/04-the-governor.md) — depends on the Policy Engine existing first.
4. [`docs/06-mcp-api-spec.md`](./docs/06-mcp-api-spec.md) — the interface Visitors actually call.
5. [`docs/07-capability-marketplace.md`](./docs/07-capability-marketplace.md) — depends on Governor + Policy Engine.
6. [`docs/08-export-import-handoff.md`](./docs/08-export-import-handoff.md) — depends on World State being stable.
7. [`docs/09-observability-and-audit.md`](./docs/09-observability-and-audit.md) — threaded through everything; implement emission points as you build each component.

Then follow [`ROADMAP.md`](./ROADMAP.md) for the concrete phased build plan.
