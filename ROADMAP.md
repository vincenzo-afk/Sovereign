# Roadmap — Phase 0 through Phase 10

This is the **authoritative build order**. Do not reorder these phases —
each one's exit criteria are load-bearing for the phase after it. Full
principles and rationale: [`roadmap/00-overview-and-principles.md`](./roadmap/00-overview-and-principles.md).

> Build the security layer first. Add intelligence on top. Make it safe
> by default. Make it useful by design.

## Phase index

| Phase | Name | Deliverable | Reference doc(s) |
|---|---|---|---|
| [0](./roadmap/phase-0-threat-model.md) | Threat Model | No code — threat actors, attack vectors, failure modes, acceptance criteria, formally reviewed | [`docs/05-security-architecture.md`](./docs/05-security-architecture.md) |
| [1](./roadmap/phase-1-minimal-world.md) | Minimal World | Isolation boundary, no MCP/Governor/Policy reasoning yet — just containers, namespaces, cgroups, seccomp, a CLI | [`docs/03-the-world.md`](./docs/03-the-world.md) |
| [2](./roadmap/phase-2-mcp-gateway.md) | MCP Gateway | Agent-facing transport, auth, rate limiting, request validation, capability routing | [`docs/06-mcp-api-spec.md`](./docs/06-mcp-api-spec.md) |
| [3](./roadmap/phase-3-policy-engine.md) | Policy Engine | The deterministic security boundary — must be fully testable with **zero AI involved** | [`docs/05-security-architecture.md`](./docs/05-security-architecture.md) |
| [4](./roadmap/phase-4-basic-governor.md) | Basic Governor | AI reasoning enters, strictly on top of Phases 1–3 | [`docs/04-the-governor.md`](./docs/04-the-governor.md) |
| [5](./roadmap/phase-5-capability-manager.md) | Capability Manager | The eight-state capability lifecycle, provisioning, credentialing | [`docs/07-capability-marketplace.md`](./docs/07-capability-marketplace.md) |
| [6](./roadmap/phase-6-audit-observability.md) | Audit & Observability | Full fourteen-field, twelve-category audit taxonomy, dashboards, alerting | [`docs/09-observability-and-audit.md`](./docs/09-observability-and-audit.md) |
| [7–10](./roadmap/phase-7-to-10-advanced.md) | Advanced | Export/import, multi-World scheduling, advanced Governor reasoning, production hardening, enterprise features | [`docs/08-export-import-handoff.md`](./docs/08-export-import-handoff.md) |

## Why this exact order

- **Phase 0 before any code** — the threat model must exist before a
  single line is written, or later security decisions have no
  reference point to check against.
- **Phase 1 before Phase 2** — the isolation boundary must work with no
  agent-facing interface at all. If a human operator can't escape a
  Phase 1 World from the CLI, an agent won't be able to either.
- **Phase 3 before Phase 4** — the single most important ordering
  constraint in this entire roadmap. The Policy Engine must be fully
  functional and independently testable with **zero AI involved**. If
  your Policy Engine test suite requires a live Governor/LLM to pass,
  the layers were built in the wrong order. See
  [`docs/05-security-architecture.md`](./docs/05-security-architecture.md)
  §"The critical architectural rule."
- **Phase 4's exit criterion is a literal test**: kill the Governor
  process mid-session and confirm the World stays safe. Do not consider
  Phase 4 complete until this test exists and passes.
- **Phases 5–6 before 7–10** — the Capability Marketplace and Audit
  system are core, not advanced; export/import and multi-World
  scheduling are genuine extensions that assume a complete, secure,
  observable Phase 0–6 system underneath them.

## Getting started

Start with [Phase 0](./roadmap/phase-0-threat-model.md) and
[Phase 1](./roadmap/phase-1-minimal-world.md). Build the deterministic
security layer first. Add the Governor later. Use existing open-source
tools for containers, networking, and monitoring — the *innovation* is
the orchestration layer and governance model, not the container
runtime. See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for the full set of
engineering principles that keep this order intact as the codebase
grows.

A single developer can build and demonstrate a functional prototype
through roughly Phase 5–6 using open-source software and
personally-controlled infrastructure, without paid commercial
infrastructure. Production-scale deployment (Phase 9–10) requires paid
compute, storage, bandwidth, and networking.
