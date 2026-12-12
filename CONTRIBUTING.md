# Contributing / Build Principles

This document is for anyone — human or AI coding agent — about to write
code against this specification. Read it before your first commit. It
is the distilled set of rules that keep SOVEREIGN's security model
intact as the system grows past what any one person can hold in their
head at once.

## Seven engineering principles

1. **Start small.** The first implementation stays intentionally smaller
   than the final vision: a single-host World with strong isolation, a
   basic mission declaration system, a Governor, controlled filesystem
   access, package management, Python and Node.js, Git, browser support,
   logging, and lifecycle management. Advanced components (multi-World
   scheduling, cross-model export/import, GPU marketplaces) come later,
   in Phases 7–10. Do not build them first because they seem more
   interesting.

2. **Build on open source.** Use existing open-source infrastructure
   wherever practical — containers, Linux namespaces, cgroups, seccomp,
   browser automation frameworks, reverse proxies, storage systems,
   databases, logging systems, language runtimes. The genuine innovation
   in this project lives in the **orchestration layer, the Governor
   architecture, the mission-aware governance model, the capability
   system, the World lifecycle, and the resumable AI workspace model** —
   not in reinventing container runtimes. If you find yourself writing a
   custom namespace/cgroup/seccomp implementation from scratch, stop and
   check whether an existing tool already does this correctly.

3. **Security first, always in this order.** The deterministic security
   layer (Policy Engine, container isolation, namespace separation,
   resource quotas) is built **before** the AI Governor exists at all.
   The Governor is added on top of an already-secure foundation. Never
   build the Governor first and add security later — see
   [`ROADMAP.md`](./ROADMAP.md) for why Phase 3 (Policy Engine) strictly
   precedes Phase 4 (Governor).

4. **Fail closed, every time.** Every component defaults to the safest
   state. If unknown, deny. If ambiguous, deny. If unverifiable, deny.
   Safety is the default; convenience is added selectively and
   explicitly, never assumed. This applies to every layer — the Policy
   Engine, the Governor, the Capability Manager, the Secret Manager —
   not just the obviously security-critical ones.

5. **Test security independently of the Governor.** The deterministic
   security layer is tested *without* the Governor present: Can the
   container be escaped? Can filesystem boundaries be bypassed? Can
   network isolation be broken? These tests must pass **before** the
   Governor is integrated, and must keep passing with the Governor
   process killed mid-test. If a security test's pass/fail depends on
   what the Governor decides, it is not testing the security boundary —
   it is testing the Governor, which is a different (and lower-stakes)
   thing.

6. **Grow the Governor iteratively.** *Initial*: basic mission-alignment
   checking and simple allow/deny. *Intermediate*: contextual reasoning,
   behavioral profiling, risk assessment. *Advanced*: full lifecycle
   management, complex capability resolution, multi-step mission
   planning. Do not attempt to ship the advanced Governor in Phase 4 —
   see [`roadmap/phase-4-basic-governor.md`](./roadmap/phase-4-basic-governor.md)
   for the actual Phase 4 scope.

7. **Free to build, paid to scale.** The platform can be developed and
   demonstrated using open-source software and personally controlled
   infrastructure — a single developer can build a functional prototype
   through roughly Phase 5–6 without commercial infrastructure spend.
   Production-scale deployment (Phase 9–10) eventually requires paid
   compute, storage, bandwidth, domains, public networking, backups,
   monitoring, and potentially GPU infrastructure. Don't over-provision
   for Phase 10 while still building Phase 1.

## Non-negotiable rules (violating these breaks the security model)

- **Never add a generic shell-execution capability.** No
  `execute_shell_command`, no "just for flexibility" raw command
  interface. Every capability is structured, typed, and individually
  policy-evaluable. See
  [`docs/06-mcp-api-spec.md`](./docs/06-mcp-api-spec.md) §"Why MCP is the
  first-class interface."
- **The Governor never sees secret values, only that they exist.**
  Secrets are generated, stored, and injected by a dedicated Secret
  Manager. If you find Governor code reading a credential's plaintext
  value, that's a bug regardless of how convenient it seemed.
- **The Governor cannot override a Policy Engine `PROHIBITED` result,
  ever.** This must be an assertable invariant in your test suite, not
  just an emergent property of control flow. See
  [`docs/10-data-models-and-schemas.md`](./docs/10-data-models-and-schemas.md)
  §Decision for the exact invariant.
- **The audit log is append-only and lives outside any World's own
  control.** A World, even fully compromised, must never be able to
  read, modify, or delete its own audit trail.
- **Every capability request passes through all nine steps of the
  request pipeline.** No capability type gets a shortcut — not even
  ones added later by the Capability Marketplace. See
  [`ARCHITECTURE.md`](./ARCHITECTURE.md) §"The nine-step request flow."

## Where to find the contract, not just the prose

When you're implementing a data structure, don't rely on remembering
the prose description from `docs/` — use the machine-readable schema in
[`specs/schemas/`](./specs/schemas/) as the actual contract, and the
policy files in [`specs/policies/`](./specs/policies/) as the actual
default configuration. These are meant to be loaded directly, not just
read.

## Definition of done, per phase

Each phase in [`ROADMAP.md`](./ROADMAP.md) has its own exit criteria,
stated explicitly in its file under `roadmap/`. A phase is not done when
the happy path works — it's done when its stated exit criteria pass,
including any adversarial test the phase document specifies (e.g. "kill
the Governor mid-session and confirm the World stays safe"). Do not
proceed to the next phase until the current one's exit criteria pass.
