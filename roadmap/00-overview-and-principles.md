> Part of the [SOVEREIGN specification](../README.md). See [ROADMAP.md](../ROADMAP.md) for the full phase index.

## 11. Implementation Roadmap (Phase 0–10)

## Seven implementation principles

1. **Start small** — the first implementation stays intentionally
   smaller than the final vision: a single-host World with strong
   isolation, a basic mission declaration system, a Governor, controlled
   filesystem access, package management, Python and Node.js, Git,
   browser support, logging, lifecycle management, and World
   export/import. Advanced components come later.
2. **Build on open source** — use existing open-source infrastructure
   wherever practical: containers, Linux namespaces, cgroups, seccomp,
   browser automation frameworks, reverse proxies, storage systems,
   databases, logging systems, language runtimes. The *innovation*
   should live in the orchestration layer, Governor architecture,
   mission-aware governance model, capability system, World lifecycle,
   and resumable AI workspace model — not in reinventing container
   runtimes.
3. **Security first** — the deterministic security layer (Policy
   Engine, container isolation, namespace separation, resource quotas)
   must be built *before* the AI Governor. The Governor is added on top
   of an already-secure foundation. **Never build the Governor first and
   add security later.**
4. **Fail closed** — every component defaults to the safest state. If
   unknown, deny. If ambiguous, deny. If unverifiable, deny. Safety is
   the default; convenience is added selectively.
5. **Test security independently** — the deterministic security layer
   is tested *without* the Governor present: Can the container be
   escaped? Can filesystem boundaries be bypassed? Can network isolation
   be broken? These tests must pass **before** the Governor is
   integrated.
6. **Iterative Governor development** — starts simple, grows
   sophisticated. *Initial*: basic mission-alignment checking and
   simple allow/deny. *Intermediate*: contextual reasoning, behavioral
   profiling, risk assessment. *Advanced*: full lifecycle management,
   complex capability resolution, multi-step mission planning.
7. **Free to build, paid to scale** — the platform can be developed and
   demonstrated using open-source software and personally controlled
   infrastructure; a single developer can build a functional prototype
   without commercial infrastructure spend if workloads stay on their
   own machine. Production-scale deployment eventually requires paid
   compute, storage, bandwidth, domains, public networking, backups,
   monitoring, and potentially GPU infrastructure.

## Getting started

> Start with Phase 0 (Threat Model) and Phase 1 (Minimal World). Build
> the deterministic security layer first. Add the Governor later. Use
> existing open-source tools for containers, networking, and
> monitoring. Focus on the orchestration layer and governance model as
> the primary innovations.
