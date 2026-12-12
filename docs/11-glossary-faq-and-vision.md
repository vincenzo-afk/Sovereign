> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# Glossary, FAQ & Long-Term Vision

### Glossary — eleven core terms

| Term | Definition |
|---|---|
| **World** | A temporary, isolated, mission-aware execution environment created specifically for an autonomous AI agent. The fundamental unit of execution in SOVEREIGN. |
| **Governor** | The permanent resident AI that owns and manages the World environment. The intelligent governance layer — not a coding assistant, not the security boundary. |
| **Visitor** | The autonomous AI agent that enters the World as a guest. Supplies intent and performs the intellectual work. |
| **MCP (Model Context Protocol)** | The first-class, primary agent-facing interface into the World. Exposes capabilities, not unrestricted infrastructure. |
| **Capability** | A provisioned, configured, credentialed, and monitored resource available through structured interfaces. |
| **Capability Marketplace** | The subsystem that transforms agent intent into fully provisioned capabilities. |
| **World State** | The Governor's structured internal representation of the actual environment: services, processes, files, capabilities, mission context. |
| **Policy Engine** | The deterministic, non-negotiable security layer that enforces hard boundaries. The actual security boundary of the system. |
| **Deterministic Executor** | Receives structured execution plans from the Governor and performs exactly the specified operations. |
| **World Gateway** | The single entry point into any World. Handles authentication, rate limiting, validation, routing, session management. |
| **Handoff Manifest** | The machine-readable document included in exports that enables AI-to-AI project continuation. |

### FAQ

**Q: Can the Governor be jailbroken?** The Governor is designed to
resist prompt injection and adversarial manipulation, but security does
not depend on it remaining uncompromised. The deterministic
infrastructure and isolation remain authoritative even if the Governor
makes an incorrect decision or becomes compromised ([05 security architecture](./05-security-architecture.md) §"Critical
architectural rule").

**Q: What happens if the agent needs root privileges?** Root inside the
World is not root on the host. Administrative privileges are contained
within the isolated boundary.

**Q: Can agents install any package they want?** No — package
installation is governed. The Governor evaluates each request against
mission, World profile, and security policies; known-malicious packages
are blocked; unknown packages may be sandboxed (`SANDBOX_EXECUTION`);
installation scripts are analyzed before execution.

**Q: How is this different from GitHub Codespaces or Gitpod?** Those
provide cloud development environments for humans. SOVEREIGN provides
AI-native execution environments for autonomous agents with intelligent
governance, a capability marketplace, and cross-model resumption — the
user is an AI, not a human.

**Q: Can I use my own AI model with SOVEREIGN?** Yes — SOVEREIGN is
model-agnostic; works with Claude, GPT, Gemini, open-source models, and
custom agents, both as Visitor and (with configuration) as Governor.

**Q: What programming languages are supported?** The initial prototype
targets **Python and Node.js**; later phases extend to Go, Rust, Java,
C/C++, and any language runnable in a Linux container.

**Q: How much does it cost to build?** Through roughly Phase 5–6, a
single developer can build a functional prototype using open-source
software and personally controlled infrastructure. Production-scale
deployment (Phase 9–10) requires paid compute, storage, bandwidth, and
networking.

**Q: Can agents access the internet?** Yes, but only through controlled
interfaces — network access is scoped, proxied, and logged; the Policy
Engine enforces domain policies, protocol restrictions, and bandwidth
limits; the agent cannot bypass the Network Gateway.

**Q: What happens to my data when the World is destroyed?** All data is
permanently deleted unless explicitly exported. Export packages contain
source code and project data but exclude secrets/credentials by
default.

**Q: Can multiple agents work on the same project?** Yes, through
export/import — one agent exports, another imports and resumes.
Real-time multi-agent collaboration within a single World is an
advanced/future capability, not part of the core Phase 0–6 build.

**Q: Is SOVEREIGN open source?** The specification is open; the
implementation can be open source or proprietary.

**Q: How do I get started?** Start with Phase 0 (Threat Model) and
Phase 1 (Minimal World). Build the deterministic security layer first.
Add the Governor later.

### Longer-term vision (directional, not part of the core Phase 0–10 build)

- **Advanced behavioral AI** — ML models trained specifically on agent
  behavioral patterns, improving anomaly detection and enabling
  predictive alerting over time.
- **Multi-agent Worlds** — multiple AI agents collaborating within a
  single World (e.g. one on frontend, one on backend, one on testing),
  with the Governor coordinating interactions and preventing conflicts.
- **Human-AI collaboration** — human operators and AI agents working
  together in the same World, with the Governor mediating interactions
  and maintaining security.
- **Specialized hardware** — TPUs, quantum simulators, FPGA accelerators
  provisionable through the Capability Marketplace.
- **Blockchain integration** — immutable audit trails on-chain for
  maximum tamper resistance; smart contracts for marketplace
  transactions; decentralized governance for federated Worlds.
- **Edge deployment** — Worlds running at the edge for low-latency AI
  execution across IoT/mobile-edge/CDN edge locations.
- **Autonomous governance** — Governors that learn from experience,
  adapt to new threats, and self-optimize configuration over time.

### The master specification sentence (restated in full)

> The World is not a VM that an AI controls. It is an AI-native
> operating environment in which the visiting agent supplies intent,
> while the Governor and deterministic infrastructure safely transform
> that intent into execution.
>
> This is SOVEREIGN: an AI-native operating ecosystem where every
> autonomous agent works inside a governed world that is intelligent,
> secure, disposable, mission-aware, observable, and optimized for
> productive collaboration between AI systems.

---

This is the final document in the reading order set out in
[`README.md`](../README.md) and [`docs/README.md`](./README.md). To
start building, continue to [`ROADMAP.md`](../ROADMAP.md) and
[`roadmap/00-overview-and-principles.md`](../roadmap/00-overview-and-principles.md).
