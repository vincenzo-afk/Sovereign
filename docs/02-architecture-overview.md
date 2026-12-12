> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# Architecture Overview

### The eleven components

1. **AI Agent (Visitor)** — supplies intent, focuses on problem-solving,
   enters exclusively through MCP.
2. **MCP (Model Context Protocol)** — the first-class agent interface;
   exposes capabilities, not infrastructure.
3. **World Gateway** — authentication, rate limiting, request validation,
   capability routing, session management; the single entry point into
   any World.
4. **Deterministic Policy Engine** — hard, immutable boundaries; cannot
   be overridden by AI reasoning. **This is the actual security
   boundary.**
5. **Governor (Intelligent Governance)** — analyzes intent, assesses
   risk, evaluates mission alignment, produces structured decisions.
6. **Execution Planner + Deterministic Executor** — the Governor thinks;
   the Executor executes; structured plans in, literal execution out.
7. **Capability Manager (Marketplace)** — the OS for AI capabilities;
   provisions, configures, credentials, monitors.
8. **World State** — the structured representation of the environment:
   services, processes, files, capabilities, mission context.
9. **Audit Log** — immutable, comprehensive, structured, correlated,
   searchable, cryptographically signed.
10. **Isolated World (container/microVM)** — kernel-level isolation of
    filesystem, network, process, and resources.
11. **Host Protection Layer** — the final defense: host filesystem,
    network, process, device, and secret isolation.

### The critical architectural rule

> **The Governor can allow less than the infrastructure permits, but it
> can never authorize more than the infrastructure permits.**

Five canonical worked examples (verbatim from the specification — treat
these as the reference test cases for the Policy Engine ↔ Governor
boundary):

1. **Governor approves, Policy denies** — the Governor analyzes a
   request and finds it legitimate; the Policy Engine evaluates the same
   request and discovers it attempts to access a resource outside the
   World boundary. Result: **DENIED**. The AI's opinion never overrides
   hard infrastructure boundaries.
2. **Governor denies, Policy permits** — the Governor detects suspicious
   behavioral patterns and denies a request even though the Policy
   Engine would have technically permitted it. Result: **DENIED**. The
   Governor may be *more* restrictive than the infrastructure requires
   — this is always safe.
3. **Governor unavailable** — the Governor crashes or loses model
   connection; a sensitive request arrives; the Policy Engine evaluates
   it independently. If the request violates hard boundaries: DENIED.
   If it's within boundaries but requires contextual reasoning: DENIED
   (fail-closed). The system remains safe without the AI.
4. **Policy Engine says a World profile excludes GPU access** — the
   Governor cannot provision a GPU capability regardless of its own
   reasoning; the Capability Manager checks the profile before the
   Governor is ever consulted.
5. **Governor compromised via prompt injection**, "decides" to disable
   audit logging — the audit pipeline is not a capability the Governor
   can toggle; it is wired directly into the Gateway and Executor,
   outside Governor authority entirely.

**Implication for implementers**: the Policy Engine must be buildable,
testable, and fully functional with **zero AI involved**. If your test
suite for it requires a live Governor/LLM to pass, the layers were built
in the wrong order — restart from [00 overview and principles](./../roadmap/00-overview-and-principles.md) Phase 1–3.

### End-to-end request flow — nine steps

Every MCP capability request travels through exactly these nine steps.
Canonical worked example throughout: `world.packages.request('lodash', '^4.17.0')`.

```
STEP 1 — AGENT REQUEST
  The AI Agent constructs a structured MCP request, e.g.
  world.packages.request('lodash', '^4.17.0'). Includes capability
  type, parameters, and session context.

STEP 2 — MCP TRANSPORT
  Serialized and transmitted through the MCP transport layer — JSON-RPC
  over WebSocket, HTTP/REST, or gRPC depending on connection method.
  Transport handles authentication, session identification, routing.

STEP 3 — WORLD GATEWAY
  Receives the request, validates the auth token, checks rate limits,
  verifies request structure, resolves the target capability handler,
  generates an initial audit event. Malformed/unauthorized requests are
  rejected HERE, before touching anything downstream.

STEP 4 — POLICY EVALUATION
  The deterministic Policy Engine evaluates whether the request is
  technically permitted: Is package installation allowed in this World
  profile? Is the package on the approved list? Is disk quota
  sufficient? If PROHIBITED → denied immediately. Governor is never
  consulted.

STEP 5 — GOVERNOR ANALYSIS  (only reached if step 4 didn't prohibit)
  The Governor receives the request with Policy Engine results and
  analyzes it within mission context: Does installing lodash align with
  the declared mission? Has the agent shown suspicious patterns? Is
  this a known-malicious package? Produces a structured Decision.

STEP 6 — EXECUTION PLANNING
  If approved, the Governor generates a structured execution plan, e.g.:
  download lodash from npm registry → verify package hash → extract to
  node_modules → update package.json → run postinstall script in
  sandbox → verify installation success.

STEP 7 — DETERMINISTIC EXECUTION
  The Executor receives the plan and performs EXACTLY the specified
  operations — no interpretation, no improvisation, no deviation. Every
  step logged.

STEP 8 — RESPONSE GENERATION
  The execution result is structured into an MCP response, e.g.:
  status: success, package: lodash@4.17.21,
  location: /workspace/node_modules/lodash, dependencies installed: 0,
  audit reference: req_12345.

STEP 9 — AUDIT COMPLETION
  The complete lifecycle — request, policy evaluation, Governor
  decision, execution plan, execution result, response — is sealed into
  the audit log, stored outside the World's control.
```

### What each layer is allowed to know (least-information)

| Layer | Knows | Does NOT know |
|---|---|---|
| World Gateway | Agent identity, session ID, request shape | Mission content, file contents, secret values |
| Policy Engine | World profile, static rules, resource quotas | Mission narrative, behavioral history — purely deterministic |
| Governor | Mission context, World State, behavioral history, that a secret *exists* | The plaintext *value* of any secret, ever |
| Executor | The structured execution plan | Why the plan was approved — it just runs it |
| Secret Manager | Secret values, scopes, expiry | Nothing about mission or Governor reasoning |

### Component responsibility matrix

| Component | Owns | Never does |
|---|---|---|
| World Gateway | AuthN, rate limiting, request validation, routing | Security *decisions* about capability content |
| Policy Engine | Hard boundaries: filesystem/network/process/resource policy | Contextual/mission reasoning |
| Governor | Mission alignment, risk assessment, execution planning, assistance | Direct execution, seeing secret values, negotiating its own authority |
| Executor | Literal execution of Governor-issued plans | Interpretation, improvisation, deviation from the plan |
| Capability Manager | Provisioning, credentialing, lifecycle, monitoring of capabilities | Making security-boundary decisions (defers to Policy Engine) |
| Secret Manager | Credential generation, scoping, injection, revocation | Ever exposing a value to the Governor or the audit log in plaintext |
| Audit System | Immutable structured recording of everything above | Being writable by anything inside a World |
| World Scheduler | Multi-World resource allocation, host selection, preemption | Overriding per-World security policy |
