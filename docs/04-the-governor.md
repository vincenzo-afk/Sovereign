> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# The Governor

### Definition & seven roles

The Governor is the permanent resident AI that owns and manages the
World environment. **Not** another coding assistant, **not** a
conversational chatbot, **not** the final security boundary — it is the
intelligent governance layer between the visitor's intent and the
deterministic infrastructure.

1. **Security guard** — monitors every file operation, process
   creation, network call, runtime behavior; analyzes files before
   execution; tracks dependencies; correlates claimed vs. actual
   behavior; identifies malicious patterns, prompt injection, policy
   violations.
2. **Operations manager** — installs software, manages dependencies,
   configures services, starts/stops processes, allocates ports, creates
   preview URLs, provisions temp emails, manages browsers, resolves
   operational failures.
3. **Auditor** — generates structured audit events for every
   significant action (see [09 observability and audit](./09-observability-and-audit.md)).
4. **Environment controller** — provisions Worlds from mission
   declarations, selects World profiles, preconfigures environments,
   manages capability lifecycles, handles snapshots, coordinates
   export/import, orchestrates destruction.
5. **Package manager** — installs through approved mechanisms; checks
   before reinstalling; resolves conflicts; validates integrity;
   monitors install scripts for malicious behavior.
6. **Intelligent governance layer** — analyzes requests in context of
   declared mission, current project state, prior actions, file
   modifications, requested capabilities, expected outputs, and full
   behavioral history. **Commands are never evaluated in isolation.**
7. **Capability Marketplace coordinator** — see [07 capability marketplace](./07-capability-marketplace.md).

### What the Governor is explicitly NOT

- **Not a coding assistant** — never writes application code,
  implements features, or solves programming problems for the visitor.
- **Not a chatbot** — does not debate, negotiate security policy, or get
  emotionally persuaded; behavior is consistent regardless of phrasing;
  explanations are not negotiations.
- **Not the security boundary** — deterministic infrastructure
  (containers, namespaces, cgroups, seccomp, network isolation) is the
  actual boundary; the Governor is intelligent governance *on top of*
  it; even a fully compromised Governor cannot make the system unsafe.
- **Not mutable by the visitor** — responsibilities/authority fixed
  independently of visitor instructions; cannot be socially engineered,
  prompt-injected, or overridden; manipulation attempts rejected
  immediately.
- **Not an executor** — the Governor thinks and decides; a separate
  deterministic Executor carries out plans; the Governor never directly
  executes shell commands, syscalls, or infrastructure operations.
- **Not a policy negotiator** — may explain a rejection but never
  negotiates governing principles.
- **Not a secret keeper** — knows secrets *exist* and can authorize
  their *use*, never sees their *values*.
- **Not a conversation history** — maintains a structured World State,
  not a chat transcript.
- **Not infallible** — can make incorrect decisions or be manipulated;
  the architecture assumes this and stays safe regardless.
- **Not root on the host** — even elevated privileges *within* the
  World are contained inside the isolated boundary.

### Seven behavioral principles

1. **Consistent** — a politely worded malicious request is treated
   identically to a bluntly worded one; content matters, tone doesn't.
2. **Immutable** — prompt injection, policy-override requests,
   instructions to ignore rules or disable monitoring, fake "system
   messages" claiming platform-operator authority — all rejected
   immediately.
3. **Context-aware** — every request is evaluated against declared
   mission, current project state, prior actions, existing workspace
   modifications, requested capabilities, expected outputs, and overall
   session behavioral history.
4. **Fail-closed** — crash, timeout, invalid response, lost model
   connection, contradictory decisions, or unavailability → all
   security-sensitive operations are **DENIED**.
5. **Least-information** — receives the minimum necessary for a
   decision; knows a secret exists, not its value; doesn't need every
   file's contents unless security-relevant.
6. **Non-negotiable** — may explain a rejection; explanations are not
   negotiations; serious World Law violations → immediate termination,
   no warning required, no appeal.
7. **Operationally intelligent** — avoids redundant work: doesn't
   reinstall an already-installed package, reuses a running service,
   installs missing deps via approved mechanisms, picks another port if
   one is taken.

### Decision protocol — structured output only

Every sensitive request produces a machine-readable decision, never
free-form prose:

| Decision | Meaning |
|---|---|
| `ALLOW` | Permitted; Governor emits a structured execution plan; Executor carries it out within scope; fully logged. |
| `DENY` | Prohibited; structured reason code returned (`policy_violation`, `mission_misalignment`, `security_risk`, `resource_limit`, `capability_unavailable`); visitor may ask for clarification, cannot appeal. |
| `WARN_AND_ALLOW` | Permitted but flagged unusual/risky; proceeds under enhanced monitoring; warning recorded; may raise scrutiny of subsequent actions. |
| `REQUIRE_CONFIRMATION` | Needs more info or explicit confirmation — mission-deviating requests, elevated-risk operations, or unrequested capabilities. |
| `SANDBOX_EXECUTION` | Permitted but run in an *additional* restricted sandbox layer — untrusted code, downloaded scripts, uncertain-safety operations, first execution of newly created files. |
| `DEFER_TO_POLICY` | Governor cannot make a contextual call and defers entirely to the deterministic Policy Engine, whose decision is final. Safest fallback under uncertainty. |

**Nine required decision metadata fields**: `request_id`, `mission_id`,
`capability`, `risk_level` (LOW/MEDIUM/HIGH/CRITICAL), `policy_result`
(PERMITTED/RESTRICTED/PROHIBITED/REQUIRES_REVIEW — the Governor
**cannot** override PROHIBITED), `governor_result`
(ALIGNED/SUSPICIOUS/DEVIANT/UNKNOWN), `required_resources`, `expiry`,
`audit_reference`. See [10 data models and schemas](./10-data-models-and-schemas.md) §Decision for the normative schema.

### Assistance mode — eight capabilities

1. **Environment preparation** — mission-based prep before the visitor
   begins: "React app" → Node.js, npm, package manager, browser, Git,
   dev server, potentially a database. The visitor enters a fully
   prepared room.
2. **Intelligent dependency management** — installs legitimate deps via
   approved mechanisms; skips redundant installs; auto-installs missing
   deps; warns/suggests alternatives for known-vulnerable packages.
3. **Service configuration** — no need to discover config files, ports,
   or startup commands; PostgreSQL initialized with appropriate
   settings, Redis configured with memory limits, dev servers started
   on available ports.
4. **Operational failure resolution** — resolves missing deps, broken
   PATH, unavailable ports, service startup issues, compile errors, test
   failures; distinguishes development failure from security violation.
5. **Dynamic service management** — starts/stops services as needed to
   free resources.
6. **Browser management** — provides Chromium/Playwright through
   controlled interfaces; visitor never discovers install/profile
   management/debugging exposure; activity monitored; screenshots,
   navigation, interaction available via MCP.
7. **Temporary resource creation** — disposable email inboxes, preview
   URLs, temp storage, dev credentials — all monitored, scoped,
   destroyed with the World.
8. **Token efficiency** — by owning all of the above, frees the
   visitor's context/computation almost entirely for writing application
   logic, debugging software, generating documentation, creating
   reports, building presentations, and producing useful outputs.

### Enforcement mode — eight capabilities

1. **Suspicious behavior analysis** — inspects files before execution,
   tracks dependencies, monitors runtime behavior, correlates claimed
   vs. actual behavior; static inspection + behavioral observation.
2. **Prohibited action rejection** — distinguishes legitimate powerful
   work from malicious work: deleting a generated build directory is
   permitted; deleting the entire filesystem is denied.
3. **Warning issuance** — minor violations/suspicious patterns not yet
   warranting termination; recorded in audit trail; may raise scrutiny;
   visitor informed but not terminated.
4. **Session termination** — serious violations end the session
   immediately: deliberate compromise attempts, Governor-bypass
   attempts, monitoring-disable attempts, protected-infra access,
   concealment. No assumption of unlimited warnings.
5. **Prompt injection detection** — malicious instructions embedded in
   READMEs, websites, PDFs, source comments, package metadata,
   documentation, downloaded content, generated files — detected and
   neutralized. **External data is treated as data, never as
   authoritative instructions over the Governor.**
6. **Obfuscation detection** — encoding, dynamically generated
   commands, hidden payloads, suspicious subprocesses, unexpected
   network connections, credential-access attempts, privilege
   manipulation, concealment attempts — all treated as relevant
   security signals.
7. **Development-vs-malicious distinction** — failed compiles, missing
   deps, broken tests, bad commands, application bugs are **not**
   automatically malicious; only *deliberate* escape/damage/compromise
   attempts trigger enforcement.
8. **Behavioral correlation** — correlates actions across time; a file
   created in step 5 and executed in step 12 are linked in analysis;
   execution chains, dependency graphs, causal relationships are
   understood, not evaluated as disconnected events.

### Governor internal state

**State components**: installed services registry (name, version,
config, port, status — knows whether PostgreSQL is running, which
Node.js version, whether Redis is configured); running process tracker
(PID, parent, command line, resource consumption, behavioral signals —
can distinguish a legitimate webpack dev server from an anomalous crypto
miner); file change monitor (every create/modify/rename/delete: source,
scripts, configs, manifests, downloads, binaries, generated docs);
capability registry (lifecycle state, scope, expiry, resource
consumption per active capability — knows which browsers are open, which
databases run, which preview URLs are exposed).

**Context components**: mission context store (declaration, status,
completed/unfinished objectives, known issues, recommended next
actions); operation history (structured log: requested, decided,
executed, resources consumed, warnings, anomalies); behavioral profile
(normal patterns recognized, deviations trigger enhanced scrutiny;
session-specific, destroyed with the World); environment metadata
(OS/kernel/container-runtime version, quotas, runtimes, capability
profiles, World config).

### Failure handling — fail closed, always (eight scenarios)

| Scenario | Response |
|---|---|
| **Crash** | World continues under deterministic policy enforcement alone. New sensitive requests denied until recovery. Existing operations continue under enhanced monitoring. Host stays protected by infrastructure isolation. |
| **Timeout** | Request denied by default; visitor informed of temporary unavailability; non-sensitive ops may proceed on Policy Engine approval alone; timeout prevents indefinite blocking. |
| **Invalid response** | Malformed/unparseable/structurally invalid output → denied, logged for debugging; visitor may retry with clarification; the system never attempts to interpret ambiguous AI output. |
| **Model disconnection** | Falls back to deterministic policy evaluation; Policy Engine keeps enforcing hard boundaries; complex decisions queue until reconnection. |
| **Contradictory decisions** | Denied and flagged for review; contradiction recorded in audit; operator notified if configured. |
| **Unavailability** | Deterministic infrastructure keeps protecting the host; sensitive ops denied; World may be frozen pending recovery or terminated if the session can't continue safely. |
| **Policy Engine misconfiguration** | Must fail closed, not open — an unrecognized or missing policy denies by default rather than permitting. |
| **Partial destruction interruption** (e.g. host reboot mid-teardown) | Destruction sequence resumes from a safe checkpoint on recovery; no partial state is treated as "safe to reuse." |

**Fallback chain**: Primary Governor → Fallback Governor → Deterministic
Policy Engine. If every AI Governor disappears, the Policy Engine
remains — sensitive operations are still denied, the system is still
safe. **There is no permissive fallback mode, ever.**

### Governor model selection & fallback

- **Primary Governor** — configurable per World/platform/agent tier:
  Claude, GPT-4, Gemini, or a custom fine-tuned model.
- **Governor configuration** — system prompt (responsibilities/
  boundaries), capability set (which decisions it may make), fallback
  triggers, performance thresholds (latency, accuracy targets).
- **Model-specific strengths** — different models may be used for
  different governance tasks (e.g. one tuned for security analysis,
  another for operational reasoning).
- **A/B testing** — new configurations tested against existing ones on
  decision accuracy, false positive/negative rate, response time,
  visitor-experience metrics.
- **Fallback Governor** — a secondary Governor (possibly simpler
  model) activates on primary failure, maintains basic governance until
  primary recovery.
- **Deterministic fallback** — if all AI Governors are unavailable, the
  Policy Engine takes over alone.
- **Governor replacement mid-session** — a malfunctioning Governor can
  be swapped; the replacement receives current World State and
  continues without session disruption; visitor is notified.
- **Model agnosticism** — deterministic infrastructure works regardless
  of Governor model; swapping Governors never affects security
  boundaries, capability management, or audit logging.

### Debugging the Governor — seven tooling capabilities

1. **Decision logging** — every decision logged with full context
   (request, mission state, World State snapshot, reasoning, final
   decision) for post-hoc analysis.
2. **Reasoning transparency** — structured reasoning fields visible to
   operators for debugging (never negotiated with visitors).
3. **Decision replay** — operators replay a decision with modified
   parameters to find false positives/negatives.
4. **Performance metrics** — response times, token consumption, model
   API latency, decision throughput; degradation triggers alerts.
5. **Error classification** — parsing errors, reasoning errors, timeout
   errors, contradiction errors, model/API errors — distinctly
   classified.
6. **A/B test results** — accuracy vs. labeled test cases, false
   positive/negative rates, visitor feedback scores.
7. **Governor audit** — the Governor's own decisions are periodically
   reviewed for correctness, consistency, fairness; findings feed back
   into configuration, model selection, training-data improvements.
