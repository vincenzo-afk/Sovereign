> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# Observability & Audit

### Seven observability principles

- **Design principle**: SOVEREIGN is designed from the ground up for
  observability. Every component generates structured telemetry; every
  decision is recorded; every action is traceable. The system can
  answer: What did the visitor request? What did the Governor
  understand? What resources were provisioned? Which policy was
  applied? What command was executed? What happened afterward? Why was
  an action allowed or rejected? Why was a session terminated?
- **Structured telemetry**: all observability data is structured, not
  free-form text — typed fields, enumerated values, defined schemas —
  enabling automated analysis, alerting, and reporting without parsing
  human-readable logs.
- **Three pillars**: **Metrics** (numerical measurements: CPU usage,
  memory consumption, request latency, error rates, capability
  utilization), **Logs** (structured event records: every request,
  decision, execution, outcome), **Traces** (end-to-end request flows:
  from agent request through Gateway, Policy Engine, Governor, Executor,
  and World, with timing and dependency information).
- **Real-time dashboards**: active Worlds, resource utilization, request
  rates, error rates, security alerts, capacity planning metrics —
  updated continuously with minimal latency.
- **Alerting**: automated alerts on security violations, resource
  threshold breaches, Governor failures, World destruction anomalies,
  network policy violations, and capability abuse patterns; routed via
  email, Slack, PagerDuty, or webhook.
- **Historical analysis**: complete historical data for trend analysis,
  capacity planning, security investigation, performance optimization;
  retained per configurable policies; long-term storage uses efficient
  compression and indexing.
- **Visitor transparency**: the visitor can inspect appropriate portions
  of its own telemetry — its own audit trail, resource consumption,
  capability usage, execution history — but cannot access telemetry from
  other Worlds or the complete administrative stream.

### Audit event types — twelve categories

**Operational events**:
- **Mission declaration** — agent identity, mission description,
  expected resources, expected outcome, timestamp, Governor acceptance
  decision. Baseline for all subsequent alignment evaluation.
- **Environment provisioning** — World profile selected, container
  image used, resources allocated, capabilities pre-installed,
  provisioning duration.
- **Package installation** — name, version, source registry,
  installation method, hash verification result, postinstall script
  execution, sandbox status, outcome.
- **Browser activity** — session ID, URLs visited, navigation events,
  screenshots taken, JS execution, downloads initiated, resource
  consumption.
- **File operations** — path, operation type (create/modify/rename/
  delete), content hash before/after, performing process, Governor
  decision.
- **Dependency downloads** — URL, domain, file size, hash, download
  duration, malware scan result.

**Security & resource events**:
- **Command execution** — command line, arguments, environment
  variables, working directory, PID, exit code, stdout/stderr
  summaries, execution duration, Governor decision.
- **Network requests** — source IP, destination IP, destination domain,
  protocol, port, request/response size, duration, policy evaluation.
- **Process creation** — parent process, child process, command line,
  resource limits, behavioral signals.
- **Resource usage** — CPU, memory, disk I/O, network bandwidth, GPU
  utilization at regular intervals.
- **Policy decisions** — request ID, policy evaluated, deterministic
  result, Governor result, risk level, reasoning metadata.
- **Warnings** — warning type, severity, triggering event, recommended
  action, visitor notification status.
- *(implicit thirteenth category, referenced throughout)* **session
  termination** — termination type (see [03 the world](./03-the-world.md) §"Graceful session
  termination"), reason, timestamp, forensic disposition.

### Audit event structure — fourteen fields per event

| Field | Meaning |
|---|---|
| `event_id` | Unique identifier (UUID); correlation, referencing, deduplication; globally unique. |
| `timestamp` | Precise UTC timestamp, nanosecond precision; events ordered by timestamp; NTP-synchronized clocks across all components. |
| `world_id` | The World where the event occurred; filters all events for a specific World; links events across its lifecycle. |
| `agent_id` | The visiting AI agent's identifier; tracks behavior across multiple Worlds/sessions; supports agent reputation scoring. |
| `session_id` | The specific session identifier; distinguishes multiple sessions by the same agent; links events within one continuous session. |
| `request_id` | The request that triggered the event; links to the complete request lifecycle (request → policy evaluation → Governor decision → execution → response). |
| `event_type` | Enumerated: `mission_declaration`, `environment_provisioning`, `package_installation`, `browser_activity`, `file_operation`, `dependency_download`, `command_execution`, `network_request`, `process_creation`, `resource_usage`, `policy_decision`, `warning`, `session_termination`. |
| `capability` | The specific capability involved, e.g. `filesystem_write`, `network_https`, `browser_navigation`, `package_install`, `process_execution`. |
| `policy_result` | `PERMITTED` \| `RESTRICTED` \| `PROHIBITED` \| `REQUIRES_REVIEW` — the deterministic Policy Engine's evaluation, independent of AI reasoning. |
| `governor_result` | `ALIGNED` \| `SUSPICIOUS` \| `DEVIANT` \| `UNKNOWN` — the AI governance layer's decision. |
| `risk_level` | `LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL` — enables risk-based filtering and alerting. |
| `resources_consumed` | CPU time, memory allocated, disk I/O, network bandwidth, GPU time consumed by the operation. |
| `behavioral_signals` | Observed patterns influencing the decision: file access anomalies, network destination anomalies, process tree anomalies, timing anomalies, mission deviation. |
| `contextual_information` | Event-type-specific detail — file ops: path/hash/size; network requests: domain/port/protocol; package installs: registry/version/hash. |

### Audit log security — integrity measures

- **Append-only storage** — once written, events cannot be modified or
  deleted; enforced at the filesystem or database level.
- **Cryptographic signing** — events signed with platform-managed keys;
  signatures verified on read; tampered events detected and flagged;
  keys rotated regularly.
- **External storage** — stored outside the World's filesystem; the
  visitor has no filesystem access to audit storage; even a World escape
  cannot reach the audit logs.
- **Distributed replication** — replicated across multiple storage
  nodes; no single point of failure; a failed node doesn't lose the
  audit trail.
- **Access control** — the visitor can read its own audit trail for
  transparency; platform operators can read all audit trails;
  third-party integrations receive filtered, authorized views.
- **Retention policies, archival, "audit of auditing," compliance
  support, and forensic preservation** round out the full integrity
  measure set referenced by the specification.

### Behavioral analysis

**Behavioral profiling**:
- **Baseline establishment** — the Governor builds a per-visitor
  behavioral baseline during the initial session phase: typical file
  access paths, common package installation sequences, expected network
  destinations, standard process trees.
- **Deviation detection** — subsequent behavior compared against the
  baseline; deviations trigger enhanced scrutiny (accessing files
  outside normal paths, installing unusual packages, connecting to
  unexpected domains, spawning anomalous processes).
- **Mission alignment scoring** — every action receives an alignment
  score; consistently low scores trigger warnings or termination.
- **Temporal analysis** — behavior analyzed over time, not just at
  individual moments; a series of individually benign actions may form
  a malicious pattern viewed together; the Governor correlates across
  the session timeline.
- **Cross-session correlation** — patterns correlated across sessions by
  the same agent; an agent with repeated policy-violation attempts
  across sessions receives elevated scrutiny and may be restricted or
  banned.

**Anomaly detection patterns**:
- **File access** — sensitive-path access, rapid create/delete, large
  transfers, hidden-file access, system-file modification.
- **Network behavior** — connections to known-malicious domains, large
  data transfers, private-IP connections, metadata-endpoint access, DNS
  tunneling patterns.
- **Process behavior** — crypto-mining patterns, fork bombs, setuid
  execution attempts, ptrace usage, command-line-hiding processes.
- **Capability abuse** — excessive requests, requests inconsistent with
  the mission, scope-escalation attempts, rapid create/destroy cycles.
- **Execution chain analysis** — the Governor traces chains (file A
  creates file B, file B downloads resource C, resource C executes
  process D); suspicious chains flagged even if individual steps look
  benign.

### Human Override Layer — ten administrative capabilities

1. **Administrative control plane** — dedicated interface for platform
   operators with elevated privileges, completely separate from the
   agent-facing API; requires MFA and role-based access control.
2. **World termination** — operators forcefully terminate any active
   World; immediate and irreversible; reason logged; visitor notified if
   possible; resources reclaimed.
3. **Capability revocation** — operators revoke any active capability in
   any World; immediate; credentials invalidated; visitor notified;
   reason logged.
4. **Audit log inspection** — full read access to all audit logs across
   all Worlds; advanced search, filtering, export; supports compliance
   investigations, security analysis, debugging.
5. **World freeze** — suspends all processes, blocks new requests,
   preserves current state without destroying it; useful for forensic
   investigation before deciding on termination.
6. **Snapshot restoration** — operators restore any World to any
   previous snapshot, overriding visitor requests; useful for
   catastrophic-failure recovery or investigating historical states.
7. **World destruction** — operators destroy any World, including
   frozen ones; irreversible; export may be requested first; reason
   logged.
8. **Policy modification** — operators modify World policies,
   platform-wide policies, and capability restrictions; changes take
   effect immediately for new requests; existing operations are not
   retroactively affected.
9. **Resource reallocation** — increase/decrease quotas or move Worlds
   between hosts; changes logged and notified to affected agents.
10. **Governor replacement** — replace a compromised or malfunctioning
    Governor with a new instance; the replacement receives current
    World State and continues governance with no World disruption.

### Debugging the Governor

See [04 the governor](./04-the-governor.md) §"Debugging the Governor" for the full seven-capability list
(decision logging, reasoning transparency, decision replay, performance
metrics, error classification, A/B test results, Governor audit) — this
tooling is built as a consumer of the same audit event stream described
in this section, not a separate logging path.
