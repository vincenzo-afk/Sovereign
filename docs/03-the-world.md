> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# The World

### Definition — seven dimensions

- **Definition**: the fundamental unit of execution in SOVEREIGN — an
  intelligent, governed environment created for one autonomous agent.
  Every agent that enters receives a fresh, temporary execution
  environment isolated from every other session.
- **Temporary by design**: exists only for the mission's duration; not a
  persistent VM the agent rents; self-destructs after completion,
  eliminating accumulation of state, secrets, and vulnerabilities across
  sessions.
- **Isolated by architecture**: its own container/microVM/VM boundary;
  no shared filesystem, network namespace, or process space; Worlds
  cannot see, influence, or communicate with each other; isolation is
  kernel-level, not policy-level.
- **Pre-configured before entry**: prepared before the visitor begins —
  runtimes, tools, browsers, document libraries, databases preinstalled;
  the agent spends zero tokens on environment setup.
- **Mission-aware provisioning**: not generic — a React World gets
  Node.js/browsers/Git/databases, a document World gets Python/office
  libraries/PDF tools, a research World gets browsers/data processing.
- **Governed by laws**: every World has explicit laws defining what's
  permitted, derived from the mission declaration and World profile, but
  platform-level security policy is always authoritative.
- **Resumable through export**: before destruction, complete World
  State can be exported as a portable project package including source
  code, generated files, dependencies, mission metadata, **terminal
  history**, **execution logs**, and a machine-readable progress
  manifest.

### World lifecycle — eight stages

```
1. REQUEST ENTRY          Agent requests access via the MCP Gateway with
                           agent identity, desired World profile, and
                           preliminary mission info. Gateway authenticates
                           and validates.
2. MISSION DECLARATION    Visitor must explicitly describe: why it's
                           entering, what it intends to build, what
                           resources it expects, what outcome is expected.
                           This becomes the baseline for evaluating ALL
                           subsequent behavior.
3. WORLD PROVISIONING     Governor evaluates the mission declaration,
                           selects a World profile, provisions an isolated
                           environment, preinstalls tooling, establishes
                           governing policies, initializes World State.
4. CAPABILITY RESOLUTION  High-level requirements resolve into specific
                           capabilities. "I need a React app" becomes:
                           Node.js runtime, npm, Chromium, Git, dev-server
                           capability, possibly PostgreSQL.
5. ACTIVE SESSION         Visitor works inside the governed World. Governor
                           continuously monitors. Visitor expresses intent
                           through MCP interfaces only.
6. MISSION COMPLETION     Visitor signals completion, hits a session limit,
                           or is terminated by the Governor. World prepares
                           for destruction; final audit summary generated;
                           objectives evaluated.
7. EXPORT DECISION        Visitor may export its workspace as a portable
                           package (see [08 export import handoff](./08-export-import-handoff.md)). If not requested, the World
                           proceeds straight to destruction.
8. WORLD DESTRUCTION      Self-destructs completely: processes terminated,
                           storage removed, networking dismantled,
                           resources reclaimed. No trace remains unless
                           explicitly exported.
```

### World isolation — defense in depth

| Mechanism | What it does |
|---|---|
| Container isolation | Own filesystem, network namespace, process tree, IPC namespace per World; pre-built, hardened image. |
| Namespace separation | Linux namespaces (PID, network, mount, IPC, UTS, user) — processes cannot see host processes, other Worlds, or system-wide resources. |
| Cgroup resource limits | CPU shares, memory limits, disk I/O throttling, network bandwidth quotas enforced at kernel level. |
| Seccomp filtering | Dangerous syscalls (escape/privilege-escalation vectors) blocked regardless of agent intent. |
| Network isolation | Own network namespace; controlled egress only through the Network Gateway; private ranges, localhost, metadata endpoints, arbitrary TCP all blocked. |

Boundary enforcement, concretely:

- **Filesystem boundaries** — agent can only access `/workspace` and
  `/tmp` in its own namespace; `/etc`, `/proc`, `/sys`, and host
  directories are physically unreachable, not merely policy-denied.
- **Process isolation** — restricted privileges; cannot signal, ptrace,
  or interact with host processes; process creation monitored and
  rate-limited.
- **Device isolation** — direct host device access blocked; GPU access
  only through explicit Capability Marketplace provisioning + Policy
  Engine approval.
- **Secret isolation** — secrets live in the Secret Manager, never in
  the World's filesystem; scoped, temporary, excluded from exports by
  default.
- **Audit isolation** — each World has its own independent audit
  stream; audit logs from one World cannot be modified or accessed by
  another World or by the visitor inside the World.

### World profiles

| Profile | Includes | Explicitly excludes |
|---|---|---|
| **React Development World** | Node.js, npm/yarn/pnpm, Chromium+Playwright, Git, Vite/Next.js/CRA tooling, TypeScript, ESLint/Prettier, local dev server, public preview URL, optional PostgreSQL/SQLite, optional Redis, full internet for package downloads | — |
| **Document Generation World** | Python 3.11+, pip, python-docx, openpyxl, ReportLab, WeasyPrint, python-pptx, Pillow, matplotlib/seaborn, limited internet for templates | Browser automation, database access |
| **Research World** | Chromium+Playwright, Python (requests, BeautifulSoup), Pandas/Polars, SciPy, matplotlib, controlled internet for scraping | Package installation beyond a pre-approved list, database access, Docker |
| **Machine Learning World** | Python 3.11+, PyTorch/TensorFlow/JAX, CUDA toolkit (when GPU available), NumPy/Pandas/Scikit-learn, Hugging Face transformers, W&B/MLflow, dataset download, model checkpoint storage, GPU access when approved | General internet access for model weights (use cached/pre-approved sources only) |

`IMPLEMENTATION CHOICE`: store profiles as versioned declarative
manifests in a profile registry, not hardcoded in provisioning logic —
this enables Capability Discovery ([07 capability marketplace](./07-capability-marketplace.md)) and profile versioning without
code changes.

### World State — eight dimensions

The **Governor's structured internal representation of the actual
environment** — objective facts, never the agent's subjective
understanding or raw conversation history:

1. **Installed services** — which services, versions, ports, active
   config. Prevents redundant reinstalls.
2. **Running processes** — PID, parent, command line, resource
   consumption, behavioral signals per process.
3. **File system changes** — every create/modify/rename/delete: source
   code, scripts, configs, manifests, downloads, binaries, generated
   docs, runtime artifacts.
4. **Active capabilities** — registry of open browsers, running
   databases, exposed preview URLs, active temp emails, GPU
   allocations, permitted network connections.
5. **Mission context** — original declaration, current status, completed
   objectives, unfinished objectives, known issues, recommended next
   actions.
6. **Recent operations** — structured log of what was requested,
   decided, executed, resources consumed, warnings issued, anomalies
   detected.
7. **Environment metadata** — OS/kernel/container-runtime version,
   available quotas, installed runtimes, capability profiles, World
   config.
8. **(Derived) Behavioral profile** — built from the above over the
   session, session-scoped, destroyed with the World.

### World snapshots & checkpoints

- **Definition**: exact point-in-time capture of complete World State —
  filesystem, running processes, active capabilities, installed
  packages, database state, configuration. Immutable once created.
- **Auto-checkpointing**: created automatically before: package
  installation (in case of dependency conflicts), system-wide
  configuration changes (in case of misconfiguration), destructive file
  operations (in case of accidental deletion), operations with elevated
  risk profiles, and before executing untrusted code.
- **Manual snapshots**: requested by visitor or operator anytime — before
  major refactoring, at significant milestones, before experimental
  changes, before long-running operations.
- **Restoration**: reverts filesystem (all files/dirs/permissions),
  processes (running services & config), capabilities (active tokens),
  and database (schema & data) — atomically, either complete or not at
  all.
- **Naming**: unique ID (UUID), timestamp, optional description,
  automatic tags (manual / auto-checkpoint / pre-operation), creator
  identity.
- **Retention**: auto snapshots expire on a configurable period (e.g. 7
  days); manual snapshots persist indefinitely unless explicitly
  deleted; storage costs managed through differential storage.
- **Security**: encrypted at rest with platform-managed keys; requires
  administrative credentials to access or restore; visitor cannot access
  another World's snapshots.

### World destruction

Trigger conditions: mission completed, visitor voluntary exit, session
limit reached, World expiration, resource reclamation, or Governor
termination for a serious policy violation.

Destruction sequence, in order:

1. **Process termination** — every process forcefully killed, children
   before parents, zombies reaped.
2. **Filesystem cleanup** — all files permanently deleted; temp
   directories wiped; download caches cleared; build artifacts removed;
   filesystem namespace destroyed.
3. **Network dismantling** — interfaces destroyed, namespaces removed,
   firewall rules cleaned, DNS entries purged, preview URLs invalidated,
   temp email inboxes destroyed.
4. **Resource reclamation** — CPU/memory/disk/GPU/file-descriptors
   returned to the host pool.
5. **Capability revocation** — every active capability → REVOKED →
   DESTROYED; credentials invalidated; DB connections terminated;
   browser sessions closed; package caches cleared.
6. **Audit finalization** — final audit event records destruction
   reason, timestamp, resource-consumption summary, security violations;
   audit stream sealed and archived.
7. **Snapshot cleanup** — auto snapshots purged per retention policy;
   manual snapshots preserved unless configured otherwise.

Export happens *before* step 1, if requested. Once destruction begins,
there is no undo — Worlds are temporary and disposable by design.

### Graceful session termination — not all endings are the same

**Normal terminations**:
- **Mission completed successfully** — visitor signals completion;
  Governor verifies against declared objectives; export offered; World
  destroyed with full audit finalization.
- **Visitor voluntary exit** — visitor explicitly requests to leave;
  export offered before destruction; destruction proceeds based on
  visitor choice.
- **Session limit reached** — token/context/usage limit hit; Governor
  automatically triggers export (if configured); World preserved in
  exported form; agent notified of limit and export status.
- **World expiration** — max lifetime reached; Governor notifies with a
  grace period; visitor can request export during the grace period;
  automatic destruction if no export requested.

**Enforcement terminations**:
- **Resource reclamation** — host needs resources for higher-priority
  Worlds; Scheduler requests voluntary suspension; if no response, World
  is suspended (not destroyed) and can resume later; visitor notified.
- **Governor termination (minor)** — warnings, not termination; visitor
  informed and guided; session continues under enhanced monitoring.
- **Governor termination (serious)** — immediate session termination;
  visitor removed; World frozen (not immediately destroyed) to preserve
  forensic metadata; operator notified; World may be quarantined for
  investigation.
- **Governor termination (critical)** — immediate World destruction; no
  export permitted; no forensic preservation; threat neutralized
  instantly. Reserved for active escape attempts, host compromise
  attempts, or malware deployment.

### World Gateway — seven responsibilities

The single entry point into any World, sitting between MCP and the
Governor. Every request from every agent passes through it first.

- **Authentication** — API keys, JWT, OAuth2, enterprise SSO; invalid or
  expired credentials rejected before any World resource is touched.
- **Agent identity** — establishes Agent ID, Session ID, Mission ID for
  audit correlation, resource tracking, capability scoping.
- **Rate limiting** — per agent, per session, per World; configurable
  per World profile and agent tier.
- **Request validation** — structural/syntactic validation; rejects
  malformed requests, unknown capability types, invalid parameters
  before they reach anything else.
- **Capability resolution/routing** — filesystem → Filesystem Manager,
  packages → Package Manager, browser → Browser Manager, network →
  Network Gateway, etc.
- **Audit correlation** — generates the initial audit event for every
  request, tagged with agent/session identity, timestamp, request
  metadata.
- **Session management** — tracks active/pending/being-destroyed
  Worlds, enforces session limits and timeouts, coordinates
  termination.

### Multi-World architecture

- **World Scheduler** — the central component managing multiple Worlds
  on a single host or across a cluster; receives requests, evaluates
  resource availability, selects hosts, coordinates lifecycle.
- **Unique identity** — every World has a UUID preserved throughout its
  lifecycle, in audit logs, export packages, and snapshot metadata.
- **Isolated networking/filesystem per World** — own network namespace
  with unique IP allocation; own filesystem namespace; no shared
  directories; quotas enforced per-World.
- **World independence** — independent lifecycle (one World destroyed
  while others run), independent audit stream (not visible across
  Worlds, aggregated only at host level for admin analysis).
- **Host resource pool** — CPU cores, memory, disk, GPUs, network
  bandwidth allocated dynamically, reclaimed on destruction.
- **World priorities** — high-priority Worlds get resource preference;
  low-priority Worlds may be suspended/queued when resources are
  scarce.
- **Cross-World policies** — platform-wide policies apply to all
  Worlds; World-specific policies apply only to individual Worlds; the
  Policy Engine evaluates both layers for every request.

### World scheduling — seven mechanisms

- **Request queueing** — priority queue evaluated against available
  resources, agent tier, mission urgency, platform load; unmet requests
  queued with estimated wait times.
- **Host selection** — for multi-host deployments, chosen by current
  load, available resources, World profile requirements, network
  proximity, historical performance.
- **Resource reservation** — CPU shares, memory allocation, disk quota,
  GPU allocation reserved and unavailable to other Worlds until
  released.
- **Preemption** — low-priority Worlds may be preempted (suspended, not
  destroyed) when high-priority Worlds need resources; resumable when
  resources free up; logged and notified to the agent.
- **Auto-scaling** — new hosts provisioned when demand exceeds capacity,
  idle hosts decommissioned when demand decreases; configurable
  thresholds, cooldown periods, cost constraints.
- **Quality of service** — different agent tiers get different QoS:
  premium tiers get dedicated resources, faster scheduling, higher
  priority; free tiers share resources and may queue.
- **Fairness** — fairness algorithms prevent starvation; even
  low-priority Worlds eventually get resources; no agent permanently
  blocked by higher-priority requests.
