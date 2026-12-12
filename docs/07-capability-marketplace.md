> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# Capability Marketplace

### Definition & seven principles

- **Definition**: the subsystem that transforms high-level agent intent
  into fully provisioned, configured, credentialed, and monitored
  resources — the mechanism by which the World becomes an operating
  system for AI capabilities.
- **Intent-based provisioning**: the agent does not request specific
  infrastructure operations; it states "I need PostgreSQL" and the
  Marketplace resolves this into: provision instance, configure
  settings, generate scoped credentials, create connection info, monitor
  usage. The agent never installs, configures, or credentials anything
  itself.
- **Dynamic resolution**: capabilities are not pre-allocated; resolved
  dynamically based on mission, World profile, current resource
  availability, and policy constraints. A GPU request checks
  availability, quota, and policy before provisioning.
- **Lifecycle management**: every capability has a defined lifecycle
  (eight states — see below) that the Marketplace manages automatically.
- **Scoped credentials**: provisioning generates scoped, temporary
  credentials — e.g. a database credential valid only for that specific
  instance, expiring when the capability is revoked; never exposed to
  the agent's value layer.
- **Monitored usage**: every capability is continuously monitored for
  resource consumption, behavioral patterns, and anomalies; unusual
  patterns trigger alerts or automatic suspension.
- **Clean destruction**: when no longer needed or the World is
  destroyed, destruction is clean — DB data wiped (unless explicitly
  exported), credentials invalidated, network endpoints dismantled,
  resources returned to the pool.

### Capability lifecycle — eight states (exact, corrected)

```
REQUESTED → EVALUATING → APPROVED → PROVISIONING → ACTIVE
   → SUSPENDED → REVOKED → DESTROYED
```

1. **Requested** — agent requests a capability via MCP; request enters
   the evaluation queue; request ID generated; initial audit event
   created; tagged with agent session ID and mission context.
2. **Evaluating** — Governor and Policy Engine assess mission alignment,
   World profile fit, and resource availability; Policy Engine checks
   hard boundaries; Governor checks contextual alignment; risk level
   assigned.
3. **Approved** — the Governor determines specific configuration, scope,
   and constraints; a capability token is generated with explicit
   permissions, scoped to this World and this session only.
4. **Provisioning** — the Capability Manager creates the resource:
   software installed, services started, config files written,
   credentials generated, network interfaces created.
5. **Active** — ready for use; agent receives connection info,
   credentials, or access paths; continuously monitored — resource
   consumption tracked, behavioral patterns analyzed, anomalies trigger
   alerts.
6. **Suspended** — temporarily paused: resource constraints (host needs
   the GPU elsewhere), policy changes (new restriction applied),
   anomalous behavior detected, or manual administrative action. Can
   resume if conditions improve.
7. **Revoked** — explicitly revoked: mission completion, security
   violation, resource reclamation, or manual administrative action;
   credentials invalidated immediately.
8. **Destroyed** — capability and all associated resources permanently
   removed; data wiped (unless explicitly exported); network endpoints
   dismantled; credentials purged; resources return to the host pool; a
   final audit event is generated.

### Capability provisioning — six worked examples (exact resolution chains)

1. **PostgreSQL** — Agent: *"I need PostgreSQL."* Marketplace resolves:
   check World profile (database access allowed?) → check quota (disk
   space available?) → provision PostgreSQL container → configure
   `postgresql.conf` → create database and user → generate scoped
   credential → return connection string. Agent receives: host, port,
   database, username, password — via controlled interface, not
   plaintext.
2. **Chromium + Playwright** — Agent: *"I need a browser."* Resolves:
   check World profile (browser allowed?) → provision Chromium binary →
   configure Playwright → create isolated browser profile → set
   viewport/user agent → provide controlled debugging interface →
   monitor all navigation and interactions. Agent receives: browser
   session ID and controlled automation interface.
3. **GPU access** — Agent: *"I need a GPU."* Resolves: check World
   profile (GPU permitted?) → check GPU availability → check quota (GPU
   hours remaining?) → check policy (mission authorized for GPU?) →
   provision GPU capability → configure CUDA toolkit → set memory
   limits → monitor GPU utilization. Agent receives: GPU device path and
   CUDA environment.
4. **Preview URL** — Agent: *"I need to share my app."* Resolves:
   detect internal dev server (running on port 3000?) → create reverse
   proxy → configure DNS subdomain → provision TLS certificate → set
   access controls → monitor traffic → log access. Agent receives:
   public HTTPS URL with optional authentication.
5. **Temporary email** — Agent: *"I need to verify an account."*
   Resolves: check World profile (email capability allowed?) → create
   disposable inbox → assign unique email address → monitor incoming
   messages → extract verification codes → provide message contents.
   Agent receives: email address and message retrieval interface.
6. **Redis cache** — Agent: *"I need a cache."* Resolves: check World
   profile (cache capability allowed?) → provision Redis instance →
   configure memory limits and eviction policy → generate scoped
   credential → monitor memory usage and command patterns. Agent
   receives: connection info and usage guidelines.

`IMPLEMENTATION CHOICE`: implement intent resolution as a rules table
backed by a small classifier or LLM call scoped *only* to capability
mapping — never let intent resolution bypass the Policy Engine. Every
resolution above still flows through the full nine-step pipeline ([02 architecture overview](./02-architecture-overview.md))
before provisioning begins.

### Capability tokens — seven dimensions

- **Token structure**: `capability_type` (database, browser, network,
  ...), `scope` (specific resource ID and allowed operations),
  `permissions` (read/write/execute/admin), `expiry`, `world_id`,
  `session_id`, `audit_reference` (link to the approval audit event).
- **Network tokens example**: HTTPS egress to `registry.npmjs.org`
  allowed; HTTP egress to `docs.python.org` allowed; arbitrary TCP
  denied; private IP ranges denied; bandwidth limit 10 MB/s; connection
  limit 50 concurrent; request rate 100/minute.
- **Filesystem tokens example**: `/workspace` → read/write allowed;
  `/tmp` → read/write allowed; `/workspace/build` → read/write/delete
  allowed; `/workspace/src` → read/write allowed; `/etc` → denied;
  `/proc` → denied; `/home/host` → impossible.
- **Database tokens example**: connection to
  `postgres://localhost:5432/myapp` allowed; SELECT/INSERT/UPDATE/DELETE
  on all tables allowed; CREATE TABLE allowed; DROP TABLE denied
  (requires explicit confirmation); connection limit 10 concurrent;
  query timeout 30 seconds.
- **Browser tokens example**: navigation to `https://*.github.com`
  allowed; navigation to `https://stackoverflow.com` allowed; navigation
  to known-malicious domains denied; JS execution allowed (sandboxed);
  file download allowed (scanned); file upload denied.
- **Token validation**: every operation validates the token before
  execution; expired tokens rejected; tokens from other Worlds
  rejected; insufficient-permission tokens rejected. **Validation is
  performed by the deterministic Executor, not the Governor.**
- **Token revocation**: mid-session revocation is immediate and
  atomic; all subsequent operations with the revoked token are denied;
  reasons logged (security violation, resource reclamation, mission
  completion, administrative action).

### Capability discovery — seven mechanisms

1. **Capability catalog** — every World exposes a catalog of available
   capabilities, versions, parameters, documentation, and current
   status; agents query it before making requests.
2. **World profile query** — agents query the active profile: which
   capabilities are permitted/restricted/denied, what quotas apply,
   what mission types are supported.
3. **Dynamic capability check** — "Is GPU access currently available?"
   → Marketplace responds with availability, queue position (if
   unavailable), estimated wait time, quota remaining.
4. **Capability dependencies** — the catalog exposes prerequisite
   chains: "browser automation" depends on "browser provisioned";
   "database query" depends on "database created."
5. **Documentation access** — each capability includes structured docs:
   purpose, parameters, return values, error codes, examples, best
   practices.
6. **Version compatibility** — the catalog includes version info per
   capability; agents check compatibility; mismatches trigger upgrade
   recommendations.
7. **Real-time status** — the catalog updates in real time — suspended
   capabilities reflect immediately; new mid-session capabilities appear
   automatically.

### Capability Marketplace security — seven measures

1. **Capability validation** — every capability provider is validated
   before integration: code audited, configuration reviewed, behavioral
   patterns tested; only approved capabilities enter the marketplace.
2. **Sandboxed provisioning** — provisioning runs inside its own
   sandbox; a capability that provisions PostgreSQL cannot access the
   host filesystem or other Worlds' resources; provisioning failures are
   contained.
3. **Credential isolation** — credentials generated by the Marketplace
   are never stored in the capability provider's memory longer than
   necessary; injected into the World's environment and immediately
   purged from the provider.
4. **Resource accounting** — every capability's consumption is tracked;
   over-consumption triggers alerts, throttling, or suspension.
5. **Capability audit** — every marketplace operation is audited:
   request, evaluation, approval, provisioning, activation, suspension,
   revocation, destruction; stored outside the marketplace, immutable.
6. **Marketplace integrity** — the marketplace code runs with elevated
   privileges but minimal attack surface; updates are signed and
   verified; rollback is available if updates introduce vulnerabilities.
7. **Third-party capabilities (future)** — third-party providers undergo
   enhanced validation, run in stricter sandboxes, and have reduced
   privileges compared to native capabilities.

### Resource governance & multi-World scheduling

See [03 the world](./03-the-world.md) §"Resource governance" for the full compute/network/specialized
quota tables and [03 the world](./03-the-world.md) §"Multi-World architecture" / §"World scheduling"
for the Scheduler's seven mechanisms. The Marketplace never makes its
own security decisions — every provisioning request is itself an MCP
capability call flowing through the same nine-step pipeline ([02 architecture overview](./02-architecture-overview.md)) as any
other request.
