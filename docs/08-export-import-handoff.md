> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# Export, Import & Handoff

### The problem and the solution

AI agents have context limits, token limits, session timeouts, and usage
quotas. When an agent reaches its limit mid-project, all work is lost
unless the environment can be preserved and resumed — traditional
platforms offer no solution; the agent must start from scratch.
SOVEREIGN's export/import system creates portable, versioned project
packages containing everything needed to resume work. A project started
by Claude can be exported and resumed by GPT-4, continued by Gemini,
finished by a custom open-source model.

### Seven principles

- **Export triggers**: visitor request before destruction, automatic
  export on session limit reached, automatic export on mission
  completion, manual export by platform operator, or scheduled export
  for long-running missions.
- **Import triggers**: new agent requesting to resume a project, same
  agent returning after session reset, different agent (possibly
  different model) continuing the project, or platform operator
  restoring a project for investigation.
- **Machine-readable manifest**: every export includes a structured
  manifest an AI can understand without rediscovery — the key to
  seamless AI-to-AI handoff.
- **Versioned format**: exports include `format_version`,
  `runtime_version`, `capability_schema_version`, and `world_profile`
  identifiers, so exports created today can be imported by future
  platform versions.
- **Security conscious**: secrets/credentials/sensitive configuration
  are excluded by default; the export contains *references* to secrets
  ("API key for service X was used") but not the actual values.

### Export package contents — code & configuration

- **Source code** — all files in the workspace directory: source,
  config, build scripts, tests, documentation, generated artifacts;
  preserved with original paths, permissions, modification times.
- **Dependency manifests** — `package.json`, `requirements.txt`,
  `Cargo.toml`, `go.mod`, `Gemfile`, etc.; exact versions and hashes
  preserved for reproducibility.
- **Installed package metadata** — exact versions, installation
  sources, package hashes, dependency trees, installation timestamps —
  enables exact reproduction of the dependency environment.
- **Mission description** — the original mission declaration: what the
  agent intended to build, what resources were expected, what outcome
  was expected.
- **World configuration** — the World profile used, active
  capabilities, resource quotas, policy settings, capability tokens —
  enables reconstruction of the same governance environment.

### Export package contents — history & artifacts

- **Terminal history** — complete command history: what was executed,
  in what order, and with what results — helps the resuming agent
  understand what was already attempted.
- **Execution logs** — structured logs of all operations: file changes,
  package installations, process executions, network requests, database
  queries, browser interactions.
- **Generated artifacts** — compiled binaries, built documents,
  generated presentations, created PDFs, exported images, and any other
  produced outputs.
- **Database data (optional)** — when explicitly selected, DB dumps
  are included: schemas, tables, data; **default is excluded** for
  security.
- **Progress manifest** — the machine-readable handoff document; the
  most critical component for AI-to-AI continuity (full spec below).

### The Progress / Handoff Manifest — twelve components (exact, with worked examples)

1. **Original mission** — the complete mission declaration as originally
   stated, reminding the resuming agent of the project's purpose and
   expected outcome; prevents mission drift.
2. **Current project status** — a structured description of where the
   project stands, e.g. *"Frontend components are 80% complete. Backend
   API is fully implemented but untested. Database schema is finalized.
   Authentication middleware is pending."*
3. **Completed objectives** — each with description, completion
   timestamp, verification method, and associated files, e.g. *"User
   registration flow implemented and tested. Files:
   src/auth/register.js, tests/auth/register.test.js."*
4. **Unfinished objectives** — each with description, progress
   percentage, blocking issues, recommended next steps, e.g. *"Payment
   integration: 30% complete. Blocked by: Stripe API key not yet
   configured. Next: Set up Stripe webhook handler."*
5. **Known issues** — description, severity, location, suggested fix,
   e.g. *"Memory leak in WebSocket handler: HIGH severity. Location:
   src/websocket/handler.js line 45. Suggested fix: Add connection
   cleanup on disconnect."*
6. **Known decisions** — architectural/design decisions with context,
   options considered, chosen option, rationale, e.g. *"Database choice:
   PostgreSQL over MongoDB. Rationale: Relational data model with
   complex queries. Decision date: 2024-01-15."*
7. **Files changed** — path, change type (created/modified/deleted),
   description of changes, relevance to the mission, e.g.
   *"src/components/Header.jsx: Modified. Added user avatar display and
   navigation menu."*
8. **Services running** — active services with connection info, e.g.
   *"PostgreSQL: localhost:5432, database: myapp, user: app_user.
   Development server: localhost:3000. Redis: localhost:6379, db: 0."*
9. **Dependencies** — complete inventory with versions and purposes,
   e.g. *"react@18.2.0: UI framework. express@4.18.2: Backend server.
   bcrypt@5.1.0: Password hashing. jsonwebtoken@9.0.0: JWT
   authentication."*
10. **Important artifacts** — key files/outputs the resuming agent
    should know about, e.g. *"Build output: /workspace/dist/
    (production-ready). API documentation: /workspace/docs/api.md. Test
    coverage report: /workspace/coverage/lcov-report/index.html."*
11. **Previous execution history** — summary of significant operations:
    major commits, deployments, test runs, milestones, e.g. *"Commit:
    a1b2c3d — Implemented user authentication. Test run: 47/50 tests
    passing. 3 failures in payment module."*
12. **Recommended next actions** — prioritized suggestions, e.g. *"1.
    Fix WebSocket memory leak (HIGH priority). 2. Complete Stripe
    webhook handler. 3. Write integration tests for payment flow. 4.
    Optimize database queries for user dashboard."*

`IMPLEMENTATION CHOICE`: generate components 2, 4, 11, and 12 by having
the Governor (not the Visitor) compile them from World State at export
time — the Governor has the more objective, structured view of what
actually happened, producing a more trustworthy manifest than
self-reporting by the departing Visitor.

### Cross-model resumption — the worked three-phase example

**Phase 1: Claude starts.** Claude enters a World and declares: *"I need
a React application with user authentication, a PostgreSQL database, and
Stripe payment integration."* The Governor provisions the environment.
Claude implements frontend components, sets up the database schema,
writes authentication middleware — then reaches its token limit.
**Export**: package contains complete source, dependency manifests,
installed package metadata, terminal history, execution logs, and the
progress manifest, which states: *"Frontend: 80% complete. Backend API:
implemented but untested. Database: schema finalized. Authentication:
complete. Payment: not started."* **Handoff**: the package is stored in
the project repository; the manifest is model-agnostic and does not
depend on Claude's specific architecture or training.

**Phase 2: GPT-4 continues.** GPT-4 requests import. The Governor
reconstructs the World: reinstalls dependencies, restarts services,
restores files. GPT-4 receives the handoff manifest and understands:
*"Payment integration is the next priority. The database is ready. The
API structure is in place."* GPT-4 implements the Stripe integration,
writes webhook handlers, creates payment flow components. **Second
export**: the updated manifest states: *"Payment integration: 90%
complete. Webhook handlers implemented. Missing: payment confirmation
email and refund logic."*

**Phase 3: Gemini finishes.** Gemini imports the package, reads the
manifest, and completes the remaining work: payment confirmation
emails, refund logic, final integration tests, documentation. The
project is complete — three different AI models collaborated seamlessly
through SOVEREIGN's handoff system.

### Import process — nine steps of reconstruction

1. **Import request** — a new agent requests import: package path/ID,
   agent identity, desired World profile (or auto-detect), optional
   capability overrides.
2. **Package validation** — the Governor checks format version
   compatibility, verifies package integrity (checksums), scans for
   malicious content, confirms secrets are properly excluded.
3. **World provisioning** — a new World is provisioned with the same
   profile as the original (or requested profile); environment prepared
   with the same tooling, capabilities, and resource quotas.
4. **File restoration** — all files restored to original paths;
   permissions preserved; directory structure recreated; generated
   artifacts restored.
5. **Dependency reinstallation** — manifests parsed; packages reinstalled
   at exact specified versions; hashes verified; installation scripts
   analyzed and sandboxed; the dependency environment reconstructed
   precisely.
6. **Service restart** — databases initialized with schemas (and data if
   included); dev servers started on available ports; browsers launched
   with Playwright; preview URLs recreated.
7. **Capability restoration** — active capabilities from the original
   World are re-evaluated and re-provisioned; the Governor checks
   current resource availability and policy constraints; capabilities
   that cannot be restored are flagged in the handoff manifest.
8. **Handoff manifest delivery** — the complete progress manifest is
   delivered to the new agent: mission context, project status,
   completed/unfinished objectives, known issues, file changes, service
   connections, dependencies, artifacts, recommended next actions.
9. **Agent onboarding** — the new agent reads the manifest and begins
   work, understanding what was accomplished, what remains, what tools
   are available, and what the previous agent was trying to do. **No
   rediscovery is necessary.**

### Snapshot system — seven capabilities

See [03 the world](./03-the-world.md) §"World snapshots & checkpoints" for the full spec. Key relation:
Snapshots restore state *within the same World*; Exports enable
*cross-World, possibly cross-model* resumption.

### Export versioning — future-proof packages

- **Format version** — new platform versions read old formats through
  backward-compatible parsers; old platform versions cannot read new
  formats and return clear error messages.
- **Runtime version** — the platform runtime used to create the export
  is recorded, aiding compatibility debugging.
- **Capability schema version** — if capability schemas evolved between
  export and import, the import process maps old schemas to new schemas
  automatically.
- **World profile version** — if profiles evolved, import selects the
  closest compatible profile or requests operator intervention.
- **Migration support** — migration tools convert exports between
  format versions; breaking format changes ship with a migration path
  tested against representative export samples.
- **Compatibility matrix** — a published matrix shows which export
  versions are compatible with which platform versions, so operators can
  plan upgrades.
- **Deprecation warning** — importing a deprecated-format export
  displays a warning with migration instructions; the import still
  succeeds but recommends re-exporting in the current format.
- **Archive support** — very old formats no longer directly importable
  are supported through archive conversion services that upgrade them
  to current formats, for long-term project preservation.

### Reproducibility — three complementary mechanisms

- **Snapshot** — exact state at a point in time. *"I want to revert to
  exactly where I was 30 minutes ago."* Includes everything: files,
  processes, capabilities, DB state, runtime config. Instantaneous
  restoration; efficient copy-on-write storage. Best for: quick recovery
  from mistakes, preserving working states, experimentation with easy
  rollback.
- **Export** — portable representation of the project. *"I want to move
  this project to another World or another agent."* Source code,
  dependencies, history, machine-readable manifest. Importable by
  different agents, models, platform instances. Best for: AI-to-AI
  handoff, cross-session continuity, project sharing.
- **Rebuild** — recreate the environment from manifests and
  configuration. *"I want a fresh World with the same setup as this
  project."* Uses dependency manifests, World configuration, and
  capability declarations — no file contents or DB data, only the
  setup. Best for: clean dev environments, CI/CD pipelines, testing
  reproducibility.

**Combinations**: Snapshot + Export for maximum safety (snapshot before
major changes, export before ending the session — restore the snapshot
if something goes wrong next session, or import the export to continue).
Export + Rebuild verifies the project can be reconstructed from its
manifests alone. **All three** together: nothing is lost (Snapshot),
everything is portable (Export), the project is reproducible from first
principles (Rebuild).

### Graceful session termination

See [03 the world](./03-the-world.md) §"Graceful session termination" for the full eight-scenario
table (normal + enforcement terminations) — export timing is governed by
that table: normal terminations always offer export; only **critical**
Governor terminations skip export and forensic preservation entirely.
