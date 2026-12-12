> Part of the [SOVEREIGN specification](../README.md). See [ROADMAP.md](../ROADMAP.md) for the full phase index.

# Phase 1 — Minimal World

**Isolation components**:
- **Container runtime** — select and configure (Docker, containerd, or
  podman); configure for strong isolation: user, network, PID, mount,
  and IPC namespaces.
- **Filesystem isolation** — `/workspace` with read/write access; `/tmp`
  with automatic cleanup; deny `/etc`, `/proc`, `/sys`, host
  directories; enforce through mount namespace and AppArmor/SELinux
  profiles.
- **Process isolation** — restricted privileges inside the container;
  prevent setuid execution; limit process count via rlimits; monitor
  process trees.
- **Resource limits** — basic cgroups for CPU/memory; reasonable
  defaults: **2 CPU cores, 4GB RAM, 10GB disk**; configurable per World.
- **Basic lifecycle** — World creation, active session, destruction; no
  export/import yet; no Governor yet; manual lifecycle management
  through CLI.

**Management components**:
- **Filesystem Manager** — basic read/write/list/delete through a
  controlled interface; validate all paths within `/workspace`; log
  all operations; **no Governor mediation yet — direct validation.**
- **Package Manager** — basic installation for Python (pip) and Node.js
  (npm); validate package names against an approved list; log
  installations; no complex dependency resolution yet.
- **Process Executor** — basic execution with timeout, resource limits,
  output capture; validate commands against a simple allowlist; log all
  executions.
- **Basic logging** — structured logging for all operations, stored
  outside the World's filesystem, searchable through CLI.
- **CLI interface** — for operators to create Worlds, manage lifecycle,
  inspect logs, monitor resources.

**Exit criteria**: a human operator can create a World, run allowed
commands via the CLI, and destroy it, with filesystem/process/resource
isolation independently verified (attempt an escape, confirm it fails)
— before any AI component exists.
