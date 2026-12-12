> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# Security Architecture

### Seven layers of defense in depth (exact specification)

1. **Layer 1 — Host Protection**: the host OS is treated as sacred. Host
   filesystem isolation, host network isolation, process isolation,
   resource quotas, device isolation, kernel attack-surface reduction,
   secret isolation, World lifecycle enforcement. Even if the Governor
   is compromised, the host remains protected.
2. **Layer 2 — Virtualization Boundary**: each World runs inside a
   container, microVM, or virtual machine — the primary isolation
   boundary. Root inside the World is not root on the host. Enforces
   filesystem, network, and process separation at the hardware/kernel
   level.
3. **Layer 3 — Linux Namespaces**: PID, network, mount, IPC, UTS, and
   user namespaces ensure complete separation between Worlds and the
   host. Processes inside a World cannot see host processes; network
   interfaces are isolated; mount points are virtualized.
4. **Layer 4 — Cgroups**: resource control groups enforce CPU shares,
   memory limits, disk I/O throttling, network bandwidth quotas. One
   World cannot consume resources needed by others; resource-exhaustion
   attacks are prevented at the kernel level.
5. **Layer 5 — Seccomp**: syscall filtering reduces the kernel attack
   surface. Dangerous syscalls that could enable container escape,
   privilege escalation, or kernel exploitation are blocked regardless
   of agent intent or Governor decision.
6. **Layer 6 — Deterministic Policy Engine**: hard boundaries enforced
   programmatically — filesystem scopes, network rules, capability
   restrictions, resource limits. The Governor can allow less than the
   infrastructure permits, but never more. Immutable, cannot be
   overridden by AI reasoning.
7. **Layer 7 — Governor Reasoning**: intelligent contextual governance
   on top of the deterministic layers. Analyzes intent, assesses risk,
   evaluates mission alignment, produces structured decisions. Provides
   usability/productivity improvements while never bypassing hard
   boundaries.

A breach requires **multiple independent layers to fail simultaneously**.

### Threat model

**Twelve threat actors** (exact list from the specification):
malicious visitor, compromised visitor, prompt-injected visitor,
malicious package, malicious website, malicious repository, malicious
document, compromised dependency, compromised browser content,
malicious World user, compromised Governor model, compromised host
process.

**Attack vector analysis** — for each threat actor, document specific
vectors: container escape techniques, namespace bypass methods, seccomp
filter evasion, cgroup limit bypasses, network tunneling, filesystem
traversal, privilege escalation, and social engineering approaches.

**Failure mode analysis** — document what happens when each component
fails: Governor crash, Policy Engine corruption, container runtime bug,
network gateway failure, audit system outage, and secret manager
compromise. Define a fail-closed response for each (see [04 the governor](./04-the-governor.md) §"Failure
handling").

**Security requirements derived from the threat model** (examples —
extend per new capability):
- "The container runtime must prevent escape even when the visitor has
  root inside the World."
- "The network gateway must block all private IP access regardless of
  Governor decision."
- "The audit system must remain append-only even when the host is
  compromised."

**Acceptance criteria** (measurable, examples):
- "Container escape attempts from a root-capable World must be blocked
  100% of the time."
- "Network connections to `169.254.169.254` must be blocked 100% of the
  time."
- "Filesystem access outside the World's namespace must be impossible
  100% of the time."

**Review process** — the threat model is reviewed by security experts
before implementation begins; updated as new threats are discovered;
revisited before each major release. **Phase 0 (Threat Model) must be
completed and formally reviewed before any code is written** (see [00 overview and principles](./../roadmap/00-overview-and-principles.md)).

### Deterministic Policy Engine — exact policy categories

**Filesystem policies**:
| Path | Access |
|---|---|
| `/workspace` | Read/write permitted |
| `/tmp` | Read/write permitted |
| `/etc` | Denied |
| `/proc` | Denied |
| `/sys` | Denied |
| `/home/host` | Physically impossible |
| `/root` | Denied |
| Any path outside the World's namespace | Unreachable |

**Network policies**:
| Rule | Effect |
|---|---|
| HTTPS egress | Allowed through proxy |
| HTTP egress | Allowed through proxy |
| Arbitrary TCP connections | Denied |
| Private IP ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) | Denied |
| Localhost (`127.0.0.1`) | Denied |
| Metadata endpoints (`169.254.169.254`) | Denied |

**Process policies**: process creation permitted within quota limits;
child process spawning monitored; `setuid`/`setgid` execution denied;
`ptrace` denied; process signaling outside the World's PID namespace is
impossible.

**Resource policies**: CPU quota enforced by cgroups; memory limit
enforced by cgroups; disk quota enforced by filesystem limits; process
count enforced by rlimits; file descriptor count enforced by rlimits;
network connections enforced by connection limits.

**Advanced — capability policies**: each capability has explicit scope
— filesystem access is workspace-only; network access is HTTPS-only
unless explicitly expanded; browser access is through controlled
interfaces; database access is scoped to provisioned instances; Docker
is denied unless explicitly authorized.

**Advanced — device policies**: direct host device access denied; GPU
access requires explicit capability approval and quota availability;
USB devices inaccessible; serial ports inaccessible; raw network
interfaces inaccessible.

**Advanced — secret policies**: secrets stored in the Secret Manager,
not the World's filesystem; scoped to specific capabilities; temporary,
expire with the World; excluded from exports by default; secret values
never exposed to the Governor or visitor.

**Advanced — audit policies**: audit logs are immutable; the visitor
cannot modify or delete audit records; audit logs stored outside the
World's filesystem; each World has an independent audit stream; audit
retention controlled by the platform operator.

### Resource governance — quotas (compute)

| Quota | Enforcement | Purpose |
|---|---|---|
| CPU quota | cgroups | Max CPU cores/time per World; prevents cryptomining/CPU exhaustion; configurable per profile; GPU Worlds may get higher CPU allocation. |
| RAM limit | cgroups | Max memory (physical + swap); prevents memory exhaustion; OOM killer terminates the offending process, not the whole World. |
| Disk quota | filesystem limits | Max filesystem usage (workspace + /tmp + package caches); prevents disk-filling attacks; alerts at 80% usage. |
| Process limit | rlimits | Max concurrent processes; prevents fork bombs and process exhaustion; includes user and system processes within the World. |
| File descriptor limit | rlimits | Max open FDs per process and per World; prevents descriptor exhaustion attacks. |

### Resource governance — quotas (network & specialized)

| Quota | Enforcement | Purpose |
|---|---|---|
| Network bandwidth | traffic shaping | Max outbound bandwidth; prevents DDoS participation and data exfiltration; configurable per profile/tier. |
| Network connections | Network Gateway | Max concurrent connections and connection rate; prevents connection flooding and port scanning. |
| GPU allocation | NVIDIA MIG or equivalent | Max GPU memory/compute time; prevents monopolization; queued when unavailable. |
| Execution time | World Scheduler | Max World lifetime; prevents indefinite resource consumption; graceful termination with export opportunity before forced destruction. |
| Browser instances | Browser Manager | Max concurrent browser sessions; prevents resource exhaustion from excessive automation. |
| Database instances | Database Manager | Max concurrent databases; prevents database server overload. |

### The critical architectural rule (see also [02 architecture overview](./02-architecture-overview.md))

> **The Governor can allow less than the infrastructure permits, but it
> can never authorize more than the infrastructure permits.**

The five worked examples are given in full in [02 architecture overview](./02-architecture-overview.md) — this rule is the
load-bearing fact of the entire security model; every other guarantee in
this document depends on it holding.

### Secrets management

- Secrets (API keys, DB credentials, temp tokens) are generated, stored,
  and injected by a dedicated **Secret Manager**, never written to the
  World's filesystem in a durable location.
- The Governor can authorize a secret's *use* but never observes its
  *value*.
- Secrets are scoped to a single capability and expire automatically
  (see [07 capability marketplace](./07-capability-marketplace.md) §"Capability tokens").
- Excluded from export packages by default; explicit, separately
  authorized flag required to include credential material.
- Audit log entries reference secrets by ID/scope, never by value.

### Audit log security

- **Append-only**, stored **outside** the World's own filesystem and
  control — even a fully compromised World cannot read, modify, or
  delete its own audit trail.
- Entries cryptographically signed/chained so tampering after the fact
  is detectable.
- See [09 observability and audit](./09-observability-and-audit.md) for the full event taxonomy and storage/search architecture.
