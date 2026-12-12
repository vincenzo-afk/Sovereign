> Part of the [SOVEREIGN specification](../README.md). See [ROADMAP.md](../ROADMAP.md) for the full phase index.

# Phase 0 — Threat Model

Seven threat-modeling activities:

- **Purpose** — before writing any code, define the threat model:
  threat actors, attack vectors, failure modes. This document guides
  all security decisions throughout implementation.
- **Threat actor identification** — document all **twelve** threat
  actors: malicious visitor, compromised visitor, prompt-injected
  visitor, malicious package, malicious website, malicious repository,
  malicious document, compromised dependency, compromised browser
  content, malicious World user, compromised Governor model, compromised
  host process.
- **Attack vector analysis** — for each actor: container escape
  techniques, namespace bypass methods, seccomp filter evasion, cgroup
  limit bypasses, network tunneling, filesystem traversal, privilege
  escalation, social engineering approaches.
- **Failure mode analysis** — what happens when each component fails:
  Governor crash, Policy Engine corruption, container runtime bug,
  network gateway failure, audit system outage, secret manager
  compromise. Define fail-closed responses for each.
- **Security requirements** — derived concretely, e.g. *"The container
  runtime must prevent escape even when the visitor has root inside the
  World."* *"The network gateway must block all private IP access
  regardless of Governor decision."* *"The audit system must remain
  append-only even when the host is compromised."*
- **Acceptance criteria** — measurable, e.g. *"Container escape attempts
  from a root-capable World must be blocked 100% of the time."*
  *"Network connections to 169.254.169.254 must be blocked 100% of the
  time."* *"Filesystem access outside the World's namespace must be
  impossible 100% of the time."*
- **Review process** — reviewed by security experts before
  implementation begins; updated as new threats are discovered;
  revisited before each major release.
