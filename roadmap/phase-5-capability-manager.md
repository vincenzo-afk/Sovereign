> Part of the [SOVEREIGN specification](../README.md). See [ROADMAP.md](../ROADMAP.md) for the full phase index.

# Phase 5 — Capability Manager

Capability registry (the eight-state lifecycle, [07 capability marketplace](./../docs/07-capability-marketplace.md)); provisioning
scripts per capability type; credential generation via Secret Manager
integration (Governor never sees plaintext values, from day one);
capability monitoring; lifecycle management (renewal, idle reclamation,
revocation); browser management, database management, preview URL
management, email management; capability discovery
(`capability.list_available` equivalent).

**Exit criteria**: an agent can say "I need a Postgres database" and
receive a provisioned, credentialed, working database without manually
issuing lower-level calls; releasing it cleanly revokes credentials and
reclaims resources.
