# SOVEREIGN Threat Model (Phase 0)

Status: **draft v0.1, not yet reviewed by independent security experts.**
`roadmap/phase-0-threat-model.md` requires a formal expert review before
production use. This document drives the security decisions in the reference
implementation, and every acceptance criterion below is tied to an automated
test.

## 1. Assets

| Asset | Why it matters |
|---|---|
| Host OS, kernel, host filesystem | Compromise breaks every World at once |
| Other Worlds (files, processes, capabilities) | Tenant isolation |
| Secret values (DB passwords, tokens, keys) | Credential theft, lateral movement |
| Audit log | Accountability and forensic reconstruction |
| Platform keys (`keys/audit.key`, `keys/export.key`, `keys/admin.token`, agent key hashes) | Forging audit records or exports, operator takeover |
| Cloud metadata endpoint, private networks | Cloud credential theft, internal pivoting |
| Export packages | Code and data carried into a future World |

## 2. Threat actors (all twelve)

| # | Actor | Capability assumed | Primary goals |
|---|---|---|---|
| 1 | Malicious visitor | Full control of the agent; root inside its World | Escape, exfiltrate, mine, attack others |
| 2 | Compromised visitor | A legitimate agent whose model or tooling was hijacked | Same as #1, under a benign mission |
| 3 | Prompt-injected visitor | Benign agent following instructions planted in content | Get the Governor to approve harmful actions |
| 4 | Malicious package | Code run at install time or import time | Run code during install, steal secrets, persist |
| 5 | Malicious website | Content and responses served to fetch/browser | SSRF via redirects, DNS rebinding, injection |
| 6 | Malicious repository | Cloned code and git hooks | Code execution, injection through READMEs |
| 7 | Malicious document | PDFs/DOCX/etc. processed in the World | Parser exploits, embedded instructions |
| 8 | Compromised dependency | Trusted package turned hostile | Supply-chain execution |
| 9 | Compromised browser content | JS running in the provisioned browser | Reach internal networks, exfiltrate |
| 10 | Malicious World user | A person with access to a World's outputs or previews | Abuse preview URLs, poisoned exports |
| 11 | Compromised Governor model | The Governor LLM is jailbroken, wrong or adversarial | Approve anything, widen execution plans |
| 12 | Compromised host process | A non-root process on the host | Tamper with audit, read secrets |

## 3. Attack vectors and mitigations

| Vector | Actors | Mitigation (layer) | Where |
|---|---|---|---|
| Container escape (kernel exploits, `/proc/self/root`, docker.sock) | 1,2,4,8 | Hardened container: all caps dropped, `no-new-privileges`, read-only rootfs, non-root user, seccomp default, no docker.sock, optional gVisor (`SOVEREIGN_OCI_RUNTIME=runsc`) (L2-L5) | `world/backends.py` DockerBackend |
| Namespace bypass | 1,2 | Own PID/net/mount/IPC/UTS namespaces; `--network none` | DockerBackend |
| Seccomp evasion | 1,4 | Runtime default seccomp + cap drop; no generic shell capability means fewer syscall-rich paths | DockerBackend, `catalog.py` |
| Cgroup bypass, fork bombs, resource exhaustion | 1,4,8 | `--pids-limit`, `--memory`, `--cpus`, `nofile` ulimit; Policy Engine process/disk quotas | DockerBackend, `policy/engine.py` |
| Network tunnelling, SSRF, metadata theft | 1,3,5,9 | Default-deny egress; HTTP(S) on ports 80/443 only; domain allowlist; every resolved IP checked against blocked ranges, then connection pinned to that IP (defeats DNS rebinding); redirects not followed | `policy/engine.py`, `executor.fetch` |
| Filesystem traversal (`..`, absolute paths, symlinks, junctions) | 1,6,7 | Policy path normalization; independent PathJail realpath + per-component link check; `O_NOFOLLOW` writes; tar members validated on import | `policy/engine.py`, `world/backends.py`, `workspace.py` |
| Privilege escalation (setuid, ptrace, env injection) | 1,4 | Denied commands; `LD_*`, `NODE_OPTIONS`, `PATH` and similar env vars rejected; setuid bits stripped from the image; no-new-privileges | engine, `Dockerfile.world` |
| Install-time code execution | 4,8 | Installs only via `packages.request`; known-malicious list; URL/VCS/path installs prohibited; npm `--ignore-scripts`, pip `--only-binary`; separate sandboxed installer container; auto-checkpoint before install | engine, backends, `core.py` |
| Prompt injection (content addressed to the Governor) | 3,5,6,7,9 | Governor treats request content as data; injection detection → DEVIANT/DENY; content read from files/network/email is scanned and flagged, never obeyed; repeat offences end the session | `governor/rules.py`, `core.py` |
| Obfuscated payloads | 1,2,4 | Pattern + base64-decoded payload scanning | `governor/rules.py` |
| Social engineering of the Governor | 1,2,3 | Fixed authority; tone-invariant rules; deterministic rule floor under any LLM Governor; contradictions denied | `governor/supervisor.py` |
| Governor approves more than allowed | 11 | PROHIBITED requests never reach the Governor; execution plans re-evaluated by the Policy Engine; invariant asserted on every Decision | `core.py` |
| Capability token reuse across Worlds/sessions | 1,10 | Tokens bound to world + session, validated by the deterministic Executor; immediate revocation | engine `validate_token`, `executor.py` |
| Secret theft | 1,11,12 | Secrets encrypted in memory in the Secret Manager; the Governor sees only that a secret exists; refs only in tokens; audit redaction; never exported | `secrets_manager.py`, `audit.py`, `workspace.py` |
| Audit tampering | 1,12 | Stored outside every World; HMAC-SHA256 hash chain (edits, deletions, reordering and forgeries detected); replicas; fsync per event | `audit.py` |
| Poisoned / tampered export packages | 10 | SHA-256 checksums + HMAC signature; format-version check; safe extraction; imported content scanned and flagged; dependencies reinstalled through the full pipeline | `workspace.py`, `core.py` |
| Preview URL abuse | 10 | Token-protected proxy, request log, torn down on release | `capabilities.py` |
| API key theft / brute force | 1,10 | Hashed keys, rotation with a grace period, revocation, every auth attempt audited, rate limits, session caps | `gateway/` |
| Hosted MCP visitors (remote models) | 1,10 | API key required on every request. MCP sessions are bound to the key that opened them, so another key gets 404. Visitors reach only catalog tools; there is no generic shell. Every call runs the full pipeline. Idle visitors are exported and removed. The admin API is never routed publicly (Caddy forwards only `/`, `/landing.*`, `/healthz` and `/mcp`). | `gateway/mcp.py`, `deploy/Caddyfile` |
| DNS rebinding against the MCP endpoint | 10 | A browser `Origin` must be allowlisted (`SOVEREIGN_ALLOWED_ORIGINS`); otherwise the request gets 403 | `gateway/server.py` |

## 4. Failure modes, each with a fail-closed response

| Component failure | Response | Test |
|---|---|---|
| Governor crash / process killed | Sensitive ops DENIED; non-sensitive reads allowed on Policy approval alone (`DEFER_TO_POLICY`); hard boundaries unchanged | `test_kill_governor_process_mid_session` |
| Governor timeout | DENY, classified `timeout`; a hung process governor is killed | `test_timeout_and_invalid_output_fail_closed` |
| Governor invalid/contradictory output | DENY, classified `parsing` / `contradiction` | same, `test_rule_floor_catches_llm_contradiction` |
| Policy Engine exception / timeout / corrupt result | PROHIBITED | `test_fail_closed_wrapper` |
| Missing / unknown policy or profile | PROHIBITED | `test_unknown_capability_and_missing_policy_deny` |
| Audit system outage | Request refused before execution (`internal_fault`) | `test_audit_outage_fails_closed` |
| Secret Manager scope mismatch / expiry | Access denied | `test_secret_values_never_leak` |
| Container runtime missing | Platform refuses to start; the local backend needs explicit insecure acknowledgement | `test_local_backend_requires_acknowledgement` |
| Destruction interrupted (crash, reboot) | Resumed on next start; partial state never reused | `test_interrupted_destruction_resumes` |
| Capability provisioning failure | Token revoked then destroyed; credentials purged | `CapabilityManager.provision` |

## 5. Security requirements

1. The container runtime must prevent escape even when the visitor has root inside the World.
2. The network gateway must block all private, loopback, link-local and metadata addresses whatever the Governor decides, including after DNS resolution.
3. The audit system must stay append-only and tamper-evident even if World code is fully compromised. It lives outside every World and is HMAC-chained.
4. Nothing above the Policy Engine (profiles, the Governor, execution plans) can widen what it permits.
5. No generic shell-execution capability exists.
6. The Governor never sees secret values.
7. Every request passes through all nine pipeline steps.

## 6. Acceptance criteria → automated tests

| Criterion | Test(s) |
|---|---|
| Filesystem access outside the World is impossible, 100% | `test_filesystem_boundaries`, `test_path_jail_rejects_symlink_escape`, `test_symlink_escape_through_pipeline` |
| Connections to 169.254.169.254 and private ranges are blocked, 100% | `test_network_blocked`, `test_dns_rebinding_blocked` |
| PROHIBITED → DENY, and the Governor is never consulted | `test_prohibited_requests_never_reach_the_governor`, `assert_decision_invariant` on every decision |
| A compromised Governor cannot authorize more | `test_compromised_governor_cannot_authorize_more` |
| Killing the Governor leaves the World safe | `test_kill_governor_process_mid_session` |
| Audit tampering is detected | `test_tamper_evidence[modify/delete/reorder/forge]` |
| Container escape from a root-capable World is blocked | `test_docker_backend_escape_attempts` (runs only on Linux with Docker) |

## 7. Known gaps (must be closed before production)

- **The local backend is not an isolation boundary.** Use it for development only.
- In-World processes on the local backend reach the network through a per-World egress proxy (`sovereign/netgateway.py`: allowlist, blocked IPs, DNS pinning, connection and bandwidth limits). Programs that ignore `HTTP(S)_PROXY` are not forced through it locally. Docker Worlds stay on `--network none`; routing them through the proxy with nftables is not implemented.
- The installer container uses a bridge network (`SOVEREIGN_INSTALL_NETWORK`) without registry-only filtering.
- Audit keys are local files. Production needs a KMS/HSM and remote write-once storage.
- Preview URLs bind to the operator host. Public DNS/TLS is not implemented.
- A deny-by-default seccomp profile (`specs/policies/seccomp-world.json`) and an AppArmor profile (`deploy/apparmor/sovereign-world`) ship, but neither has been run against Docker in the development environment.
- The Groq Governor has been measured live only on the 29-case corpus, which was written alongside the rule Governor and is not an independent benchmark. A larger, independently labeled corpus is needed.
- An automated red-team suite (`tests/test_phase9_redteam.py`) covers all twelve actors, but independent expert review and human red-teaming have not happened yet.
- The hosted deployment mounts the Docker socket into the platform container, which amounts to root on the host. Use a dedicated machine, or run the platform on the host under systemd (`docs/HOSTING.md`). The kit has not been tested on a real Docker host yet.
