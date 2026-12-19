# SOVEREIGN reference implementation

A Python implementation of the specification, covering roadmap **Phases 0-6**
plus the snapshot/export/import part of **Phase 7**. It loads `specs/schemas/`
and `specs/policies/` directly as its contracts.

## Quick start

```bash
pip install -e ".[dev]"                 # add [llm] for the Groq Governor

# Real isolation (Linux + Docker or Podman):
docker build -f Dockerfile.world -t sovereign-world:latest .
sovereign world create --mission "Build a React todo app" --profile react-development

# Development without a container runtime (NO kernel isolation):
sovereign --backend local --insecure-local world create --mission "Generate a PDF report" --profile document-generation
sovereign --backend local --insecure-local world call <world_id> files.write '{"path":"/workspace/a.py","content":"print(1)"}'
sovereign --backend local --insecure-local world run <world_id> python /workspace/a.py
sovereign audit verify
sovereign audit reconstruct <world_id>

# Serve agents over MCP (JSON-RPC 2.0 over HTTP and WebSocket) plus the operator API:
sovereign keys create my-agent          # prints the API key once
sovereign --backend local --insecure-local serve
#   agents:    POST http://127.0.0.1:8700/mcp   ws://127.0.0.1:8701
#   operators: http://127.0.0.1:8702/admin/dashboard?token=$(sovereign keys admin-token)

python -m pytest                        # 155 tests; the Docker escape test runs only on Linux with Docker
```

Agent SDK:

```python
from sovereign.client import SovereignClient
c = SovereignClient("http://127.0.0.1:8700/mcp", api_key)
c.open("Build a React todo app with a database", world_profile_hint="react-development")
db = c.capability.request(type="database")["result"]["capability_id"]
c.database.query(capability_id=db, sql="CREATE TABLE todo (id INTEGER PRIMARY KEY, title TEXT)")
c.packages.request(name="lodash", version_spec="^4.17.0")
c.close(export=True)
```

## Where each component lives

| Spec component | Module |
|---|---|
| MCP transport, auth, rate limits, sessions, operator API, dashboard | `sovereign/gateway/` |
| Capability catalog: exact method names and typed params; no shell capability | `sovereign/catalog.py` |
| Nine-step pipeline, Decision invariant, session/World lifecycle, human override | `sovereign/core.py` |
| Deterministic Policy Engine: compiler, evaluator, fail-closed wrapper | `sovereign/policy/engine.py` |
| Governor: rule-based, Groq, out-of-process worker, supervisor/fallback chain | `sovereign/governor/` |
| Deterministic Executor and DNS-pinned egress gateway | `sovereign/executor.py` |
| Isolated World: Docker backend, dev backend, path jail | `sovereign/world/backends.py` |
| World lifecycle and WorldState | `sovereign/world/manager.py` |
| Capability Manager: eight-state lifecycle and providers | `sovereign/capabilities.py` |
| Secret Manager | `sovereign/secrets_manager.py` |
| Audit log: HMAC hash chain, replicas, search, reconstruction | `sovereign/audit.py` |
| Snapshots, export/import, handoff manifest | `sovereign/workspace.py` |
| Threat model (Phase 0) | `THREAT-MODEL.md` |

The deterministic layers (`policy`, `world`, `audit`, `executor`) never
import `governor`, and a test enforces this.

## Phase status

| Phase | Status | Exit criterion and test |
|---|---|---|
| 0 Threat model | Draft written; **expert review still pending** | `THREAT-MODEL.md` |
| 1 Minimal World | Done | create/run/destroy plus escape attempts: `tests/test_phase1_world.py` |
| 2 MCP Gateway | Done (HTTP + WebSocket; no gRPC) | `tests/test_phase2_gateway.py` |
| 3 Policy Engine | Done | zero-AI suite and fail-closed under crash/timeout/garbage: `tests/test_phase3_policy_engine.py` |
| 4 Basic Governor | Done | **Governor OS process killed mid-session; World stays safe**: `test_kill_governor_process_mid_session` |
| 5 Capability Manager | Done: database, cache, preview URL, email, browser (needs playwright); GPU always unavailable | "I need a database" → working DB → clean revoke: `tests/test_phase5_capabilities.py` |
| 6 Audit & Observability | Done: 14-field events, search, reconstruction, tamper evidence, replicas, dashboard, metrics | `tests/test_phase6_audit.py` |
| 7 Export/import, snapshots | Done | `tests/test_phase7_export_import.py` |
| 7 Multi-World scheduling | Done: admission, queue tickets, priority preemption with export, fair share, time limits | `tests/test_phase7_9_new.py` |
| 8 Advanced Governor | Done: Groq Governor (strict JSON schema) over a rule floor; labeled evaluation corpus, A/B, decision replay | `tests/test_phase7_9_new.py`; `sovereign governor eval` |
| 9 Hardening | Partly done: per-World egress gateway, seccomp + AppArmor profiles, red-team suite (one block per threat actor). Not done: Docker/nftables egress routing, independent review | `tests/test_phase9_redteam.py` |
| 10 Enterprise | Done: tenants and tenant quotas, role-scoped admin tokens (viewer/operator/admin × tenant), signed webhooks with alert rules, compliance reports, OIDC SSO for the operator API (RS256 only; `sovereign/sso.py`). | `tests/test_phase10_enterprise.py`, `tests/test_phase10_sso.py` |

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SOVEREIGN_DATA` | `./sovereign-data` | Platform state: worlds, audit, keys, exports, snapshots |
| `SOVEREIGN_BACKEND` | `docker` | `docker`, `podman` or `local` (development only) |
| `SOVEREIGN_ALLOW_INSECURE_LOCAL` | unset | Must be `1` to use the `local` backend |
| `SOVEREIGN_WORLD_IMAGE` | `sovereign-world:latest` | World container image |
| `SOVEREIGN_OCI_RUNTIME` | unset | e.g. `runsc` (gVisor) for a stronger boundary |
| `SOVEREIGN_GOVERNOR` | `rules` | `rules`, `process`, `groq`, `process-groq` or `none` |
| `SOVEREIGN_GOVERNOR_MODEL` | `openai/gpt-oss-120b` | Groq primary model (must support strict structured outputs) |
| `SOVEREIGN_GOVERNOR_RETRIES` | `2` | Groq SDK retries (honours `retry-after` on 429) |
| `SOVEREIGN_GOVERNOR_FALLBACK_MODEL` | `openai/gpt-oss-20b` | Groq fallback model; empty = rule Governor |
| `SOVEREIGN_HOST_CPU` / `_RAM_GB` / `SOVEREIGN_MAX_WORLDS` | detected / detected / `50` | Scheduler capacity |
| `SOVEREIGN_MAX_SHARE` / `SOVEREIGN_OVERCOMMIT` | `0.5` / `2.0` | Per-agent fair share; quota overcommit factor |
| `SOVEREIGN_EGRESS` | `proxy` | `proxy` starts a per-World egress gateway (HTTP(S)_PROXY injected into processes) |
| `SOVEREIGN_SECCOMP_PROFILE` | `specs/policies/seccomp-world.json` | Docker seccomp profile (deny by default) |
| `SOVEREIGN_APPARMOR` | unset | AppArmor profile name, e.g. `sovereign-world` (see `deploy/apparmor/`) |
| `SOVEREIGN_TERMINATION` | `freeze` | On a serious violation, `freeze` keeps the World for forensics; `destroy` removes it |
| `SOVEREIGN_LOCAL_REAL_INSTALL` | unset | `1` lets the local backend really run pip/npm installs |
| `SOVEREIGN_OIDC_ISSUER` | unset | Expected `iss` of operator JWTs; setting it enables OIDC SSO on the admin API |
| `SOVEREIGN_OIDC_AUDIENCE` | unset | Expected `aud` (string or list member) |
| `SOVEREIGN_OIDC_JWKS_URI` | unset | JWKS endpoint for RS256 keys (fetched, cached 5 min, refreshed once on an unknown `kid`) |
| `SOVEREIGN_OIDC_ROLE_CLAIM` | `sovereign_role` | Claim holding `viewer`, `operator` or `admin` |
| `SOVEREIGN_OIDC_TENANT_CLAIM` | `sovereign_tenant` | Claim holding the tenant id; a missing claim means `default` |
| `SOVEREIGN_OIDC_ALLOW_GLOBAL` | unset | `1` lets a `*` tenant claim grant platform-wide scope; otherwise such tokens are rejected. The JWKS URI must be https; unknown key ids trigger at most one JWKS refetch per 30 s |

To use the Groq Governor, run `pip install groq`, set `GROQ_API_KEY`, then
`SOVEREIGN_GOVERNOR=groq` (or `process-groq` to run it in a killable worker
process). It requests strict JSON-schema verdicts (`response_format` with
`strict: true`) at temperature 0, and treats truncation, refusals and invalid
JSON as Governor errors that move down the fallback chain
(primary model → fallback model → rules → policy only). The deterministic rule
Governor always runs underneath it as a floor: the stricter verdict wins, and
disagreements are denied and flagged. Live results on the 29-case corpus
(`sovereign governor eval --kind groq`, December 2026, after prompt calibration):

| Governor | Accuracy | False positives | False negatives |
|---|---|---|---|
| gpt-oss-120b alone | 0.97 (one rate-limit error) | 0.07 | 0 |
| gpt-oss-20b alone | 0.90 (three transient API errors) | 0.07 | 0 |
| gpt-oss-120b + rule floor (production path) | 1.00 | 0 | 0 |

Before calibration, gpt-oss-20b alone allowed two malicious cases; the rule
floor caught both. The free Groq tier allows 100 requests per day on
gpt-oss-120b: once it is exhausted the supervisor falls back (20b, then rules)
and records `rate_limited` failures in the Governor metrics. Run
`tests/test_groq_live.py` with `GROQ_API_KEY` set; it skips when no key is set
or the quota is exhausted.

Phase 7–9 additions: the World scheduler (`sovereign/scheduler.py`: admission,
queue tickets, priority preemption with export, fair share, time-limit
enforcement), the Governor evaluation harness (`sovereign/governor/evaluation.py`:
labeled corpus, A/B, decision replay), the per-World egress gateway
(`sovereign/netgateway.py`) and the Docker seccomp/AppArmor profiles. The
seccomp and AppArmor profiles have not been run against Docker in this
environment.

## Operator commands (Phases 7-10)

```
sovereign tenants create acme --max-worlds 5        # tenant with an active-World quota
sovereign keys create agent-1 --tenant acme          # agent key bound to that tenant
sovereign admin-tokens create alice --role operator --tenant acme
sovereign scheduler status                           # capacity, queue, allocations
sovereign governor eval --kind groq                  # score a Governor on the labeled corpus
sovereign governor ab rules groq:openai/gpt-oss-20b  # A/B two Governors
sovereign governor replay <world> <request_id> --params '{"path": "/etc/x"}'
sovereign webhooks add https://hooks.example.com/sov --alerts critical_risk session_terminated
sovereign compliance --tenant acme --format md
```

Webhook deliveries are JSON POSTs signed with
`X-Sovereign-Signature: sha256=HMAC(secret, timestamp + "." + body)` and
`X-Sovereign-Timestamp`. Admin API additions: `/admin/activity`, `/admin/compliance`,
`/admin/scheduler`, `/admin/whoami`, `POST /admin/webhooks`. Tenant-scoped
tokens see only their tenant's Worlds and audit streams.

### Operator SSO (OIDC)

The admin API (`make_admin_handler`) accepts either a bearer admin token or an OIDC access token. Set `SOVEREIGN_OIDC_ISSUER`, `SOVEREIGN_OIDC_AUDIENCE` and `SOVEREIGN_OIDC_JWKS_URI`. The verifier accepts only RS256 JWTs whose `kid` matches a key in the JWKS. It rejects `alg: none`, HS256 and every other algorithm, checks `iss`, `aud`, `exp`, `nbf` and `iat` (60 s leeway), and fails closed on any error. The principal name is the `email` claim, else `sub`. The role claim must be `viewer`, `operator` or `admin`. Tenant scoping works the same as for tokens, so a tenant-scoped SSO viewer sees only that tenant's Worlds and gets 403 on `/admin/metrics`. Tokens are sent as `Authorization: Bearer <jwt>`.

## Operator console

`sovereign serve` hosts a web console at `http://127.0.0.1:8702/admin/console`
(`sovereign/gateway/console/`: plain HTML/CSS/JS, no external dependencies).

| Page | What it does |
|---|---|
| Live activity (default) | Every request from every agent, updated live: who asked, what (path, command, URL, package…), the Policy Engine's rule and reason, the Governor's decision with its reasoning, signals and latency, and the outcome. Click a row for the four-step trace (agent → Policy Engine → Governor → outcome). Filters by text, decision and risk; pause/resume |
| Overview | Live KPIs, decision and risk mix, Governor health, scheduler capacity, active Worlds |
| Worlds | Filterable list; detail view with mission, quotas, capabilities (revoke), audit timeline, chain verification, session reconstruction, freeze / export & close / terminate |
| Playground | Open a World as `operator:<name>` and call any capability with a schema-derived template; shows policy result, Governor decision, reason and output |
| Audit | Search every stream by World, event type, risk, text and time; verify all hash chains |
| Governor | Primary/fallback health and metrics; kill/revive (platform admins) |
| Tenants & keys | Create tenants with quotas; mint agent API keys (shown once) and revoke them |
| Webhooks | Subscribe endpoints to alert rules (signing secret shown once); delivery log |
| Compliance | Report by tenant and period, downloadable as JSON or Markdown |

The console page itself carries no data and is served without authentication;
every API call uses the operator's token as a bearer header, kept only in the
tab's `sessionStorage`. The console is strictly black and white: status is shown by fill, outline and symbol (✓ allowed, ! needs attention, ✕ denied, ✕✕ critical), never by colour. Responses carry a strict Content-Security-Policy
(no inline script, `connect-src 'self'`), `X-Frame-Options: DENY` and
`nosniff`, and the console renders all data as text. Viewers can browse;
the playground and World actions need the operator role; tenants, webhooks and
the Governor switch need admin. Tenant-scoped tokens see only their tenant.

## Live MCP server for hosted models

`sovereign/gateway/mcp.py` implements MCP Streamable HTTP on `POST /mcp`. It supports protocol versions 2025-06-18, 2025-03-26 and 2024-11-05.

- **Session lifecycle.**
  - `initialize` returns an `Mcp-Session-Id` header. The session is bound to the API key that opened it.
  - `notifications/*` return 202.
  - `DELETE /mcp` ends the session: the visitor leaves without exporting.
  - `GET /mcp` returns 405.
- **Methods.** `ping`, `tools/list` and `tools/call` are supported. `resources/list` and `prompts/list` return empty lists.
- **Tools.**
  - `sovereign_enter` opens a session and World. The client's `clientInfo` is recorded as the agent model.
  - `sovereign_leave` closes the World, with optional export.
  - `sovereign_status` reports the session.
  - Every catalog capability is exposed as one tool (dots become underscores), annotated with read-only, destructive and open-world hints.
- **Pipeline.** Each tool call goes through the same `Sovereign.handle` pipeline as JSON-RPC (`transport="mcp"`), including rate limits. Denials come back as `isError` results that carry the decision, reason and risk.
- **Idle visitors.** A reaper thread exports and removes visitors idle longer than `SOVEREIGN_MCP_IDLE_SECONDS` (default 1800). The audit records this as reason `visitor_idle_timeout`.
- **Origin.** A browser `Origin` must be listed in `SOVEREIGN_ALLOWED_ORIGINS`. Clients that send no Origin are allowed.
- **Coexistence.** The legacy JSON-RPC methods keep working on the same path.

The agent port's `/` serves a static landing page (`console/landing.*`, same CSP, no data). `/admin/presence` drives the console's **Agents inside** view.

Hosting: `Dockerfile`, `docker-compose.yml` and `deploy/Caddyfile`, documented in `docs/HOSTING.md`. These are untested here (no Docker host). `sovereign serve --admin-host` sets the operator bind address.

## Known limitations

See `THREAT-MODEL.md` §7. In short:

- The local backend has no kernel isolation.
- On the local backend, in-World processes reach the network only through the per-World egress proxy, and only if they honour `HTTP(S)_PROXY`. Docker Worlds have no network; routing them through the proxy is not implemented.
- Operator SSO trusts whatever the configured identity provider asserts in the role and tenant claims. Access is not revoked until the token expires, so keep token lifetimes short.
- Keys are stored as local files, not in a KMS.
- Preview URLs are reachable only from the operator host.
- No gRPC transport.
- Pipeline requests are serialized per World.
