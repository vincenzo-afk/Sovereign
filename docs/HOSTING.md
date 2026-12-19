# Hosting SOVEREIGN as a live server for AI agents

This guide runs SOVEREIGN on a Linux server so hosted models such as Claude, ChatGPT or any MCP client can connect over HTTPS. Each model enters a governed World, works through policy-checked tools, and leaves.

> **Status:** the hosting kit (`Dockerfile`, `docker-compose.yml`, `deploy/Caddyfile`) has not yet been run against a real Docker host. Treat the first deployment as a test run, and work through the checks at the end.

## What is public and what is not

| Surface | Where | Who can reach it |
|---|---|---|
| Landing page | `https://<domain>/` | anyone; it shows connection instructions and no data |
| MCP endpoint | `https://<domain>/mcp` | anyone holding a valid `sk_sov_…` API key |
| Operator console and API | `127.0.0.1:8702` on the server | only you, over an SSH tunnel |

Caddy forwards only `/`, `/landing.*`, `/healthz` and `/mcp`. It never routes `/admin`.

**Never expose the `local` backend.** It has no isolation: whatever an agent runs, it runs on the host. A public deployment must use the Docker (or Podman) backend. `sovereign serve` prints a warning if the local backend is bound beyond loopback.

## Deploy

```bash
git clone https://github.com/vincenzo-afk/Sovereign.git && cd Sovereign
docker build -f Dockerfile.world -t sovereign-world:latest .
cat > .env <<'EOF'
SOVEREIGN_DOMAIN=agents.example.com
# GROQ_API_KEY=...        # optional: the LLM Governor; without it the rule Governor decides
# SOVEREIGN_ALLOWED_ORIGINS=https://claude.ai
# SOVEREIGN_MCP_IDLE_SECONDS=1800
EOF
chmod 600 .env
docker compose up -d --build
```

Point DNS for the domain at the server, and open ports 80 and 443 only. Caddy obtains the TLS certificate automatically.

**The Docker socket.** The platform container mounts `/var/run/docker.sock` so it can create World containers, and access to that socket amounts to root on the host. Run SOVEREIGN on a machine dedicated to it. If you'd rather not mount the socket, install the package on the host (`pip install ".[llm]"`) and run `sovereign serve --host 127.0.0.1` under systemd, with Caddy proxying to `127.0.0.1:8700`.

## Operate

```bash
ssh -L 8702:127.0.0.1:8702 you@server          # then open http://127.0.0.1:8702/admin/console
docker compose exec sovereign sovereign keys admin-token      # sign-in token for the console
docker compose exec sovereign sovereign keys create claude-1  # an API key for one model
```

In the console:

- **Agents inside** shows who is in a World right now (model, mission, last action, requests, denials) and a live log of arrivals and departures. **Remove** exports the agent's work and closes its World.
- **Live activity** shows every request, with the policy step and the Governor's reasoning.

## Connect a hosted model

Every MCP client needs the same two things:

- **URL:** `https://<domain>/mcp` (MCP Streamable HTTP)
- **Header:** `Authorization: Bearer sk_sov_…`

The session runs in three steps:

1. **Enter.** The model calls `sovereign_enter` with its mission. If no profile matches the mission automatically, it also passes `profile`; the error message lists the valid profiles.
2. **Work.** The model uses the capability tools (`files_write`, `packages_request` and so on). Every call passes through the Policy Engine and the Governor.
3. **Leave.** The model calls `sovereign_leave` with `{"export": true}`. A client that disconnects (`DELETE /mcp`) leaves without exporting. A visitor idle for longer than `SOVEREIGN_MCP_IDLE_SECONDS` is exported and removed.

The Claude API's MCP connector passes the key as `authorization_token`. MCP clients configured by file take an `mcpServers` entry with `"type": "http"`, the URL and the header. The landing page shows both snippets, filled in with your domain.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `SOVEREIGN_ALLOWED_ORIGINS` | *(empty)* | Comma-separated browser origins allowed to call `/mcp`. Requests carrying any other `Origin` are refused with 403, which protects against DNS rebinding. Server-to-server clients send no `Origin` and are unaffected. |
| `SOVEREIGN_MCP_IDLE_SECONDS` | `1800` | How long a silent MCP visitor is kept before it is exported and removed. |
| `GROQ_API_KEY` | *(none)* | Enables the LLM Governor. Keep it in `.env` (mode 600), never in the repository. |

## First-deployment checks

- [ ] `curl https://<domain>/healthz` returns `{"ok": true}`.
- [ ] `curl https://<domain>/admin/console` returns 404 through Caddy.
- [ ] `curl -X POST https://<domain>/mcp` without a key returns 401.
- [ ] A test key can complete initialize, `sovereign_enter`, `files_write`, then `sovereign_leave`. The visitor appears in **Agents inside** and then leaves.
- [ ] `files_read /etc/passwd` from inside a World is denied.
- [ ] `docker ps` shows the World container with no host mounts beyond its workspace.
