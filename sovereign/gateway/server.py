"""MCP transport: JSON-RPC 2.0 over HTTP POST and WebSocket (Phase 2).

Agent-facing methods
--------------------
``session.open``   {description, expected_resources?, expected_outcome?, world_profile_hint?, agent_model?, import_export_id?}
``session.close``  {session_id, export?}
``world.<cap>``    {protocol_version, session_id, world_id, request_id, params}  e.g. ``world.files.write``
``capabilities.catalog``  {} -> the static capability catalog
``audit.mine``     {session_id} -> the caller's own audit trail (visitor transparency)

Capability outcomes (ok / denied / error) are returned as the JSON-RPC
``result`` (the MCP response envelope). JSON-RPC ``error`` is used only for
transport-level problems: parse errors, auth, rate limits, unknown methods.

The operator API is a separate HTTP server (default 127.0.0.1 only) that
requires the admin token and is never reachable with an agent key.
"""
from __future__ import annotations

import asyncio
import html
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .. import catalog
from ..core import Sovereign
from ..util import new_id
from ..scheduler import AdmissionDenied
from ..tenancy import AdminTokens, TenantQuotaExceeded, allows
from .auth import KeyStore, admin_token
from ..sso import OIDCVerifier
from .ratelimit import RateLimited, RateLimiter

MAX_BODY = 16 * 1024 * 1024
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602
UNAUTHORIZED, RATE_LIMITED, SESSION_LIMIT, ADMISSION_QUEUED, TENANT_QUOTA = -32001, -32029, -32002, -32003, -32004


class Gateway:
    def __init__(self, platform: Sovereign, keys: KeyStore | None = None, limiter: RateLimiter | None = None,
                 max_sessions_per_agent: int = 3):
        self.p = platform
        self.keys = keys or KeyStore(platform.data_dir / "keys" / "agents.json")
        self.limiter = limiter or RateLimiter()
        self.max_sessions = max_sessions_per_agent
        self.oidc: OIDCVerifier | None = None  # set from SOVEREIGN_OIDC_* or by tests

    def _auth_audit(self, agent_id, ok, transport, reason=""):
        self.p.audit.emit(world_id="platform", agent_id=agent_id or "anonymous", session_id="-", event_type="policy_decision",
                          capability="gateway.authenticate", policy_result="PERMITTED" if ok else "PROHIBITED",
                          risk_level="LOW" if ok else "MEDIUM", contextual_information={"stage": "authentication", "ok": ok,
                                                                                      "transport": transport, "reason": reason})

    def authenticate(self, api_key, transport) -> str | None:
        agent = self.keys.authenticate(api_key)
        self._auth_audit(agent, agent is not None, transport, "" if agent else "invalid, expired or revoked key")
        return agent

    @staticmethod
    def _rpc_error(rid, code, message, data=None):
        e = {"code": code, "message": message}
        if data is not None:
            e["data"] = data
        return {"jsonrpc": "2.0", "id": rid, "error": e}

    def dispatch(self, agent_id: str, msg, transport="http") -> dict | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return self._rpc_error(msg.get("id") if isinstance(msg, dict) else None, INVALID_REQUEST, "invalid JSON-RPC 2.0 request")
        rid, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
        if not isinstance(params, dict):
            return self._rpc_error(rid, INVALID_PARAMS, "params must be an object")
        try:
            self.limiter.check(agent_id, params.get("session_id"))
            with self.limiter.inflight(agent_id):
                result = self._method(agent_id, method, params, transport)
        except RateLimited as exc:
            return self._rpc_error(rid, RATE_LIMITED, str(exc), {"retry_after": round(exc.retry_after, 3), "scope": exc.scope})
        except _RpcError as exc:
            return self._rpc_error(rid, exc.code, str(exc), exc.data)
        if rid is None:
            return None  # notification
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    def _method(self, agent_id, method, params, transport):
        if method == "session.open":
            open_n = sum(1 for s in self.p.sessions.values() if s["agent_id"] == agent_id and not s["closed"])
            if open_n >= self.max_sessions:
                raise _RpcError(SESSION_LIMIT, f"session limit ({self.max_sessions}) reached for this agent")
            if not isinstance(params.get("description"), str) and not params.get("import_export_id"):
                raise _RpcError(INVALID_PARAMS, "description (mission declaration) is required")
            pkg = None
            if params.get("import_export_id"):
                eid = "".join(c for c in str(params["import_export_id"]) if c.isalnum() or c in "_-")
                pkg = self.p.data_dir / "exports" / f"{eid}.sovx"  # imports only from the platform's export store
                if not pkg.exists():
                    raise _RpcError(INVALID_PARAMS, "unknown export id")
            try:
                return self.p.open_session(agent_id, description=params.get("description", ""),
                                           tenant_id=self.keys.tenant_of(agent_id),
                                           priority=params.get("priority") if params.get("priority") in ("low", "normal") else "normal",
                                           queue_ticket=params.get("queue_ticket"),
                                           expected_resources=params.get("expected_resources") or [],
                                           expected_outcome=params.get("expected_outcome") or "",
                                           world_profile_hint=params.get("world_profile_hint"), agent_model=params.get("agent_model"),
                                           import_package=str(pkg) if pkg else None, decryption_key=params.get("decryption_key"))
            except AdmissionDenied as exc:
                raise _RpcError(ADMISSION_QUEUED, str(exc), {"queue_position": exc.queue_position, "queue_ticket": exc.ticket,
                                                             "estimated_wait_s": exc.estimated_wait_s, "retryable": True})
            except TenantQuotaExceeded as exc:
                raise _RpcError(TENANT_QUOTA, str(exc), {"retryable": True})
            except Exception as exc:
                raise _RpcError(INVALID_PARAMS, f"{type(exc).__name__}: {exc}")
        if method == "session.close":
            s = self.p.sessions.get(params.get("session_id"))
            if not s or s["agent_id"] != agent_id:
                raise _RpcError(UNAUTHORIZED, "not your session")
            return self.p.close_session(params["session_id"], export=bool(params.get("export")))
        if method == "capabilities.catalog":
            return {name: {"permission": c["permission"], "params": c["params"]} for name, c in catalog.CATALOG.items()}
        if method == "audit.mine":
            s = self.p.sessions.get(params.get("session_id"))
            if not s or s["agent_id"] != agent_id:
                raise _RpcError(UNAUTHORIZED, "not your session")
            evs = self.p.audit.search(s["world_id"], session_id=params["session_id"])
            keep = ("timestamp", "request_id", "event_type", "capability", "policy_result", "governor_result", "risk_level", "resources_consumed")
            return {"events": [{k: e[k] for k in keep} for e in evs[-500:]]}
        if method.startswith("world."):
            env = {"protocol_version": params.get("protocol_version", "1.0"), "session_id": params.get("session_id", ""),
                   "world_id": params.get("world_id", ""), "request_id": params.get("request_id") or new_id("req"),
                   "capability": method[len("world."):], "params": params.get("params", {})}
            return self.p.handle(agent_id, env, transport=transport)
        raise _RpcError(METHOD_NOT_FOUND, f"unknown method {method}")


class _RpcError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.data = code, data


# --------------------------------------------------------------------------
# HTTP transport
# --------------------------------------------------------------------------
def _bearer(headers) -> str | None:
    h = headers.get("Authorization", "")
    return h[7:].strip() if h.lower().startswith("bearer ") else None


def make_http_handler(gw: Gateway):
    class Handler(BaseHTTPRequestHandler):
        server_version = "sovereign-gateway/0.1"

        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "governor": gw.p.governor.status()["primary"]})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/mcp":
                return self._send(404, {"error": "not found"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self._send(413, Gateway._rpc_error(None, INVALID_REQUEST, "body too large"))
            agent = gw.authenticate(_bearer(self.headers), "http")
            if not agent:
                return self._send(401, Gateway._rpc_error(None, UNAUTHORIZED, "invalid API key"))
            try:
                msg = json.loads(self.rfile.read(n) or b"null")
            except json.JSONDecodeError:
                return self._send(400, Gateway._rpc_error(None, PARSE_ERROR, "parse error"))
            if isinstance(msg, list):
                out = [r for r in (gw.dispatch(agent, m) for m in msg[:50]) if r is not None]
            else:
                out = gw.dispatch(agent, msg)
            self._send(200, out if out is not None else {})
    return Handler


# --------------------------------------------------------------------------
# WebSocket transport
# --------------------------------------------------------------------------
async def _ws_handler(gw: Gateway, ws):
    from websockets.exceptions import ConnectionClosed
    agent = None
    try:
        req_headers = getattr(getattr(ws, "request", None), "headers", {}) or {}
        key = _bearer(req_headers)
        if key:
            agent = await asyncio.to_thread(gw.authenticate, key, "websocket")
        async for raw in ws:
            if len(raw) > MAX_BODY:
                await ws.send(json.dumps(Gateway._rpc_error(None, INVALID_REQUEST, "message too large")))
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                await ws.send(json.dumps(Gateway._rpc_error(None, PARSE_ERROR, "parse error")))
                continue
            if agent is None:
                if isinstance(msg, dict) and msg.get("method") == "auth":
                    agent = await asyncio.to_thread(gw.authenticate, (msg.get("params") or {}).get("api_key"), "websocket")
                    if agent:
                        await ws.send(json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": {"agent_id": agent}}))
                        continue
                await ws.send(json.dumps(Gateway._rpc_error(msg.get("id") if isinstance(msg, dict) else None, UNAUTHORIZED, "authenticate first")))
                await ws.close()
                return
            reply = await asyncio.to_thread(gw.dispatch, agent, msg, "websocket")
            if reply is not None:
                await ws.send(json.dumps(reply))
    except ConnectionClosed:
        pass


async def serve_ws(gw: Gateway, host: str, port: int, ready: threading.Event | None = None):
    from websockets.asyncio.server import serve
    async with serve(lambda ws: _ws_handler(gw, ws), host, port, max_size=MAX_BODY):
        if ready:
            ready.set()
        await asyncio.Future()


# --------------------------------------------------------------------------
# Operator / admin API + dashboard
# --------------------------------------------------------------------------
def make_admin_handler(gw: Gateway):
    p = gw.p
    token = admin_token(p.data_dir)
    tokens = AdminTokens(p.data_dir / "keys" / "admin_tokens.json", legacy_token=token)
    gw.admin_tokens = tokens
    if gw.oidc is None:
        gw.oidc = OIDCVerifier.from_env()

    def tenant_ok(principal, world_id):
        return allows(principal, "viewer", p.tenant_of_world(world_id))

    class Admin(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _authed(self):
            q = parse_qs(urlsplit(self.path).query)
            tok = _bearer(self.headers) or q.get("token", [None])[0]
            self.principal = tokens.authenticate(tok)
            if self.principal is None and gw.oidc is not None:  # read at request time
                self.principal = gw.oidc.verify(tok)
            return self.principal is not None

        def _send(self, code, obj, ctype="application/json"):
            data = obj.encode() if isinstance(obj, str) else json.dumps(obj, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not self._authed():
                return self._send(401, {"error": "admin token required"})
            u = urlsplit(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items() if k != "token"}
            pr = self.principal
            if u.path == "/admin/worlds":
                return self._send(200, [{**w_, "tenant_id": p.tenant_of_world(w_["world_id"])} for w_ in [{"world_id": w.world_id, "agent_id": w.agent_id, "profile": w.profile_id, "status": w.status,
                                         "frozen": w.r.get("frozen"), "created_at": w.created_at, "counters": w.r["counters"]}
                                        for w in p.worlds.list(include_destroyed=q.get("all") == "1")]
                                        if tenant_ok(pr, w_["world_id"])])
            if u.path == "/admin/audit":
                world = q.pop("world", None)
                if world is None and pr["tenant"] != "*":
                    return self._send(400, {"error": "tenant-scoped tokens must name a world"})
                if world is not None and not tenant_ok(pr, world):
                    return self._send(403, {"error": "forbidden for this tenant"})
                return self._send(200, p.audit.search(world, **q)[-1000:])
            if u.path == "/admin/audit/verify":
                return self._send(200, {w: p.audit.verify(w) for w in p.audit.streams() if tenant_ok(pr, w)})
            if u.path == "/admin/reconstruct":
                if not tenant_ok(pr, q["world"]):
                    return self._send(403, {"error": "forbidden for this tenant"})
                return self._send(200, p.audit.reconstruct(q["world"], q.get("session")))
            if u.path == "/admin/compliance":
                from ..compliance import report, to_markdown
                t = None if pr["tenant"] == "*" else pr["tenant"]
                r = report(p, tenant=q.get("tenant", t) if t is None else t, since=q.get("since"), until=q.get("until"))
                return self._send(200, to_markdown(r), "text/markdown; charset=utf-8") if q.get("format") == "md" else self._send(200, r)
            if u.path == "/admin/scheduler":
                return self._send(200, p.scheduler.status() if pr["tenant"] == "*" else {"error": "platform-wide view requires '*' scope"})
            if u.path == "/admin/whoami":
                return self._send(200, pr)
            if pr["tenant"] != "*" and u.path in ("/admin/metrics", "/", "/admin/dashboard"):
                return self._send(403, {"error": "platform-wide view requires '*' scope"})
            if u.path == "/admin/metrics":
                return self._send(200, metrics(p))
            if u.path in ("/", "/admin/dashboard"):
                return self._send(200, dashboard_html(p, token), "text/html; charset=utf-8")
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._authed():
                return self._send(401, {"error": "admin token required"})
            parts = urlsplit(self.path).path.strip("/").split("/")
            pr = self.principal
            if parts[:2] == ["admin", "worlds"] and len(parts) == 4 and not allows(pr, "operator", p.tenant_of_world(parts[2])):
                return self._send(403, {"error": "operator role for this tenant required"})
            if parts[:2] in (["admin", "governor"], ["admin", "webhooks"]) and not allows(pr, "admin", "*"):
                return self._send(403, {"error": "platform admin role required"})
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
            try:
                if parts[:2] == ["admin", "worlds"] and len(parts) == 4:
                    wid, action = parts[2], parts[3]
                    if action == "freeze":
                        p.operator_freeze(wid, True, body.get("reason", ""))
                    elif action == "unfreeze":
                        p.operator_freeze(wid, False, body.get("reason", ""))
                    elif action == "terminate":
                        p.operator_terminate(wid, body.get("reason", "operator_termination"))
                    elif action == "revoke":
                        p.operator_revoke(wid, body["capability_id"], body.get("reason", "administrative"))
                    else:
                        return self._send(404, {"error": "unknown action"})
                    return self._send(200, {"ok": True})
                if parts == ["admin", "governor", "kill"]:
                    p.governor.kill()
                    return self._send(200, p.governor.status())
                if parts == ["admin", "governor", "revive"]:
                    p.governor.revive()
                    return self._send(200, p.governor.status())
                if parts == ["admin", "webhooks"]:
                    return self._send(200, p.webhooks.subscribe(body["url"], events=body.get("events", []),
                                                                 alerts=body.get("alerts", list(__import__("sovereign.webhooks", fromlist=["x"]).ALERT_RULES)),
                                                                 tenant=body.get("tenant", "*")))
            except Exception as exc:
                return self._send(400, {"error": f"{type(exc).__name__}: {exc}"})
            self._send(404, {"error": "not found"})
    return Admin


def metrics(p: Sovereign) -> dict:
    worlds = p.worlds.list()
    counts = {}
    risk = {}
    for w in worlds:
        for e in list(p.audit.events(w.world_id))[-2000:]:
            if e["contextual_information"].get("stage") == "completed":
                d = e["contextual_information"].get("decision")
                counts[d] = counts.get(d, 0) + 1
                risk[e["risk_level"]] = risk.get(e["risk_level"], 0) + 1
    return {"active_worlds": sum(1 for w in worlds if w.status == "active"), "worlds": len(worlds),
            "open_sessions": sum(1 for s in p.sessions.values() if not s["closed"]), "decisions": counts, "risk": risk,
            "governor": p.governor.status(), "backend": p.backend.name, "kernel_isolation": p.backend.is_isolation_boundary}


def dashboard_html(p: Sovereign, token: str) -> str:
    m = metrics(p)
    rows = []
    for w in p.worlds.list():
        v = p.audit.verify(w.world_id)
        rows.append(f"<tr><td>{html.escape(w.world_id)}</td><td>{html.escape(w.agent_id)}</td><td>{html.escape(w.profile_id)}</td>"
                    f"<td>{w.status}{' (frozen)' if w.r.get('frozen') else ''}</td><td>{w.r['counters']['warnings']}</td>"
                    f"<td>{w.r['counters']['violations']}</td><td>{'ok' if v['ok'] else 'TAMPERED'} ({v['events']})</td></tr>")
    alerts = []
    for w in p.worlds.list():
        for e in list(p.audit.events(w.world_id))[-300:]:
            if e["risk_level"] in ("HIGH", "CRITICAL") or e["event_type"] in ("warning", "session_termination"):
                alerts.append(e)
    alerts = sorted(alerts, key=lambda e: e["timestamp"])[-25:][::-1]
    arows = "".join(f"<tr><td>{e['timestamp'][11:23]}</td><td>{e['risk_level']}</td><td>{e['event_type']}</td><td>{html.escape(e['capability'])}</td>"
                    f"<td>{html.escape(str(e['contextual_information'].get('reason') or e['contextual_information'].get('stage') or ''))[:120]}</td></tr>" for e in alerts)
    gov = m["governor"]["primary"]
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>SOVEREIGN operator</title>
<style>body{{font:14px system-ui,sans-serif;margin:24px;color:#1c1c1c}}table{{border-collapse:collapse;width:100%;margin:8px 0 24px}}
td,th{{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left}}th{{background:#f4f4f4}}.k{{display:inline-block;margin-right:24px}}
.k b{{display:block;font-size:22px}}</style></head><body><h1>SOVEREIGN operator dashboard</h1>
<div><span class="k"><b>{m['active_worlds']}</b>active worlds</span><span class="k"><b>{m['open_sessions']}</b>open sessions</span>
<span class="k"><b>{html.escape(gov['name'])}</b>governor {'online' if gov['alive'] else 'OFFLINE (policy-only)'}</span>
<span class="k"><b>{html.escape(m['backend'])}</b>{'kernel isolation' if m['kernel_isolation'] else 'NO kernel isolation (dev)'}</span></div>
<h2>Worlds</h2><table><tr><th>World</th><th>Agent</th><th>Profile</th><th>Status</th><th>Warnings</th><th>Violations</th><th>Audit chain</th></tr>{''.join(rows)}</table>
<h2>Recent alerts</h2><table><tr><th>Time</th><th>Risk</th><th>Type</th><th>Capability</th><th>Detail</th></tr>{arows}</table>
<p>Decisions: {html.escape(json.dumps(m['decisions']))}</p></body></html>"""


# --------------------------------------------------------------------------
def serve(platform: Sovereign, host="127.0.0.1", http_port=8700, ws_port=8701, admin_host="127.0.0.1", admin_port=8702,
          block=True):
    gw = Gateway(platform)
    httpd = ThreadingHTTPServer((host, http_port), make_http_handler(gw))
    admind = ThreadingHTTPServer((admin_host, admin_port), make_admin_handler(gw))
    for srv in (httpd, admind):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    ready = threading.Event()
    loop = asyncio.new_event_loop()
    t = threading.Thread(target=lambda: loop.run_until_complete(serve_ws(gw, host, ws_port, ready)), daemon=True)
    t.start()
    ready.wait(10)
    if block:
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    return gw, httpd, admind
