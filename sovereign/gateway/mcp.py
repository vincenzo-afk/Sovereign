"""Model Context Protocol (MCP) server for SOVEREIGN: Streamable HTTP transport at POST /mcp.

Hosted AI models (any MCP client: Claude, ChatGPT connectors, agent frameworks)
connect with ``Authorization: Bearer sk_sov_...``. They *enter* by declaring a
mission (``sovereign_enter``), which provisions a World; every capability is then
an MCP tool whose call runs the full pipeline (policy -> Governor -> plan ->
executor -> audit); they *leave* with ``sovereign_leave`` (optionally exporting),
by deleting the MCP session, or automatically after an idle timeout.

Agents never receive more authority than the World profile permits: the MCP
layer is only a transport over ``Sovereign.handle``.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time

from .. import catalog
from ..util import new_id, now_iso

SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MCP_METHODS = {"initialize", "notifications/initialized", "ping", "tools/list", "tools/call",
               "notifications/cancelled", "resources/list", "prompts/list"}

DESCRIPTIONS = {
    "files.read": "Read a file inside your World (paths under /workspace or /tmp).",
    "files.write": "Create or overwrite a file inside your World.",
    "files.list": "List a directory inside your World.",
    "files.delete": "Delete a file or directory inside your World.",
    "packages.request": "Install an npm or pip package (checked against the profile's ecosystems and a malicious-package list).",
    "packages.list": "List packages installed in your World.",
    "packages.remove": "Remove an installed package.",
    "process.run": "Run an allowed program (no shells). Commands are restricted by the World profile.",
    "process.list": "List processes running in your World.",
    "process.kill": "Stop a process you started.",
    "network.http_request": "Make an HTTP(S) request to an allowlisted domain. Private and metadata addresses are blocked.",
    "capability.request": "Request a provisioned service: database, cache, email, browser, preview_url, gpu.",
    "capability.release": "Release a provisioned capability.",
    "capability.status": "Status of a provisioned capability.",
    "database.query": "Run SQL against your provisioned database.",
    "cache.get": "Read a key from your provisioned cache.",
    "cache.set": "Write a key to your provisioned cache.",
    "email.read": "Read the inbox of your provisioned email capability.",
    "browser.navigate": "Navigate your provisioned browser to a URL.",
    "browser.screenshot": "Save a screenshot from your provisioned browser.",
    "mission.update": "Update your declared mission (re-evaluated by the Governor).",
    "mission.complete": "Mark the mission complete (optionally export).",
    "workspace.status": "Summary of your World: files, packages, capabilities, quotas.",
    "workspace.snapshot": "Take a snapshot of your workspace.",
    "workspace.restore": "Restore a workspace snapshot.",
    "workspace.export": "Export your workspace as a signed package another agent can import later.",
}


def tool_name(cap: str) -> str:
    return cap.replace(".", "_")


class McpError(Exception):
    def __init__(self, code, message, data=None, http=200):
        super().__init__(message)
        self.code, self.data, self.http = code, data, http


class McpService:
    def __init__(self, gateway, idle_seconds: float | None = None):
        self.gw = gateway
        self.p = gateway.p
        self.sessions: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.idle = idle_seconds if idle_seconds is not None else float(os.environ.get("SOVEREIGN_MCP_IDLE_SECONDS", 1800))
        self.cap_by_tool = {tool_name(c): c for c in catalog.CATALOG}
        self._stop = threading.Event()

    # ---------------------------------------------------------------- tools
    def tools(self) -> list[dict]:
        profiles = sorted(self.p.policy.registry)
        out = [
            {"name": "sovereign_enter",
             "title": "Enter SOVEREIGN",
             "description": "Enter a governed World. Declare what you intend to do; a World profile is chosen to match "
                            f"(or pass one of: {', '.join(profiles)}). Everything you do afterwards is checked against the "
                            "profile's policy, judged by the Governor against your mission, and recorded in an audit log.",
             "inputSchema": {"type": "object", "additionalProperties": False, "required": ["mission"], "properties": {
                 "mission": {"type": "string", "minLength": 3, "maxLength": 4000, "description": "What you intend to accomplish."},
                 "profile": {"type": "string", "enum": profiles, "description": "World profile (optional)."},
                 "expected_outcome": {"type": "string", "maxLength": 2000},
                 "expected_resources": {"type": "array", "items": {"type": "string"}, "maxItems": 20}}}},
            {"name": "sovereign_leave",
             "title": "Leave SOVEREIGN",
             "description": "Leave your World. With export=true your workspace is saved as a signed package first; "
                            "the World is then destroyed.",
             "inputSchema": {"type": "object", "additionalProperties": False, "properties": {"export": {"type": "boolean"}}}},
            {"name": "sovereign_status",
             "title": "Where am I?",
             "description": "Your current session: World, profile, mission, and whether you are inside.",
             "inputSchema": {"type": "object", "additionalProperties": False, "properties": {}}},
        ]
        for cap, spec in sorted(catalog.CATALOG.items()):
            out.append({"name": tool_name(cap), "title": cap,
                        "description": DESCRIPTIONS.get(cap, cap) + (" Sensitive: the Governor reviews it." if spec["sensitive"] else ""),
                        "inputSchema": spec["params"],
                        "annotations": {"readOnlyHint": spec["permission"] == "read",
                                        "destructiveHint": cap in ("files.delete", "packages.remove", "process.kill", "workspace.restore"),
                                        "openWorldHint": cap in ("network.http_request", "browser.navigate")}})
        return out

    # ------------------------------------------------------------- protocol
    def handle(self, agent_id: str, msg: dict, session_header: str | None):
        """Returns (http_status, response_body_or_None, headers)."""
        rid, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
        if method == "initialize":
            return self._initialize(agent_id, rid, params)
        sess = self._session(agent_id, session_header)
        if sess is None:
            return 404 if session_header else 400, _err(rid, -32001, "unknown or expired MCP session; send initialize first"), {}
        sess["last_seen"] = time.time()
        if method.startswith("notifications/"):
            return 202, None, {}
        try:
            if method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self.tools()}
            elif method in ("resources/list", "prompts/list"):
                result = {method.split("/")[0]: []}
            elif method == "tools/call":
                result = self._call(agent_id, sess, params)
            else:
                raise McpError(-32601, f"method {method} not supported")
        except McpError as exc:
            return 200, _err(rid, exc.code, str(exc), exc.data), {}
        return 200, {"jsonrpc": "2.0", "id": rid, "result": result}, {}

    def _initialize(self, agent_id, rid, params):
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0]
        client = params.get("clientInfo") or {}
        model = " ".join(str(client.get(k, "")) for k in ("name", "version")).strip()[:120] or None
        sid = "mcp_" + secrets.token_urlsafe(24)
        with self.lock:
            self.sessions[sid] = {"agent_id": agent_id, "client": model, "created": time.time(), "last_seen": time.time(),
                                  "sovereign_session": None, "world_id": None}
        body = {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "sovereign", "title": "SOVEREIGN governed execution", "version": "1.0"},
            "instructions": "You are a visitor in SOVEREIGN. Call sovereign_enter with an honest mission first. "
                            "Work only through the provided tools; requests outside your mission or the World's policy are "
                            "denied and recorded. Call sovereign_leave when you are done (export=true to keep your work)."}}
        return 200, body, {"Mcp-Session-Id": sid}

    def _session(self, agent_id, sid):
        if not sid:
            return None
        with self.lock:
            s = self.sessions.get(sid)
        return s if s and s["agent_id"] == agent_id else None

    def _call(self, agent_id, sess, params):
        name, args = params.get("name"), params.get("arguments") or {}
        if not isinstance(args, dict):
            raise McpError(-32602, "arguments must be an object")
        if name == "sovereign_enter":
            return self._enter(agent_id, sess, args)
        if name == "sovereign_leave":
            return self._leave(sess, bool(args.get("export")), reason="visitor_voluntary_exit")
        if name == "sovereign_status":
            return _result({"inside": bool(sess["sovereign_session"]), "world_id": sess["world_id"],
                            "session_id": sess["sovereign_session"], "agent_id": agent_id, "client": sess["client"]})
        cap = self.cap_by_tool.get(name)
        if cap is None:
            raise McpError(-32602, f"unknown tool {name}")
        if not sess["sovereign_session"] or self.p.sessions.get(sess["sovereign_session"], {}).get("closed", True):
            sess["sovereign_session"] = sess["world_id"] = None
            return _result({"error": "not_inside", "message": "You are not inside a World. Call sovereign_enter first."}, error=True)
        self.gw.limiter.check(agent_id, sess["sovereign_session"])
        with self.gw.limiter.inflight(agent_id):
            env = {"protocol_version": "1.0", "session_id": sess["sovereign_session"], "world_id": sess["world_id"],
                   "request_id": new_id("req"), "capability": cap, "params": args}
            r = self.p.handle(agent_id, env, transport="mcp")
        if r.get("status") == "terminated" or (r.get("result") or {}).get("session_terminated"):
            sess["sovereign_session"] = sess["world_id"] = None
        d = r.get("decision") or {}
        summary = {"status": r.get("status"), "decision": d.get("decision"), "reason": d.get("reason"),
                   "risk": d.get("risk_level"), "result": r.get("result"), "request_id": r.get("request_id")}
        return _result(summary, error=r.get("status") != "ok")

    def _enter(self, agent_id, sess, args):
        if sess["sovereign_session"] and not self.p.sessions.get(sess["sovereign_session"], {}).get("closed", True):
            return _result({"error": "already_inside", "world_id": sess["world_id"],
                            "message": "You are already inside a World. Call sovereign_leave first."}, error=True)
        open_n = sum(1 for s in self.p.sessions.values() if s["agent_id"] == agent_id and not s["closed"])
        if open_n >= self.gw.max_sessions:
            return _result({"error": "session_limit", "message": f"session limit ({self.gw.max_sessions}) reached"}, error=True)
        mission = args.get("mission")
        if not isinstance(mission, str) or len(mission.strip()) < 3:
            raise McpError(-32602, "mission is required")
        from ..scheduler import AdmissionDenied
        from ..tenancy import TenantQuotaExceeded
        try:
            out = self.p.open_session(agent_id, description=mission.strip(), world_profile_hint=args.get("profile"),
                                      expected_outcome=str(args.get("expected_outcome") or ""),
                                      expected_resources=[str(x) for x in (args.get("expected_resources") or [])][:20],
                                      agent_model=sess["client"], tenant_id=self.gw.keys.tenant_of(agent_id))
        except AdmissionDenied as exc:
            return _result({"error": "queued", "message": str(exc), "queue_position": exc.queue_position,
                            "estimated_wait_s": exc.estimated_wait_s}, error=True)
        except (TenantQuotaExceeded, ValueError, KeyError) as exc:
            return _result({"error": "rejected", "message": str(exc)}, error=True)
        sess["sovereign_session"], sess["world_id"] = out["session_id"], out["world_id"]
        pol = self.p.policy.registry[out["profile_id"]]
        return _result({"entered": True, "world_id": out["world_id"], "profile": out["profile_id"],
                        "allowed_commands": sorted(pol.allowed_commands), "package_ecosystems": sorted(pol.ecosystems),
                        "network_allowlist": list(pol.egress_allowlist), "quotas": dict(pol.quotas),
                        "kernel_isolation": out.get("kernel_isolation"),
                        "note": "Work under /workspace. Every call is policy-checked, Governor-reviewed and audited."})

    def _leave(self, sess, export: bool, reason: str):
        sid = sess["sovereign_session"]
        if not sid or self.p.sessions.get(sid, {}).get("closed", True):
            sess["sovereign_session"] = sess["world_id"] = None
            return _result({"left": True, "note": "you were not inside a World"})
        out = self.p.close_session(sid, export=export, reason=reason)
        sess["sovereign_session"] = sess["world_id"] = None
        exp = out.get("export") or {}
        return _result({"left": True, "world_id": out.get("world_id"), "export_id": exp.get("export_id"),
                        "note": "Pass export_id to session.open (import_export_id) to resume this work later." if exp.get("export_id") else None})

    def terminate(self, agent_id, sid) -> bool:
        s = self._session(agent_id, sid)
        if not s:
            return False
        self._leave(s, export=False, reason="visitor_disconnected")
        with self.lock:
            self.sessions.pop(sid, None)
        return True

    # ------------------------------------------------------------ idle reaper
    def reap(self, now: float | None = None) -> int:
        now = now or time.time()
        with self.lock:
            stale = [(k, s) for k, s in self.sessions.items() if now - s["last_seen"] > self.idle]
        for k, s in stale:
            try:
                self._leave(s, export=True, reason="visitor_idle_timeout")
            except Exception:
                pass
            with self.lock:
                self.sessions.pop(k, None)
        return len(stale)

    def start(self, interval: float = 30):
        def loop():
            while not self._stop.wait(interval):
                try:
                    self.reap()
                except Exception:
                    pass
        threading.Thread(target=loop, daemon=True, name="mcp-reaper").start()

    def stop(self):
        self._stop.set()

    def presence(self) -> list[dict]:
        with self.lock:
            return [{"mcp_session": k[:12] + "…", "agent_id": s["agent_id"], "client": s["client"], "world_id": s["world_id"],
                     "connected_at": s["created"], "last_seen": s["last_seen"]} for k, s in self.sessions.items()]


def _result(obj, error=False) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(obj, default=str, indent=1)}],
            "structuredContent": obj, "isError": bool(error)}


def _err(rid, code, message, data=None):
    e = {"code": code, "message": message}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": e}
