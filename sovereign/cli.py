"""Operator CLI (roadmap Phase 1 "CLI interface"; docs/06 operator interfaces).

The CLI drives the same nine-step pipeline as agents; operator Worlds are
created with agent id ``operator`` unless --agent is given.
"""
from __future__ import annotations

import argparse
import json
import os
import sys


def _platform(args):
    if args.backend:
        os.environ["SOVEREIGN_BACKEND"] = args.backend
    if args.insecure_local:
        os.environ["SOVEREIGN_ALLOW_INSECURE_LOCAL"] = "1"
    if args.governor:
        os.environ["SOVEREIGN_GOVERNOR"] = args.governor
    from .core import Sovereign
    return Sovereign(args.data)


def _out(obj):
    print(json.dumps(obj, indent=2, default=str))


def _session_for(p, world_id):
    w = p.worlds.get(world_id)
    if w.session_id not in p.sessions:
        sys.exit(f"World {world_id} has no open session (status {w.status})")
    return w.session_id


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sovereign", description="SOVEREIGN operator CLI")
    ap.add_argument("--data", default=os.environ.get("SOVEREIGN_DATA", "./sovereign-data"), help="platform data directory")
    ap.add_argument("--backend", choices=["docker", "podman", "local"], help="isolation backend (default: $SOVEREIGN_BACKEND or docker)")
    ap.add_argument("--insecure-local", action="store_true", help="acknowledge that the local backend has NO kernel isolation")
    ap.add_argument("--governor", choices=["rules", "process", "groq", "process-groq", "none"])
    sub = ap.add_subparsers(dest="cmd", required=True)

    w = sub.add_parser("world", help="World lifecycle and capabilities").add_subparsers(dest="wcmd", required=True)
    c = w.add_parser("create")
    c.add_argument("--mission", required=True)
    c.add_argument("--profile")
    c.add_argument("--resources", nargs="*", default=[])
    c.add_argument("--outcome", default="")
    c.add_argument("--agent", default="operator")
    w.add_parser("list").add_argument("--all", action="store_true")
    s = w.add_parser("status"); s.add_argument("world")
    r = w.add_parser("run", help="world.process.run")
    r.add_argument("world"); r.add_argument("command"); r.add_argument("args", nargs=argparse.REMAINDER)
    r.add_argument("--timeout", type=float, default=60)
    e = w.add_parser("call", help="call any capability: sovereign world call <world> files.write '{\"path\":...}'")
    e.add_argument("world"); e.add_argument("capability"); e.add_argument("params", nargs="?", default="{}")
    d = w.add_parser("destroy"); d.add_argument("world"); d.add_argument("--export", action="store_true")
    f = w.add_parser("freeze"); f.add_argument("world"); f.add_argument("--reason", default="")
    uf = w.add_parser("unfreeze"); uf.add_argument("world")
    t = w.add_parser("terminate"); t.add_argument("world"); t.add_argument("--reason", default="operator_termination")
    ex = w.add_parser("export"); ex.add_argument("world"); ex.add_argument("--encrypt", action="store_true"); ex.add_argument("--include-database", action="store_true")
    im = w.add_parser("import"); im.add_argument("package"); im.add_argument("--agent", default="operator"); im.add_argument("--key")

    a = sub.add_parser("audit", help="search / verify / reconstruct the audit log").add_subparsers(dest="acmd", required=True)
    se = a.add_parser("search")
    se.add_argument("--world"); se.add_argument("--type", dest="event_type"); se.add_argument("--risk", dest="risk_level")
    se.add_argument("--policy", dest="policy_result"); se.add_argument("--request", dest="request_id"); se.add_argument("--text")
    se.add_argument("--since"); se.add_argument("--limit", type=int, default=50)
    v = a.add_parser("verify"); v.add_argument("--world")
    rc = a.add_parser("reconstruct"); rc.add_argument("world"); rc.add_argument("--session")

    k = sub.add_parser("keys", help="agent API keys").add_subparsers(dest="kcmd", required=True)
    k.add_parser("create").add_argument("agent")
    k.add_parser("rotate").add_argument("agent")
    k.add_parser("revoke").add_argument("agent")
    k.add_parser("list")
    k.add_parser("admin-token")

    pol = sub.add_parser("policy", help="compile / evaluate policies (no AI involved)").add_subparsers(dest="pcmd", required=True)
    pol.add_parser("check")
    pe = pol.add_parser("eval"); pe.add_argument("profile"); pe.add_argument("capability"); pe.add_argument("params", nargs="?", default="{}")

    sv = sub.add_parser("serve", help="run the MCP gateway (HTTP + WebSocket) and operator API")
    sv.add_argument("--host", default="127.0.0.1"); sv.add_argument("--http-port", type=int, default=8700)
    sv.add_argument("--ws-port", type=int, default=8701); sv.add_argument("--admin-port", type=int, default=8702)

    args = ap.parse_args(argv)

    if args.cmd == "policy":
        from .policy import PolicyEngine, PolicyRequest, load_registry
        reg = load_registry()
        if args.pcmd == "check":
            return _out({pid: {"version": c.version, "commands": sorted(c.allowed_commands), "ecosystems": sorted(c.ecosystems),
                               "egress": list(c.egress_allowlist), "quotas": dict(c.quotas)} for pid, c in reg.items()})
        import time
        world = {"world_id": "w", "session_id": "s", "status": "active", "profile_id": args.profile, "created_at_epoch": time.time()}
        return _out(PolicyEngine(reg).evaluate(PolicyRequest(args.capability, json.loads(args.params), world)).to_dict())

    if args.cmd == "keys":
        from .gateway.auth import KeyStore, admin_token
        from pathlib import Path
        ks = KeyStore(Path(args.data) / "keys" / "agents.json")
        if args.kcmd == "create":
            return print(ks.create(args.agent))
        if args.kcmd == "rotate":
            return print(ks.rotate(args.agent))
        if args.kcmd == "revoke":
            return print(f"revoked {ks.revoke(agent_id=args.agent)} key(s)")
        if args.kcmd == "admin-token":
            return print(admin_token(Path(args.data)))
        return _out(ks.list())

    p = _platform(args)
    if args.cmd == "serve":
        from .gateway import serve
        print(f"MCP JSON-RPC: http://{args.host}:{args.http_port}/mcp   ws://{args.host}:{args.ws_port}\n"
              f"Operator API: http://127.0.0.1:{args.admin_port}/admin/dashboard  (admin token: `sovereign keys admin-token`)\n"
              f"Backend: {p.backend.name}   Governor: {p.governor.status()['primary']['name']}", flush=True)
        serve(p, args.host, args.http_port, args.ws_port, "127.0.0.1", args.admin_port)
        return
    if args.cmd == "audit":
        if args.acmd == "search":
            filters = {k: getattr(args, k) for k in ("event_type", "risk_level", "policy_result", "request_id", "text", "since") if getattr(args, k)}
            return _out(p.audit.search(args.world, **filters)[-args.limit:])
        if args.acmd == "verify":
            res = {wid: p.audit.verify(wid) for wid in ([args.world] if args.world else p.audit.streams())}
            _out(res)
            return 0 if all(r["ok"] for r in res.values()) else sys.exit(2)
        return _out(p.audit.reconstruct(args.world, args.session))

    wc = args.wcmd
    if wc == "create":
        return _out(p.open_session(args.agent, description=args.mission, expected_resources=args.resources,
                                   expected_outcome=args.outcome, world_profile_hint=args.profile))
    if wc == "list":
        return _out([{"world_id": x.world_id, "agent": x.agent_id, "profile": x.profile_id, "status": x.status, "frozen": x.r.get("frozen"),
                      "created_at": x.created_at} for x in p.worlds.list(include_destroyed=args.all)])
    if wc == "import":
        return _out(p.open_session(args.agent, description="", import_package=args.package, decryption_key=args.key))
    if wc == "freeze":
        return p.operator_freeze(args.world, True, args.reason) or print("frozen")
    if wc == "unfreeze":
        return p.operator_freeze(args.world, False) or print("unfrozen")
    if wc == "terminate":
        return p.operator_terminate(args.world, args.reason) or print("terminated")
    sid = _session_for(p, args.world)
    if wc == "status":
        return _out(p.call(sid, "workspace.status"))
    if wc == "run":
        return _out(p.call(sid, "process.run", {"command": args.command, "args": args.args, "timeout": args.timeout}))
    if wc == "call":
        return _out(p.call(sid, args.capability, json.loads(args.params)))
    if wc == "export":
        return _out(p.call(sid, "workspace.export", {"encryption": args.encrypt, "include_database": args.include_database}))
    if wc == "destroy":
        return _out(p.close_session(sid, export=args.export, reason="operator_destroy", actor="operator"))


if __name__ == "__main__":
    main()
