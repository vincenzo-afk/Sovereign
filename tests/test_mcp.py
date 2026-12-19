"""MCP Streamable HTTP endpoint: hosted models connect, enter a World, work under policy, and leave."""
import json
import urllib.error
import urllib.request

import pytest

from sovereign.gateway.server import serve
from test_phase2_gateway import free_port

MISSION = "Build a React todo app with a database backend"


@pytest.fixture
def srv(platform):
    ports = [free_port() for _ in range(3)]
    gw, httpd, admind = serve(platform, "127.0.0.1", *ports[:2], "127.0.0.1", ports[2], block=False)
    from sovereign.gateway.auth import admin_token
    yield {"gw": gw, "url": f"http://127.0.0.1:{ports[0]}", "admin": f"http://127.0.0.1:{ports[2]}",
           "admin_token": admin_token(platform.data_dir), "key": gw.keys.create("claude-visitor")}
    gw.mcp.stop(); httpd.shutdown(); admind.shutdown()


def call(url, key, msg=None, sid=None, method="POST", origin=None, raw=False):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if sid:
        headers["Mcp-Session-Id"] = sid
    if origin:
        headers["Origin"] = origin
    r = urllib.request.Request(url, data=json.dumps(msg).encode() if msg is not None else None, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            data = resp.read()
            return resp.status, dict(resp.headers), (data if raw else (json.loads(data) if data else None))
    except urllib.error.HTTPError as e:
        data = e.read()
        return e.code, dict(e.headers), (json.loads(data) if data and not raw else data)


def rpc(srv, method, params=None, sid=None, rid=1):
    return call(srv["url"] + "/mcp", srv["key"], {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}, sid)


def connect(srv):
    code, headers, body = rpc(srv, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                  "clientInfo": {"name": "claude", "version": "opus-5.5"}})
    assert code == 200, body
    sid = headers["Mcp-Session-Id"]
    assert call(srv["url"] + "/mcp", srv["key"], {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)[0] == 202
    return sid, body


def tool(srv, sid, name, args=None):
    code, _, body = rpc(srv, "tools/call", {"name": name, "arguments": args or {}}, sid)
    assert code == 200, body
    return body["result"]


def test_initialize_and_tools_list(srv):
    sid, body = connect(srv)
    assert sid.startswith("mcp_")
    assert body["result"]["protocolVersion"] == "2025-06-18"
    assert body["result"]["capabilities"]["tools"] and "sovereign_enter" in body["result"]["instructions"]
    tools = {t["name"]: t for t in rpc(srv, "tools/list", sid=sid)[2]["result"]["tools"]}
    assert {"sovereign_enter", "sovereign_leave", "sovereign_status", "files_write", "files_read"} <= set(tools)
    assert tools["files_read"]["annotations"]["readOnlyHint"] is True
    assert tools["files_delete"]["annotations"]["destructiveHint"] is True
    assert not any("shell" in n or "exec" == n for n in tools)  # no generic shell capability
    assert rpc(srv, "ping", sid=sid)[2]["result"] == {}


def test_unknown_protocol_version_falls_back(srv):
    code, _, body = rpc(srv, "initialize", {"protocolVersion": "1999-01-01", "clientInfo": {"name": "x"}})
    assert code == 200 and body["result"]["protocolVersion"] == "2025-06-18"


def test_enter_work_leave(srv, platform):
    sid, _ = connect(srv)
    r = tool(srv, sid, "files_write", {"path": "/workspace/a.txt", "content": "hi"})
    assert r["isError"] and r["structuredContent"]["error"] == "not_inside"

    r = tool(srv, sid, "sovereign_enter", {"mission": MISSION, "profile": "react-development"})
    assert not r["isError"], r
    wid = r["structuredContent"]["world_id"]
    assert tool(srv, sid, "sovereign_enter", {"mission": MISSION})["structuredContent"]["error"] == "already_inside"

    r = tool(srv, sid, "files_write", {"path": "/workspace/a.txt", "content": "hi"})
    assert not r["isError"] and r["structuredContent"]["decision"] == "ALLOW"
    assert json.loads(r["content"][0]["text"])["status"] == "ok"
    r = tool(srv, sid, "files_read", {"path": "/etc/passwd"})
    assert r["isError"] and r["structuredContent"]["decision"] == "DENY"

    st = tool(srv, sid, "sovereign_status")["structuredContent"]
    assert st["inside"] and st["world_id"] == wid and st["client"] == "claude opus-5.5"

    # the operator sees the visitor in the live presence view
    pres = call(srv["admin"] + "/admin/presence", srv["admin_token"], method="GET")[2]
    me = next(x for x in pres["inside"] if x["world_id"] == wid)
    assert me["via"] == "mcp" and me["agent_id"] == "claude-visitor" and me["requests"] >= 2 and me["denied"] >= 1
    assert pres["mcp_connections"] >= 1 and any(m["move"] == "entered" and m["world_id"] == wid for m in pres["moves"])

    r = tool(srv, sid, "sovereign_leave", {"export": True})
    assert not r["isError"] and r["structuredContent"]["export_id"]
    assert not tool(srv, sid, "sovereign_status")["structuredContent"]["inside"]
    assert tool(srv, sid, "files_read", {"path": "/workspace/a.txt"})["structuredContent"]["error"] == "not_inside"
    pres = call(srv["admin"] + "/admin/presence", srv["admin_token"], method="GET")[2]
    assert not any(x["world_id"] == wid for x in pres["inside"])
    assert any(m["move"] == "left" and m["world_id"] == wid for m in pres["moves"])


def test_delete_ends_session_and_leaves_world(srv, platform):
    sid, _ = connect(srv)
    wid = tool(srv, sid, "sovereign_enter", {"mission": MISSION})["structuredContent"]["world_id"]
    code, _, _ = call(srv["url"] + "/mcp", srv["key"], sid=sid, method="DELETE")
    assert code == 204
    assert rpc(srv, "tools/list", sid=sid)[0] == 404
    assert call(srv["url"] + "/mcp", srv["key"], sid=sid, method="DELETE")[0] == 404
    assert all(s["closed"] for s in platform.sessions.values() if s["world_id"] == wid)


def test_session_errors_and_isolation(srv):
    assert rpc(srv, "tools/list")[0] == 400                    # no session header
    assert rpc(srv, "tools/list", sid="mcp_forged")[0] == 404  # unknown session
    sid, _ = connect(srv)
    other = srv["gw"].keys.create("someone-else")
    code, _, _ = call(srv["url"] + "/mcp", other, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, sid)
    assert code == 404                                         # sessions are bound to the key that opened them
    assert call(srv["url"] + "/mcp", "sk_sov_bad", {"jsonrpc": "2.0", "id": 1, "method": "initialize"})[0] == 401
    code, _, body = rpc(srv, "tools/call", {"name": "no_such_tool", "arguments": {}}, sid)
    assert body["error"]["code"] == -32602
    assert rpc(srv, "resources/list", sid=sid)[2]["result"] == {"resources": []}


def test_origin_validation(srv, monkeypatch):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    assert call(srv["url"] + "/mcp", srv["key"], msg, origin="https://evil.example")[0] == 403
    monkeypatch.setenv("SOVEREIGN_ALLOWED_ORIGINS", "https://claude.ai")
    assert call(srv["url"] + "/mcp", srv["key"], msg, origin="https://claude.ai")[0] == 200


def test_get_mcp_is_405(srv):
    code, headers, _ = call(srv["url"] + "/mcp", srv["key"], method="GET", raw=True)
    assert code == 405 and "POST" in headers["Allow"]


def test_idle_visitors_are_reaped(srv, platform):
    import time
    sid, _ = connect(srv)
    wid = tool(srv, sid, "sovereign_enter", {"mission": MISSION})["structuredContent"]["world_id"]
    assert srv["gw"].mcp.reap(now=time.time() + 10 ** 6) >= 1
    assert rpc(srv, "tools/list", sid=sid)[0] == 404
    assert all(s["closed"] for s in platform.sessions.values() if s["world_id"] == wid)
    ev = [e for e in platform.audit.events(wid) if e["event_type"] == "session_termination"]
    assert ev and "idle" in json.dumps(ev[-1])


def test_legacy_jsonrpc_still_works(srv):
    code, _, body = call(srv["url"] + "/mcp", srv["key"], {"jsonrpc": "2.0", "id": 1, "method": "capabilities.catalog"})
    assert code == 200 and "result" in body


def test_landing_page_public_and_dataless(srv):
    code, headers, body = call(srv["url"] + "/", None, method="GET", raw=True)
    assert code == 200 and "text/html" in headers["Content-Type"]
    assert "unsafe-inline" not in headers["Content-Security-Policy"] and headers["X-Frame-Options"] == "DENY"
    html = body.decode()
    assert "sovereign_enter" in html and "/mcp" in html and srv["key"] not in html and "world_" not in html
    assert "<script>" not in html and " style=" not in html and "onclick" not in html
    for path, ctype in [("/landing.css", "text/css"), ("/landing.js", "javascript")]:
        c, h, b = call(srv["url"] + path, None, method="GET", raw=True)
        assert c == 200 and ctype in h["Content-Type"]
    assert b"innerHTML" not in call(srv["url"] + "/landing.js", None, method="GET", raw=True)[2]


def test_presence_requires_admin_and_is_tenant_scoped(srv, platform):
    assert call(srv["admin"] + "/admin/presence", None, method="GET")[0] == 401
    sid, _ = connect(srv)
    tool(srv, sid, "sovereign_enter", {"mission": MISSION})
    platform.tenants.create("acme")
    tok = srv["gw"].admin_tokens.create("acme-viewer", "viewer", "acme")
    pres = call(srv["admin"] + "/admin/presence", tok, method="GET")[2]
    assert pres["inside"] == [] and all(m["agent_id"] != "claude-visitor" for m in pres["moves"])
