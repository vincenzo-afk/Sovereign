"""Phase 2: MCP transport (JSON-RPC over HTTP and WebSocket), auth, rate
limiting, session limits, validation, plus the separate operator API."""
import asyncio
import json
import socket
import urllib.error
import urllib.request

import pytest

from sovereign.client import SovereignClient, SovereignError
from sovereign.gateway import Gateway, KeyStore, RateLimiter
from sovereign.gateway.auth import admin_token
from sovereign.gateway.server import serve


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def server(platform):
    ports = [free_port() for _ in range(3)]
    gw, httpd, admind = serve(platform, "127.0.0.1", *ports[:2], "127.0.0.1", ports[2], block=False)
    key = gw.keys.create("agent-http")
    yield {"gw": gw, "url": f"http://127.0.0.1:{ports[0]}/mcp", "ws": f"ws://127.0.0.1:{ports[1]}",
           "admin": f"http://127.0.0.1:{ports[2]}", "key": key}
    httpd.shutdown()
    admind.shutdown()


def _post(url, body, key=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json",
                                                                               **({"Authorization": f"Bearer {key}"} if key else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_auth_required_and_audited(server, platform):
    code, msg = _post(server["url"], {"jsonrpc": "2.0", "id": 1, "method": "capabilities.catalog"})
    assert code == 401
    code, _ = _post(server["url"], {"jsonrpc": "2.0", "id": 1, "method": "capabilities.catalog"}, "sk_sov_bad_key")
    assert code == 401
    fails = platform.audit.search("platform", capability="gateway.authenticate", policy_result="PROHIBITED")
    assert len(fails) >= 2


def test_sdk_end_to_end_over_http(server):
    c = SovereignClient(server["url"], server["key"])
    s = c.open("Generate a PDF report", world_profile_hint="document-generation", agent_model="test-model")
    assert s["profile_id"] == "document-generation"
    assert c.files.write(path="/workspace/a.txt", content="hi")["status"] == "ok"
    assert c.files.read(path="/workspace/a.txt")["result"]["content"] == "hi"
    r = c.files.read(path="/etc/passwd")
    assert r["status"] == "denied" and r["decision"]["policy_result"] == "PROHIBITED"
    trail = c.rpc("audit.mine", {"session_id": c.session_id})["events"]
    assert any(e["capability"] == "files.write" for e in trail)
    assert c.close()["status"] == "destroyed"


def test_malformed_requests(server):
    k = server["key"]
    assert _post(server["url"], {"id": 1, "method": "x"}, k)[1]["error"]["code"] == -32600
    assert _post(server["url"], {"jsonrpc": "2.0", "id": 1, "method": "nope"}, k)[1]["error"]["code"] == -32601
    c = SovereignClient(server["url"], k)
    c.open("Generate a PDF report", world_profile_hint="document-generation")
    r = c.call("files.write", {"path": "/workspace/a", "content": 5})
    assert r["status"] == "error" and r["result"]["error"] == "invalid_request"
    r = c.rpc("world.files.read", {"protocol_version": "2.0", "session_id": c.session_id, "world_id": c.world_id, "params": {"path": "/workspace"}})
    assert r["result"]["error"] == "unsupported_protocol_version"


def test_cannot_use_another_agents_session(server):
    a = SovereignClient(server["url"], server["key"])
    a.open("Generate a PDF report", world_profile_hint="document-generation")
    b = SovereignClient(server["url"], server["gw"].keys.create("agent-b"))
    b.session_id, b.world_id = a.session_id, a.world_id
    assert b.files.list(path="/workspace")["result"]["error"] == "unauthorized"
    with pytest.raises(SovereignError):
        b.close()


def test_rate_limit_and_session_limit(platform):
    gw = Gateway(platform, KeyStore(platform.data_dir / "k.json"), RateLimiter(per_second=3, per_minute=1000), max_sessions_per_agent=1)
    res = [gw.dispatch("a", {"jsonrpc": "2.0", "id": i, "method": "capabilities.catalog"}) for i in range(5)]
    assert any("error" in r and r["error"]["code"] == -32029 for r in res)
    gw.limiter = RateLimiter()
    ok = gw.dispatch("a", {"jsonrpc": "2.0", "id": 1, "method": "session.open", "params": {"description": "pdf report", "world_profile_hint": "document-generation"}})
    assert "result" in ok
    second = gw.dispatch("a", {"jsonrpc": "2.0", "id": 2, "method": "session.open", "params": {"description": "pdf report", "world_profile_hint": "document-generation"}})
    assert second["error"]["code"] == -32002


def test_key_rotation_and_revocation(tmp_path):
    ks = KeyStore(tmp_path / "keys.json")
    k1 = ks.create("agent")
    k2 = ks.rotate("agent", grace_seconds=0)
    assert ks.authenticate(k2) == "agent"
    assert ks.authenticate(k1) is None
    ks.revoke(agent_id="agent")
    assert ks.authenticate(k2) is None
    assert "hash" not in json.dumps(ks.list())


def test_websocket_transport(server):
    from websockets.asyncio.client import connect

    async def run():
        async with connect(server["ws"]) as ws:
            await ws.send(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "capabilities.catalog"}))
            assert json.loads(await ws.recv())["error"]["code"] == -32001
        async with connect(server["ws"]) as ws:
            await ws.send(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "auth", "params": {"api_key": server["key"]}}))
            assert json.loads(await ws.recv())["result"]["agent_id"] == "agent-http"
            await ws.send(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "session.open",
                                      "params": {"description": "pdf report", "world_profile_hint": "document-generation"}}))
            s = json.loads(await ws.recv())["result"]
            await ws.send(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "world.files.list", "params": {
                "protocol_version": "1.0", "session_id": s["session_id"], "world_id": s["world_id"], "params": {"path": "/workspace"}}}))
            r = json.loads(await ws.recv())["result"]
            assert r["status"] == "ok"
    asyncio.run(run())


def test_admin_api_separate_and_token_protected(server, platform):
    c = SovereignClient(server["url"], server["key"])
    c.open("Generate a PDF report", world_profile_hint="document-generation")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(server["admin"] + "/admin/worlds")
    assert e.value.code == 401
    req = urllib.request.Request(server["admin"] + "/admin/worlds", headers={"Authorization": f"Bearer {server['key']}"})
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(req)  # agent keys never work on the operator API
    tok = admin_token(platform.data_dir)
    with urllib.request.urlopen(server["admin"] + f"/admin/worlds?token={tok}") as r:
        assert any(w["world_id"] == c.world_id for w in json.loads(r.read()))
    with urllib.request.urlopen(server["admin"] + f"/admin/dashboard?token={tok}") as r:
        assert b"SOVEREIGN operator dashboard" in r.read()
    req = urllib.request.Request(server["admin"] + f"/admin/worlds/{c.world_id}/freeze?token={tok}", data=b"{}", method="POST")
    urllib.request.urlopen(req)
    assert c.files.list(path="/workspace")["status"] == "denied"
