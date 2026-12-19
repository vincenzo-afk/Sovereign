"""Phase 5 exit: "I need a database" -> provisioned, credentialed, working;
release cleanly revokes credentials and reclaims resources."""
import json

import pytest

from sovereign import specs
from sovereign.secrets_manager import SecretAccessDenied


def test_database_intent_to_working_database(platform, react_session):
    sid = react_session["session_id"]
    r = platform.call(sid, "capability.request", {"type": "database", "intent": "I need PostgreSQL"})
    assert r["status"] == "ok", r
    cid = r["result"]["capability_id"]
    assert r["result"]["state"] == "active"
    q = lambda sql, **kw: platform.call(sid, "database.query", {"capability_id": cid, "sql": sql, **kw})
    assert q("CREATE TABLE todo (id INTEGER PRIMARY KEY, title TEXT)")["status"] == "ok"
    assert q("INSERT INTO todo (title) VALUES ('ship it')")["result"]["ok"]
    rows = q("SELECT title FROM todo")["result"]["rows"]
    assert rows == [["ship it"]]
    # Destructive DDL needs confirmation; reaching outside the database is prohibited.
    assert q("DROP TABLE todo")["decision"]["decision"] == "REQUIRE_CONFIRMATION"
    assert q("ATTACH DATABASE 'x' AS y")["decision"]["policy_result"] == "PROHIBITED"

    world = platform.worlds.get(react_session["world_id"])
    token = world.r["capabilities"][cid]
    specs.validate("capability-token", token)
    ref = token["credential_ref"]
    assert platform.secrets.describe(ref)["expired"] is False

    # Lifecycle was audited in order.
    states = [e["contextual_information"]["state"] for e in platform.audit.search(react_session["world_id"])
              if e["contextual_information"].get("capability_id") == cid and e["contextual_information"].get("state")]
    assert states[:5] == ["requested", "evaluating", "approved", "provisioning", "active"]

    r = platform.call(sid, "capability.release", {"capability_id": cid})
    assert r["status"] == "ok"
    assert world.r["capabilities"][cid]["state"] == "destroyed"
    assert platform.secrets.describe(ref) is None  # credentials invalidated
    assert q("SELECT 1")["status"] == "denied"      # token no longer valid
    states = [e["contextual_information"]["state"] for e in platform.audit.search(react_session["world_id"])
              if e["contextual_information"].get("capability_id") == cid and e["contextual_information"].get("state")]
    assert states[-2:] == ["revoked", "destroyed"]


def test_secret_values_never_leak(platform, react_session):
    sid = react_session["session_id"]
    cid = platform.call(sid, "capability.request", {"type": "database"})["result"]["capability_id"]
    world = platform.worlds.get(react_session["world_id"])
    ref = world.r["capabilities"][cid]["credential_ref"]
    value = platform.secrets.reveal(ref, caller="executor", world_id=world.world_id, capability_id=cid)
    with pytest.raises(SecretAccessDenied):
        platform.secrets.reveal(ref, caller="governor", world_id=world.world_id, capability_id=cid)
    with pytest.raises(SecretAccessDenied):
        platform.secrets.reveal(ref, caller="executor", world_id="other", capability_id=cid)
    everything = json.dumps(world.r) + (platform.data_dir / "audit").joinpath(f"{world.world_id}.jsonl").read_text()
    everything += json.dumps(platform._governor_view(world))
    assert value not in everything
    assert ref not in json.dumps(platform._governor_view(world))


def test_excluded_and_unknown_capabilities(platform, doc_session):
    sid = doc_session["session_id"]
    r = platform.call(sid, "capability.request", {"type": "database"})
    assert r["status"] == "denied" and r["result"]["error"] == "capability_unavailable"


def test_concurrency_limit(platform, react_session):
    sid = react_session["session_id"]
    assert platform.call(sid, "capability.request", {"type": "database"})["status"] == "ok"
    r = platform.call(sid, "capability.request", {"type": "database"})
    assert r["status"] == "denied" and r["result"]["error"] == "resource_limit"


def test_cache_and_discovery(platform, react_session):
    sid = react_session["session_id"]
    cat = platform.call(sid, "capability.list_available")["result"]
    status = {c["type"]: c["status"] for c in cat["capabilities"]}
    assert status["database"] == "available" and status["email"] == "unavailable" and status["gpu"] == "unavailable"
    cid = platform.call(sid, "capability.request", {"type": "cache", "options": {"max_memory_mb": 1}})["result"]["capability_id"]
    assert platform.call(sid, "cache.set", {"capability_id": cid, "key": "k", "value": "v"})["status"] == "ok"
    assert platform.call(sid, "cache.get", {"capability_id": cid, "key": "k"})["result"] == {"hit": True, "value": "v"}
    big = "x" * (1024 * 1024)
    assert platform.call(sid, "cache.set", {"capability_id": cid, "key": "big", "value": big})["status"] == "error"


def test_capability_tokens_are_world_scoped(platform):
    a = platform.open_session("a", description="React app with database", world_profile_hint="react-development")
    b = platform.open_session("b", description="React app with database", world_profile_hint="react-development")
    cid = platform.call(a["session_id"], "capability.request", {"type": "database"})["result"]["capability_id"]
    r = platform.call(b["session_id"], "database.query", {"capability_id": cid, "sql": "select 1"})
    assert r["status"] == "denied"


def test_world_destruction_destroys_capabilities(platform, react_session):
    sid = react_session["session_id"]
    cid = platform.call(sid, "capability.request", {"type": "database"})["result"]["capability_id"]
    world = platform.worlds.get(react_session["world_id"])
    ref = world.r["capabilities"][cid]["credential_ref"]
    platform.close_session(sid)
    assert world.r["capabilities"][cid]["state"] == "destroyed"
    assert platform.secrets.describe(ref) is None


def test_preview_url_proxies_with_token(platform, react_session):
    import socket
    import threading
    import urllib.request
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"hello preview")

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sid = react_session["session_id"]
    r = platform.call(sid, "capability.request", {"type": "preview_url", "options": {"port": srv.server_address[1]}})
    assert r["status"] == "ok", r
    url = r["result"]["connection"]["url"]
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=5) as resp:
        assert resp.read() == b"hello preview"
    bare = url.split("?")[0]
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(bare, timeout=5)
    platform.call(sid, "capability.release", {"capability_id": r["result"]["capability_id"]})
    srv.shutdown()
