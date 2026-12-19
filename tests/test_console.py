"""Operator web console: static shell, security headers, and the console's JSON endpoints (with role/tenant checks)."""
import json
import urllib.error
import urllib.request

import pytest

from sovereign.gateway.server import serve
from test_phase2_gateway import free_port

REACT = "Build a React todo app with a database backend"


@pytest.fixture
def srv(platform):
    ports = [free_port() for _ in range(3)]
    gw, httpd, admind = serve(platform, "127.0.0.1", *ports[:2], "127.0.0.1", ports[2], block=False)
    from sovereign.gateway.auth import admin_token
    yield gw, f"http://127.0.0.1:{ports[2]}", admin_token(platform.data_dir)
    httpd.shutdown(); admind.shutdown()


def req(url, token=None, body=None, raw=False):
    r = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                               headers={"Authorization": f"Bearer {token}"} if token else {}, method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            data = resp.read()
            return resp.status, dict(resp.headers), (data if raw else json.loads(data))
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), json.loads(e.read() or b"{}")


def test_console_shell_served_with_strict_headers(srv):
    _, admin, _ = srv
    for path, ctype in [("/admin/console", "text/html"), ("/admin/console/app.js", "javascript"), ("/admin/console/app.css", "text/css")]:
        code, headers, body = req(admin + path, raw=True)
        assert code == 200 and ctype in headers["Content-Type"]
        csp = headers["Content-Security-Policy"]
        assert "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe-inline" not in csp
        assert headers["X-Frame-Options"] == "DENY" and headers["X-Content-Type-Options"] == "nosniff"
    html = req(admin + "/admin/console", raw=True)[2].decode()
    assert "<script src=\"/admin/console/app.js\"" in html and "onclick=" not in html  # no inline handlers under CSP
    js = req(admin + "/admin/console/app.js", raw=True)[2].decode()
    assert "innerHTML" not in js and "eval(" not in js and "localStorage" not in js  # text-only rendering; token only in sessionStorage


def test_console_shell_carries_no_data(srv, platform):
    _, admin, token = srv
    body = req(admin + "/admin/console", raw=True)[2].decode()
    assert token not in body and "world_" not in body
    assert req(admin + "/admin/worlds")[0] == 401


def test_playground_flow(srv, platform):
    gw, admin, token = srv
    code, _, s = req(admin + "/admin/sessions", token, {"description": REACT, "profile": "react-development"})
    assert code == 200, s
    wid = s["world_id"]
    code, _, r = req(admin + f"/admin/worlds/{wid}/call", token, {"capability": "files.write", "params": {"path": "/workspace/a.txt", "content": "hi"}})
    assert code == 200 and r["status"] == "ok" and r["decision"]["decision"] == "ALLOW"
    code, _, r = req(admin + f"/admin/worlds/{wid}/call", token, {"capability": "files.read", "params": {"path": "/etc/passwd"}})
    assert r["status"] == "denied"
    code, _, d = req(admin + f"/admin/worlds/{wid}", token)
    assert code == 200 and d["agent_id"].startswith("operator:") and d["session_open"]
    assert "credential_ref" not in json.dumps(d)
    ev = req(admin + f"/admin/audit?world={wid}", token)[2]
    assert any(e["capability"] == "files.read" and e["policy_result"] == "PROHIBITED" for e in ev)
    code, _, c = req(admin + f"/admin/worlds/{wid}/close", token, {"export": True})
    assert code == 200 and c["export"]["export_id"]
    assert req(admin + f"/admin/worlds/{wid}/call", token, {"capability": "files.read", "params": "x"})[0] == 400


def test_capability_detail_hides_credentials(srv, platform):
    _, admin, token = srv
    s = req(admin + "/admin/sessions", token, {"description": REACT, "profile": "react-development"})[2]
    req(admin + f"/admin/worlds/{s['world_id']}/call", token, {"capability": "capability.request", "params": {"type": "database", "intent": "todo", "confirmed": True}})
    d = req(admin + f"/admin/worlds/{s['world_id']}", token)[2]
    assert d["capabilities"] and "credential_ref" not in json.dumps(d) and "secret_" not in json.dumps(d)


def test_tenants_keys_catalog_governor(srv, platform):
    gw, admin, token = srv
    assert req(admin + "/admin/tenants", token, {"tenant_id": "acme", "max_active_worlds": 2})[0] == 200
    code, _, k = req(admin + "/admin/keys", token, {"agent_id": "bot-1", "tenant_id": "acme"})
    assert code == 200 and k["api_key"].startswith("sk_sov_") and gw.keys.authenticate(k["api_key"]) == "bot-1"
    keys = req(admin + "/admin/keys", token)[2]
    assert any(x["agent_id"] == "bot-1" and x["tenant_id"] == "acme" for x in keys) and "hash" not in json.dumps(keys)
    assert req(admin + "/admin/keys", token, {"agent_id": "x", "tenant_id": "nope"})[0] == 400
    assert req(admin + "/admin/keys/revoke", token, {"agent_id": "bot-1"})[2]["revoked"] == 1
    assert gw.keys.authenticate(k["api_key"]) is None
    cat = req(admin + "/admin/catalog", token)[2]
    assert "files.write" in cat["capabilities"] and "react-development" in cat["profiles"]
    assert "primary" in req(admin + "/admin/governor", token)[2]
    assert req(admin + "/admin/webhooks", token)[2] == {"subscriptions": [], "deliveries": []}


def test_console_endpoints_respect_roles_and_tenants(srv, platform):
    gw, admin, token = srv
    platform.tenants.create("acme")
    platform.tenants.create("other")
    viewer = gw.admin_tokens.create("v", "viewer", "acme")
    op = gw.admin_tokens.create("o", "operator", "acme")
    tadmin = gw.admin_tokens.create("a", "admin", "acme")
    theirs = platform.open_session("x", description=REACT, world_profile_hint="react-development", tenant_id="other")
    # viewers cannot open Worlds or call capabilities
    assert req(admin + "/admin/sessions", viewer, {"description": REACT, "profile": "react-development"})[0] == 403
    # tenant operator opens a World only in its own tenant
    assert req(admin + "/admin/sessions", op, {"description": REACT, "profile": "react-development", "tenant_id": "other"})[0] == 403
    code, _, mine = req(admin + "/admin/sessions", op, {"description": REACT, "profile": "react-development"})
    assert code == 200 and platform.worlds.get(mine["world_id"]).r["tenant_id"] == "acme"
    # ...and cannot touch another tenant's World
    assert req(admin + f"/admin/worlds/{theirs['world_id']}", op)[0] == 403
    assert req(admin + f"/admin/worlds/{theirs['world_id']}/call", op, {"capability": "files.list", "params": {"path": "/workspace"}})[0] == 403
    assert req(admin + f"/admin/worlds/{theirs['world_id']}/close", op, {})[0] == 403
    # tenant lists are scoped
    assert [t["tenant_id"] for t in req(admin + "/admin/tenants", viewer)[2]] == ["acme"]
    # only platform admins create tenants or manage webhooks; tenant admins mint keys only for their tenant
    assert req(admin + "/admin/tenants", tadmin, {"tenant_id": "evil"})[0] == 403
    assert req(admin + "/admin/webhooks", tadmin)[0] == 403
    assert req(admin + "/admin/keys", tadmin, {"agent_id": "b", "tenant_id": "other"})[0] == 403
    assert req(admin + "/admin/keys", tadmin, {"agent_id": "b", "tenant_id": "acme"})[0] == 200
    assert req(admin + "/admin/keys", op, {"agent_id": "c", "tenant_id": "acme"})[0] == 403


def test_root_redirects_to_console(srv):
    _, admin, _ = srv
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(NoRedirect)
    with pytest.raises(urllib.error.HTTPError) as e:
        opener.open(admin + "/")
    assert e.value.code == 302 and e.value.headers["Location"] == "/admin/console"
