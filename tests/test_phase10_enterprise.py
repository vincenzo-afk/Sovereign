"""Phase 10: tenants and tenant quotas, role-scoped admin tokens, webhooks/alerts, compliance reports."""
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import make_platform
from sovereign.compliance import report, to_markdown
from sovereign.tenancy import AdminTokens, TenantQuotaExceeded, allows
from sovereign.webhooks import WebhookManager, sign, validate_url
from test_phase2_gateway import _post, free_port
from sovereign.gateway.server import serve

REACT = "Build a React todo app with a database backend"


# ---------------- tenants ----------------
def test_tenant_quota_enforced_and_audited(platform):
    platform.tenants.create("acme", max_active_worlds=1)
    a = platform.open_session("a1", description=REACT, world_profile_hint="react-development", tenant_id="acme")
    with pytest.raises(TenantQuotaExceeded):
        platform.open_session("a2", description=REACT, world_profile_hint="react-development", tenant_id="acme")
    # other tenants unaffected
    platform.open_session("b1", description=REACT, world_profile_hint="react-development")
    assert platform.worlds.get(a["world_id"]).r["tenant_id"] == "acme"
    platform.close_session(a["session_id"])
    platform.open_session("a2", description=REACT, world_profile_hint="react-development", tenant_id="acme")


def test_unknown_tenant_rejected(platform):
    with pytest.raises(KeyError):
        platform.open_session("x", description=REACT, world_profile_hint="react-development", tenant_id="nope")


def test_tenant_id_validated(platform):
    with pytest.raises(ValueError):
        platform.tenants.create("../evil")


# ---------------- admin RBAC ----------------
def test_admin_token_roles(tmp_path):
    t = AdminTokens(tmp_path / "t.json", legacy_token="legacy")
    v = t.create("v", "viewer", "acme")
    pv = t.authenticate(v)
    assert pv["role"] == "viewer" and allows(pv, "viewer", "acme")
    assert not allows(pv, "viewer", "other") and not allows(pv, "operator", "acme")
    assert t.authenticate("legacy")["tenant"] == "*"
    assert t.authenticate(v[:-2] + "xx") is None
    t.revoke(pv["token_id"])
    assert t.authenticate(v) is None
    assert "hash" not in json.dumps(t.list())


@pytest.fixture
def srv(platform):
    ports = [free_port() for _ in range(3)]
    gw, httpd, admind = serve(platform, "127.0.0.1", *ports[:2], "127.0.0.1", ports[2], block=False)
    yield gw, f"http://127.0.0.1:{ports[0]}/mcp", f"http://127.0.0.1:{ports[2]}"
    httpd.shutdown(); admind.shutdown()


def _admin(url, token, body=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}"}, method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw[:1] in (b"{", b"[") else raw.decode()
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_gateway_tenancy_and_scoped_admin(platform, srv):
    gw, mcp, admin = srv
    platform.tenants.create("acme", max_active_worlds=1)
    key = gw.keys.create("acme-agent", tenant_id="acme")
    other = platform.open_session("default-agent", description=REACT, world_profile_hint="react-development")
    c, m = _post(mcp, {"jsonrpc": "2.0", "id": 1, "method": "session.open",
                       "params": {"description": REACT, "world_profile_hint": "react-development"}}, key)
    wid = m["result"]["world_id"]
    assert platform.worlds.get(wid).r["tenant_id"] == "acme"
    # second session for acme: tenant quota -> structured error
    c, m = _post(mcp, {"jsonrpc": "2.0", "id": 2, "method": "session.open",
                       "params": {"description": REACT, "world_profile_hint": "react-development"}}, key)
    assert m["error"]["code"] == -32004
    # key rotation keeps the tenant
    assert gw.keys.tenant_of("acme-agent") == "acme"

    viewer = gw.admin_tokens.create("v", "viewer", "acme")
    op = gw.admin_tokens.create("o", "operator", "acme")
    code, worlds = _admin(admin + "/admin/worlds", viewer)
    assert code == 200 and {w["world_id"] for w in worlds} == {wid}
    assert _admin(admin + f"/admin/audit?world={other['world_id']}", viewer)[0] == 403
    assert _admin(admin + f"/admin/audit?world={wid}", viewer)[0] == 200
    assert _admin(admin + "/admin/metrics", viewer)[0] == 403
    assert _admin(admin + f"/admin/worlds/{wid}/freeze", viewer, {})[0] == 403
    assert _admin(admin + f"/admin/worlds/{other['world_id']}/freeze", op, {})[0] == 403
    assert _admin(admin + f"/admin/worlds/{wid}/freeze", op, {"reason": "check"})[0] == 200
    assert _admin(admin + "/admin/governor/kill", op, {})[0] == 403
    code, rep_ = _admin(admin + "/admin/compliance", viewer)
    assert code == 200 and rep_["tenant"] == "acme"


# ---------------- webhooks ----------------
class Sink:
    def __init__(self, fail_first=0):
        self.got, self.fail = [], fail_first
        sink = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if sink.fail > 0:
                    sink.fail -= 1
                    self.send_response(500); self.end_headers(); return
                sink.got.append((dict(self.headers), body))
                self.send_response(204); self.end_headers()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/hook"


def test_webhook_url_validation():
    with pytest.raises(ValueError):
        validate_url("http://example.com/x")
    with pytest.raises(ValueError):
        validate_url("https://127.0.0.1/x")
    with pytest.raises(ValueError):
        validate_url("https://169.254.169.254/latest")


def test_webhook_alert_signed_with_retry(tmp_path):
    p = make_platform(tmp_path)
    p.webhooks.allow_insecure, p.webhooks.backoff = True, 0.01
    sink = Sink(fail_first=1)
    sub = p.webhooks.subscribe(sink.url, alerts=["critical_risk", "session_terminated"])
    sess = p.open_session("a", description=REACT, world_profile_hint="react-development")
    p.operator_terminate(sess["world_id"], "operator_termination")
    p.webhooks.flush()
    assert sink.got, p.webhooks.deliveries
    headers, body = sink.got[0]
    ts = headers["X-Sovereign-Timestamp"]
    assert headers["X-Sovereign-Signature"] == "sha256=" + sign(sub["secret"], body, ts)
    payload = json.loads(body)
    assert "session_terminated" in payload["alerts"] and payload["event"]["world_id"] == sess["world_id"]
    assert any(d["attempts"] >= 2 and d["ok"] for d in p.webhooks.deliveries)
    assert "secret" not in json.dumps(p.webhooks.list())


def test_webhook_tenant_scoping(tmp_path):
    p = make_platform(tmp_path)
    p.webhooks.allow_insecure, p.webhooks.backoff = True, 0.01
    p.tenants.create("acme")
    sink = Sink()
    p.webhooks.subscribe(sink.url, alerts=["session_terminated"], tenant="acme")
    s = p.open_session("a", description=REACT, world_profile_hint="react-development")  # default tenant
    p.operator_terminate(s["world_id"], "operator_termination")
    p.webhooks.flush(); time.sleep(0.1)
    assert sink.got == []


# ---------------- compliance ----------------
def test_compliance_report(platform, react_session):
    sid = react_session["session_id"]
    platform.call(sid, "files.write", {"path": "/workspace/a.txt", "content": "x"})
    platform.call(sid, "files.read", {"path": "/etc/passwd"})
    r = report(platform)
    assert r["events"] > 0 and r["policy_prohibited"] >= 1 and r["audit_integrity"]["all_ok"]
    assert r["controls"]["secrets_visible_to_governor"] is False
    md = to_markdown(r)
    assert md.startswith("# SOVEREIGN compliance report") and "Audit chains intact | yes" in md
    assert report(platform, tenant="nobody")["events"] == 0
