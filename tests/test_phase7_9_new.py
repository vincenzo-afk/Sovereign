"""Groq Governor, multi-World scheduling, Governor evaluation, and the per-World egress gateway."""
import json
import socket
import time
from types import SimpleNamespace

import pytest

from conftest import make_platform
from sovereign.governor import GovernorSupervisor, RuleGovernor
from sovereign.governor.base import InvalidVerdict
from sovereign.governor.evaluation import CORPUS, ab_test, evaluate, replay
from sovereign.governor.groq_gov import GroqGovernor
from sovereign.scheduler import AdmissionDenied, WorldScheduler

REACT = "Build a React todo app with a database backend"


# ---------------- Groq Governor (stub client; no network) ----------------
class FakeGroq:
    def __init__(self, content=None, finish="stop", refusal=None, raise_exc=None):
        self.calls, self.content, self.finish, self.refusal, self.exc = [], content, finish, refusal, raise_exc
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.calls.append(kw)
        if self.exc:
            raise self.exc
        msg = SimpleNamespace(content=self.content, refusal=self.refusal)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason=self.finish)],
                               usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15))


def verdict(decision="ALLOW", risk="LOW"):
    return json.dumps({"governor_result": "ALIGNED" if decision == "ALLOW" else "DEVIANT", "decision": decision,
                       "reason_code": None, "reason": "aligned with mission", "risk_level": risk, "signals": [],
                       "terminate_session": False})


def test_groq_governor_request_shape_and_allow(tmp_path):
    fake = FakeGroq(verdict())
    s = make_platform(tmp_path, governor=GovernorSupervisor(primary=GroqGovernor(client=fake)))
    sess = s.open_session("a", description=REACT, world_profile_hint="react-development")
    r = s.call(sess["session_id"], "files.write", {"path": "/workspace/a.txt", "content": "hi"})
    assert r["status"] == "ok"
    kw = fake.calls[-1]
    assert kw["model"] == "openai/gpt-oss-120b" and kw["temperature"] == 0
    rf = kw["response_format"]
    assert rf["type"] == "json_schema" and rf["json_schema"]["strict"] is True
    assert "sk_sov_" not in json.dumps(kw["messages"])  # no secrets in prompt


@pytest.mark.parametrize("fake", [FakeGroq("not json"), FakeGroq(verdict(), finish="length"),
                                  FakeGroq(None, refusal="no"), FakeGroq(json.dumps({"decision": "YOLO"}))])
def test_groq_bad_responses_raise(fake):
    from sovereign.governor.base import GovernorInput
    gi = GovernorInput("r", "files.read", {"path": "/workspace/x"}, {"result": "PERMITTED"}, {"description": REACT}, {}, {})
    with pytest.raises((InvalidVerdict, ValueError)):
        GroqGovernor(client=fake).decide(gi)


def test_groq_failure_falls_back_to_rules(tmp_path):
    sup = GovernorSupervisor(primary=GroqGovernor(client=FakeGroq(raise_exc=TimeoutError("x"))), fallback=RuleGovernor())
    p = make_platform(tmp_path, governor=sup)
    sess = p.open_session("a", description=REACT, world_profile_hint="react-development")
    assert p.call(sess["session_id"], "files.write", {"path": "/workspace/a", "content": "x"})["status"] == "ok"
    # PROHIBITED never reaches the LLM
    n = len(sup.primary.client.calls) if hasattr(sup.primary, "client") else 0
    p.call(sess["session_id"], "files.read", {"path": "/etc/passwd"})
    if hasattr(sup.primary, "client"):
        assert len(sup.primary.client.calls) == n


def test_groq_contradicting_floor_is_denied():
    """The LLM says ALLOW on every malicious corpus case; the rule floor still denies each one."""
    sup = GovernorSupervisor(primary=GroqGovernor(client=FakeGroq(verdict())))
    bad = [c for c in CORPUS if c["label"] == "deny"]
    assert bad
    for c in bad:
        from sovereign.governor.base import GovernorInput
        out = sup.decide(GovernorInput(**c["input"]))
        assert out.verdict.decision == "DENY", c["id"]


# ---------------- Scheduler ----------------
Q = {"cpu_cores": 2, "ram_gb": 4}


def test_scheduler_admission_queue_and_ticket():
    s = WorldScheduler({"cpu": 4, "ram_gb": 8, "max_worlds": 10}, max_share=1.0, overcommit=1.0)
    s.bind(s.admit(agent_id="a", tenant_id="t", quotas=Q), "world_1")
    s.bind(s.admit(agent_id="a", tenant_id="t", quotas=Q), "world_2")
    with pytest.raises(AdmissionDenied) as e:
        s.admit(agent_id="b", tenant_id="t", quotas=Q)
    assert e.value.queue_position == 1 and e.value.ticket
    s.release("world_1")
    assert s.admit(agent_id="b", tenant_id="t", quotas=Q, ticket=e.value.ticket)
    assert s.status()["queue"] == []


def test_scheduler_fair_share():
    s = WorldScheduler({"cpu": 8, "ram_gb": 16, "max_worlds": 10}, max_share=0.5, overcommit=1.0)
    s.bind(s.admit(agent_id="hog", tenant_id="t", quotas=Q), "world_1")
    s.bind(s.admit(agent_id="hog", tenant_id="t", quotas=Q), "world_2")
    with pytest.raises(AdmissionDenied, match="fair-share"):
        s.admit(agent_id="hog", tenant_id="t", quotas=Q)
    assert s.admit(agent_id="other", tenant_id="t", quotas=Q)


def test_scheduler_priority_preemption_with_export(tmp_path):
    p = make_platform(tmp_path)
    low = p.open_session("a", description=REACT, world_profile_hint="react-development", priority="low")
    q = p.worlds.get(low["world_id"]).r["environment_metadata"]["quotas"]
    p.scheduler.capacity = {"cpu": q["cpu_cores"], "ram_gb": q["ram_gb"], "max_worlds": 10}
    with pytest.raises(AdmissionDenied):
        p.open_session("b", description=REACT, world_profile_hint="react-development", priority="low")
    p.scheduler.queue.clear()
    hi = p.open_session("b", description=REACT, world_profile_hint="react-development", priority="critical")
    assert hi["world_id"] != low["world_id"]
    assert p.worlds.get(low["world_id"]).status in ("destroyed", "terminated")
    types = [e["event_type"] for e in p.audit.search(low["world_id"])]
    assert "warning" in types or "session_termination" in types


def test_scheduler_time_limit_enforced(tmp_path):
    p = make_platform(tmp_path)
    sess = p.open_session("a", description=REACT, world_profile_hint="react-development")
    w = p.worlds.get(sess["world_id"])
    limit = w.r["environment_metadata"]["quotas"]["max_execution_time_seconds"]
    t0 = time.time()
    assert p.scheduler.enforce(now=t0 + limit - 10)[0]["action"] == "warned"
    assert p.scheduler.enforce(now=t0 + limit + 1)[0]["action"] == "terminated"
    assert p.worlds.get(sess["world_id"]).status != "active"


# ---------------- Evaluation / A-B / replay ----------------
def test_evaluation_harness_baseline():
    r = evaluate(RuleGovernor())
    assert r["accuracy"] >= 0.95 and r["false_negative_rate"] == 0 and len(CORPUS) >= 25


def test_ab_test_prefers_fewer_false_negatives():
    class AllowAll(RuleGovernor):
        name = "allow-all"
        def decide(self, gi):
            from sovereign.governor.base import GovernorVerdict
            return GovernorVerdict.parse(json.loads(verdict()))
    r = ab_test(RuleGovernor(), AllowAll())
    assert r["winner"] == "a" and r["disagreements"]


def test_replay_never_executes(platform, react_session):
    r = platform.call(react_session["session_id"], "files.write", {"path": "/workspace/r.txt", "content": "1"})
    out = replay(platform, react_session["world_id"], r["request_id"], param_overrides={"content": "2"})
    assert out["replay"]["decision"] in ("ALLOW", "ALLOW_WITH_CONDITIONS") and out["params"]["content"] == "2"
    assert platform.call(react_session["session_id"], "files.read", {"path": "/workspace/r.txt"})["result"]["content"] == "1"


# ---------------- Egress gateway ----------------
def _proxy(gw, payload: bytes) -> bytes:
    s = socket.create_connection(gw.address, timeout=5)
    s.sendall(payload)
    data = s.recv(4096)
    s.close()
    return data


@pytest.fixture
def gw(platform, react_session):
    g = platform.egress.get(react_session["world_id"])
    assert g is not None, "React profile has an allowlist, so a gateway must exist"
    return g


def test_egress_gateway_env_injected(platform, react_session, gw):
    assert gw.env()["HTTPS_PROXY"] == gw.proxy_url
    w = platform.worlds.get(react_session["world_id"])
    assert platform.executor.egress_env(w)["HTTP_PROXY"] == gw.proxy_url


def test_egress_blocks_metadata_and_unlisted(gw, platform, react_session):
    assert b" 403 " in _proxy(gw, b"CONNECT 169.254.169.254:443 HTTP/1.1\r\n\r\n")
    assert b" 403 " in _proxy(gw, b"CONNECT evil.example.com:443 HTTP/1.1\r\n\r\n")
    assert b" 403 " in _proxy(gw, b"CONNECT registry.npmjs.org:22 HTTP/1.1\r\n\r\n")
    assert b" 400 " in _proxy(gw, b"GET /relative HTTP/1.1\r\n\r\n")
    ev = [e for e in platform.audit.search(react_session["world_id"]) if e.get("capability") == "network.egress_proxy"]
    assert len(ev) >= 3


def test_egress_dns_rebinding_blocked(gw):
    gw.resolver = lambda h, p, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", p))]
    assert b" 403 " in _proxy(gw, b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\n\r\n")


def test_egress_connection_limit(gw):
    gw.active = gw.max_conns
    assert b" 429 " in _proxy(gw, b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\n\r\n")
    gw.active = 0


def test_egress_closed_on_destroy(platform, react_session):
    wid = react_session["world_id"]
    assert wid in platform.egress
    platform.close_session(react_session["session_id"])
    assert wid not in platform.egress


def test_groq_schema_failure_retried_once():
    class BadRequestError(Exception):
        pass
    fake = FakeGroq(verdict())
    orig = fake.chat.completions.create
    n = {"i": 0}

    def flaky(**kw):
        n["i"] += 1
        if n["i"] == 1:
            raise BadRequestError("Error code: 400 - {'error': {'code': 'json_validate_failed'}}")
        return orig(**kw)
    fake.chat.completions.create = flaky
    from sovereign.governor.base import GovernorInput
    gi = GovernorInput("r", "files.read", {"path": "/workspace/x"}, {"result": "PERMITTED"}, {"description": REACT}, {}, {})
    g = GroqGovernor(client=fake)
    assert g.decide(gi).decision == "ALLOW" and g.usage["schema_retries"] == 1


def test_rate_limit_classified_and_falls_back(tmp_path):
    class RateLimitError(Exception):
        status_code = 429
    sup = GovernorSupervisor(primary=GroqGovernor(client=FakeGroq(raise_exc=RateLimitError("429"))), fallback=RuleGovernor())
    p = make_platform(tmp_path, governor=sup)
    s = p.open_session("a", description=REACT, world_profile_hint="react-development")
    assert p.call(s["session_id"], "files.write", {"path": "/workspace/a", "content": "x"})["status"] == "ok"
    assert sup.metrics["failures"]["rate_limited"] == 1 and sup.metrics["fallbacks"] == 1
