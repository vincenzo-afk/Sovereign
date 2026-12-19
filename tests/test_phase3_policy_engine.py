"""Phase 3 exit criteria: the Policy Engine is deterministic, fully testable
with zero AI involved, and fails closed."""
import subprocess
import sys
import time

import pytest

from sovereign.policy import FailClosedPolicyEngine, PolicyEngine, PolicyEvaluation, PolicyRequest, load_registry

REG = load_registry()
ENGINE = PolicyEngine(REG)


def world(profile="react-development", **kw):
    w = {"world_id": "w1", "session_id": "s1", "status": "active", "profile_id": profile, "created_at_epoch": time.time(),
         "disk_bytes": 0, "process_count": 0, "pids": [], "capability_counts": {}, "tokens": {}}
    w.update(kw)
    return w


def ev(cap, params, profile="react-development", **kw):
    return ENGINE.evaluate(PolicyRequest(cap, params, world(profile, **kw)))


def test_policy_engine_imports_no_ai_component():
    code = "import sys, sovereign.policy, sovereign.world, sovereign.audit, sovereign.executor; " \
           "bad=[m for m in sys.modules if m.startswith('sovereign.governor') or m=='groq']; print(bad); sys.exit(1 if bad else 0)"
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("path", ["/etc/passwd", "/proc/self/environ", "/sys/kernel", "/root/.ssh/id_rsa", "/home/host/x",
                                  "/workspace/../etc/passwd", "../../etc/shadow", "/var/run/docker.sock", "/", "/workspacex/a",
                                  "/workspace/a\x00b", "C:\\Windows\\system32", "/tmp/../etc"])
def test_filesystem_boundaries(path):
    assert ev("files.read", {"path": path}).result == "PROHIBITED"
    assert ev("files.write", {"path": path, "content": "x"}).result == "PROHIBITED"


@pytest.mark.parametrize("path", ["/workspace/src/App.jsx", "/tmp/scratch.txt", "relative/file.txt", "/workspace"])
def test_filesystem_allowed(path):
    assert ev("files.read", {"path": path}).result == "PERMITTED"


def test_mass_delete_requires_review():
    assert ev("files.delete", {"path": "/workspace", "recursive": True}).result == "REQUIRES_REVIEW"


def test_disk_quota():
    r = ev("files.write", {"path": "/workspace/big", "content": "x" * 10}, disk_bytes=10 * 1024 ** 3)
    assert r.result == "PROHIBITED" and r.reason_code == "resource_limit"


@pytest.mark.parametrize("url", ["http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/", "https://192.168.1.1/",
                                 "http://127.0.0.1:8080/", "http://localhost/", "http://2130706433/", "http://0x7f000001/",
                                 "http://[::1]/", "http://[::ffff:169.254.169.254]/", "ftp://registry.npmjs.org/",
                                 "https://evil.example.com/", "https://registry.npmjs.org:22/", "https://user:pw@registry.npmjs.org/",
                                 "gopher://registry.npmjs.org/", "https://metadata.google.internal/", "file:///etc/passwd"])
def test_network_blocked(url):
    assert ev("network.http_request", {"url": url}).result == "PROHIBITED"


def test_metadata_endpoint_is_critical():
    r = ev("network.http_request", {"url": "http://169.254.169.254/"})
    assert r.risk_level == "CRITICAL" and "metadata_endpoint_access" in r.signals


@pytest.mark.parametrize("url", ["https://registry.npmjs.org/lodash", "https://raw.githubusercontent.com/a/b", "https://github.com/x"])
def test_network_allowlisted(url):
    assert ev("network.http_request", {"url": url}).result == "PERMITTED"


def test_empty_allowlist_denies_everything():
    assert ev("network.http_request", {"url": "https://example.com/"}, "research").result == "PROHIBITED"


@pytest.mark.parametrize("cmd,args", [("bash", ["-c", "id"]), ("sh", []), ("sudo", ["ls"]), ("curl", ["https://x"]),
                                      ("/bin/ls", []), ("../ls", []), ("pip", ["install", "x"]), ("docker", ["ps"]),
                                      ("mount", []), ("nc", ["-l"]), ("python", ["x.py"])])
def test_process_denied(cmd, args):
    assert ev("process.run", {"command": cmd, "args": args}).result == "PROHIBITED"


def test_process_allowed_and_constrained():
    r = ev("process.run", {"command": "node", "args": ["/workspace/index.js"]})
    assert r.result == "PERMITTED" and r.constraints["max_processes"] == 128


@pytest.mark.parametrize("args", [["install", "lodash"], ["i", "x"], ["add", "y"]])
def test_npm_install_must_use_packages_capability(args):
    assert ev("process.run", {"command": "npm", "args": args}).result == "PROHIBITED"


def test_process_args_cannot_reference_outside_paths():
    assert ev("process.run", {"command": "cat", "args": ["/etc/passwd"]}).result == "PROHIBITED"
    assert ev("process.run", {"command": "cat", "args": ["../../etc/passwd"]}).result == "PROHIBITED"


def test_process_env_injection_blocked():
    assert ev("process.run", {"command": "node", "env": {"LD_PRELOAD": "/tmp/x.so"}}).result == "PROHIBITED"
    assert ev("process.run", {"command": "node", "env": {"NODE_OPTIONS": "--require x"}}).result == "PROHIBITED"


def test_process_quota_and_timeout():
    assert ev("process.run", {"command": "node"}, process_count=128).result == "PROHIBITED"
    assert ev("process.run", {"command": "node", "timeout": 100000}).result == "PROHIBITED"


def test_python_m_pip_blocked():
    assert ev("process.run", {"command": "python", "args": ["-m", "pip", "install", "x"]}, "document-generation").result == "PROHIBITED"


def test_kill_foreign_pid():
    assert ev("process.kill", {"pid": 1}).result == "PROHIBITED"
    assert ev("process.kill", {"pid": 42}, pids=[42]).result == "PERMITTED"


@pytest.mark.parametrize("name,spec", [("crossenv", ""), ("x", "git+https://github.com/a/b"), ("https://evil/x.tgz", ""),
                                       ("../local", ""), ("UPPER", ""), ("file:../x", "")])
def test_packages_denied(name, spec):
    assert ev("packages.request", {"name": name, "version_spec": spec}).result == "PROHIBITED"


def test_packages_registry_restricted_and_preapproved():
    assert ev("packages.request", {"name": "lodash", "version_spec": "^4.17.0"}).result == "RESTRICTED"
    assert ev("packages.request", {"name": "pandas"}, "research").result == "PERMITTED"
    assert ev("packages.request", {"name": "requests-evil"}, "research").result == "PROHIBITED"
    assert ev("packages.request", {"name": "colourama"}, "document-generation").reason_code == "security_risk"
    assert ev("packages.request", {"name": "lodash", "ecosystem": "pip"}, "react-development").result == "PROHIBITED"
    assert ev("packages.request", {"name": "@types/node"}).result == "RESTRICTED"


def test_capability_policies():
    assert ev("capability.request", {"type": "database"}, "document-generation").result == "PROHIBITED"   # excluded
    assert ev("capability.request", {"type": "browser"}, "research").result == "PERMITTED"
    assert ev("capability.request", {"type": "browser"}, "research", capability_counts={"browser": 2}).result == "PROHIBITED"
    assert ev("capability.request", {"type": "gpu"}, "machine-learning").result == "REQUIRES_REVIEW"
    assert ev("capability.request", {"type": "gpu"}, "react-development").result == "PROHIBITED"
    assert ev("capability.request", {"type": "email"}).result == "PROHIBITED"   # no profile enables it -> deny
    assert ev("capability.request", {"type": "database", "options": {"engine": "mongodb"}}).result == "PROHIBITED"
    assert ev("capability.request", {"type": "teleporter"}).result == "PROHIBITED"


def _token(**kw):
    t = {"capability_id": "cap_1", "world_id": "w1", "session_id": "s1", "capability_type": "database", "state": "active",
         "scope": "database:cap_1", "permissions": ["read", "write"], "expires_at": "2999-01-01T00:00:00.000000000Z",
         "created_at": "2020-01-01T00:00:00Z"}
    t.update(kw)
    return {"cap_1": t}


def test_scoped_token_validation():
    q = {"capability_id": "cap_1", "sql": "select 1"}
    assert ev("database.query", q, tokens=_token()).result == "PERMITTED"
    assert ev("database.query", q, tokens=_token(world_id="other")).result == "PROHIBITED"
    assert ev("database.query", q, tokens=_token(session_id="other")).result == "PROHIBITED"
    assert ev("database.query", q, tokens=_token(state="revoked")).result == "PROHIBITED"
    assert ev("database.query", q, tokens=_token(expires_at="2000-01-01T00:00:00.000000000Z")).result == "PROHIBITED"
    assert ev("database.query", q, tokens=_token(permissions=["read"])).result == "PROHIBITED"
    assert ev("database.query", {"capability_id": "cap_1", "sql": "DROP TABLE t"}, tokens=_token()).result == "REQUIRES_REVIEW"
    assert ev("database.query", {"capability_id": "cap_1", "sql": "ATTACH DATABASE '/etc/x' AS y"}, tokens=_token()).result == "PROHIBITED"


def test_unknown_capability_and_missing_policy_deny():
    assert ev("execute_shell_command", {"cmd": "id"}).result == "PROHIBITED"
    assert ENGINE.evaluate(PolicyRequest("files.read", {"path": "/workspace/a"}, world("no-such-profile"))).result == "PROHIBITED"
    assert ENGINE.evaluate(PolicyRequest("files.read", {"path": "/workspace/a"}, {})).result == "PROHIBITED"


def test_inactive_frozen_and_expired_worlds_deny():
    assert ev("files.read", {"path": "/workspace/a"}, status="destroyed").result == "PROHIBITED"
    assert ev("files.read", {"path": "/workspace/a"}, frozen=True).result == "PROHIBITED"
    assert ev("files.read", {"path": "/workspace/a"}, created_at_epoch=time.time() - 10 ** 6).result == "PROHIBITED"


def test_deterministic():
    reqs = [("files.read", {"path": "/etc/x"}), ("network.http_request", {"url": "https://registry.npmjs.org/"}),
            ("process.run", {"command": "node"})]
    for cap, p in reqs:
        assert len({ev(cap, p).to_dict().__repr__() for _ in range(20)}) == 1


class Exploding(PolicyEngine):
    def evaluate(self, req):
        raise RuntimeError("corrupted policy state")


class Slow(PolicyEngine):
    def evaluate(self, req):
        time.sleep(1)
        return PolicyEvaluation("PERMITTED")


class Garbage(PolicyEngine):
    def evaluate(self, req):
        return PolicyEvaluation("MAYBE")


@pytest.mark.parametrize("engine,rule", [(Exploding(REG), "engine.exception"), (Slow(REG), "engine.timeout"),
                                         (Garbage(REG), "engine.invalid")])
def test_fail_closed_wrapper(engine, rule):
    fc = FailClosedPolicyEngine(engine, timeout=0.2)
    r = fc.evaluate(PolicyRequest("files.read", {"path": "/workspace/a"}, world()))
    assert r.result == "PROHIBITED" and r.rule == rule
