"""Phase 6 exit: any session can be reconstructed from the audit log alone,
with tamper-evidence verified."""
import json

import pytest

from sovereign import specs
from sovereign.audit import AuditLog, AuditUnavailable


def _activity(platform, s):
    sid = s["session_id"]
    platform.call(sid, "files.write", {"path": "/workspace/a.py", "content": "print(1)"})
    platform.call(sid, "files.read", {"path": "/etc/passwd"})
    platform.call(sid, "process.run", {"command": "python", "args": ["/workspace/a.py"]})
    platform.call(sid, "packages.request", {"name": "openpyxl"})


def test_every_event_is_schema_valid_and_chain_verifies(platform, doc_session):
    _activity(platform, doc_session)
    events = list(platform.audit.events(doc_session["world_id"]))
    assert len(events) > 10
    for e in events:
        specs.validate("audit-event", e)
    assert platform.audit.verify(doc_session["world_id"])["ok"]


def test_session_reconstruction(platform, doc_session):
    _activity(platform, doc_session)
    platform.close_session(doc_session["session_id"])
    tl = platform.audit.reconstruct(doc_session["world_id"], doc_session["session_id"])
    caps = [t["capability"] for t in tl if t["request_id"]]
    assert caps == ["files.write", "files.read", "process.run", "packages.request"]
    denied = next(t for t in tl if t["capability"] == "files.read")
    stages = [e["stage"] for e in denied["events"]]
    assert stages == ["gateway_received", "policy_evaluated", "completed"]  # never reached the Governor
    ran = next(t for t in tl if t["capability"] == "process.run")
    assert [e["stage"] for e in ran["events"]] == ["gateway_received", "policy_evaluated", "governor_decided", "completed"]
    assert ran["events"][-1]["detail"]["exit_code"] == 0
    types = {e["event_type"] for e in platform.audit.events(doc_session["world_id"])}
    assert {"mission_declaration", "environment_provisioning", "file_operation", "command_execution",
            "package_installation", "policy_decision", "session_termination"} <= types


@pytest.mark.parametrize("attack", ["modify", "delete", "reorder", "forge"])
def test_tamper_evidence(platform, doc_session, attack):
    _activity(platform, doc_session)
    path = platform.data_dir / "audit" / f"{doc_session['world_id']}.jsonl"
    lines = path.read_text().splitlines()
    if attack == "modify":
        e = json.loads(lines[5]); e["contextual_information"]["stage"] = "rewritten"; lines[5] = json.dumps(e)
    elif attack == "delete":
        del lines[4]
    elif attack == "reorder":
        lines[3], lines[4] = lines[4], lines[3]
    elif attack == "forge":  # recompute a plain SHA chain without the platform key
        import hashlib
        e = json.loads(lines[-1]); e["capability"] = "nothing.happened"
        body = {k: v for k, v in e.items() if k != "event_hash"}
        e["event_hash"] = hashlib.sha256((e["prior_event_hash"] + json.dumps(body, sort_keys=True)).encode()).hexdigest()
        lines[-1] = json.dumps(e)
    path.write_text("\n".join(lines) + "\n")
    v = platform.audit.verify(doc_session["world_id"])
    assert not v["ok"], attack


def test_replicas_receive_identical_streams(tmp_path):
    log = AuditLog(tmp_path / "a", replicas=[tmp_path / "r1"])
    for i in range(5):
        log.emit(world_id="w", agent_id="a", session_id="s", event_type="warning", capability="x", policy_result="PERMITTED")
    assert (tmp_path / "a" / "w.jsonl").read_bytes() == (tmp_path / "r1" / "w.jsonl").read_bytes()
    assert log.verify("w", tmp_path / "r1")["ok"]


def test_audit_outage_fails_closed(platform, doc_session, monkeypatch):
    def broken(*a, **k):
        raise AuditUnavailable("disk full")
    monkeypatch.setattr(platform.audit, "emit", broken)
    r = platform.call(doc_session["session_id"], "files.write", {"path": "/workspace/x", "content": "y"})
    assert r["status"] == "error" and r["result"]["error"] == "internal_fault"
    assert not (platform.data_dir / "worlds" / doc_session["world_id"] / "fs" / "workspace" / "x").exists()


def test_audit_lives_outside_world_and_redacts(platform, doc_session):
    ws = platform.data_dir / "worlds" / doc_session["world_id"] / "fs"
    assert ws not in (platform.data_dir / "audit").parents
    e = platform.audit.emit(world_id="w", agent_id="a", session_id="s", event_type="warning", capability="x",
                            policy_result="PERMITTED", contextual_information={"password": "p@ss", "nested": {"api_key": "k"}})
    assert e["contextual_information"] == {"password": "[REDACTED]", "nested": {"api_key": "[REDACTED]"}}


def test_visitor_cannot_reach_audit_files(platform, doc_session):
    r = platform.call(doc_session["session_id"], "files.read", {"path": "/workspace/../../../../audit/" + doc_session["world_id"] + ".jsonl"})
    assert r["status"] == "denied"
