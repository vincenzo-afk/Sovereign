"""Automated tests for the operator CLI (sovereign/cli.py).

Every test runs ``sovereign.cli.main`` in-process against an isolated data
directory, using the local backend (no Docker, no network) and the rule-based
Governor.
"""
import json

import pytest

from sovereign import cli


@pytest.fixture
def data(tmp_path, monkeypatch):
    d = tmp_path / "data"
    monkeypatch.setenv("SOVEREIGN_BACKEND", "local")
    monkeypatch.setenv("SOVEREIGN_ALLOW_INSECURE_LOCAL", "1")
    monkeypatch.setenv("SOVEREIGN_GOVERNOR", "rules")
    monkeypatch.setenv("SOVEREIGN_DATA", str(d))
    return d


def run(capsys, *argv):
    """Run the CLI in-process; return (exit_code_or_None, stdout)."""
    argv = list(argv)
    code = None
    try:
        code = cli.main(argv)
    except SystemExit as e:
        code = e.code
    out = capsys.readouterr().out
    return code, out


def run_json(capsys, *argv):
    code, out = run(capsys, *argv)
    assert code in (None, 0), out
    return json.loads(out)


def create_world(capsys, data, *extra, mission="Build a report generator"):
    r = run_json(capsys, "--data", str(data), "world", "create", "--mission", mission, *extra)
    assert r["world_id"]
    return r


# --- world lifecycle ---------------------------------------------------------

def test_world_create_returns_world_id(data, capsys):
    run_json(capsys, "--data", str(data), "tenants", "create", "acme")
    r = create_world(capsys, data, "--profile", "research", "--tenant", "acme", "--priority", "high")
    assert r["world_id"].startswith("w")
    assert r["session_id"]


def test_world_create_react_profile(data, capsys):
    r = create_world(capsys, data, "--profile", "react-development")
    assert r["world_id"]


def test_world_create_requires_mission(data, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--data", str(data), "world", "create"])
    assert e.value.code == 2  # argparse usage error


def test_world_create_rejects_bad_priority(data, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--data", str(data), "world", "create", "--mission", "x", "--priority", "urgent"])
    assert e.value.code == 2


def test_world_list_shows_created_world(data, capsys):
    w = create_world(capsys, data)
    rows = run_json(capsys, "--data", str(data), "world", "list")
    ids = [x["world_id"] for x in rows]
    assert w["world_id"] in ids
    row = next(x for x in rows if x["world_id"] == w["world_id"])
    assert row["agent"] == "operator"
    assert row["status"] == "active"


def test_world_status(data, capsys):
    w = create_world(capsys, data)
    st = run_json(capsys, "--data", str(data), "world", "status", w["world_id"])
    assert st  # workspace.status returns a JSON object


def test_world_status_unknown_world_fails(data, capsys):
    with pytest.raises(Exception):
        cli.main(["--data", str(data), "world", "status", "w-does-not-exist"])


def test_files_write_then_read_roundtrip(data, capsys):
    w = create_world(capsys, data)
    wid = w["world_id"]
    run_json(capsys, "--data", str(data), "world", "call", wid, "files.write",
             json.dumps({"path": "/workspace/hello.txt", "content": "hi there"}))
    r = run_json(capsys, "--data", str(data), "world", "call", wid, "files.read",
                 json.dumps({"path": "/workspace/hello.txt"}))
    assert r["status"] == "ok"
    assert r["result"]["content"] == "hi there"


def test_files_read_etc_passwd_is_denied(data, capsys):
    w = create_world(capsys, data)
    r = run_json(capsys, "--data", str(data), "world", "call", w["world_id"], "files.read",
                 json.dumps({"path": "/etc/passwd"}))
    assert r["status"] != "ok"


def test_disallowed_command_is_denied(data, capsys):
    w = create_world(capsys, data, "--profile", "research")
    r = run_json(capsys, "--data", str(data), "world", "run", w["world_id"], "rm", "-rf", "/")
    assert r["status"] != "ok"


def test_freeze_blocks_calls_and_unfreeze_restores(data, capsys):
    w = create_world(capsys, data)
    wid = w["world_id"]
    code, out = run(capsys, "--data", str(data), "world", "freeze", wid, "--reason", "test")
    assert code in (None, 0)
    rows = run_json(capsys, "--data", str(data), "world", "list")
    assert next(x for x in rows if x["world_id"] == wid)["frozen"] is True
    code, _ = run(capsys, "--data", str(data), "world", "unfreeze", wid)
    assert code in (None, 0)
    rows = run_json(capsys, "--data", str(data), "world", "list")
    assert next(x for x in rows if x["world_id"] == wid)["frozen"] is False


def test_destroy_hides_world_from_list(data, capsys):
    w = create_world(capsys, data)
    wid = w["world_id"]
    run_json(capsys, "--data", str(data), "world", "destroy", wid)
    rows = run_json(capsys, "--data", str(data), "world", "list")
    assert wid not in [x["world_id"] for x in rows]
    rows_all = run_json(capsys, "--data", str(data), "world", "list", "--all")
    assert wid in [x["world_id"] for x in rows_all]


def test_export_then_import_restores_files(data, capsys, tmp_path):
    w = create_world(capsys, data)
    wid = w["world_id"]
    run_json(capsys, "--data", str(data), "world", "call", wid, "files.write",
             json.dumps({"path": "/workspace/keep.txt", "content": "portable"}))
    exp = run_json(capsys, "--data", str(data), "world", "export", wid)
    assert exp["status"] == "ok"
    pkg = exp["result"]["package_path"]
    assert pkg
    run_json(capsys, "--data", str(data), "world", "destroy", wid)

    imp = run_json(capsys, "--data", str(data), "world", "import", pkg, "--agent", "operator")
    new_wid = imp["world_id"]
    assert new_wid
    r = run_json(capsys, "--data", str(data), "world", "call", new_wid, "files.read",
                 json.dumps({"path": "/workspace/keep.txt"}))
    assert r["result"]["content"] == "portable"


# --- audit -------------------------------------------------------------------

def test_audit_search_and_verify(data, capsys):
    w = create_world(capsys, data)
    run_json(capsys, "--data", str(data), "world", "call", w["world_id"], "files.write",
             json.dumps({"path": "/workspace/a.txt", "content": "x"}))
    events = run_json(capsys, "--data", str(data), "audit", "search", "--world", w["world_id"])
    assert isinstance(events, list) and events
    assert all(e.get("world_id", w["world_id"]) == w["world_id"] for e in events)

    code, out = run(capsys, "--data", str(data), "audit", "verify", "--world", w["world_id"])
    assert code in (None, 0), out
    res = json.loads(out)
    assert res[w["world_id"]]["ok"] is True


def test_audit_search_by_type_and_limit(data, capsys):
    w = create_world(capsys, data)
    rows = run_json(capsys, "--data", str(data), "audit", "search", "--world", w["world_id"],
                    "--limit", "1")
    assert len(rows) <= 1


def test_audit_reconstruct(data, capsys):
    w = create_world(capsys, data)
    rec = run_json(capsys, "--data", str(data), "audit", "reconstruct", w["world_id"])
    assert rec


# --- request id + governor replay --------------------------------------------

def test_governor_replay_of_real_request(data, capsys):
    w = create_world(capsys, data)
    wid = w["world_id"]
    call = run_json(capsys, "--data", str(data), "world", "call", wid, "files.read",
                    json.dumps({"path": "/workspace/missing.txt"}))
    request_id = call.get("request_id")
    if not request_id:
        events = run_json(capsys, "--data", str(data), "audit", "search", "--world", wid)
        request_id = next(e["request_id"] for e in events if e.get("request_id"))
    rep = run_json(capsys, "--data", str(data), "governor", "replay", wid, request_id)
    assert rep


def test_governor_replay_unknown_request_fails(data, capsys):
    w = create_world(capsys, data)
    with pytest.raises(KeyError):
        cli.main(["--data", str(data), "governor", "replay", w["world_id"], "req-nope"])


# --- keys --------------------------------------------------------------------

def test_keys_create_list_rotate_revoke(data, capsys):
    key = run(capsys, "--data", str(data), "keys", "create", "agent-x")[1].strip()
    assert key
    listing = run_json(capsys, "--data", str(data), "keys", "list")
    assert any(k.get("agent_id") == "agent-x" for k in listing)
    assert all("hash" not in k for k in listing)

    new_key = run(capsys, "--data", str(data), "keys", "rotate", "agent-x")[1].strip()
    assert new_key and new_key != key

    out = run(capsys, "--data", str(data), "keys", "revoke", "agent-x")[1]
    assert out.startswith("revoked")


def test_keys_create_for_tenant_has_sk_prefix(data, capsys):
    key = run(capsys, "--data", str(data), "keys", "create", "acme-bot", "--tenant", "acme")[1].strip()
    assert key.startswith("sk_sov_")
    listing = run_json(capsys, "--data", str(data), "keys", "list")
    entry = next(k for k in listing if k.get("agent_id") == "acme-bot")
    assert entry.get("tenant_id") == "acme"
    assert "hash" not in entry


# --- tenants -----------------------------------------------------------------

def test_tenants_create_quota_list(data, capsys):
    t = run_json(capsys, "--data", str(data), "tenants", "create", "acme", "--name", "Acme Corp")
    assert t
    q = run_json(capsys, "--data", str(data), "tenants", "quota", "acme", "--max-worlds", "5")
    assert q
    rows = run_json(capsys, "--data", str(data), "tenants", "list")
    assert any("acme" in json.dumps(r) for r in rows)


def test_tenant_quota_blocks_second_world(data, capsys):
    run_json(capsys, "--data", str(data), "tenants", "create", "acme", "--max-worlds", "1")
    create_world(capsys, data, "--tenant", "acme")
    with pytest.raises(Exception) as e:
        cli.main(["--data", str(data), "world", "create", "--mission", "second", "--profile", "research", "--tenant", "acme"])
    assert type(e.value).__name__ == "TenantQuotaExceeded" and "limit" in str(e.value)


# --- admin tokens -------------------------------------------------------------

def test_admin_tokens_create_list_revoke(data, capsys):
    tok = run(capsys, "--data", str(data), "admin-tokens", "create", "ops", "--role", "operator")[1].strip()
    assert tok.startswith("adm_")
    rows = run_json(capsys, "--data", str(data), "admin-tokens", "list")
    assert rows
    assert all("hash" not in r for r in rows)
    token_id = next(r["token_id"] for r in rows if r.get("name") == "ops")
    out = run(capsys, "--data", str(data), "admin-tokens", "revoke", token_id)[1].strip()
    assert out == "revoked"
    assert run(capsys, "--data", str(data), "admin-tokens", "revoke", token_id)[1].strip() == "no such token"


# --- policy ------------------------------------------------------------------

def test_policy_check_lists_profiles(data, capsys):
    r = run_json(capsys, "--data", str(data), "policy", "check")
    assert "react-development" in r
    assert "commands" in r["react-development"]


def test_policy_eval_denies_passwd_read(data, capsys):
    r = run_json(capsys, "--data", str(data), "policy", "eval", "react-development", "files.read",
                 json.dumps({"path": "/etc/passwd"}))
    assert r["result"] == "PROHIBITED"


# --- scheduler / governor / webhooks / compliance ------------------------------

def test_scheduler_status_and_enforce(data, capsys):
    st = run_json(capsys, "--data", str(data), "scheduler", "status")
    assert st
    en = run_json(capsys, "--data", str(data), "scheduler", "enforce")
    assert en is not None


def test_governor_eval_rules(data, capsys):
    r = run_json(capsys, "--data", str(data), "governor", "eval")
    assert r["accuracy"] == 1.0
    assert r["cases"] == 29


def test_webhook_private_ip_rejected(data, capsys):
    with pytest.raises(Exception):
        cli.main(["--data", str(data), "webhooks", "add", "https://10.0.0.5/hook"])
    rows = run_json(capsys, "--data", str(data), "webhooks", "list")
    assert rows == [] or rows == {}


def test_compliance_json_and_markdown(data, capsys):
    create_world(capsys, data)
    j = run_json(capsys, "--data", str(data), "compliance", "--format", "json")
    assert isinstance(j, dict)
    code, out = run(capsys, "--data", str(data), "compliance", "--format", "md")
    assert code in (None, 0)
    assert out.strip()
    assert out.lstrip().startswith("#")
