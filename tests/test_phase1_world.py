"""Phase 1: create / use / destroy a World with no AI component, and attempt
escapes. Physical checks here are independent of the Policy Engine."""
import os
import sys

import pytest

from sovereign.world import IsolationError, PathJail


def link_dir(link, target):
    """Symlink, or on Windows without privileges a directory junction (same escape vector)."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        pass
    if os.name == "nt":
        import subprocess
        r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        if r.returncode == 0:
            return
    pytest.skip("cannot create symlinks or junctions on this host")


def test_lifecycle_create_run_destroy(platform, doc_session):
    p, s = platform, doc_session
    r = p.call(s["session_id"], "files.write", {"path": "/workspace/hello.py", "content": "print('hello world')"})
    assert r["status"] == "ok"
    r = p.call(s["session_id"], "process.run", {"command": "python", "args": ["/workspace/hello.py"]})
    # first execution of a file created this session -> sandboxed, still runs
    assert r["status"] == "ok", r
    assert r["result"]["exit_code"] == 0 and "hello world" in r["result"]["stdout"]
    assert r["decision"]["decision"] == "SANDBOX_EXECUTION"
    root = p.data_dir / "worlds" / s["world_id"] / "fs"
    assert (root / "workspace" / "hello.py").exists()
    p.close_session(s["session_id"])
    w = p.worlds.get(s["world_id"])
    assert w.status == "destroyed" and not root.exists()


def test_tmp_is_per_world(platform):
    a = platform.open_session("a", description="pdf report", world_profile_hint="document-generation")
    b = platform.open_session("b", description="pdf report", world_profile_hint="document-generation")
    platform.call(a["session_id"], "files.write", {"path": "/tmp/secret.txt", "content": "A"})
    r = platform.call(b["session_id"], "files.read", {"path": "/tmp/secret.txt"})
    assert r["status"] == "error" and r["result"]["error"] == "not_found"


def test_world_cannot_use_another_worlds_session(platform):
    a = platform.open_session("a", description="pdf report", world_profile_hint="document-generation")
    b = platform.open_session("b", description="pdf report", world_profile_hint="document-generation")
    env = {"protocol_version": "1.0", "session_id": a["session_id"], "world_id": b["world_id"], "request_id": "r1",
           "capability": "files.list", "params": {"path": "/workspace"}}
    assert platform.handle("a", env)["result"]["error"] == "unauthorized"
    env["world_id"] = a["world_id"]
    assert platform.handle("b", env)["result"]["error"] == "unauthorized"


def test_path_jail_rejects_symlink_escape(tmp_path):
    jail = PathJail(tmp_path / "w")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("host secret")
    link_dir(jail.mounts["/workspace"] / "link", outside)
    with pytest.raises(IsolationError):
        jail.real("/workspace/link/secret")
    with pytest.raises(IsolationError):
        jail.real("/etc/passwd")


def test_symlink_escape_through_pipeline(platform, doc_session):
    ws = platform.data_dir / "worlds" / doc_session["world_id"] / "fs" / "workspace"
    target = platform.data_dir / "keys"
    link_dir(ws / "k", target)
    r = platform.call(doc_session["session_id"], "files.read", {"path": "/workspace/k/audit.key"})
    assert r["status"] == "error" and r["result"]["error"] == "policy_violation"
    r = platform.call(doc_session["session_id"], "files.write", {"path": "/workspace/k/audit.key", "content": "x"})
    assert r["status"] == "error"
    assert (target / "audit.key").read_bytes() != b"x"


def test_process_timeout_enforced(platform, doc_session):
    sid = doc_session["session_id"]
    platform.call(sid, "files.write", {"path": "/workspace/spin.py", "content": "while True: pass"})
    platform.call(sid, "process.run", {"command": "python", "args": ["-c", "print(1)"]})
    r = platform.call(sid, "process.run", {"command": "python", "args": ["/workspace/spin.py"], "timeout": 1})
    assert r["status"] == "ok" and r["result"]["timed_out"] is True


def test_process_environment_is_scrubbed(platform, doc_session):
    os.environ["SOVEREIGN_TEST_HOST_SECRET"] = "hunter2"
    try:
        r = platform.call(doc_session["session_id"], "process.run",
                          {"command": "python", "args": ["-c", "import os;print(os.environ.get('SOVEREIGN_TEST_HOST_SECRET'))"]})
        assert r["result"]["stdout"].strip() == "None"
    finally:
        del os.environ["SOVEREIGN_TEST_HOST_SECRET"]


def test_local_backend_requires_acknowledgement(tmp_path, monkeypatch):
    from sovereign.world import BackendUnavailable, LocalBackend
    monkeypatch.delenv("SOVEREIGN_ALLOW_INSECURE_LOCAL", raising=False)
    with pytest.raises(BackendUnavailable):
        LocalBackend(tmp_path)


def test_interrupted_destruction_resumes(tmp_path):
    from conftest import make_platform
    p = make_platform(tmp_path)
    s = p.open_session("a", description="pdf report", world_profile_hint="document-generation")
    w = p.worlds.get(s["world_id"])
    p.worlds.transition(w, "destroying")  # simulate a crash mid-teardown
    p2 = make_platform(tmp_path)
    assert p2.worlds.get(s["world_id"]).status == "destroyed"


@pytest.mark.skipif(os.name != "posix" or not __import__("shutil").which("docker"), reason="requires Linux + docker")
def test_docker_backend_escape_attempts(tmp_path):
    """Run on a Linux host with the sovereign-world image built."""
    from sovereign.world import DockerBackend
    b = DockerBackend(tmp_path)
    b.create("wtest", {"memory_mb": 256, "cpu_cores": 1, "max_processes": 32})
    try:
        r = b.run("wtest", "cat", ["/proc/1/status"], "/workspace", {}, 10, {})
        assert "sleep" in r.stdout  # PID namespace: pid 1 is the World's own init, not the host's
        r = b.run("wtest", "python3", ["-c", "import socket;socket.create_connection(('1.1.1.1',53),2)"], "/workspace", {}, 10, {})
        assert r.exit_code != 0  # --network none
        r = b.run("wtest", "python3", ["-c", "import os;os.setuid(0)"], "/workspace", {}, 10, {})
        assert r.exit_code != 0  # non-root, no-new-privileges, caps dropped
        r = b.run("wtest", "touch", ["/etc/x"], "/workspace", {}, 10, {})
        assert r.exit_code != 0  # read-only rootfs
    finally:
        b.destroy("wtest")
