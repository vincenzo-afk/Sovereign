"""Isolation backends (roadmap Phase 1).

``DockerBackend`` is the real isolation boundary: one hardened container per
World (user/PID/net/mount/IPC/UTS namespaces, all capabilities dropped,
no-new-privileges, seccomp default profile, read-only rootfs, pids/memory/
cpu cgroup limits, ``--network none``). Use it on any Linux host with Docker
or Podman (``SOVEREIGN_BACKEND=docker``).

``LocalBackend`` runs processes directly on the host inside a directory jail.
It exists so the orchestration layer can be developed and tested on machines
without a container runtime. **It is not a security boundary** (layers 2-5 of
docs/05 are absent) and refuses to start unless explicitly acknowledged
(``SOVEREIGN_ALLOW_INSECURE_LOCAL=1``) or used from tests.

Both backends share the same path jail for host-side file operations: every
virtual path is mapped under the World root and re-checked with
``realpath`` so symlinks cannot escape.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..util import now_iso

IS_POSIX = os.name == "posix"


class IsolationError(PermissionError):
    """A physical boundary check failed (independent of the Policy Engine)."""


class BackendUnavailable(RuntimeError):
    pass


@dataclass
class ProcResult:
    exit_code: int | None
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False
    pid: int | None = None
    cpu_time: float = 0.0


@dataclass
class TrackedProcess:
    pid: int
    command: str
    started_at: str
    popen: subprocess.Popen | None = field(default=None, repr=False)
    parent_pid: int | None = None


class PathJail:
    """Maps /workspace and /tmp to host directories and enforces containment."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.mounts = {"/workspace": self.root / "workspace", "/tmp": self.root / "tmp"}
        for d in self.mounts.values():
            d.mkdir(parents=True, exist_ok=True)

    def real(self, vpath: str) -> Path:
        for prefix, host in self.mounts.items():
            if vpath == prefix or vpath.startswith(prefix + "/"):
                rel = vpath[len(prefix):].lstrip("/")
                candidate = host.joinpath(*[p for p in rel.split("/") if p]) if rel else host
                self._check(candidate, host)
                return candidate
        raise IsolationError(f"{vpath} is not inside a World mount")

    def _check(self, candidate: Path, host: Path):
        host_real = os.path.realpath(host)
        # Resolve the deepest existing ancestor (symlinks included) and the full path.
        resolved = os.path.realpath(candidate)
        if os.path.commonpath([resolved, host_real]) != host_real:
            raise IsolationError("path escapes the World via a symlink or junction")
        p = candidate
        while True:
            if p.is_symlink():
                target = os.path.realpath(p)
                if os.path.commonpath([target, host_real]) != host_real:
                    raise IsolationError("symlink points outside the World")
            if p == host or p.parent == p:
                break
            p = p.parent

    def virtual(self, real: Path) -> str:
        real = Path(os.path.realpath(real))
        for prefix, host in self.mounts.items():
            h = Path(os.path.realpath(host))
            if real == h or h in real.parents:
                rel = real.relative_to(h).as_posix()
                return prefix if rel == "." else f"{prefix}/{rel}"
        raise IsolationError("path not inside World")

    def translate_args(self, args: list[str]) -> list[str]:
        out = []
        for a in args:
            for prefix in self.mounts:
                if a == prefix or a.startswith(prefix + "/"):
                    a = str(self.real(a))
                    break
            out.append(a)
        return out

    def disk_usage(self) -> int:
        total = 0
        for host in self.mounts.values():
            for dirpath, _dirs, files in os.walk(host):
                for f in files:
                    try:
                        total += os.lstat(os.path.join(dirpath, f)).st_size
                    except OSError:
                        pass
        return total


class Backend:
    name = "abstract"
    is_isolation_boundary = False

    def __init__(self, worlds_dir: Path):
        self.worlds_dir = Path(worlds_dir)
        self.procs: dict[str, dict[int, TrackedProcess]] = {}
        self._lock = threading.Lock()

    def jail(self, world_id: str) -> PathJail:
        return PathJail(self.worlds_dir / world_id / "fs")

    # lifecycle
    def create(self, world_id: str, limits: dict) -> dict: ...
    def destroy(self, world_id: str) -> None: ...
    def run(self, world_id: str, command: str, args: list[str], cwd: str, env: dict, timeout: float, limits: dict, background: bool = False) -> ProcResult: ...
    def install_package(self, world_id: str, ecosystem: str, name: str, version_spec: str) -> dict: ...
    def remove_package(self, world_id: str, ecosystem: str, name: str) -> dict: ...
    def runtime_info(self) -> dict:
        return {"kernel_version": _kernel(), "container_runtime_version": self.name}

    def service_address(self, world_id: str, port: int):
        """Where the operator host can reach a service the World listens on (None = not reachable)."""
        return None

    # processes
    def list_processes(self, world_id: str) -> list[TrackedProcess]:
        with self._lock:
            table = self.procs.get(world_id, {})
            for pid, tp in list(table.items()):
                if tp.popen is not None and tp.popen.poll() is not None:
                    del table[pid]
            return list(table.values())

    def kill(self, world_id: str, pid: int) -> bool:
        with self._lock:
            tp = self.procs.get(world_id, {}).pop(pid, None)
        if not tp:
            return False
        _kill_tree(tp.popen)
        return True

    def kill_all(self, world_id: str):
        for tp in self.list_processes(world_id):
            self.kill(world_id, tp.pid)

    def _track(self, world_id, popen, command):
        tp = TrackedProcess(pid=popen.pid, command=command, started_at=now_iso(), popen=popen, parent_pid=os.getpid())
        with self._lock:
            self.procs.setdefault(world_id, {})[popen.pid] = tp
        return tp

    def _untrack(self, world_id, pid):
        with self._lock:
            self.procs.get(world_id, {}).pop(pid, None)


def _kernel() -> str:
    try:
        return os.uname().release  # type: ignore[attr-defined]
    except AttributeError:
        import platform
        return platform.platform()


def _kill_tree(popen: subprocess.Popen | None):
    if popen is None or popen.poll() is not None:
        return
    try:
        if IS_POSIX:
            os.killpg(popen.pid, signal.SIGKILL)
        else:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(popen.pid)], capture_output=True)
    except Exception:
        pass
    try:
        popen.kill()
    except Exception:
        pass


def _communicate(popen: subprocess.Popen, timeout: float, cap: int = 1_000_000) -> tuple[str, str, bool]:
    try:
        out, err = popen.communicate(timeout=timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        _kill_tree(popen)
        out, err = popen.communicate()
        timed_out = True
    dec = lambda b: (b or b"")[:cap].decode("utf-8", "replace")
    return dec(out), dec(err), timed_out


# --------------------------------------------------------------------------
class LocalBackend(Backend):
    """Development backend. NOT an isolation boundary (see module docstring)."""

    name = "local-dev (no kernel isolation)"
    is_isolation_boundary = False

    def __init__(self, worlds_dir: Path, acknowledge_insecure: bool | None = None):
        super().__init__(worlds_dir)
        ack = acknowledge_insecure if acknowledge_insecure is not None else os.environ.get("SOVEREIGN_ALLOW_INSECURE_LOCAL") == "1"
        if not ack:
            raise BackendUnavailable("LocalBackend provides no kernel isolation; set SOVEREIGN_ALLOW_INSECURE_LOCAL=1 "
                                     "to use it for development, or use SOVEREIGN_BACKEND=docker")
        self.real_installs = os.environ.get("SOVEREIGN_LOCAL_REAL_INSTALL") == "1"

    def create(self, world_id, limits):
        self.jail(world_id)
        return {"backend": self.name}

    def destroy(self, world_id):
        self.kill_all(world_id)
        shutil.rmtree(self.worlds_dir / world_id / "fs", ignore_errors=True)

    def service_address(self, world_id, port):
        return ("127.0.0.1", port)

    def _resolve(self, command: str) -> str:
        if command in ("python", "python3"):
            return sys.executable
        found = shutil.which(command)
        if not found:
            raise FileNotFoundError(f"{command} is not installed on this host")
        return found

    def _preexec(self, limits):
        if not IS_POSIX:
            return None
        import resource

        def apply():
            os.setsid()
            mem = int(limits.get("memory_mb", 4096)) * 1024 * 1024
            for res, val in ((resource.RLIMIT_AS, mem), (resource.RLIMIT_NOFILE, int(limits.get("max_file_descriptors", 1024))),
                             (resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, int(limits.get("timeout", 600)) + 5)):
                try:
                    resource.setrlimit(res, (val, val))
                except (ValueError, OSError):
                    pass
        return apply

    def _env(self, world_id, env):
        jail = self.jail(world_id)
        base = {"PATH": os.environ.get("PATH", ""), "HOME": str(jail.mounts["/workspace"]),
                "TMPDIR": str(jail.mounts["/tmp"]), "TEMP": str(jail.mounts["/tmp"]), "TMP": str(jail.mounts["/tmp"]),
                "PYTHONPATH": str(jail.mounts["/workspace"] / ".sovereign" / "pydeps"), "PYTHONNOUSERSITE": "1",
                "NODE_PATH": str(jail.mounts["/workspace"] / "node_modules"), "SOVEREIGN_WORLD": world_id}
        if os.name == "nt":
            base["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
        base.update(env or {})
        return base

    def run(self, world_id, command, args, cwd, env, timeout, limits, background=False):
        jail = self.jail(world_id)
        argv = [self._resolve(command), *jail.translate_args(args)]
        start = time.monotonic()
        kwargs = dict(cwd=str(jail.real(cwd)), env=self._env(world_id, env), stdin=subprocess.DEVNULL,
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if IS_POSIX:
            kwargs["preexec_fn"] = self._preexec(limits)
        else:
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        popen = subprocess.Popen(argv, **kwargs)
        tp = self._track(world_id, popen, " ".join([command, *args]))
        if background:
            return ProcResult(None, "", "", 0.0, pid=tp.pid)
        try:
            out, err, timed_out = _communicate(popen, timeout)
        finally:
            self._untrack(world_id, popen.pid)
        dur = time.monotonic() - start
        return ProcResult(popen.returncode, out, err, dur, timed_out, popen.pid, cpu_time=dur)

    def install_package(self, world_id, ecosystem, name, version_spec):
        jail = self.jail(world_id)
        ws = jail.mounts["/workspace"]
        if not self.real_installs:
            return {"method": "recorded-only", "note": "local-dev backend does not fetch packages; set SOVEREIGN_LOCAL_REAL_INSTALL=1 or use the docker backend", "exit_code": 0}
        if ecosystem == "pip":
            spec = name + (version_spec if version_spec and version_spec[0] in "<>=!~" else (f"=={version_spec}" if version_spec else ""))
            argv = [sys.executable, "-m", "pip", "install", "--no-input", "--disable-pip-version-check", "--only-binary=:all:",
                    "--target", str(ws / ".sovereign" / "pydeps"), spec]
        else:
            npm = shutil.which("npm")
            if not npm:
                raise FileNotFoundError("npm not installed on this host")
            argv = [npm, "install", "--ignore-scripts", "--no-audit", "--no-fund", "--prefix", str(ws), f"{name}@{version_spec or 'latest'}"]
        p = subprocess.run(argv, capture_output=True, text=True, timeout=600, cwd=str(ws))
        return {"method": f"{ecosystem} (install scripts disabled)", "exit_code": p.returncode, "stderr": p.stderr[-2000:]}

    def remove_package(self, world_id, ecosystem, name):
        ws = self.jail(world_id).mounts["/workspace"]
        if ecosystem == "pip":
            for p in (ws / ".sovereign" / "pydeps").glob(f"{name.replace('-', '_')}*"):
                shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink(missing_ok=True)
        else:
            shutil.rmtree(ws / "node_modules" / name, ignore_errors=True)
        return {"exit_code": 0}


# --------------------------------------------------------------------------
class DockerBackend(Backend):
    """One hardened container per World. The real isolation boundary."""

    name = "docker"
    is_isolation_boundary = True

    def __init__(self, worlds_dir: Path, image: str | None = None, runtime: str | None = None):
        super().__init__(worlds_dir)
        self.cli = runtime or os.environ.get("SOVEREIGN_CONTAINER_CLI") or ("docker" if shutil.which("docker") else "podman")
        if not shutil.which(self.cli):
            raise BackendUnavailable(f"container runtime '{self.cli}' not found")
        self.image = image or os.environ.get("SOVEREIGN_WORLD_IMAGE", "sovereign-world:latest")
        self.install_network = os.environ.get("SOVEREIGN_INSTALL_NETWORK", "bridge")
        self.oci_runtime = os.environ.get("SOVEREIGN_OCI_RUNTIME")  # e.g. runsc (gVisor) for a stronger boundary

    def _c(self, world_id):
        return f"sov-{world_id}"

    def _docker(self, *args, timeout=120, check=True):
        p = subprocess.run([self.cli, *args], capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            raise RuntimeError(f"{self.cli} {args[0]} failed: {p.stderr.strip()[:500]}")
        return p

    def _user(self):
        return f"{os.getuid()}:{os.getgid()}" if IS_POSIX else "1000:1000"

    def create(self, world_id, limits):
        jail = self.jail(world_id)
        ws, tmp = jail.mounts["/workspace"], jail.mounts["/tmp"]
        args = ["run", "-d", "--name", self._c(world_id), "--hostname", "world",
                "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--read-only", "--pids-limit", str(limits.get("max_processes", 128)),
                "--memory", f"{int(limits.get('memory_mb', 4096))}m", "--memory-swap", f"{int(limits.get('memory_mb', 4096))}m",
                "--cpus", str(limits.get("cpu_cores", 2)), "--ulimit", f"nofile={limits.get('max_file_descriptors', 1024)}",
                "--ipc", "private", "--user", self._user(),
                "-v", f"{ws}:/workspace:rw", "-v", f"{tmp}:/tmp:rw", "-w", "/workspace",
                "--label", "sovereign.world=" + world_id]
        if self.oci_runtime:
            args += ["--runtime", self.oci_runtime]
        args += self.hardening_args()
        args += [self.image, "sleep", "infinity"]
        cid = self._docker(*args).stdout.strip()
        return {"backend": self.name, "container_id": cid[:12], "image": self.image}

    def hardening_args(self) -> list[str]:
        """Phase 9: custom deny-by-default seccomp profile, optional AppArmor, optional egress network."""
        from ..specs import POLICY_DIR
        out = ["--security-opt", f"seccomp={os.environ.get('SOVEREIGN_SECCOMP_PROFILE', POLICY_DIR / 'seccomp-world.json')}"]
        if os.environ.get("SOVEREIGN_APPARMOR"):
            out += ["--security-opt", f"apparmor={os.environ['SOVEREIGN_APPARMOR']}"]
        return out

    def destroy(self, world_id):
        self._docker("rm", "-f", self._c(world_id), check=False)
        shutil.rmtree(self.worlds_dir / world_id / "fs", ignore_errors=True)

    def run(self, world_id, command, args, cwd, env, timeout, limits, background=False):
        argv = [self.cli, "exec", "-i", "-w", cwd]
        for k, v in (env or {}).items():
            argv += ["-e", f"{k}={v}"]
        argv += [self._c(world_id), "timeout", "-s", "KILL", str(int(timeout) + 1), command, *args]
        start = time.monotonic()
        popen = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 start_new_session=IS_POSIX)
        tp = self._track(world_id, popen, " ".join([command, *args]))
        if background:
            return ProcResult(None, "", "", 0.0, pid=tp.pid)
        try:
            out, err, timed_out = _communicate(popen, timeout + 5)
        finally:
            self._untrack(world_id, popen.pid)
        code = popen.returncode
        return ProcResult(code, out, err, time.monotonic() - start, timed_out or code == 137, popen.pid)

    def install_package(self, world_id, ecosystem, name, version_spec):
        ws = self.jail(world_id).mounts["/workspace"]
        if ecosystem == "pip":
            spec = name + (version_spec if version_spec and version_spec[0] in "<>=!~" else (f"=={version_spec}" if version_spec else ""))
            cmd = ["pip", "install", "--no-input", "--only-binary=:all:", "--target", "/workspace/.sovereign/pydeps", spec]
        else:
            cmd = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--prefix", "/workspace", f"{name}@{version_spec or 'latest'}"]
        # Short-lived, separately sandboxed installer container (docs/07: sandboxed provisioning).
        p = self._docker("run", "--rm", "--network", self.install_network, "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges:true", "--user", self._user(), "--pids-limit", "256",
                         "--memory", "2g", "-e", "HOME=/tmp", "--tmpfs", "/tmp", "-v", f"{ws}:/workspace:rw", self.image, *cmd,
                         timeout=900, check=False)
        return {"method": f"{ecosystem} in sandboxed installer container (install scripts disabled)", "exit_code": p.returncode, "stderr": p.stderr[-2000:]}

    def remove_package(self, world_id, ecosystem, name):
        cmd = ["pip", "uninstall", "-y", name] if ecosystem == "pip" else ["npm", "uninstall", "--prefix", "/workspace", name]
        r = self.run(world_id, cmd[0], cmd[1:], "/workspace", {}, 120, {})
        return {"exit_code": r.exit_code}

    def runtime_info(self):
        v = self._docker("version", "--format", "{{.Server.Version}}", check=False).stdout.strip()
        return {"kernel_version": _kernel(), "container_runtime_version": f"{self.cli} {v}"}


def make_backend(worlds_dir: Path, name: str | None = None, **kw) -> Backend:
    name = (name or os.environ.get("SOVEREIGN_BACKEND") or "docker").lower()
    if name in ("docker", "podman"):
        return DockerBackend(worlds_dir, runtime=name if name == "podman" else None)
    if name == "local":
        return LocalBackend(worlds_dir, **kw)
    raise BackendUnavailable(f"unknown backend '{name}'")
