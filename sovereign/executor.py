"""Deterministic Executor (pipeline step 7).

Performs exactly the plan it is handed - no interpretation. It does not
trust that earlier layers were right: physical boundaries are enforced again
here (path jail + symlink checks, DNS-pinned egress with blocked-range
checks on every resolved address, capability-token validation).
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import os
import socket
import ssl
import time
from urllib.parse import urlsplit

from . import workspace as ws_mod
from .capabilities import ProvisioningError
from .policy.engine import (PROHIBITED, CompiledPolicy, evaluate_url, ip_is_blocked, normalize_world_path,
                            validate_token)
from .util import now_iso
from .world.backends import IsolationError

MAX_READ = 1024 * 1024
MAX_OUTPUT = 64 * 1024
MAX_RESPONSE = 5 * 1024 * 1024
SANDBOX_TIMEOUT = 30


class ExecutionError(RuntimeError):
    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.retryable = retryable


def _hash(b: bytes | None) -> str | None:
    return hashlib.sha256(b).hexdigest() if b is not None else None


def _vpath(p, err_code="policy_violation"):
    norm, err = normalize_world_path(p)
    if err:
        raise ExecutionError(err_code, err.reason)
    return norm


def _trunc(s: str) -> str:
    return s if len(s) <= MAX_OUTPUT else s[:MAX_OUTPUT] + f"\n...[truncated {len(s) - MAX_OUTPUT} chars]"


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port=port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class Executor:
    def __init__(self, data_dir, world_manager, capability_manager, audit, policy_engine):
        self.data_dir = data_dir
        self.worlds = world_manager
        self.backend = world_manager.backend
        self.caps = capability_manager
        self.audit = audit
        self.policy = policy_engine
        self.resolver = socket.getaddrinfo  # injectable for tests
        self.egress_env = lambda world: {}  # set by the platform: per-World egress proxy settings

    def execute(self, world, plan: dict, ctx: dict) -> tuple[dict, dict]:
        """Returns (result, audit_context). Raises ExecutionError."""
        cap = plan["capability"]
        handler = getattr(self, "_" + cap.replace(".", "_"), None)
        if handler is None:
            raise ExecutionError("capability_unavailable", f"no executor for {cap}")
        try:
            return handler(world, plan.get("params") or {}, plan, ctx)
        except IsolationError as exc:
            raise ExecutionError("policy_violation", f"isolation boundary: {exc}") from exc
        except ProvisioningError as exc:
            raise ExecutionError(exc.code, str(exc)) from exc
        except FileNotFoundError as exc:
            raise ExecutionError("not_found", str(exc)) from exc
        except IsADirectoryError as exc:
            raise ExecutionError("invalid_request", f"is a directory: {exc}") from exc
        except NotADirectoryError as exc:
            raise ExecutionError("invalid_request", f"not a directory: {exc}") from exc
        except OSError as exc:
            raise ExecutionError("internal_fault", f"{type(exc).__name__}: {exc}", retryable=True) from exc

    def _jail(self, world):
        return self.backend.jail(world.world_id)

    def _policy(self, world) -> CompiledPolicy:
        pol = self.policy.registry.get(world.profile_id)
        if pol is None:
            raise ExecutionError("policy_violation", "no policy for World (fail closed)")
        return pol

    # -- files -----------------------------------------------------------
    def _files_read(self, world, p, plan, ctx):
        v = _vpath(p["path"])
        real = self._jail(world).real(v)
        if real.is_dir():
            raise ExecutionError("invalid_request", "path is a directory; use files.list")
        limit = min(int(p.get("max_bytes", MAX_READ)), MAX_READ)
        with open(real, "rb") as fh:
            data = fh.read(limit + 1)
        truncated = len(data) > limit
        data = data[:limit]
        try:
            content, enc = data.decode("utf-8"), "utf-8"
        except UnicodeDecodeError:
            content, enc = base64.b64encode(data).decode(), "base64"
        return ({"path": v, "content": content, "encoding": enc, "size": real.stat().st_size, "truncated": truncated},
                {"path": v, "sha256": _hash(data), "size": len(data), "operation": "read"})

    def _files_write(self, world, p, plan, ctx):
        v = _vpath(p["path"])
        if v in ("/workspace", "/tmp"):
            raise ExecutionError("invalid_request", "cannot write to a mount root")
        real = self._jail(world).real(v)
        if real.is_symlink():
            raise ExecutionError("policy_violation", "refusing to write through a symlink")
        data = base64.b64decode(p["content"]) if p.get("encoding") == "base64" else p["content"].encode("utf-8")
        before = real.read_bytes() if real.is_file() else None
        real.parent.mkdir(parents=True, exist_ok=True)
        self._jail(world).real(v)  # re-check after mkdir (race with symlink creation)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(real, flags, 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        change = "modify" if before is not None else "create"
        world.record_file_change(v, change)
        return ({"path": v, "bytes_written": len(data), "change_type": change},
                {"path": v, "operation": change, "sha256_before": _hash(before), "sha256_after": _hash(data), "size": len(data)})

    def _files_list(self, world, p, plan, ctx):
        v = _vpath(p["path"])
        jail = self._jail(world)
        real = jail.real(v)
        if not real.is_dir():
            raise ExecutionError("not_found", f"{v} is not a directory")
        entries = []
        it = real.rglob("*") if p.get("recursive") else real.iterdir()
        for child in it:
            if len(entries) >= 5000:
                break
            try:
                st = child.lstat()
            except OSError:
                continue
            rel = child.relative_to(real).as_posix()
            entries.append({"path": f"{v.rstrip('/')}/{rel}", "type": "symlink" if child.is_symlink() else ("dir" if child.is_dir() else "file"),
                            "size": st.st_size})
        entries.sort(key=lambda e: e["path"])
        return {"path": v, "entries": entries, "truncated": len(entries) >= 5000}, {"path": v, "operation": "list", "count": len(entries)}

    def _files_delete(self, world, p, plan, ctx):
        import shutil
        v = _vpath(p["path"])
        real = self._jail(world).real(v)
        if not real.exists() and not real.is_symlink():
            raise ExecutionError("not_found", f"{v} does not exist")
        if real.is_dir() and not real.is_symlink():
            if any(real.iterdir()) and not p.get("recursive"):
                raise ExecutionError("invalid_request", "directory not empty; pass recursive=true")
            if v in ("/workspace", "/tmp"):
                for child in real.iterdir():
                    shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
            else:
                shutil.rmtree(real)
        else:
            real.unlink()
        world.record_file_change(v, "delete")
        return {"path": v, "deleted": True}, {"path": v, "operation": "delete"}

    # -- packages --------------------------------------------------------
    def _packages_request(self, world, p, plan, ctx):
        eco = ctx["policy_constraints"].get("ecosystem")
        name, spec = p["name"], p.get("version_spec", "")
        if plan.get("skip") == "already_installed":
            return {"status": "already_installed", "package": name, "ecosystem": eco}, {"name": name, "skipped": True, "ecosystem": eco}
        start = time.monotonic()
        res = self.backend.install_package(world.world_id, eco, name, spec)
        dur = time.monotonic() - start
        status = "installed" if res.get("exit_code") == 0 else "failed"
        rec = {"name": name, "version_spec": spec, "ecosystem": eco, "installed_at": now_iso(), "method": res.get("method"), "status": status}
        world.r["packages"] = [x for x in world.r["packages"] if not (x["name"] == name and x["ecosystem"] == eco)] + [rec]
        if status != "installed":
            world.save()
            raise ExecutionError("install_failed", f"{eco} install of {name} failed: {res.get('stderr', '')[-500:]}", retryable=True)
        location = f"/workspace/node_modules/{name}" if eco == "npm" else "/workspace/.sovereign/pydeps"
        return ({"status": "success", "package": f"{name}{'@' + spec if spec else ''}", "ecosystem": eco, "location": location,
                 "method": res.get("method"), "note": res.get("note")},
                {"name": name, "version_spec": spec, "registry": eco, "installation_method": res.get("method"),
                 "install_scripts": "disabled", "duration_s": round(dur, 3), "outcome": status})

    def _packages_list(self, world, p, plan, ctx):
        return {"packages": world.r["packages"]}, {"operation": "list"}

    def _packages_remove(self, world, p, plan, ctx):
        eco = ctx["policy_constraints"].get("ecosystem")
        before = len(world.r["packages"])
        world.r["packages"] = [x for x in world.r["packages"] if not (x["name"] == p["name"] and x["ecosystem"] == eco)]
        if len(world.r["packages"]) == before:
            raise ExecutionError("not_found", f"{p['name']} is not installed")
        self.backend.remove_package(world.world_id, eco, p["name"])
        return {"removed": p["name"], "ecosystem": eco}, {"name": p["name"], "operation": "remove"}

    # -- process ---------------------------------------------------------
    def _process_run(self, world, p, plan, ctx):
        c = ctx["policy_constraints"]
        sandbox = plan.get("sandbox", False)
        cwd = _vpath(p.get("cwd", "/workspace"))
        timeout = min(float(p.get("timeout", 60)), c.get("timeout", 600))
        limits = {"memory_mb": c.get("memory_mb", 2048), "max_file_descriptors": c.get("max_file_descriptors", 1024),
                  "timeout": timeout, "max_processes": c.get("max_processes", 64)}
        env = dict(p.get("env") or {})
        if sandbox:
            timeout = min(timeout, SANDBOX_TIMEOUT)
            limits.update(memory_mb=min(limits["memory_mb"], 512), max_file_descriptors=64, timeout=timeout)
            if p.get("background"):
                raise ExecutionError("policy_violation", "sandboxed executions cannot run in the background")
        else:
            env.update(self.caps.injected_env(world))  # secrets injected into the World, never shown to the Governor
            env.update(self.egress_env(world))  # all outbound traffic via the policy-enforcing egress gateway
        if self.backend.jail(world.world_id).real(cwd).is_dir() is False:
            raise ExecutionError("not_found", f"cwd {cwd} does not exist")
        r = self.backend.run(world.world_id, p["command"], list(p.get("args") or []), cwd, env, timeout, limits,
                             background=bool(p.get("background")))
        argv_display = " ".join([p["command"], *(p.get("args") or [])])[:2000]
        if p.get("background"):
            return ({"pid": r.pid, "background": True, "command": argv_display},
                    {"command_line": argv_display, "cwd": cwd, "pid": r.pid, "background": True, "sandbox": sandbox,
                     "env_keys": sorted(p.get("env") or {})})
        result = {"exit_code": r.exit_code, "stdout": _trunc(r.stdout), "stderr": _trunc(r.stderr), "duration_s": round(r.duration, 3),
                  "timed_out": r.timed_out, "sandboxed": sandbox}
        return result, {"command_line": argv_display, "cwd": cwd, "pid": r.pid, "exit_code": r.exit_code, "timed_out": r.timed_out,
                        "duration_s": round(r.duration, 3), "sandbox": sandbox, "env_keys": sorted(p.get("env") or {}),
                        "stdout_summary": r.stdout[:300], "stderr_summary": r.stderr[:300], "_cpu": r.cpu_time}

    def _process_list(self, world, p, plan, ctx):
        procs = [{"pid": t.pid, "command": t.command, "started_at": t.started_at} for t in self.backend.list_processes(world.world_id)]
        return {"processes": procs}, {"count": len(procs)}

    def _process_kill(self, world, p, plan, ctx):
        if not self.backend.kill(world.world_id, int(p["pid"])):
            raise ExecutionError("not_found", "no such process in this World")
        return {"killed": p["pid"]}, {"pid": p["pid"]}

    # -- network (the egress gateway) -----------------------------------
    def fetch(self, world, url, method="GET", headers=None, body=None, timeout=20) -> dict:
        pol = self._policy(world)
        ev = evaluate_url(url, pol)
        if ev.result == PROHIBITED:
            raise ExecutionError("policy_violation", ev.reason)
        parts = urlsplit(url)
        host, scheme = parts.hostname, parts.scheme.lower()
        port = parts.port or (443 if scheme == "https" else 80)
        try:
            infos = self.resolver(host, port, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise ExecutionError("network_error", f"DNS resolution failed for {host}", retryable=True) from exc
        ips = sorted({i[4][0] for i in infos})
        bad = [ip for ip in ips if ip_is_blocked(ip, pol)]
        if not ips or bad:
            raise ExecutionError("policy_violation", f"{host} resolves to blocked address(es) {bad} (DNS rebinding / private range)")
        conn_cls = _PinnedHTTPS if scheme == "https" else _PinnedHTTP
        conn = conn_cls(host, ips[0], port, timeout)
        world.r["counters"]["network_connections"] = world.r["counters"].get("network_connections", 0) + 1
        try:
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            hdrs = {k: v for k, v in (headers or {}).items() if k.lower() not in ("host", "proxy-authorization", "connection")}
            hdrs.setdefault("User-Agent", "sovereign-world-gateway/0.1")
            conn.request(method, path, body=body.encode() if isinstance(body, str) else body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read(MAX_RESPONSE + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise ExecutionError("network_error", f"{type(exc).__name__}: {exc}", retryable=True) from exc
        finally:
            conn.close()
        truncated = len(data) > MAX_RESPONSE
        data = data[:MAX_RESPONSE]
        ctype = resp.getheader("Content-Type", "")
        try:
            text, enc = data.decode("utf-8"), "utf-8"
        except UnicodeDecodeError:
            text, enc = base64.b64encode(data).decode(), "base64"
        return {"status": resp.status, "headers": {k: v for k, v in resp.getheaders() if k.lower() in ("content-type", "content-length", "location", "etag", "last-modified")},
                "body": text, "encoding": enc, "truncated": truncated, "content_type": ctype, "resolved_ip": ips[0],
                "redirects": "not followed; request the Location URL explicitly", "_untrusted": True, "_bytes": len(data)}

    def _network_http_request(self, world, p, plan, ctx):
        r = self.fetch(world, p["url"], p.get("method", "GET"), p.get("headers"), p.get("body"))
        nbytes = r.pop("_bytes")
        parts = urlsplit(p["url"])
        return r, {"destination_domain": parts.hostname, "destination_ip": r["resolved_ip"], "protocol": parts.scheme,
                   "port": parts.port or (443 if parts.scheme == "https" else 80), "status": r["status"], "response_bytes": nbytes,
                   "_net_mb": nbytes / 1e6}

    # -- capabilities ----------------------------------------------------
    def _capability_list_available(self, world, p, plan, ctx):
        return self.caps.catalog(world, self.policy, ctx["snapshot"]), {}

    def _capability_request(self, world, p, plan, ctx):
        out = self.caps.provision(world, ctx["session_id"], p["type"], p.get("options") or {}, ctx["request_id"], ctx["decision_ref"])
        tok = out["token"]
        return ({"capability_id": out["capability_id"], "type": p["type"], "state": tok["state"], "expires_at": tok["expires_at"],
                 "permissions": tok["permissions"], "connection": out["connection"]},
                {"capability_id": out["capability_id"], "type": p["type"], "credential_ref": tok["credential_ref"]})

    def _capability_release(self, world, p, plan, ctx):
        ok = self.caps.release(world, p["capability_id"], request_id=ctx["request_id"])
        return {"capability_id": p["capability_id"], "released": ok, "state": "destroyed"}, {"capability_id": p["capability_id"]}

    def _capability_status(self, world, p, plan, ctx):
        t = world.r["capabilities"][p["capability_id"]]
        return {"token": t, "connection": world.r.get("capability_info", {}).get(p["capability_id"])}, {}

    def _token(self, world, p, permission, ctx):
        token = world.r["capabilities"].get(p["capability_id"])
        err = validate_token(token, {"world_id": world.world_id, "session_id": ctx["session_id"]}, permission, time.time())
        if err:  # validation by the deterministic Executor, not the Governor (docs/07)
            raise ExecutionError(err.reason_code, err.reason)
        return token

    def _database_query(self, world, p, plan, ctx):
        tok = self._token(world, p, "write", ctx)
        res = self.caps.providers["database"].query(world, tok, p["sql"], p.get("params") or [])
        return res, {"capability_id": p["capability_id"], "statement": p["sql"][:500], "ok": res.get("ok")}

    def _cache_get(self, world, p, plan, ctx):
        tok = self._token(world, p, "read", ctx)
        return self.caps.providers["cache"].get(tok, p["key"]), {"capability_id": p["capability_id"]}

    def _cache_set(self, world, p, plan, ctx):
        tok = self._token(world, p, "write", ctx)
        return self.caps.providers["cache"].set(tok, p["key"], p["value"], p.get("ttl_seconds")), {"capability_id": p["capability_id"]}

    def _email_read(self, world, p, plan, ctx):
        tok = self._token(world, p, "read", ctx)
        return self.caps.providers["email"].read(tok), {"capability_id": p["capability_id"]}

    def _browser_navigate(self, world, p, plan, ctx):
        tok = self._token(world, p, "execute", ctx)
        pol = self._policy(world)
        res = self.caps.providers["browser"].navigate(world, tok, p["url"], lambda u: evaluate_url(u, pol).result != PROHIBITED)
        return res, {"capability_id": p["capability_id"], "url": p["url"], "blocked_requests": len(res.get("blocked_requests", []))}

    def _browser_screenshot(self, world, p, plan, ctx):
        tok = self._token(world, p, "read", ctx)
        v = _vpath(p["path"])
        real = self._jail(world).real(v)
        real.parent.mkdir(parents=True, exist_ok=True)
        hist = self.caps.private.get(tok["capability_id"], {}).get("history") or []
        if not hist:
            raise ExecutionError("invalid_request", "navigate first")
        pol = self._policy(world)
        self.caps.providers["browser"].navigate(world, tok, hist[-1], lambda u: evaluate_url(u, pol).result != PROHIBITED, real)
        world.record_file_change(v, "create")
        return {"path": v}, {"capability_id": p["capability_id"], "path": v}

    # -- mission / workspace --------------------------------------------
    def _mission_update(self, world, p, plan, ctx):
        mc = world.r["mission_context"]
        for k in ("completed_objectives", "unfinished_objectives", "known_issues", "recommended_next_actions"):
            if k in p:
                mc[k] = [str(x)[:500] for x in p[k]][:200]
        if "status" in p:
            mc["status"] = str(p["status"])[:100]
        world.save()
        return {"mission_context": mc}, {"updated": sorted(p)}

    def _mission_complete(self, world, p, plan, ctx):
        world.r["mission_context"]["status"] = "completed"
        self.worlds.transition(world, "completing")
        out = {"status": "completing", "next": "export (world.workspace.export) or session close destroys the World"}
        return out, {"stage": "mission_completion"}

    def _workspace_status(self, world, p, plan, ctx):
        state = world.world_state(self.backend)
        snap = ctx["snapshot"]
        q = self._policy(world).quotas
        return ({"world_state": state, "resource_usage": {"disk_bytes": snap["disk_bytes"], "disk_quota_bytes": int(q["disk_gb"] * 1024 ** 3),
                                                          "processes": snap["process_count"], "process_quota": q["max_processes"]},
                 "isolation": {"backend": world.r["environment_metadata"].get("backend"),
                               "kernel_isolation": world.r["environment_metadata"].get("isolation_boundary")}}, {})

    def _workspace_snapshot(self, world, p, plan, ctx):
        snap = ws_mod.snapshot(self.data_dir, world, self.backend, p.get("description", ""), p.get("tags") or [], p.get("auto_checkpoint_trigger"))
        return snap, {"snapshot_id": snap["snapshot_id"]}

    def _workspace_restore(self, world, p, plan, ctx):
        try:
            return ws_mod.restore(self.data_dir, world, self.backend, p["snapshot_id"]), {"snapshot_id": p["snapshot_id"]}
        except ws_mod.PackageError as exc:
            raise ExecutionError("not_found", str(exc)) from exc

    def _workspace_export(self, world, p, plan, ctx):
        prev = world.status
        if prev == "active":
            self.worlds.transition(world, "exporting")
        try:
            out = ws_mod.export(self.data_dir, world, self.backend, self.audit, self.caps,
                                include_database=p.get("include_database", False), include_logs=p.get("include_logs", True),
                                compression=p.get("compression", "gzip"), encryption=p.get("encryption", False),
                                include_secrets=p.get("include_secrets", False), agent_model=ctx.get("agent_model"))
        finally:
            if prev == "active":
                self.worlds.transition(world, "active")
        return out, {"export_id": out["export_id"], "sha256": out["sha256"], "size": out["size_bytes"], "decryption_key": None}
