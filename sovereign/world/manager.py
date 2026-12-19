"""World lifecycle and World State (docs/03).

A World record is persisted to ``<data>/worlds/<id>/state.json``, which is
outside the World's own filesystem mounts (``.../fs/workspace``,
``.../fs/tmp``), so nothing running inside a World can rewrite it.
"""
from __future__ import annotations

import json
import os
import shutil
import threading
import time
from pathlib import Path

from .. import specs
from ..util import new_id, now_iso, parse_iso
from .backends import Backend

STATUSES = ("provisioning", "active", "completing", "exporting", "destroying", "destroyed")
TRANSITIONS = {
    "provisioning": {"active", "destroying"},
    "active": {"completing", "exporting", "destroying"},
    "completing": {"exporting", "destroying", "active"},
    "exporting": {"completing", "destroying", "active"},
    "destroying": {"destroyed"},
    "destroyed": set(),
}
MAX_RECENT_OPERATIONS = 200
MAX_FILE_CHANGES = 5000


class WorldNotFound(KeyError):
    pass


class LifecycleError(RuntimeError):
    pass


class World:
    def __init__(self, record: dict, path: Path):
        self.r = record
        self.path = path
        self.lock = threading.RLock()

    def __getattr__(self, item):
        try:
            return self.r[item]
        except KeyError as exc:
            raise AttributeError(item) from exc

    def save(self):
        self.r["updated_at"] = now_iso()
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.r, indent=1), encoding="utf-8")
        os.replace(tmp, self.path)

    # -- state mutation helpers ----------------------------------------
    def record_operation(self, request_id, capability, decision_ref, resources=None, warnings=()):
        ops = self.r["recent_operations"]
        ops.append({"timestamp": now_iso(), "request_id": request_id, "capability": capability,
                    "decision_ref": decision_ref, "resources_consumed": resources or {}, "warnings": list(warnings)})
        del ops[:-MAX_RECENT_OPERATIONS]
        self.r["history"].append(f"{now_iso()} {capability} -> {decision_ref}")
        del self.r["history"][:-2000]

    def record_file_change(self, path, change_type):
        fc = self.r["file_changes"]
        fc.append({"path": path, "change_type": change_type, "timestamp": now_iso()})
        del fc[:-MAX_FILE_CHANGES]

    def world_state(self, backend: Backend | None = None) -> dict:
        """The schema-valid WorldState (specs/schemas/world-state.schema.json)."""
        procs = []
        if backend:
            procs = [{"pid": p.pid, "parent_pid": p.parent_pid, "command": p.command, "started_at": p.started_at}
                     for p in backend.list_processes(self.world_id)]
        mc = self.r["mission_context"]
        state = {
            "world_id": self.world_id, "mission_id": self.r["mission"]["mission_id"], "profile_id": self.profile_id,
            "status": self.status,
            "installed_services": [{"name": s["name"], "version": s["version"], "port": s.get("port"), "config_ref": s.get("config_ref", "")}
                                   for s in self.r["services"]],
            "running_processes": procs,
            "file_changes": list(self.r["file_changes"][-500:]),
            "active_capabilities": [t for t in self.r["capabilities"].values() if t["state"] not in ("destroyed",)],
            "mission_context": {"declaration": self.r["mission"], **{k: list(mc.get(k, [])) for k in
                                ("completed_objectives", "unfinished_objectives", "known_issues", "recommended_next_actions")}},
            "recent_operations": list(self.r["recent_operations"][-50:]),
            "environment_metadata": dict(self.r["environment_metadata"]),
            "created_at": self.created_at, "updated_at": self.r["updated_at"],
        }
        specs.validate("world-state", state)
        return state


class WorldManager:
    def __init__(self, data_dir: Path, backend: Backend, policy_registry: dict):
        self.data_dir = Path(data_dir)
        self.worlds_dir = self.data_dir / "worlds"
        self.worlds_dir.mkdir(parents=True, exist_ok=True)
        self.backend = backend
        self.registry = policy_registry
        self._worlds: dict[str, World] = {}
        self._lock = threading.Lock()

    # -- lookup ---------------------------------------------------------
    def get(self, world_id: str) -> World:
        with self._lock:
            w = self._worlds.get(world_id)
            if w is None:
                safe = "".join(c for c in world_id if c.isalnum() or c in "_-")
                path = self.worlds_dir / safe / "state.json"
                if safe != world_id or not path.exists():
                    raise WorldNotFound(world_id)
                w = World(json.loads(path.read_text(encoding="utf-8")), path)
                self._worlds[world_id] = w
            return w

    def list(self, include_destroyed=False) -> list[World]:
        out = []
        for d in sorted(self.worlds_dir.iterdir()):
            if (d / "state.json").exists():
                w = self.get(d.name)
                if include_destroyed or w.status != "destroyed":
                    out.append(w)
        return out

    # -- lifecycle ------------------------------------------------------
    def declare_mission(self, description: str, expected_resources=(), expected_outcome: str = "",
                        world_profile_hint: str | None = None) -> dict:
        mission = {"mission_id": new_id("mission"), "description": description,
                   "expected_resources": list(expected_resources), "expected_outcome": expected_outcome or "",
                   "declared_at": now_iso(), "world_profile_hint": world_profile_hint}
        specs.validate("mission-declaration", mission)
        return mission

    def create(self, *, agent_id: str, session_id: str, mission: dict, profile_id: str, tenant_id: str = "default") -> World:
        specs.validate("mission-declaration", mission)
        policy = self.registry.get(profile_id)
        if policy is None:
            raise LifecycleError(f"unknown World profile '{profile_id}'")
        world_id = new_id("world")
        q = dict(policy.quotas)
        limits = {"memory_mb": int(q["ram_gb"] * 1024), "cpu_cores": q["cpu_cores"], "max_processes": q["max_processes"],
                  "max_file_descriptors": q.get("max_file_descriptors", 1024)}
        root = self.worlds_dir / world_id
        root.mkdir(parents=True)
        ts = now_iso()
        record = {
            "world_id": world_id, "agent_id": agent_id, "session_id": session_id, "profile_id": profile_id, "tenant_id": tenant_id,
            "profile_version": policy.version, "mission": mission, "status": "provisioning", "frozen": False,
            "created_at": ts, "updated_at": ts, "created_at_epoch": time.time(),
            "services": [], "packages": [], "file_changes": [], "recent_operations": [], "history": [],
            "capabilities": {}, "snapshots": [], "known_decisions": [],
            "mission_context": {"status": "in_progress", "completed_objectives": [], "unfinished_objectives": [],
                                "known_issues": [], "recommended_next_actions": []},
            "counters": {"warnings": 0, "violations": 0, "network_connections": 0},
            "environment_metadata": {**self.backend.runtime_info(), "quotas": q, "backend": self.backend.name,
                                     "isolation_boundary": self.backend.is_isolation_boundary},
        }
        world = World(record, root / "state.json")
        world.save()
        with self._lock:
            self._worlds[world_id] = world
        try:
            info = self.backend.create(world_id, limits)
            record["environment_metadata"].update({k: v for k, v in info.items() if k != "backend"})
            self.transition(world, "active")
        except Exception:
            self.transition(world, "destroying")
            self.backend.destroy(world_id)
            self.transition(world, "destroyed")
            raise
        return world

    def transition(self, world: World, status: str):
        with world.lock:
            if status not in TRANSITIONS[world.status]:
                raise LifecycleError(f"illegal transition {world.status} -> {status}")
            world.r["status"] = status
            world.save()

    def destroy(self, world: World, on_capability_destroy=None):
        """Stage 8: processes terminated, capabilities destroyed, storage removed.

        Resumable: if interrupted, calling again continues from 'destroying'.
        """
        with world.lock:
            if world.status == "destroyed":
                return
            if world.status != "destroying":
                self.transition(world, "destroying")
            self.backend.kill_all(world.world_id)
            if on_capability_destroy:
                for cid in list(world.r["capabilities"]):
                    on_capability_destroy(world, cid)
            self.backend.destroy(world.world_id)
            shutil.rmtree(self.worlds_dir / world.world_id / "fs", ignore_errors=True)
            shutil.rmtree(self.worlds_dir / world.world_id / "capabilities", ignore_errors=True)
            self.transition(world, "destroyed")

    def recover_interrupted(self, on_capability_destroy=None) -> list[str]:
        """Resume any destruction that was interrupted (docs/04 failure table)."""
        done = []
        for w in self.list():
            if w.status == "destroying":
                self.destroy(w, on_capability_destroy)
                done.append(w.world_id)
        return done

    # -- policy view ----------------------------------------------------
    def policy_snapshot(self, world: World, session_id: str | None = None) -> dict:
        jail = self.backend.jail(world.world_id)
        caps = {}
        for t in world.r["capabilities"].values():
            if t["state"] in ("approved", "provisioning", "active", "suspended"):
                caps[t["capability_type"]] = caps.get(t["capability_type"], 0) + 1
        procs = self.backend.list_processes(world.world_id)
        return {
            "world_id": world.world_id, "session_id": session_id or world.session_id, "status": world.status,
            "frozen": world.r.get("frozen", False), "profile_id": world.profile_id,
            "created_at_epoch": world.r["created_at_epoch"], "disk_bytes": jail.disk_usage(),
            "process_count": len(procs), "pids": [p.pid for p in procs], "capability_counts": caps,
            "tokens": {cid: dict(t) for cid, t in world.r["capabilities"].items()},
            "network_connections": 0,
        }

    def elapsed(self, world: World) -> float:
        return time.time() - parse_iso(world.created_at)
