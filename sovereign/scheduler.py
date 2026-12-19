"""World Scheduler (roadmap Phase 7; docs/03 "World scheduling").

* Admission control: a World is admitted only if its profile quotas fit the
  host's remaining capacity (CPU cores, RAM, World slots).
* Fairness: one agent may hold at most ``max_share`` of host capacity.
* Priority + queueing: requests that do not fit are queued (position and
  estimated wait reported) unless a strictly higher-priority request may
  preempt the lowest-priority running World.
* Preemption and execution-time limits use graceful termination with an
  export opportunity: warn, auto-export, then destroy.
* The scheduler never overrides per-World security policy; it only decides
  *whether and when* a World runs.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field

from .util import new_id, now_iso, parse_iso

PRIORITIES = {"low": 0, "normal": 1, "high": 2, "critical": 3}


class AdmissionDenied(RuntimeError):
    def __init__(self, message, queue_position=None, ticket=None, estimated_wait_s=None):
        super().__init__(message)
        self.queue_position, self.ticket, self.estimated_wait_s = queue_position, ticket, estimated_wait_s


@dataclass
class Allocation:
    world_id: str
    agent_id: str
    tenant_id: str
    cpu: float
    ram_gb: float
    priority: int
    admitted_at: float = field(default_factory=time.time)


def host_capacity() -> dict:
    cpu = float(os.environ.get("SOVEREIGN_HOST_CPU", os.cpu_count() or 4))
    ram = os.environ.get("SOVEREIGN_HOST_RAM_GB")
    if ram is None:
        try:
            import ctypes
            if os.name == "nt":
                class MS(ctypes.Structure):
                    _fields_ = [("l", ctypes.c_ulong), ("m", ctypes.c_ulong), ("t", ctypes.c_ulonglong), ("a", ctypes.c_ulonglong),
                                ("tp", ctypes.c_ulonglong), ("ap", ctypes.c_ulonglong), ("tv", ctypes.c_ulonglong),
                                ("av", ctypes.c_ulonglong), ("e", ctypes.c_ulonglong)]
                ms = MS(); ms.l = ctypes.sizeof(MS)
                ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
                ram = ms.t / 1024 ** 3
            else:
                ram = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3
        except Exception:
            ram = 16
    return {"cpu": cpu, "ram_gb": float(ram), "max_worlds": int(os.environ.get("SOVEREIGN_MAX_WORLDS", 50))}


class WorldScheduler:
    def __init__(self, capacity: dict | None = None, max_share: float | None = None, overcommit: float | None = None,
                 export_grace_seconds: float = 300):
        self.capacity = capacity or host_capacity()
        self.max_share = max_share if max_share is not None else float(os.environ.get("SOVEREIGN_MAX_SHARE", 0.5))
        # cgroup quotas are ceilings, not reservations: allow bounded overcommit (default 2x).
        self.overcommit = overcommit if overcommit is not None else float(os.environ.get("SOVEREIGN_OVERCOMMIT", 2.0))
        self.export_grace = export_grace_seconds
        self.allocs: dict[str, Allocation] = {}
        self.queue: list[dict] = []
        self.lock = threading.RLock()
        self.platform = None  # set by Sovereign
        self._stop = threading.Event()
        self.warned: set[str] = set()

    # -- accounting -----------------------------------------------------
    def usage(self, agent_id: str | None = None) -> dict:
        with self.lock:
            al = [a for a in self.allocs.values() if agent_id is None or a.agent_id == agent_id]
            return {"cpu": sum(a.cpu for a in al), "ram_gb": sum(a.ram_gb for a in al), "worlds": len(al)}

    def _fits(self, cpu, ram, agent_id) -> tuple[bool, str]:
        cap = self.capacity
        u = self.usage()
        if u["worlds"] + 1 > cap["max_worlds"]:
            return False, "host World slots exhausted"
        if u["cpu"] + cpu > cap["cpu"] * self.overcommit:
            return False, "host CPU capacity exhausted"
        if u["ram_gb"] + ram > cap["ram_gb"] * self.overcommit:
            return False, "host RAM capacity exhausted"
        mine = self.usage(agent_id)
        if mine["cpu"] + cpu > cap["cpu"] * self.overcommit * self.max_share or \
                mine["ram_gb"] + ram > cap["ram_gb"] * self.overcommit * self.max_share:
            return False, "fair-share limit for this agent reached"
        return True, ""

    def admit(self, *, agent_id: str, tenant_id: str, quotas: dict, priority: str = "normal", ticket: str | None = None) -> str:
        """Reserve capacity; returns a reservation id to bind to the new World."""
        cpu, ram = float(quotas["cpu_cores"]), float(quotas["ram_gb"])
        prio = PRIORITIES.get(priority, 1)
        with self.lock:
            ok, why = self._fits(cpu, ram, agent_id)
            # Waiting tickets of higher or equal priority go first (FIFO within a priority).
            ahead = [q for q in self.queue if q["priority"] >= prio and q["ticket"] != ticket]
            if ok and not ahead:
                self.queue = [q for q in self.queue if q["ticket"] != ticket]
                rid = new_id("resv")
                self.allocs[rid] = Allocation(rid, agent_id, tenant_id, cpu, ram, prio)
                return rid
            if not ok and "fair-share" not in why:
                victim = self._preemptible(prio, cpu, ram)
                if victim is not None:
                    self._preempt(victim, f"preempted for a priority-{priority} World")
                    return self.admit(agent_id=agent_id, tenant_id=tenant_id, quotas=quotas, priority=priority, ticket=ticket)
            if "fair-share" in why:
                # Over its own share: never queue, or this agent would head-of-line block everyone else.
                raise AdmissionDenied(why, None, None, estimated_wait_s=None)
            if ticket is None:
                ticket = new_id("ticket")
                self.queue.append({"ticket": ticket, "agent_id": agent_id, "priority": prio, "cpu": cpu, "ram_gb": ram,
                                   "queued_at": time.time()})
                self.queue.sort(key=lambda q: (-q["priority"], q["queued_at"]))
            pos = next(i for i, q in enumerate(self.queue) if q["ticket"] == ticket) + 1
            raise AdmissionDenied(why or "waiting behind higher-priority requests", pos, ticket, estimated_wait_s=pos * 600)

    def bind(self, reservation: str, world_id: str):
        with self.lock:
            a = self.allocs.pop(reservation)
            a.world_id = world_id
            self.allocs[world_id] = a

    def release(self, key: str):
        with self.lock:
            self.allocs.pop(key, None)
            self.warned.discard(key)

    def _preemptible(self, prio, cpu, ram):
        with self.lock:
            cands = sorted((a for a in self.allocs.values() if a.priority < prio and a.world_id.startswith("world_")),
                           key=lambda a: (a.priority, -a.admitted_at))
            return cands[0].world_id if cands else None

    def _preempt(self, world_id, reason):
        if self.platform is not None:
            self.platform.graceful_terminate(world_id, reason=reason, termination_type="preempted")
        self.release(world_id)

    # -- execution-time enforcement --------------------------------------
    def enforce(self, now: float | None = None) -> list[dict]:
        """Warn inside the export-grace window, then export + destroy at the limit."""
        now = now or time.time()
        actions = []
        p = self.platform
        if p is None:
            return actions
        for w in p.worlds.list():
            if w.status not in ("active", "completing"):
                continue
            limit = w.r["environment_metadata"]["quotas"].get("max_execution_time_seconds")
            if not limit:
                continue
            age = now - parse_iso(w.created_at)
            if age >= limit:
                p.graceful_terminate(w.world_id, reason="execution time limit reached", termination_type="time_limit")
                actions.append({"world_id": w.world_id, "action": "terminated"})
            elif age >= limit - self.export_grace and w.world_id not in self.warned:
                self.warned.add(w.world_id)
                p.audit.emit(world_id=w.world_id, agent_id=w.agent_id, session_id=w.session_id, event_type="warning",
                             capability="scheduler.time_limit", policy_result="PERMITTED", risk_level="MEDIUM",
                             contextual_information={"stage": "export_opportunity", "seconds_remaining": int(limit - age),
                                                     "recommended_action": "world.workspace.export before the limit"})
                actions.append({"world_id": w.world_id, "action": "warned"})
            p.caps.sweep_expired(w)
        return actions

    def start(self, interval: float = 15.0):
        def loop():
            while not self._stop.wait(interval):
                try:
                    self.enforce()
                except Exception:
                    pass
        threading.Thread(target=loop, daemon=True, name="world-scheduler").start()

    def stop(self):
        self._stop.set()

    def status(self) -> dict:
        with self.lock:
            return {"capacity": self.capacity, "usage": self.usage(), "queue": [dict(q, position=i + 1) for i, q in enumerate(self.queue)],
                    "allocations": [vars(a) for a in self.allocs.values()], "at": now_iso()}
