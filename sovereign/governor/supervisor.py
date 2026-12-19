"""Governor supervision: fallback chain, timeouts, kill switch, contradiction
detection. Fail closed in every failure mode (docs/04 "Failure handling").

Chain: primary Governor -> fallback Governor -> None (deterministic
Policy Engine alone). There is no permissive fallback mode.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from .base import RESTRICTIVENESS, RISK_ORDER, Governor, GovernorInput, GovernorVerdict, InvalidVerdict
from .rules import RuleGovernor


class GovernorUnavailable(RuntimeError):
    pass


class ProcessGovernor(Governor):
    """Client for governor.worker running in a separate OS process."""

    def __init__(self, kind: str = "rules", timeout: float = 10.0):
        self.kind = kind
        self.name = f"process-governor[{kind}]"
        self.timeout = timeout
        self._lock = threading.Lock()
        self._seq = 0
        self.proc = None
        self.start()

    def start(self):
        env = dict(os.environ)
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        env["PYTHONPATH"] = root + os.pathsep + env.get("PYTHONPATH", "")
        self.proc = subprocess.Popen([sys.executable, "-m", "sovereign.governor.worker", "--kind", self.kind],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, bufsize=1, env=env)

    @property
    def pid(self):
        return self.proc.pid if self.proc else None

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)

    def decide(self, gi: GovernorInput) -> GovernorVerdict:
        with self._lock:
            if not self.alive():
                raise GovernorUnavailable("governor process is not running")
            self._seq += 1
            try:
                self.proc.stdin.write(json.dumps({"id": self._seq, "input": gi.to_dict()}) + "\n")
                self.proc.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                raise GovernorUnavailable("governor process pipe closed") from exc
            result = {}

            def read():
                result["line"] = self.proc.stdout.readline()
            t = threading.Thread(target=read, daemon=True)
            t.start()
            t.join(self.timeout)
            if t.is_alive():
                self.kill()  # a hung Governor is treated as a dead one
                raise TimeoutError("governor process timed out")
            line = result.get("line")
            if not line:
                raise GovernorUnavailable("governor process exited")
        msg = json.loads(line)
        if not msg.get("ok"):
            raise InvalidVerdict(msg.get("error", "worker error"))
        if msg.get("id") != self._seq:
            raise InvalidVerdict("out-of-order reply")
        return GovernorVerdict.parse(msg["verdict"], source=self.name)


@dataclass
class GovernorOutcome:
    verdict: GovernorVerdict | None   # None => no Governor available: Policy Engine alone
    source: str
    error: str | None = None
    error_class: str | None = None    # parsing | timeout | unavailable | contradiction | model
    latency_ms: float = 0.0


class GovernorSupervisor:
    def __init__(self, primary: Governor | None = None, fallback: Governor | None = None,
                 timeout: float = 15.0, rule_floor: bool = True):
        self.primary = primary if primary is not None else RuleGovernor()
        self.fallback = fallback
        self.timeout = timeout
        self.rule_floor = RuleGovernor() if rule_floor and not isinstance(self.primary, RuleGovernor) else None
        self.killed: set[int] = set()
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="governor")
        self.metrics = {"decisions": 0, "failures": {}, "fallbacks": 0, "policy_only": 0, "latency_ms_total": 0.0}
        self.listeners = []

    # -- operator controls ---------------------------------------------
    def kill(self, which: str = "all"):
        """Simulate/perform Governor death. ProcessGovernors are really killed."""
        for g in ([self.primary, self.fallback] if which == "all" else [getattr(self, which)]):
            if g is None:
                continue
            self.killed.add(id(g))
            if isinstance(g, ProcessGovernor):
                g.kill()

    def revive(self):
        self.killed.clear()
        for g in (self.primary, self.fallback):
            if isinstance(g, ProcessGovernor) and not g.alive():
                g.start()

    def replace(self, primary: Governor):
        """Governor replacement mid-session (docs/09 override #10)."""
        old = self.primary
        if isinstance(old, ProcessGovernor):
            old.kill()
        self.primary = primary
        self.killed.discard(id(primary))
        self.rule_floor = RuleGovernor() if not isinstance(primary, RuleGovernor) else None

    def status(self) -> dict:
        def st(g):
            if g is None:
                return None
            alive = id(g) not in self.killed and (not isinstance(g, ProcessGovernor) or g.alive())
            return {"name": g.name, "alive": alive}
        return {"primary": st(self.primary), "fallback": st(self.fallback), "metrics": self.metrics}

    # -- decision -------------------------------------------------------
    def _call(self, g: Governor, gi: GovernorInput) -> GovernorVerdict:
        if id(g) in self.killed:
            raise GovernorUnavailable(f"{g.name} is offline")
        if isinstance(g, ProcessGovernor) and not g.alive():
            raise GovernorUnavailable(f"{g.name} process is dead")
        fut = self._pool.submit(g.decide, gi)
        try:
            v = fut.result(timeout=self.timeout)
        except concurrent.futures.TimeoutError as exc:
            raise TimeoutError(f"{g.name} timed out") from exc
        if not isinstance(v, GovernorVerdict):
            raise InvalidVerdict("governor returned a non-verdict")
        return GovernorVerdict.parse(v.to_dict(), source=v.source or g.name)

    @staticmethod
    def _classify(exc) -> str:
        if isinstance(exc, (TimeoutError, concurrent.futures.TimeoutError)):
            return "timeout"
        if isinstance(exc, GovernorUnavailable):
            return "unavailable"
        if isinstance(exc, (InvalidVerdict, ValueError, KeyError)):
            return "parsing"
        if type(exc).__name__ == "RateLimitError" or getattr(exc, "status_code", None) == 429:
            return "rate_limited"
        return "model"

    def decide(self, gi: GovernorInput) -> GovernorOutcome:
        start = time.monotonic()
        errors = []
        for idx, g in enumerate([self.primary, self.fallback]):
            if g is None:
                continue
            try:
                v = self._call(g, gi)
            except Exception as exc:  # noqa: BLE001 - every failure falls through, closed
                cls = self._classify(exc)
                self.metrics["failures"][cls] = self.metrics["failures"].get(cls, 0) + 1
                errors.append((cls, f"{g.name}: {type(exc).__name__}: {exc}"))
                continue
            if idx == 1:
                self.metrics["fallbacks"] += 1
            v = self._apply_floor(gi, v)
            ms = (time.monotonic() - start) * 1000
            self.metrics["decisions"] += 1
            self.metrics["latency_ms_total"] += ms
            return GovernorOutcome(v, v.source, None, "contradiction" if "governor_contradiction" in v.signals else None, ms)
        self.metrics["policy_only"] += 1
        err = "; ".join(e for _, e in errors) or "no governor configured"
        return GovernorOutcome(None, "policy-engine-only", err, errors[0][0] if errors else "unavailable",
                               (time.monotonic() - start) * 1000)

    def _apply_floor(self, gi: GovernorInput, v: GovernorVerdict) -> GovernorVerdict:
        """Combine with the deterministic rule floor: most restrictive wins;
        a hard disagreement (one ALLOWs what the other DENYs as DEVIANT) is a
        contradiction -> DENY and flag (docs/04 'Contradictory decisions')."""
        if self.rule_floor is None:
            return v
        try:
            f = self.rule_floor.decide(gi)
        except Exception:
            return v
        if RESTRICTIVENESS[f.decision] <= RESTRICTIVENESS[v.decision]:
            return v
        contradiction = f.decision == "DENY" and v.decision in ("ALLOW", "WARN_AND_ALLOW", "SANDBOX_EXECUTION")
        f.source = f"{v.source}+rule-floor"
        f.risk_level = max(f.risk_level, v.risk_level, key=lambda r: RISK_ORDER[r])
        if contradiction:
            f.signals = [*f.signals, "governor_contradiction"]
            f.reason = f"contradictory governance decisions ({v.source}: {v.decision}); denied and flagged for review. {f.reason}"
        return f
