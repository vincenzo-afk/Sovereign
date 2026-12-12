"""Token-bucket rate limiting per agent and per session, plus concurrency caps."""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager


class Bucket:
    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.tokens, self.t = burst, time.monotonic()

    def take(self) -> float:
        """Returns 0 if allowed, else seconds until a token is available."""
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1:
            self.tokens -= 1
            return 0.0
        return (1 - self.tokens) / self.rate


class RateLimited(Exception):
    def __init__(self, scope: str, retry_after: float):
        super().__init__(f"rate limit exceeded ({scope})")
        self.scope, self.retry_after = scope, retry_after


class RateLimiter:
    def __init__(self, per_second: float = 20, per_minute: float = 600, concurrent: int = 8,
                 session_per_second: float = 10, session_per_minute: float = 300):
        self.cfg = dict(ps=per_second, pm=per_minute, c=concurrent, sps=session_per_second, spm=session_per_minute)
        self._buckets: dict[tuple, Bucket] = {}
        self._inflight: dict[str, int] = {}
        self._lock = threading.Lock()

    def _b(self, key, rate, burst):
        b = self._buckets.get(key)
        if b is None:
            b = self._buckets[key] = Bucket(rate, burst)
        return b

    def check(self, agent_id: str, session_id: str | None):
        c = self.cfg
        with self._lock:
            checks = [(("a", agent_id, "s"), c["ps"], c["ps"], "agent requests/second"),
                      (("a", agent_id, "m"), c["pm"] / 60, c["pm"], "agent requests/minute")]
            if session_id:
                checks += [(("s", session_id, "s"), c["sps"], c["sps"], "session requests/second"),
                           (("s", session_id, "m"), c["spm"] / 60, c["spm"], "session requests/minute")]
            for key, rate, burst, scope in checks:
                wait = self._b(key, rate, burst).take()
                if wait:
                    raise RateLimited(scope, wait)

    @contextmanager
    def inflight(self, agent_id: str):
        with self._lock:
            n = self._inflight.get(agent_id, 0)
            if n >= self.cfg["c"]:
                raise RateLimited("concurrent requests", 0.5)
            self._inflight[agent_id] = n + 1
        try:
            yield
        finally:
            with self._lock:
                self._inflight[agent_id] -= 1
