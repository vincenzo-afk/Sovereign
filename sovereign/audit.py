"""Append-only, hash-chained, HMAC-signed audit log (docs/09).

* One independent stream per World (``<data>/audit/<world_id>.jsonl``),
  stored outside every World's filesystem root.
* ``event_hash = HMAC-SHA256(key, prior_event_hash || canonical(event))``
  so any edit, deletion, insertion or reordering is detectable by
  :meth:`AuditLog.verify`, and forging requires the platform key.
* Every event is validated against ``specs/schemas/audit-event.schema.json``
  before it is written. A failed write raises :class:`AuditUnavailable`;
  callers treat that as a reason to deny (fail closed).
* Optional replicas: every event is written to each replica directory.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path
from typing import Iterable, Iterator

from . import specs
from .util import canonical_json, new_id, now_iso

GENESIS = "0" * 64

EVENT_TYPE_FOR_CAPABILITY = {
    "files": "file_operation",
    "packages": "package_installation",
    "process": "command_execution",
    "network": "network_request",
    "browser": "browser_activity",
    "capability": "environment_provisioning",
    "database": "environment_provisioning",
    "cache": "environment_provisioning",
    "email": "environment_provisioning",
    "mission": "mission_declaration",
    "workspace": "environment_provisioning",
}


class AuditUnavailable(RuntimeError):
    """Audit could not be written. Callers must fail closed."""


class AuditLog:
    def __init__(self, root: Path, replicas: Iterable[Path] = (), key: bytes | None = None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.replicas = [Path(r) for r in replicas]
        for r in self.replicas:
            r.mkdir(parents=True, exist_ok=True)
        self._key = key or self._load_key()
        self._lock = threading.Lock()
        self._heads: dict[str, str] = {}
        self.listeners = []  # callables(event) for dashboards/alerts/webhooks

    # -- key management -------------------------------------------------
    def _load_key(self) -> bytes:
        key_file = self.root.parent / "keys" / "audit.key"
        key_file.parent.mkdir(parents=True, exist_ok=True)
        if not key_file.exists():
            key_file.write_bytes(secrets.token_bytes(32))
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                pass
        return key_file.read_bytes()

    def _stream(self, world_id: str, root: Path | None = None) -> Path:
        safe = "".join(c for c in world_id if c.isalnum() or c in "_-") or "platform"
        return (root or self.root) / f"{safe}.jsonl"

    def _head(self, world_id: str) -> str:
        if world_id not in self._heads:
            last = GENESIS
            path = self._stream(world_id)
            if path.exists():
                with open(path, "rb") as fh:
                    for line in fh:
                        if line.strip():
                            last = json.loads(line)["event_hash"]
            self._heads[world_id] = last
        return self._heads[world_id]

    def _hash(self, prior: str, body: dict) -> str:
        return hmac.new(self._key, (prior + canonical_json(body)).encode(), hashlib.sha256).hexdigest()

    # -- write ----------------------------------------------------------
    def emit(self, *, world_id: str, agent_id: str, session_id: str, event_type: str,
             capability: str, policy_result: str, risk_level: str = "LOW",
             request_id: str | None = None, governor_result: str | None = None,
             resources_consumed: dict | None = None, behavioral_signals: list | None = None,
             contextual_information: dict | None = None) -> dict:
        event = {
            "event_id": new_id("evt"),
            "timestamp": now_iso(),
            "world_id": world_id,
            "agent_id": agent_id,
            "session_id": session_id,
            "request_id": request_id,
            "event_type": event_type,
            "capability": capability,
            "policy_result": policy_result,
            "governor_result": governor_result,
            "risk_level": risk_level,
            "resources_consumed": resources_consumed or {},
            "behavioral_signals": list(behavioral_signals or []),
            "contextual_information": _redact(contextual_information or {}),
        }
        try:
            with self._lock:
                event["prior_event_hash"] = self._head(world_id)
                event["event_hash"] = self._hash(event["prior_event_hash"], event)
                specs.validate("audit-event", event)
                line = canonical_json(event) + "\n"
                for root in [self.root, *self.replicas]:
                    with open(self._stream(world_id, root), "a", encoding="utf-8") as fh:
                        fh.write(line)
                        fh.flush()
                        os.fsync(fh.fileno())
                self._heads[world_id] = event["event_hash"]
        except Exception as exc:  # any failure -> fail closed
            raise AuditUnavailable(str(exc)) from exc
        for listener in list(self.listeners):
            try:
                listener(event)
            except Exception:
                pass
        return event

    # -- read -----------------------------------------------------------
    def streams(self) -> list[str]:
        return sorted(p.stem for p in self.root.glob("*.jsonl"))

    def events(self, world_id: str) -> Iterator[dict]:
        path = self._stream(world_id)
        if not path.exists():
            return
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)

    def search(self, world_id: str | None = None, **filters) -> list[dict]:
        """Filter by any top-level field; ``since``/``until`` compare timestamps;
        ``text`` does a substring match over the serialized event."""
        since, until, text = filters.pop("since", None), filters.pop("until", None), filters.pop("text", None)
        worlds = [world_id] if world_id else self.streams()
        out = []
        for w in worlds:
            for ev in self.events(w):
                if any(v is not None and ev.get(k) != v for k, v in filters.items()):
                    continue
                if since and ev["timestamp"] < since:
                    continue
                if until and ev["timestamp"] > until:
                    continue
                if text and text not in canonical_json(ev):
                    continue
                out.append(ev)
        out.sort(key=lambda e: e["timestamp"])
        return out

    def verify(self, world_id: str, root: Path | None = None) -> dict:
        """Recompute the chain. Returns {'ok': bool, 'events': n, 'first_bad': index|None, 'reason': str|None}."""
        path = self._stream(world_id, root)
        prior, n = GENESIS, 0
        if not path.exists():
            return {"ok": True, "events": 0, "first_bad": None, "reason": None}
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate((l for l in fh if l.strip()), start=1):
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    return {"ok": False, "events": n, "first_bad": n - 1, "reason": "unparseable line"}
                if ev.get("prior_event_hash") != prior:
                    return {"ok": False, "events": n, "first_bad": n - 1, "reason": "chain broken (deleted/reordered/inserted event)"}
                body = {k: v for k, v in ev.items() if k != "event_hash"}
                if not hmac.compare_digest(self._hash(prior, body), ev.get("event_hash", "")):
                    return {"ok": False, "events": n, "first_bad": n - 1, "reason": "event content modified or forged"}
                prior = ev["event_hash"]
        return {"ok": True, "events": n, "first_bad": None, "reason": None}

    def reconstruct(self, world_id: str, session_id: str | None = None) -> list[dict]:
        """Group a session's events by request, in order (Phase 6 exit criterion)."""
        timeline: dict[str, dict] = {}
        order = []
        for ev in self.events(world_id):
            if session_id and ev["session_id"] != session_id:
                continue
            key = ev["request_id"] or ev["event_id"]
            if key not in timeline:
                timeline[key] = {"request_id": ev["request_id"], "capability": ev["capability"], "events": []}
                order.append(key)
            timeline[key]["events"].append({
                "t": ev["timestamp"], "type": ev["event_type"], "stage": ev["contextual_information"].get("stage"),
                "policy": ev["policy_result"], "governor": ev["governor_result"], "risk": ev["risk_level"],
                "detail": ev["contextual_information"],
            })
        return [timeline[k] for k in order]


SECRET_KEYS = {"password", "secret", "token", "api_key", "credential", "authorization", "value"}


def _redact(obj):
    """Audit entries reference secrets by id, never value."""
    if isinstance(obj, dict):
        return {k: ("[REDACTED]" if k.lower() in SECRET_KEYS else _redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    if isinstance(obj, str) and len(obj) > 2000:
        return obj[:2000] + "...[truncated]"
    return obj
