"""Secret Manager (docs/05 "Secrets management").

Values are generated and held here only. Everything else - the Governor,
the audit log, World State, exports - sees an opaque ``credential_ref``.
Only the deterministic Executor/Capability providers may ``reveal`` a value,
and every reveal is checked against the reference's scope.

Values are held in memory, encrypted with a per-process key, so a heap or
state dump of another component never contains plaintext.
"""
from __future__ import annotations

import secrets
import threading
import time

from cryptography.fernet import Fernet

from .util import new_id

_TRUSTED_CALLERS = frozenset({"executor", "capability_provider"})


class SecretAccessDenied(PermissionError):
    pass


class SecretManager:
    def __init__(self):
        self._fernet = Fernet(Fernet.generate_key())
        self._store: dict[str, dict] = {}
        self._lock = threading.Lock()

    def generate(self, *, world_id: str, capability_id: str, kind: str = "password", ttl_seconds: float = 4 * 3600,
                 value: str | None = None) -> str:
        value = value if value is not None else secrets.token_urlsafe(24)
        ref = new_id("secret")
        with self._lock:
            self._store[ref] = {"world_id": world_id, "capability_id": capability_id, "kind": kind,
                                "expires": time.time() + ttl_seconds, "ct": self._fernet.encrypt(value.encode())}
        return ref

    def describe(self, ref: str) -> dict | None:
        """What the Governor may know: that a secret exists, its scope. Never its value."""
        with self._lock:
            s = self._store.get(ref)
            if not s:
                return None
            return {"credential_ref": ref, "world_id": s["world_id"], "capability_id": s["capability_id"],
                    "kind": s["kind"], "expired": s["expires"] < time.time()}

    def reveal(self, ref: str, *, caller: str, world_id: str, capability_id: str) -> str:
        if caller not in _TRUSTED_CALLERS:
            raise SecretAccessDenied(f"{caller} may not read secret values")
        with self._lock:
            s = self._store.get(ref)
            if not s or s["world_id"] != world_id or s["capability_id"] != capability_id:
                raise SecretAccessDenied("secret not in scope")
            if s["expires"] < time.time():
                raise SecretAccessDenied("secret expired")
            return self._fernet.decrypt(s["ct"]).decode()

    def revoke(self, ref: str) -> bool:
        with self._lock:
            return self._store.pop(ref, None) is not None

    def revoke_world(self, world_id: str) -> int:
        with self._lock:
            refs = [r for r, s in self._store.items() if s["world_id"] == world_id]
            for r in refs:
                del self._store[r]
            return len(refs)
