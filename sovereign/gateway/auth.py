"""Agent API keys: generation, validation, rotation, revocation.

Keys look like ``sk_sov_<key_id>_<secret>``; only a SHA-256 of the secret is
stored. Rotation keeps the previous key valid for a grace period.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

from ..util import now_iso


class KeyStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._data = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {"keys": {}}

    def _save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._data, indent=1), encoding="utf-8")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    @staticmethod
    def _h(secret: str) -> str:
        return hashlib.sha256(secret.encode()).hexdigest()

    def create(self, agent_id: str, ttl_days: float | None = None, tenant_id: str = "default") -> str:
        key_id = secrets.token_hex(6)
        secret = secrets.token_urlsafe(32)
        with self._lock:
            self._data["keys"][key_id] = {"agent_id": agent_id, "tenant_id": tenant_id, "hash": self._h(secret), "created_at": now_iso(),
                                          "expires": time.time() + ttl_days * 86400 if ttl_days else None, "revoked": False}
            self._save()
        return f"sk_sov_{key_id}_{secret}"

    def authenticate(self, key: str | None) -> str | None:
        if not key or not key.startswith("sk_sov_"):
            return None
        try:
            _, _, key_id, secret = key.split("_", 3)
        except ValueError:
            return None
        rec = self._data["keys"].get(key_id)
        if not rec or rec["revoked"] or (rec["expires"] and rec["expires"] < time.time()):
            return None
        if not hmac.compare_digest(rec["hash"], self._h(secret)):
            return None
        return rec["agent_id"]

    def tenant_of(self, agent_id: str) -> str:
        """An agent belongs to one tenant: the tenant of its keys (``default`` for legacy keys)."""
        for rec in self._data["keys"].values():
            if rec["agent_id"] == agent_id:
                return rec.get("tenant_id", "default")
        return "default"

    def rotate(self, agent_id: str, grace_seconds: float = 3600) -> str:
        new = self.create(agent_id, tenant_id=self.tenant_of(agent_id))
        new_id = new.split("_")[2]
        with self._lock:
            for kid, rec in self._data["keys"].items():
                if rec["agent_id"] == agent_id and kid != new_id and not rec["revoked"]:
                    exp = time.time() + grace_seconds
                    rec["expires"] = min(rec["expires"] or exp, exp)
            self._save()
        return new

    def revoke(self, agent_id: str | None = None, key_id: str | None = None) -> int:
        n = 0
        with self._lock:
            for kid, rec in self._data["keys"].items():
                if (key_id and kid == key_id) or (agent_id and rec["agent_id"] == agent_id):
                    if not rec["revoked"]:
                        rec["revoked"] = True
                        n += 1
            self._save()
        return n

    def list(self) -> list[dict]:
        return [{"key_id": k, **{f: v for f, v in r.items() if f != "hash"}} for k, r in self._data["keys"].items()]


def admin_token(data_dir: Path) -> str:
    p = Path(data_dir) / "keys" / "admin.token"
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.exists():
        p.write_text(secrets.token_urlsafe(32), encoding="utf-8")
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    return p.read_text(encoding="utf-8").strip()
