"""Phase 10: tenants, tenant quotas, and role-based admin tokens.

Tenants partition agents, Worlds, audit visibility and quotas. Admin tokens
carry a role (viewer < operator < admin) and a tenant scope ("*" = all).
Only SHA-256 hashes of tokens are stored.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path

from .util import now_iso

ROLES = {"viewer": 0, "operator": 1, "admin": 2}


class TenantQuotaExceeded(RuntimeError):
    pass


def _save(path: Path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class TenantRegistry:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.data = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {"tenants": {}}
        self.data["tenants"].setdefault("default", {"name": "default", "max_active_worlds": None, "created_at": now_iso()})

    def create(self, tenant_id: str, name: str | None = None, max_active_worlds: int | None = None) -> dict:
        if not tenant_id or not all(c.isalnum() or c in "-_" for c in tenant_id):
            raise ValueError("tenant id must be alphanumeric, '-' or '_'")
        with self._lock:
            rec = {"name": name or tenant_id, "max_active_worlds": max_active_worlds, "created_at": now_iso()}
            self.data["tenants"][tenant_id] = rec
            _save(self.path, self.data)
        return {"tenant_id": tenant_id, **rec}

    def set_quota(self, tenant_id: str, max_active_worlds: int | None):
        with self._lock:
            self.data["tenants"][tenant_id]["max_active_worlds"] = max_active_worlds
            _save(self.path, self.data)

    def get(self, tenant_id: str) -> dict:
        if tenant_id not in self.data["tenants"]:
            raise KeyError(f"unknown tenant {tenant_id!r}")
        return {"tenant_id": tenant_id, **self.data["tenants"][tenant_id]}

    def list(self) -> list[dict]:
        return [{"tenant_id": k, **v} for k, v in self.data["tenants"].items()]

    def check_admission(self, tenant_id: str, active_worlds: int):
        lim = self.get(tenant_id).get("max_active_worlds")
        if lim is not None and active_worlds >= lim:
            raise TenantQuotaExceeded(f"tenant {tenant_id!r} active World limit ({lim}) reached")


class AdminTokens:
    """Role-scoped operator tokens. The legacy keys/admin.token is accepted as admin on '*'."""

    def __init__(self, path: Path, legacy_token: str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.data = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {"tokens": {}}
        self.legacy = legacy_token

    @staticmethod
    def _h(s: str) -> str:
        return hashlib.sha256(s.encode()).hexdigest()

    def create(self, name: str, role: str, tenant: str = "*") -> str:
        if role not in ROLES:
            raise ValueError(f"role must be one of {sorted(ROLES)}")
        tid, secret = secrets.token_hex(6), secrets.token_urlsafe(32)
        with self._lock:
            self.data["tokens"][tid] = {"name": name, "role": role, "tenant": tenant, "hash": self._h(secret),
                                        "created_at": now_iso(), "revoked": False}
            _save(self.path, self.data)
        return f"adm_{tid}_{secret}"

    def revoke(self, token_id: str) -> bool:
        with self._lock:
            rec = self.data["tokens"].get(token_id)
            if not rec or rec["revoked"]:
                return False
            rec["revoked"] = True
            _save(self.path, self.data)
            return True

    def list(self) -> list[dict]:
        return [{"token_id": k, **{f: v for f, v in r.items() if f != "hash"}} for k, r in self.data["tokens"].items()]

    def authenticate(self, token: str | None) -> dict | None:
        if not token:
            return None
        if self.legacy and hmac.compare_digest(token, self.legacy):
            return {"name": "legacy-admin", "role": "admin", "tenant": "*"}
        if not token.startswith("adm_"):
            return None
        try:
            _, tid, secret = token.split("_", 2)
        except ValueError:
            return None
        rec = self.data["tokens"].get(tid)
        if not rec or rec["revoked"] or not hmac.compare_digest(rec["hash"], self._h(secret)):
            return None
        return {"name": rec["name"], "role": rec["role"], "tenant": rec["tenant"], "token_id": tid}


def allows(principal: dict, role: str, tenant: str | None = None) -> bool:
    if ROLES[principal["role"]] < ROLES[role]:
        return False
    return tenant is None or principal["tenant"] in ("*", tenant)
