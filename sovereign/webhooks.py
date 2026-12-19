"""Phase 10: webhook subscriptions and alert rules.

Audit events pass through alert rules; matches (and events whose type a
subscription lists) are delivered as HMAC-SHA256-signed JSON POSTs with
retries. Delivery runs on a background thread so the audit path never blocks.
Each delivery body carries no secret values: audit events are already redacted.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import queue
import secrets
import socket
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from .util import new_id, now_iso

ALERT_RULES = {
    "critical_risk": lambda e: e.get("risk_level") == "CRITICAL",
    "session_terminated": lambda e: e.get("event_type") == "session_termination",
    "governor_unavailable": lambda e: (e.get("contextual_information") or {}).get("governor_error_class") == "unavailable"
                                      or e.get("capability") == "governor.unavailable",
    "audit_integrity": lambda e: e.get("event_type") == "audit_integrity_failure",
    "auth_failure": lambda e: e.get("capability") == "gateway.authenticate" and e.get("policy_result") == "PROHIBITED",
}


def sign(secret: str, body: bytes, ts: str) -> str:
    return hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def validate_url(url: str, allow_insecure: bool = False):
    p = urlsplit(url)
    if p.scheme != "https" and not (allow_insecure and p.scheme == "http"):
        raise ValueError("webhook URL must be https")
    if not p.hostname:
        raise ValueError("webhook URL has no host")
    if allow_insecure:
        return
    for info in socket.getaddrinfo(p.hostname, p.port or 443, proto=socket.IPPROTO_TCP):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"webhook host resolves to non-public address {ip}")


class WebhookManager:
    def __init__(self, path: Path, audit=None, allow_insecure: bool | None = None, retries: int = 3, backoff: float = 1.0):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.data = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {"subs": {}}
        self.allow_insecure = allow_insecure if allow_insecure is not None else os.environ.get("SOVEREIGN_WEBHOOK_INSECURE") == "1"
        self.retries, self.backoff = retries, backoff
        self.deliveries: list[dict] = []
        self.q: queue.Queue = queue.Queue()
        self._lock = threading.Lock()
        self.tenant_of = lambda world_id: "default"
        threading.Thread(target=self._worker, daemon=True, name="webhooks").start()
        if audit is not None:
            audit.listeners.append(self.on_event)

    def _save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=1), encoding="utf-8")
        os.replace(tmp, self.path)

    def subscribe(self, url: str, *, events=(), alerts=tuple(ALERT_RULES), tenant: str = "*") -> dict:
        validate_url(url, self.allow_insecure)
        unknown = set(alerts) - set(ALERT_RULES)
        if unknown:
            raise ValueError(f"unknown alert rules {sorted(unknown)}")
        sid, secret = new_id("whk"), secrets.token_urlsafe(24)
        with self._lock:
            self.data["subs"][sid] = {"url": url, "events": list(events), "alerts": list(alerts), "tenant": tenant,
                                      "secret": secret, "created_at": now_iso(), "active": True}
            self._save()
        return {"subscription_id": sid, "secret": secret}

    def unsubscribe(self, sid: str) -> bool:
        with self._lock:
            ok = self.data["subs"].pop(sid, None) is not None
            self._save()
            return ok

    def list(self) -> list[dict]:
        return [{"subscription_id": k, **{f: v for f, v in s.items() if f != "secret"}} for k, s in self.data["subs"].items()]

    def on_event(self, event: dict):
        fired = [n for n, rule in ALERT_RULES.items() if rule(event)]
        if not fired and not any(event.get("event_type") in s["events"] for s in self.data["subs"].values()):
            return
        tenant = self.tenant_of(event.get("world_id"))
        for sid, s in list(self.data["subs"].items()):
            if not s["active"] or s["tenant"] not in ("*", tenant):
                continue
            alerts = [a for a in fired if a in s["alerts"]]
            if alerts or event.get("event_type") in s["events"]:
                self.q.put((sid, {"delivery_id": new_id("dlv"), "alerts": alerts, "tenant_id": tenant, "event": event}))

    def _worker(self):
        while True:
            sid, payload = self.q.get()
            try:
                self._deliver(sid, payload)
            finally:
                self.q.task_done()

    def _deliver(self, sid, payload):
        s = self.data["subs"].get(sid)
        if not s:
            return
        body = json.dumps(payload, default=str).encode()
        ts = str(int(time.time()))
        rec = {"delivery_id": payload["delivery_id"], "subscription_id": sid, "alerts": payload["alerts"], "attempts": 0, "ok": False}
        for attempt in range(self.retries):
            rec["attempts"] = attempt + 1
            try:
                req = urllib.request.Request(s["url"], data=body, method="POST", headers={
                    "Content-Type": "application/json", "X-Sovereign-Timestamp": ts,
                    "X-Sovereign-Signature": "sha256=" + sign(s["secret"], body, ts), "User-Agent": "sovereign-webhooks"})
                with urllib.request.urlopen(req, timeout=10) as r:
                    if 200 <= r.status < 300:
                        rec["ok"] = True
                        break
                    rec["error"] = f"HTTP {r.status}"
            except Exception as exc:
                rec["error"] = f"{type(exc).__name__}: {exc}"
            time.sleep(self.backoff * (2 ** attempt))
        with self._lock:
            self.deliveries.append(rec)
            self.deliveries = self.deliveries[-1000:]

    def flush(self, timeout: float = 10):
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.05)
