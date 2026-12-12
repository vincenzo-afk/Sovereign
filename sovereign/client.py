"""Python SDK for agents: typed wrapper over the MCP JSON-RPC HTTP transport.

    from sovereign.client import SovereignClient
    c = SovereignClient("http://127.0.0.1:8700/mcp", api_key)
    s = c.open("Build a React todo app", world_profile_hint="react-development")
    c.files.write("/workspace/App.jsx", "...")
    c.packages.request("lodash", "^4.17.0")
"""
from __future__ import annotations

import itertools
import json
import time
import urllib.error
import urllib.request

from . import PROTOCOL_VERSION
from .util import new_id


class SovereignError(RuntimeError):
    def __init__(self, code, message, data=None):
        super().__init__(f"{code}: {message}")
        self.code, self.data = code, data


class _NS:
    def __init__(self, client, ns):
        self._c, self._ns = client, ns

    def __getattr__(self, name):
        return lambda **params: self._c.call(f"{self._ns}.{name}", params)


class SovereignClient:
    def __init__(self, url: str, api_key: str, retries: int = 3, timeout: float = 120):
        self.url, self.api_key, self.retries, self.timeout = url, api_key, retries, timeout
        self._ids = itertools.count(1)
        self.session_id = self.world_id = None

    def rpc(self, method: str, params: dict):
        body = json.dumps({"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params}).encode()
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json",
                                                                        "Authorization": f"Bearer {self.api_key}"})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    msg = json.loads(r.read())
            except urllib.error.HTTPError as e:
                msg = json.loads(e.read() or b"{}")
            if "error" in msg:
                err = msg["error"]
                if err["code"] == -32029 and attempt < self.retries:
                    time.sleep((err.get("data") or {}).get("retry_after", 0.5))
                    continue
                raise SovereignError(err["code"], err["message"], err.get("data"))
            return msg["result"]

    def open(self, description: str, **kw) -> dict:
        r = self.rpc("session.open", {"description": description, **kw})
        self.session_id, self.world_id = r["session_id"], r["world_id"]
        return r

    def close(self, export: bool = False) -> dict:
        return self.rpc("session.close", {"session_id": self.session_id, "export": export})

    def call(self, capability: str, params: dict | None = None) -> dict:
        return self.rpc(f"world.{capability}", {"protocol_version": PROTOCOL_VERSION, "session_id": self.session_id,
                                                "world_id": self.world_id, "request_id": new_id("req"), "params": params or {}})

    def __getattr__(self, ns):
        if ns in ("files", "packages", "process", "network", "capability", "database", "cache", "email", "browser", "mission", "workspace"):
            return _NS(self, ns)
        raise AttributeError(ns)
