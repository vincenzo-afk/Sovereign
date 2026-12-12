"""Per-World egress gateway (roadmap Phase 9; network-policy.yaml
``routing.all_outbound_via: network_gateway_proxy``).

An HTTP forward proxy (absolute-URI HTTP + CONNECT for HTTPS) that a World's
processes are pointed at via HTTP(S)_PROXY. Every connection is:

* checked against the World's compiled network policy (protocol, port,
  domain allowlist, blocked ranges) - deterministic, no Governor involved;
* resolved once, every resolved address checked, then pinned (no DNS
  rebinding);
* bounded by ``max_network_connections`` (concurrent) and
  ``max_network_bandwidth_mbps`` (token-bucket shaping);
* audited as a ``network_request`` event (allowed and denied).

With the Docker backend the World has no other route out; with the local
dev backend processes *could* ignore the proxy (no kernel isolation).
"""
from __future__ import annotations

import select
import socket
import socketserver
import threading
import time
from urllib.parse import urlsplit

from .policy.engine import PROHIBITED, evaluate_url, ip_is_blocked

IDLE_TIMEOUT = 60


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class EgressGateway:
    def __init__(self, world, policy, audit, host="127.0.0.1", port=0, resolver=socket.getaddrinfo):
        self.world, self.policy, self.audit, self.resolver = world, policy, audit, resolver
        q = policy.quotas
        self.max_conns = int(q.get("max_network_connections", 10))
        self.rate = float(q.get("max_network_bandwidth_mbps", 10)) * 125_000  # bytes/s
        self.active = 0
        self.bytes_total = 0
        self._lock = threading.Lock()
        self._tokens, self._t = self.rate, time.monotonic()
        gw = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                gw._handle(self.connection, self.rfile)
        self.server = _Server((host, port), Handler)
        self.address = self.server.server_address
        threading.Thread(target=self.server.serve_forever, daemon=True, name=f"egress-{world.world_id[-6:]}").start()

    @property
    def proxy_url(self):
        return f"http://{self.address[0]}:{self.address[1]}"

    def env(self) -> dict:
        u = self.proxy_url
        return {"HTTP_PROXY": u, "HTTPS_PROXY": u, "http_proxy": u, "https_proxy": u, "NO_PROXY": "", "no_proxy": ""}

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    # -- shaping ----------------------------------------------------------
    def _throttle(self, n: int):
        while True:
            with self._lock:
                now = time.monotonic()
                self._tokens = min(self.rate, self._tokens + (now - self._t) * self.rate)
                self._t = now
                if self._tokens >= n or self._tokens >= self.rate:
                    self._tokens -= n
                    self.bytes_total += n
                    return
                wait = (n - self._tokens) / self.rate
            time.sleep(min(wait, 0.25))

    def _audit(self, url, decision, reason=None, ip=None, nbytes=0, risk="LOW", signals=()):
        w = self.world
        try:
            self.audit.emit(world_id=w.world_id, agent_id=w.agent_id, session_id=w.session_id, event_type="network_request",
                            capability="network.egress_proxy", policy_result="PERMITTED" if decision == "allowed" else "PROHIBITED",
                            risk_level=risk, behavioral_signals=list(signals), resources_consumed={"network_mb": round(nbytes / 1e6, 6)},
                            contextual_information={"stage": "egress", "source_capability": "world.process", "destination": url,
                                                    "destination_ip": ip, "decision": decision, "reason": reason, "bytes_transferred": nbytes})
        except Exception:
            pass

    # -- request handling ---------------------------------------------------
    def _reply(self, conn, code, msg):
        body = msg.encode()
        conn.sendall(f"HTTP/1.1 {code} {msg}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)

    def _check(self, url):
        ev = evaluate_url(url, self.policy, "egress")
        if ev.result == PROHIBITED:
            return None, ev.reason, ev.risk_level, ev.signals
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            ips = sorted({i[4][0] for i in self.resolver(parts.hostname, port, proto=socket.IPPROTO_TCP)})
        except socket.gaierror:
            return None, "DNS resolution failed", "LOW", []
        bad = [ip for ip in ips if ip_is_blocked(ip, self.policy)]
        if not ips or bad:
            return None, f"resolves to blocked address(es) {bad}", "HIGH", ["private_ip_access"]
        return (ips[0], port), None, "LOW", []

    def _handle(self, conn, rfile):
        conn.settimeout(IDLE_TIMEOUT)
        try:
            line = rfile.readline(8192).decode("latin-1").strip()
            headers = []
            while True:
                h = rfile.readline(8192)
                if h in (b"\r\n", b"\n", b""):
                    break
                headers.append(h)
            parts = line.split()
            if len(parts) != 3:
                return self._reply(conn, 400, "Bad Request")
            method, target, _ = parts
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                if port != "443":
                    self._audit(target, "denied", "CONNECT only to port 443", risk="MEDIUM", signals=["unusual_port"])
                    return self._reply(conn, 403, "Forbidden by World network policy")
                url = f"https://{host.strip('[]')}/"
            else:
                url = target
                if not url.lower().startswith("http://"):
                    return self._reply(conn, 400, "Absolute http:// URI required")
            with self._lock:
                if self.active >= self.max_conns:
                    self._audit(url, "denied", "connection quota exhausted", risk="MEDIUM")
                    return self._reply(conn, 429, "Connection limit reached")
                self.active += 1
            try:
                dest, reason, risk, sig = self._check(url)
                if dest is None:
                    self._audit(url, "denied", reason, risk=risk, signals=sig)
                    return self._reply(conn, 403, "Forbidden by World network policy")
                upstream = socket.create_connection(dest, timeout=15)
                if method == "CONNECT":
                    conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                else:
                    p = urlsplit(url)
                    path = (p.path or "/") + (f"?{p.query}" if p.query else "")
                    fwd = [h for h in headers if not h.lower().startswith((b"proxy-", b"connection"))]
                    upstream.sendall(f"{method} {path} HTTP/1.1\r\n".encode() + b"".join(fwd) + b"Connection: close\r\n\r\n")
                    buffered = rfile.peek(0) if hasattr(rfile, "peek") else b""
                    if buffered:
                        upstream.sendall(rfile.read(len(buffered)))
                n = self._pipe(conn, upstream)
                self._audit(url, "allowed", ip=dest[0], nbytes=n)
            finally:
                with self._lock:
                    self.active -= 1
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _pipe(self, a, b) -> int:
        total = 0
        socks = [a, b]
        try:
            while True:
                r, _, x = select.select(socks, [], socks, IDLE_TIMEOUT)
                if x or not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return total
                    self._throttle(len(data))
                    total += len(data)
                    (b if s is a else a).sendall(data)
        finally:
            b.close()
        return total
