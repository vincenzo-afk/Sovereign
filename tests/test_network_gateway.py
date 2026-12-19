"""The egress gateway re-checks every resolved address (DNS rebinding)."""
import socket

import pytest

from sovereign.executor import ExecutionError


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "10.1.2.3", "::1", "192.168.0.10"])
def test_dns_rebinding_blocked(platform, react_session, ip):
    """registry.npmjs.org is allowlisted, but if it resolves to a private address the connection is refused."""
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    platform.executor.resolver = lambda host, port, proto=0: [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]
    r = platform.call(react_session["session_id"], "network.http_request", {"url": "https://registry.npmjs.org/lodash"})
    assert r["status"] == "error" and r["result"]["error"] == "policy_violation"
    assert "blocked" in r["result"]["message"]


def test_fetch_refuses_non_allowlisted_even_if_called_directly(platform, react_session):
    w = platform.worlds.get(react_session["world_id"])
    with pytest.raises(ExecutionError):
        platform.executor.fetch(w, "https://example.com/")
