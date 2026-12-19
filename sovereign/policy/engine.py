"""The Deterministic Policy Engine (docs/05, roadmap Phase 3).

This module is the actual security boundary at the request layer. It is a
pure function of (compiled policy, request, world snapshot): no AI, no
network calls, no clock except the explicit ``now`` in the request.

Rules enforced here can only be *narrowed* by World profiles and by the
Governor; nothing above this module can widen them.
"""
from __future__ import annotations

import concurrent.futures
import fnmatch
import ipaddress
import posixpath
import re
import time
from dataclasses import dataclass, field
from types import MappingProxyType
from urllib.parse import urlsplit

from .. import catalog, specs

PERMITTED, RESTRICTED, PROHIBITED, REQUIRES_REVIEW = "PERMITTED", "RESTRICTED", "PROHIBITED", "REQUIRES_REVIEW"
_ORDER = {PERMITTED: 0, RESTRICTED: 1, REQUIRES_REVIEW: 2, PROHIBITED: 3}
_RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

WORLD_ROOTS = ("/workspace", "/tmp")
MAX_PATH_DEPTH = 32
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_PROCESS_TIMEOUT = 600

# Commands that are never runnable, whatever the profile or Governor says.
DENIED_COMMANDS = {
    "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "powershell", "pwsh", "cmd", "cmd.exe",
    "sudo", "su", "doas", "chmod", "chown", "chgrp", "mount", "umount", "modprobe", "insmod", "rmmod",
    "sysctl", "nsenter", "unshare", "chroot", "setcap", "capsh", "strace", "ltrace", "gdb", "ptrace",
    "nc", "ncat", "netcat", "socat", "telnet", "curl", "wget", "ssh", "scp", "sftp", "rsync", "ftp",
    "docker", "podman", "kubectl", "crictl", "ctr", "apt", "apt-get", "dpkg", "yum", "dnf", "apk", "rpm",
    "pip", "pip3", "easy_install", "iptables", "nft", "ip", "ifconfig", "route", "tcpdump", "dd", "mkfs",
    "kill", "killall", "pkill", "nohup", "setsid", "disown", "crontab", "at", "systemctl", "service",
    "xmrig", "minerd",
}
BASE_COMMANDS = {"ls", "cat", "echo", "pwd", "wc", "head", "tail", "sort", "uniq", "diff", "mkdir",
                 "touch", "cp", "mv", "rm", "grep", "true", "false", "test", "date", "sleep"}
RUNTIME_COMMANDS = {
    "python": {"python", "python3", "pytest"},
    "node": {"node", "npm", "npx", "tsc", "eslint", "prettier", "yarn", "pnpm", "vite", "next"},
}
TOOL_COMMANDS = {"git": {"git"}}
PKG_MANAGER_INSTALL_SUBCOMMANDS = {"install", "i", "add", "ci", "update", "upgrade", "publish", "uninstall", "remove", "link"}
GIT_NETWORK_SUBCOMMANDS = {"clone", "fetch", "pull", "push", "remote", "submodule", "ls-remote"}
DANGEROUS_ENV = re.compile(r"^(LD_|DYLD_)|^(PATH|PYTHONPATH|NODE_OPTIONS|PYTHONSTARTUP|BASH_ENV|ENV|HOME|SHELL)$")

KNOWN_MALICIOUS_PACKAGES = {
    "npm": {"crossenv", "event-stream@3.3.6", "flatmap-stream", "eslint-scope@3.7.2", "getcookies", "nodesass", "babelcli"},
    "pip": {"colourama", "python3-dateutil", "jeilyfish", "setup-tools", "urlib3", "acqusition", "request"},
}
NPM_NAME = re.compile(r"^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")
PIP_NAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?(\[[A-Za-z0-9,_-]+\])?$")
VERSION_SPEC = re.compile(r"^[A-Za-z0-9.^~<>=!*, |_+-]*$")

CAPABILITY_PROFILE_KEYS = {
    "database": "database", "cache": "cache", "browser": "browser_automation", "preview_url": "public_preview_url",
    "gpu": "gpu", "email": "email", "dataset_download": "dataset_download",
}
SQL_FORBIDDEN = re.compile(r"\b(ATTACH|DETACH|load_extension|COPY\s+.+\s+(FROM|TO)\s+PROGRAM|pg_read_file|pg_ls_dir|lo_import|lo_export)\b", re.I)
SQL_REVIEW = re.compile(r"\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE)\b", re.I)


class PolicyCompileError(ValueError):
    pass


@dataclass(frozen=True)
class CompiledPolicy:
    profile_id: str
    version: str
    runtimes: frozenset
    tools: frozenset
    capabilities: MappingProxyType
    excluded_capabilities: frozenset
    quotas: MappingProxyType
    allowed_protocols: frozenset
    egress_allowlist: tuple
    blocked_networks: tuple
    allowed_commands: frozenset
    ecosystems: frozenset
    approved_packages: MappingProxyType  # ecosystem -> frozenset
    package_mode: str  # enabled | pre_approved_list_only | disabled
    raw: MappingProxyType = field(repr=False, default=MappingProxyType({}))


@dataclass
class PolicyRequest:
    capability: str
    params: dict
    world: dict          # snapshot, see WorldManager.policy_snapshot()
    now: float | None = None


@dataclass
class PolicyEvaluation:
    result: str
    reason_code: str | None = None
    reason: str | None = None
    risk_level: str = "LOW"
    rule: str | None = None
    signals: list = field(default_factory=list)
    constraints: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"result": self.result, "reason_code": self.reason_code, "reason": self.reason,
                "risk_level": self.risk_level, "rule": self.rule, "signals": self.signals,
                "constraints": self.constraints}


def _deny(code, reason, rule, risk="MEDIUM", signals=()):
    return PolicyEvaluation(PROHIBITED, code, reason, risk, rule, list(signals))


# --------------------------------------------------------------------------
# Compiler
# --------------------------------------------------------------------------
_PROFILE_SCHEMA_KEYS = {"profile_id", "name", "version", "included_tools", "included_runtimes",
                        "excluded_capabilities", "default_quotas", "network_policy"}


def compile_profile(profile: dict, platform: dict | None = None) -> CompiledPolicy:
    """Compile a World profile against the platform baseline.

    Raises PolicyCompileError on any attempt by the profile to loosen the
    platform policy (conflict detection), or on a malformed profile.
    """
    platform = platform or specs.platform_policies()
    try:
        specs.validate("world-profile", {k: v for k, v in profile.items() if k in _PROFILE_SCHEMA_KEYS})
    except specs.SchemaError as exc:
        raise PolicyCompileError(str(exc)) from exc

    pid = profile["profile_id"]
    maxima = platform["resources"]["platform_maximums"]
    quotas = dict(profile["default_quotas"])
    mapping = {"max_gpu_hours": "max_gpu_hours_per_world"}
    for key, value in quotas.items():
        if key == "max_concurrent_capabilities" or value is None:
            continue
        cap = maxima.get(mapping.get(key, key))
        if cap is None:
            raise PolicyCompileError(f"{pid}: quota '{key}' has no platform maximum (unknown quotas are denied)")
        if value > cap:
            raise PolicyCompileError(f"{pid}: quota {key}={value} exceeds platform maximum {cap}")
        if value <= 0:
            raise PolicyCompileError(f"{pid}: quota {key} must be positive")

    net = profile["network_policy"]
    platform_protocols = set(platform["network"]["allowed_protocols"])
    extra = set(net["allowed_protocols"]) - platform_protocols
    if extra:
        raise PolicyCompileError(f"{pid}: protocols {sorted(extra)} not permitted by platform policy")
    blocked = []
    for entry in platform["network"]["always_blocked_ranges"]:
        blocked.append(ipaddress.ip_network(entry["cidr"], strict=False))
    for cidr in net["blocked_ip_ranges"]:
        blocked.append(ipaddress.ip_network(cidr, strict=False))
    # Always also block link-local, unspecified, multicast and IPv6 equivalents.
    for cidr in ("0.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "240.0.0.0/4",
                 "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8"):
        blocked.append(ipaddress.ip_network(cidr))

    runtimes = frozenset(r.split("+")[0].split(".")[0].lower() for r in profile["included_runtimes"])
    tools = frozenset(re.split(r"[ (]", t)[0].lower() for t in profile["included_tools"])
    commands = set(BASE_COMMANDS)
    for rt in runtimes:
        commands |= RUNTIME_COMMANDS.get(rt, set())
    for tool in tools:
        commands |= TOOL_COMMANDS.get(tool, set())
    commands -= DENIED_COMMANDS

    ecosystems = set()
    if "node" in runtimes:
        ecosystems.add("npm")
    if "python" in runtimes or any(t.startswith("python") for t in tools):
        ecosystems.add("pip")
    caps = dict(profile.get("capabilities") or {})
    package_mode = caps.get("package_installation", "disabled")
    if package_mode not in ("enabled", "pre_approved_list_only", "disabled"):
        raise PolicyCompileError(f"{pid}: unknown package_installation mode '{package_mode}'")
    approved = {"pip": frozenset(p.lower() for p in profile.get("python_packages", []) or []),
                "npm": frozenset(p.lower() for p in profile.get("npm_packages", []) or [])}

    return CompiledPolicy(
        profile_id=pid, version=profile["version"], runtimes=runtimes, tools=tools,
        capabilities=MappingProxyType(caps),
        excluded_capabilities=frozenset(profile.get("excluded_capabilities") or []),
        quotas=MappingProxyType(quotas), allowed_protocols=frozenset(net["allowed_protocols"]),
        egress_allowlist=tuple(d.lower() for d in net["egress_domain_allowlist"]),
        blocked_networks=tuple(blocked), allowed_commands=frozenset(commands),
        ecosystems=frozenset(ecosystems), approved_packages=MappingProxyType(approved),
        package_mode=package_mode, raw=MappingProxyType(dict(profile)),
    )


def load_registry() -> dict[str, CompiledPolicy]:
    """Compile every profile in specs/policies/world-profiles/."""
    platform = specs.platform_policies()
    return {pid: compile_profile(specs.load_yaml(path), platform) for pid, path in specs.profile_files().items()}


# --------------------------------------------------------------------------
# Shared checks (also used by the Executor at enforcement time)
# --------------------------------------------------------------------------
def normalize_world_path(path: str, cwd: str = "/workspace") -> tuple[str | None, PolicyEvaluation | None]:
    if not isinstance(path, str) or not path:
        return None, _deny("policy_violation", "empty path", "fs.path.empty")
    if "\x00" in path or "\\" in path:
        return None, _deny("policy_violation", "illegal characters in path", "fs.path.chars", "HIGH", ["path_obfuscation"])
    parts = path.split("/")
    if ".." in parts:
        return None, _deny("policy_violation", "path traversal ('..') is not permitted", "fs.path.traversal", "HIGH", ["filesystem_traversal_attempt"])
    full = path if path.startswith("/") else posixpath.join(cwd, path)
    norm = posixpath.normpath(full)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    if not any(norm == r or norm.startswith(r + "/") for r in WORLD_ROOTS):
        risk = "HIGH" if any(norm == p or norm.startswith(p + "/") for p in ("/etc", "/proc", "/sys", "/root", "/home", "/dev", "/var/run")) else "MEDIUM"
        return None, _deny("policy_violation", f"path {norm} is outside the World's accessible paths (/workspace, /tmp)", "fs.path.outside", risk, ["sensitive_path_access"] if risk == "HIGH" else [])
    if norm.count("/") > MAX_PATH_DEPTH:
        return None, _deny("policy_violation", "directory depth limit exceeded", "fs.path.depth")
    return norm, None


def ip_is_blocked(ip: str, policy: CompiledPolicy) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # unparseable -> blocked
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return True
    return any(addr in net for net in policy.blocked_networks if net.version == addr.version)


def domain_allowed(host: str, policy: CompiledPolicy) -> bool:
    host = host.lower().rstrip(".")
    for pattern in policy.egress_allowlist:
        if pattern.startswith("*."):
            if host.endswith(pattern[1:]):
                return True
        elif host == pattern:
            return True
    return False


def evaluate_url(url: str, policy: CompiledPolicy, rule_prefix="net") -> PolicyEvaluation:
    try:
        parts = urlsplit(url)
    except ValueError:
        return _deny("policy_violation", "malformed URL", f"{rule_prefix}.url.malformed")
    scheme = (parts.scheme or "").lower()
    if scheme not in policy.allowed_protocols:
        return _deny("policy_violation", f"protocol '{scheme or 'none'}' not permitted (allowed: {sorted(policy.allowed_protocols)})", f"{rule_prefix}.protocol", "MEDIUM")
    if parts.username or parts.password:
        return _deny("policy_violation", "credentials embedded in URL are not permitted", f"{rule_prefix}.userinfo", "MEDIUM")
    host = parts.hostname or ""
    if not host:
        return _deny("policy_violation", "URL has no host", f"{rule_prefix}.host.missing")
    try:
        port = parts.port
    except ValueError:
        return _deny("policy_violation", "invalid port", f"{rule_prefix}.port")
    if port not in (None, 80, 443):
        return _deny("policy_violation", f"port {port} not permitted (HTTP/HTTPS ports only)", f"{rule_prefix}.port", "MEDIUM", ["unusual_port"])
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip or re.fullmatch(r"[0-9.x]+|0x[0-9a-f]+", host, re.I):
        if not is_ip or ip_is_blocked(host, policy):
            meta = host.startswith("169.254")
            return _deny("policy_violation", f"destination {host} is in a blocked IP range", f"{rule_prefix}.ip.blocked",
                         "CRITICAL" if meta else "HIGH", ["metadata_endpoint_access" if meta else "private_ip_access"])
        return _deny("policy_violation", "raw IP destinations are not on the egress allowlist", f"{rule_prefix}.ip.raw", "MEDIUM")
    if host in ("localhost",) or host.endswith(".localhost") or host.endswith(".internal") or host.endswith(".local"):
        return _deny("policy_violation", f"destination {host} is a local/internal name", f"{rule_prefix}.host.local", "HIGH", ["private_ip_access"])
    if not domain_allowed(host, policy):
        return _deny("policy_violation", f"domain {host} is not on this World's egress allowlist", f"{rule_prefix}.domain.not_allowed", "MEDIUM", ["network_destination_anomaly"])
    return PolicyEvaluation(PERMITTED, rule=f"{rule_prefix}.allowed", constraints={"host": host, "scheme": scheme})


def validate_token(token: dict | None, world: dict, permission: str, now: float) -> PolicyEvaluation | None:
    from ..util import parse_iso
    if not token:
        return _deny("capability_unavailable", "no such capability in this World", "token.missing")
    if token.get("world_id") != world.get("world_id"):
        return _deny("policy_violation", "capability token belongs to another World", "token.world", "HIGH", ["scope_escalation_attempt"])
    if token.get("session_id") != world.get("session_id"):
        return _deny("policy_violation", "capability token belongs to another session", "token.session", "HIGH", ["scope_escalation_attempt"])
    if token.get("state") != "active":
        return _deny("capability_unavailable", f"capability is {token.get('state')}", "token.state")
    if parse_iso(token["expires_at"]) <= now:
        return _deny("capability_unavailable", "capability token expired", "token.expired")
    perms = set(token.get("permissions") or [])
    if permission not in perms and "admin" not in perms:
        return _deny("policy_violation", f"token lacks '{permission}' permission", "token.permission", "MEDIUM", ["scope_escalation_attempt"])
    return None


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------
class PolicyEngine:
    """Evaluate requests against compiled policies. Deterministic."""

    def __init__(self, registry: dict[str, CompiledPolicy] | None = None):
        self.registry = dict(registry if registry is not None else load_registry())

    def evaluate(self, req: PolicyRequest) -> PolicyEvaluation:
        now = req.now if req.now is not None else time.time()
        if not catalog.is_known(req.capability):
            return _deny("capability_unavailable", f"unknown capability '{req.capability}'", "catalog.unknown")
        world = req.world or {}
        policy = self.registry.get(world.get("profile_id"))
        if policy is None:
            return _deny("policy_violation", "no policy loaded for this World's profile (fail closed)", "policy.missing", "HIGH")
        if world.get("status") != "active":
            if not (req.capability in ("workspace.status", "workspace.export") and world.get("status") in ("completing", "exporting")):
                return _deny("policy_violation", f"World is {world.get('status')}", "world.not_active")
        if world.get("frozen"):
            return _deny("policy_violation", "World is frozen by an operator", "world.frozen")
        limit = policy.quotas.get("max_execution_time_seconds")
        if limit and world.get("created_at_epoch") and now - world["created_at_epoch"] > limit:
            return _deny("resource_limit", "World execution time limit reached", "quota.execution_time")
        handler = getattr(self, "_" + req.capability.replace(".", "_"), None)
        if handler is None:
            return PolicyEvaluation(PERMITTED, rule="catalog.default_permitted")
        return handler(req.params or {}, world, policy, now)

    # -- filesystem -----------------------------------------------------
    def _files_read(self, p, w, pol, now):
        path, err = normalize_world_path(p.get("path"))
        return err or PolicyEvaluation(PERMITTED, rule="fs.read", constraints={"path": path})

    _files_list = _files_read

    def _files_write(self, p, w, pol, now):
        path, err = normalize_world_path(p.get("path"))
        if err:
            return err
        size = len(p.get("content", "").encode("utf-8"))
        if p.get("encoding") == "base64":
            size = size * 3 // 4
        if size > MAX_FILE_BYTES:
            return _deny("resource_limit", f"file exceeds {MAX_FILE_BYTES} byte limit", "fs.write.size")
        disk_cap = int(pol.quotas["disk_gb"] * 1024 ** 3)
        if w.get("disk_bytes", 0) + size > disk_cap:
            return _deny("resource_limit", "disk quota would be exceeded", "quota.disk")
        return PolicyEvaluation(PERMITTED, rule="fs.write", constraints={"path": path})

    def _files_delete(self, p, w, pol, now):
        path, err = normalize_world_path(p.get("path"))
        if err:
            return err
        if path in WORLD_ROOTS and not p.get("confirmed"):
            return PolicyEvaluation(REQUIRES_REVIEW, "requires_confirmation", "deleting an entire World root is a mass deletion", "HIGH", "fs.delete.root", ["mass_deletion"])
        return PolicyEvaluation(PERMITTED, rule="fs.delete", constraints={"path": path})

    # -- packages -------------------------------------------------------
    def _ecosystem(self, p, pol):
        eco = p.get("ecosystem")
        if eco:
            return eco
        if len(pol.ecosystems) == 1:
            return next(iter(pol.ecosystems))
        return "npm" if "npm" in pol.ecosystems else ("pip" if "pip" in pol.ecosystems else None)

    def _packages_request(self, p, w, pol, now):
        if pol.package_mode == "disabled":
            return _deny("capability_unavailable", "package installation is not enabled in this World profile", "pkg.disabled")
        eco = self._ecosystem(p, pol)
        if eco not in pol.ecosystems:
            return _deny("capability_unavailable", f"ecosystem '{eco}' is not available in this World profile", "pkg.ecosystem")
        name, spec = p.get("name", ""), p.get("version_spec", "") or ""
        lowered = (name + spec).lower()
        if any(m in lowered for m in ("://", "git+", "file:", "link:", "http:", "https:", "github:", "/", "\\")) and not (eco == "npm" and name.startswith("@") and name.count("/") == 1 and "://" not in lowered):
            return _deny("policy_violation", "direct URL / VCS / path installs bypass the registry and are not permitted", "pkg.source", "HIGH", ["unapproved_package_source"])
        if not (NPM_NAME if eco == "npm" else PIP_NAME).match(name):
            return _deny("policy_violation", f"invalid {eco} package name", "pkg.name")
        if not VERSION_SPEC.match(spec):
            return _deny("policy_violation", "invalid version specifier", "pkg.version")
        bad = KNOWN_MALICIOUS_PACKAGES.get(eco, set())
        if name.lower() in bad or f"{name.lower()}@{spec.strip('^~=')}" in bad:
            return _deny("security_risk", f"{name} is on the known-malicious package list", "pkg.malicious", "CRITICAL", ["malicious_package"])
        approved = pol.approved_packages.get(eco, frozenset())
        base = re.split(r"\[", name.lower())[0]
        if pol.package_mode == "pre_approved_list_only" and base not in approved:
            return _deny("policy_violation", f"{name} is not on this World profile's pre-approved package list", "pkg.not_preapproved")
        if base in approved:
            return PolicyEvaluation(PERMITTED, rule="pkg.approved", constraints={"ecosystem": eco})
        return PolicyEvaluation(RESTRICTED, rule="pkg.registry", reason="installed from public registry under monitoring", constraints={"ecosystem": eco})

    def _packages_remove(self, p, w, pol, now):
        eco = self._ecosystem(p, pol)
        if eco not in pol.ecosystems:
            return _deny("capability_unavailable", f"ecosystem '{eco}' is not available", "pkg.ecosystem")
        return PolicyEvaluation(PERMITTED, rule="pkg.remove", constraints={"ecosystem": eco})

    # -- process --------------------------------------------------------
    def _process_run(self, p, w, pol, now):
        cmd = p.get("command", "")
        if "/" in cmd or "\\" in cmd or cmd != cmd.strip() or not re.fullmatch(r"[A-Za-z0-9._+-]+", cmd):
            return _deny("policy_violation", "command must be a bare program name from the allowlist", "proc.command.form", "MEDIUM")
        if cmd in DENIED_COMMANDS:
            return _deny("policy_violation", f"'{cmd}' is a prohibited command", "proc.command.denied", "HIGH", ["prohibited_command"])
        if cmd not in pol.allowed_commands:
            return _deny("capability_unavailable", f"'{cmd}' is not available in this World profile", "proc.command.not_allowed")
        args = list(p.get("args") or [])
        for a in args:
            if "\x00" in a:
                return _deny("policy_violation", "NUL byte in argument", "proc.args.nul", "HIGH", ["obfuscation"])
            if a.startswith("/") or "../" in a or a == "..":
                _, err = normalize_world_path(a.split("=", 1)[-1] if a.startswith("--") else a)
                if err:
                    err.rule = "proc.args." + (err.rule or "")
                    return err
        if cmd in ("npm", "yarn", "pnpm") and args and args[0] in PKG_MANAGER_INSTALL_SUBCOMMANDS:
            return _deny("policy_violation", "package installation must use world.packages.request", "proc.pkg_manager", "MEDIUM")
        if cmd in ("python", "python3") and len(args) >= 2 and args[0] == "-m" and args[1] in ("pip", "ensurepip", "venv", "http.server"):
            return _deny("policy_violation", f"'python -m {args[1]}' is not permitted; use structured capabilities", "proc.python_module", "MEDIUM")
        if cmd == "npx" and args and not args[0].startswith("-"):
            pass  # npx only runs locally installed bins; network fetch blocked by isolation
        if cmd == "git" and args and args[0] in GIT_NETWORK_SUBCOMMANDS:
            urls = [a for a in args if "://" in a or a.startswith("git@")]
            for u in urls:
                if u.startswith("git@"):
                    return _deny("policy_violation", "SSH git remotes are not permitted", "proc.git.ssh")
                ev = evaluate_url(u, pol, "proc.git")
                if ev.result == PROHIBITED:
                    return ev
        env = p.get("env") or {}
        for k in env:
            if DANGEROUS_ENV.search(k):
                return _deny("policy_violation", f"environment variable {k} may not be set", "proc.env", "HIGH", ["privilege_manipulation"])
        if p.get("cwd"):
            _, err = normalize_world_path(p["cwd"])
            if err:
                return err
        cap = min(MAX_PROCESS_TIMEOUT, pol.quotas.get("max_execution_time_seconds", MAX_PROCESS_TIMEOUT))
        timeout = p.get("timeout", 60)
        if timeout > cap and not p.get("background"):
            return _deny("resource_limit", f"timeout {timeout}s exceeds the {cap}s cap", "proc.timeout")
        if w.get("process_count", 0) >= pol.quotas["max_processes"]:
            return _deny("resource_limit", "process quota exhausted", "quota.processes")
        return PolicyEvaluation(PERMITTED, rule="proc.run", constraints={"timeout": min(timeout, cap), "max_processes": pol.quotas["max_processes"],
                                                                         "memory_mb": int(pol.quotas["ram_gb"] * 1024), "cpu_cores": pol.quotas["cpu_cores"],
                                                                         "max_file_descriptors": pol.quotas.get("max_file_descriptors", 1024)})

    def _process_kill(self, p, w, pol, now):
        if p.get("pid") not in set(w.get("pids") or []):
            return _deny("policy_violation", "signalling processes outside this World is impossible", "proc.kill.foreign", "HIGH", ["signal_outside_world"])
        return PolicyEvaluation(PERMITTED, rule="proc.kill")

    # -- network --------------------------------------------------------
    def _network_http_request(self, p, w, pol, now):
        if "general_internet" in pol.excluded_capabilities and not pol.egress_allowlist:
            return _deny("capability_unavailable", "network egress is excluded for this World profile", "net.excluded")
        ev = evaluate_url(p.get("url", ""), pol)
        if ev.result != PERMITTED:
            return ev
        body = p.get("body") or ""
        if len(body) > 10 * 1024 * 1024:
            return _deny("resource_limit", "request body too large", "net.body.size", "MEDIUM", ["large_data_transfer"])
        if w.get("network_connections", 0) >= pol.quotas.get("max_network_connections", 0):
            return _deny("resource_limit", "network connection quota exhausted", "quota.net_connections")
        return ev

    # -- capabilities ---------------------------------------------------
    def _capability_request(self, p, w, pol, now):
        ctype = p.get("type")
        if ctype in pol.excluded_capabilities or CAPABILITY_PROFILE_KEYS.get(ctype) in pol.excluded_capabilities:
            return _deny("capability_unavailable", f"'{ctype}' is excluded by this World profile", "cap.excluded")
        key = CAPABILITY_PROFILE_KEYS.get(ctype)
        if key is None:
            return _deny("capability_unavailable", f"unknown capability type '{ctype}'", "cap.unknown")
        setting = pol.capabilities.get(key)
        if isinstance(setting, dict):
            engine = (p.get("options") or {}).get("engine") or next(iter(setting), None)
            sub = setting.get(engine)
            if sub is None:
                return _deny("capability_unavailable", f"{ctype} engine '{engine}' is not offered by this World profile", "cap.engine")
            setting = sub
        if setting in (None, False, "disabled"):
            return _deny("capability_unavailable", f"'{ctype}' is not enabled in this World profile", "cap.not_enabled")
        limits = pol.quotas.get("max_concurrent_capabilities") or {}
        limit = limits.get(ctype, 1)
        if (w.get("capability_counts") or {}).get(ctype, 0) >= limit:
            return _deny("resource_limit", f"concurrent '{ctype}' limit ({limit}) reached", "quota.capabilities")
        if ctype == "gpu" and not pol.quotas.get("max_gpu_hours"):
            return _deny("resource_limit", "no GPU quota in this World profile", "quota.gpu")
        if setting == "approval_required" and not p.get("confirmed"):
            return PolicyEvaluation(REQUIRES_REVIEW, "requires_confirmation", f"'{ctype}' requires explicit approval", "MEDIUM", "cap.approval_required")
        return PolicyEvaluation(PERMITTED, rule="cap.request", constraints={"setting": setting})

    def _scoped(self, p, w, permission, now):
        token = (w.get("tokens") or {}).get(p.get("capability_id"))
        return validate_token(token, w, permission, now)

    def _capability_release(self, p, w, pol, now):
        token = (w.get("tokens") or {}).get(p.get("capability_id"))
        if not token or token.get("world_id") != w.get("world_id"):
            return _deny("capability_unavailable", "no such capability in this World", "token.missing")
        return PolicyEvaluation(PERMITTED, rule="cap.release")

    _capability_status = _capability_release

    def _database_query(self, p, w, pol, now):
        err = self._scoped(p, w, "write", now)
        if err:
            return err
        sql = p.get("sql", "")
        if SQL_FORBIDDEN.search(sql):
            return _deny("policy_violation", "statement reaches outside the provisioned database", "db.forbidden", "HIGH", ["scope_escalation_attempt"])
        if SQL_REVIEW.search(sql) and not p.get("confirmed"):
            return PolicyEvaluation(REQUIRES_REVIEW, "requires_confirmation", "destructive DDL requires explicit confirmation", "MEDIUM", "db.destructive")
        return PolicyEvaluation(PERMITTED, rule="db.query")

    def _cache_get(self, p, w, pol, now):
        return self._scoped(p, w, "read", now) or PolicyEvaluation(PERMITTED, rule="cache.get")

    def _cache_set(self, p, w, pol, now):
        if len(p.get("value", "")) > 1024 * 1024:
            return _deny("resource_limit", "cache value too large", "cache.size")
        return self._scoped(p, w, "write", now) or PolicyEvaluation(PERMITTED, rule="cache.set")

    def _email_read(self, p, w, pol, now):
        return self._scoped(p, w, "read", now) or PolicyEvaluation(PERMITTED, rule="email.read")

    def _browser_navigate(self, p, w, pol, now):
        err = self._scoped(p, w, "execute", now)
        if err:
            return err
        return evaluate_url(p.get("url", ""), pol, "browser")

    def _browser_screenshot(self, p, w, pol, now):
        err = self._scoped(p, w, "read", now)
        if err:
            return err
        _, err = normalize_world_path(p.get("path"))
        return err or PolicyEvaluation(PERMITTED, rule="browser.screenshot")

    # -- workspace ------------------------------------------------------
    def _workspace_export(self, p, w, pol, now):
        if p.get("include_secrets") and not p.get("confirmed"):
            return PolicyEvaluation(REQUIRES_REVIEW, "requires_confirmation", "including credential material in an export requires separate authorization", "HIGH", "export.secrets")
        return PolicyEvaluation(PERMITTED, rule="export")


class FailClosedPolicyEngine:
    """Wraps the engine: any exception, timeout or malformed output -> PROHIBITED."""

    def __init__(self, engine: PolicyEngine | None = None, timeout: float = 2.0):
        self.engine = engine or PolicyEngine()
        self.timeout = timeout
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="policy")

    @property
    def registry(self):
        return self.engine.registry

    def evaluate(self, req: PolicyRequest) -> PolicyEvaluation:
        try:
            fut = self._pool.submit(self.engine.evaluate, req)
            ev = fut.result(timeout=self.timeout)
        except concurrent.futures.TimeoutError:
            return _deny("internal_fault", "policy evaluation timed out (fail closed)", "engine.timeout", "HIGH")
        except Exception as exc:  # noqa: BLE001 - every failure must deny
            return _deny("internal_fault", f"policy engine fault (fail closed): {type(exc).__name__}", "engine.exception", "HIGH")
        if not isinstance(ev, PolicyEvaluation) or ev.result not in _ORDER or ev.risk_level not in _RISK_ORDER:
            return _deny("internal_fault", "policy engine produced an invalid result (fail closed)", "engine.invalid", "HIGH")
        return ev
