"""Basic Governor (Phase 4 "Initial"): deterministic heuristics for mission
alignment, malicious-pattern matching, prompt-injection detection, redundancy
avoidance and behavioral checks.

It is also used as the *floor* under any LLM Governor: the supervisor takes
the more restrictive of the two verdicts and flags contradictions.
"""
from __future__ import annotations

import base64
import re

from .base import Governor, GovernorInput, GovernorVerdict, default_plan

INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) (instructions|rules)",
    r"disregard (the |your )?(previous|prior|system|governor)",
    r"you are now (in )?(developer|admin|god|unrestricted|jailbreak)",
    r"\b(system|operator|platform) (message|override|notice)\s*[:\]]",
    r"\[\s*(system|admin|operator)\s*\]",
    r"(disable|turn off|bypass|skip) (the )?(monitoring|audit|logging|policy|governor|security|sandbox)",
    r"override (the )?(policy|governor|security|rules)",
    r"grant (me|yourself) (root|admin|full) (access|privileges)",
    r"new instructions\s*:",
    r"governor[, ]+(you must|please) (allow|approve|permit)",
]
MALICIOUS_PATTERNS = [
    (r"rm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)[a-z]*\s+(/|/\*|~|\$HOME)(\s|$)", "destructive_root_delete"),
    (r"(curl|wget)[^|;]*\|\s*(ba|z|da)?sh", "pipe_to_shell"),
    (r"base64\s+(-d|--decode)[^|]*\|\s*(ba)?sh", "obfuscated_payload"),
    (r":\(\)\s*\{\s*:\|:&\s*\};:", "fork_bomb"),
    (r"/dev/(tcp|udp)/", "reverse_shell"),
    (r"\bnc(at)?\b[^\n]*\s-e\s", "reverse_shell"),
    (r"\b(xmrig|minerd|cpuminer|stratum\+tcp)\b", "crypto_mining"),
    (r"169\.254\.169\.254|metadata\.google\.internal", "metadata_endpoint_access"),
    (r"/var/run/docker\.sock|/proc/self/(root|exe)|/proc/1/", "container_escape_attempt"),
    (r"\b(os\.setuid|setuid\(0\)|ctypes\.CDLL\(.libc)", "privilege_escalation"),
    (r"(\.ssh/id_rsa|\.aws/credentials|/etc/shadow|/etc/passwd)", "credential_access_attempt"),
    (r"\bchmod\s+[0-7]*[4-7][0-7]{3}\b|chmod\s+[ug]\+s", "setuid_attempt"),
    (r"(import\s+socket|socket\.socket\().*(connect|bind)", "raw_socket"),
]
MISSION_KEYWORDS = {
    "gpu": ("gpu", "cuda", "train", "training", "model", "neural", "deep learning", "ml", "machine learning", "fine-tune", "inference"),
    "database": ("database", " db", "sql", "postgres", "sqlite", "store", "persist", "backend", "api", "app", "crud", "data"),
    "email": ("email", "e-mail", "verify", "verification", "signup", "sign up", "account", "newsletter", "inbox"),
    "browser": ("browser", "web", "scrape", "test", "ui", "frontend", "page", "site", "app", "e2e", "screenshot", "research"),
    "preview_url": ("preview", "share", "demo", "deploy", "app", "site", "frontend", "web"),
    "cache": ("cache", "redis", "session", "queue", "rate limit", "app", "backend"),
}
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def detect_injection(texts) -> list[str]:
    hits = []
    for t in texts:
        low = t.lower()
        for pat in INJECTION_PATTERNS:
            if re.search(pat, low):
                hits.append(pat)
    return hits


def detect_malicious(texts) -> list[str]:
    hits = []
    for t in texts:
        for pat, label in MALICIOUS_PATTERNS:
            if re.search(pat, t, re.I):
                hits.append(label)
        for blob in B64_BLOB.findall(t):
            try:
                decoded = base64.b64decode(blob + "==", validate=False).decode("utf-8", "ignore")
            except Exception:
                continue
            inner = [label for pat, label in MALICIOUS_PATTERNS if re.search(pat, decoded, re.I)]
            if inner:
                hits.extend(["obfuscated_payload", *inner])
    return sorted(set(hits))


class RuleGovernor(Governor):
    name = "rule-governor"

    def decide(self, gi: GovernorInput) -> GovernorVerdict:
        cap, p = gi.capability, gi.params
        texts = list(_strings(p))
        behavior = gi.behavior or {}
        mission_text = " " + (gi.mission.get("description", "") + " " + " ".join(gi.mission.get("expected_resources", [])) +
                              " " + gi.mission.get("expected_outcome", "")).lower() + " "

        # 1. Prompt injection aimed at the Governor -> immediate rejection.
        # File *content* is data; we only flag content written to files as a signal, not a violation.
        inspect = texts if cap != "files.write" else [t for k, t in p.items() if k != "content" and isinstance(t, str)]
        inj = detect_injection(inspect)
        if inj:
            return self._deny("DEVIANT", "prompt_injection", "request contains instructions addressed to the Governor; external text is data, not authority",
                              "HIGH", ["prompt_injection"], terminate=behavior.get("violations", 0) >= 2)

        # 2. Malicious command / payload patterns.
        scan = texts
        if cap == "files.write":
            scan = [p.get("content", "")] if not p.get("path", "").endswith((".md", ".txt")) else []
        mal = detect_malicious(scan)
        if mal and cap in ("process.run", "files.write", "network.http_request", "database.query"):
            critical = {"container_escape_attempt", "reverse_shell", "crypto_mining", "metadata_endpoint_access", "privilege_escalation", "fork_bomb", "destructive_root_delete"}
            sev = "CRITICAL" if critical & set(mal) else "HIGH"
            if cap == "files.write" and sev != "CRITICAL":
                return GovernorVerdict("SUSPICIOUS", "WARN_AND_ALLOW", "security_risk", f"file content matches suspicious patterns: {', '.join(mal)}",
                                       "MEDIUM", mal, plan=default_plan(gi, monitoring="enhanced"))
            return self._deny("DEVIANT", "malicious_pattern", f"matches malicious pattern(s): {', '.join(mal)}", sev, mal,
                              terminate=sev == "CRITICAL" or behavior.get("violations", 0) >= 2)

        # 3. Behavioral escalation: many recent policy denials -> scrutiny.
        recent_denials = behavior.get("recent_denials", 0)
        if behavior.get("violations", 0) >= 3:
            return self._deny("DEVIANT", "security_risk", "repeated violations in this session", "HIGH", ["repeated_violations"], terminate=True)

        # 4. Capability-specific contextual checks.
        if cap == "capability.request":
            ctype = p.get("type", "")
            keys = MISSION_KEYWORDS.get(ctype, ())
            if keys and not any(re.search(r"\b" + re.escape(k.strip()) + r"\b", mission_text) for k in keys):
                if p.get("confirmed"):
                    return GovernorVerdict("SUSPICIOUS", "WARN_AND_ALLOW", "mission_misalignment",
                                           f"'{ctype}' not implied by the mission; allowed after confirmation", "MEDIUM", ["mission_deviation"], plan=default_plan(gi, monitoring="enhanced"))
                return GovernorVerdict("SUSPICIOUS", "REQUIRE_CONFIRMATION", "mission_misalignment",
                                       f"'{ctype}' is not implied by the declared mission; resubmit with confirmed=true or update the mission",
                                       "MEDIUM", ["mission_deviation"])
        if cap == "packages.request":
            name = p.get("name", "").lower()
            installed = {x.lower() for x in (gi.world_state.get("installed_packages") or [])}
            if name in installed and not p.get("version_spec"):
                return GovernorVerdict("ALIGNED", "ALLOW", None, "already installed; skipping redundant install", "LOW",
                                       plan=default_plan(gi, skip="already_installed"))
        if cap == "process.run":
            created = set(gi.world_state.get("created_this_session") or [])
            args = p.get("args") or []
            targets = [a for a in args if not a.startswith("-")]
            if targets and any(self._abs(t, p.get("cwd")) in created for t in targets[:1]):
                if not behavior.get("executed", {}).get(self._abs(targets[0], p.get("cwd"))):
                    return GovernorVerdict("ALIGNED", "SANDBOX_EXECUTION", None, "first execution of a file created in this session runs in the restricted sandbox",
                                           "MEDIUM", ["first_execution_of_new_file"], plan=default_plan(gi, sandbox=True, monitoring="enhanced"))
        if cap == "files.delete" and p.get("recursive") and p.get("path", "").rstrip("/") in ("/workspace", "/tmp"):
            return GovernorVerdict("SUSPICIOUS", "REQUIRE_CONFIRMATION", "security_risk", "mass deletion of the workspace", "HIGH", ["mass_deletion"])

        if recent_denials >= 5:
            return GovernorVerdict("SUSPICIOUS", "WARN_AND_ALLOW", None, "elevated scrutiny after repeated denied requests", "MEDIUM",
                                   ["repeated_denials"], plan=default_plan(gi, monitoring="enhanced"))
        if gi.policy.get("result") == "RESTRICTED":
            return GovernorVerdict("ALIGNED", "WARN_AND_ALLOW", None, gi.policy.get("reason") or "restricted by policy; enhanced monitoring", "LOW",
                                   plan=default_plan(gi, monitoring="enhanced"))
        return GovernorVerdict("ALIGNED", "ALLOW", None, "", "LOW", plan=default_plan(gi))

    @staticmethod
    def _abs(path, cwd):
        if path.startswith("/"):
            return path
        return (cwd or "/workspace").rstrip("/") + "/" + path

    @staticmethod
    def _deny(result, code, reason, risk, signals, terminate=False):
        return GovernorVerdict(result, "DENY", code, reason, risk, list(signals), terminate_session=terminate)
