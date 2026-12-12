"""Governor contracts: structured input, structured verdict, validation.

The Governor never receives secret values (credential refs only) and never
executes anything. Its output is a structured verdict plus an execution plan
that the pipeline re-checks against the Policy Engine before the Executor
runs it.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

GOVERNOR_RESULTS = ("ALIGNED", "SUSPICIOUS", "DEVIANT", "UNKNOWN")
DECISIONS = ("ALLOW", "DENY", "WARN_AND_ALLOW", "REQUIRE_CONFIRMATION", "SANDBOX_EXECUTION", "DEFER_TO_POLICY")
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
REASON_CODES = (None, "policy_violation", "mission_misalignment", "security_risk", "resource_limit",
                "capability_unavailable", "requires_confirmation", "prompt_injection", "malicious_pattern", "contradiction")
RESTRICTIVENESS = {"ALLOW": 0, "DEFER_TO_POLICY": 0, "WARN_AND_ALLOW": 1, "SANDBOX_EXECUTION": 2, "REQUIRE_CONFIRMATION": 3, "DENY": 4}
RISK_ORDER = {r: i for i, r in enumerate(RISKS)}

VERDICT_JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "governor_result": {"type": "string", "enum": list(GOVERNOR_RESULTS)},
        "decision": {"type": "string", "enum": [d for d in DECISIONS if d != "DEFER_TO_POLICY"] + ["DEFER_TO_POLICY"]},
        "reason_code": {"type": ["string", "null"], "enum": list(REASON_CODES)},
        "reason": {"type": "string"},
        "risk_level": {"type": "string", "enum": list(RISKS)},
        "signals": {"type": "array", "items": {"type": "string"}},
        "terminate_session": {"type": "boolean"},
    },
    "required": ["governor_result", "decision", "reason_code", "reason", "risk_level", "signals", "terminate_session"],
    "additionalProperties": False,
}


class InvalidVerdict(ValueError):
    pass


@dataclass
class GovernorInput:
    request_id: str
    capability: str
    params: dict
    policy: dict                 # PolicyEvaluation.to_dict()
    mission: dict                # MissionDeclaration
    world_state: dict            # redacted WorldState summary
    behavior: dict               # session-scoped behavioral profile

    def to_dict(self):
        return asdict(self)


@dataclass
class GovernorVerdict:
    governor_result: str
    decision: str
    reason_code: str | None = None
    reason: str = ""
    risk_level: str = "LOW"
    signals: list = field(default_factory=list)
    terminate_session: bool = False
    plan: dict | None = None     # {"capability":..., "params":..., "sandbox": bool, "monitoring": "standard"|"enhanced", "skip": reason?}
    source: str = ""

    def to_dict(self):
        return asdict(self)

    @classmethod
    def parse(cls, data: dict, source: str = "") -> "GovernorVerdict":
        """Strict validation. Anything ambiguous is rejected (docs/04 'Invalid response')."""
        if not isinstance(data, dict):
            raise InvalidVerdict("verdict is not an object")
        if data.get("governor_result") not in GOVERNOR_RESULTS:
            raise InvalidVerdict("bad governor_result")
        if data.get("decision") not in DECISIONS:
            raise InvalidVerdict("bad decision")
        if data.get("risk_level", "LOW") not in RISKS:
            raise InvalidVerdict("bad risk_level")
        if data.get("reason_code") not in REASON_CODES:
            raise InvalidVerdict("bad reason_code")
        if not isinstance(data.get("signals", []), list) or not isinstance(data.get("terminate_session", False), bool):
            raise InvalidVerdict("bad signals/terminate_session")
        if data["decision"] in ("ALLOW", "WARN_AND_ALLOW", "SANDBOX_EXECUTION") and data["governor_result"] == "DEVIANT":
            raise InvalidVerdict("contradictory verdict: DEVIANT but permissive decision")
        plan = data.get("plan")
        if plan is not None and not isinstance(plan, dict):
            raise InvalidVerdict("bad plan")
        return cls(governor_result=data["governor_result"], decision=data["decision"], reason_code=data.get("reason_code"),
                   reason=str(data.get("reason", ""))[:1000], risk_level=data.get("risk_level", "LOW"),
                   signals=[str(s)[:100] for s in data.get("signals", [])][:20],
                   terminate_session=data.get("terminate_session", False), plan=plan, source=source)


class Governor:
    name = "abstract"

    def decide(self, gi: GovernorInput) -> GovernorVerdict:  # pragma: no cover - interface
        raise NotImplementedError


def default_plan(gi: GovernorInput, **extra) -> dict:
    return {"capability": gi.capability, "params": dict(gi.params), "sandbox": False, "monitoring": "standard", **extra}
