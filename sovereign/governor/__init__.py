"""The Governor (docs/04). Imported only by the pipeline: the deterministic
layers (policy, world, audit, executor) never depend on this package."""
from .base import DECISIONS, GOVERNOR_RESULTS, Governor, GovernorInput, GovernorVerdict, InvalidVerdict
from .rules import RuleGovernor, detect_injection, detect_malicious
from .supervisor import GovernorOutcome, GovernorSupervisor, GovernorUnavailable, ProcessGovernor


def make_governor(kind: str | None = None):
    """kind: rules | process | groq | process-groq | none

    groq: primary SOVEREIGN_GOVERNOR_MODEL (default openai/gpt-oss-120b),
    fallback SOVEREIGN_GOVERNOR_FALLBACK_MODEL (default openai/gpt-oss-20b),
    with the deterministic rule Governor always underneath as a floor."""
    import os
    kind = (kind or os.environ.get("SOVEREIGN_GOVERNOR", "rules")).lower()
    if kind == "none":
        sup = GovernorSupervisor(primary=RuleGovernor())
        sup.kill()
        return sup
    if kind == "rules":
        return GovernorSupervisor(primary=RuleGovernor())
    if kind == "process":
        return GovernorSupervisor(primary=ProcessGovernor("rules"))
    if kind == "groq":
        from .groq_gov import DEFAULT_FALLBACK_MODEL, GroqGovernor
        fb = os.environ.get("SOVEREIGN_GOVERNOR_FALLBACK_MODEL", DEFAULT_FALLBACK_MODEL)
        return GovernorSupervisor(primary=GroqGovernor(), fallback=GroqGovernor(model=fb) if fb else RuleGovernor())
    if kind == "process-groq":
        return GovernorSupervisor(primary=ProcessGovernor("groq"), fallback=RuleGovernor())
    raise ValueError(f"unknown governor kind {kind}")


__all__ = ["DECISIONS", "GOVERNOR_RESULTS", "Governor", "GovernorInput", "GovernorVerdict", "InvalidVerdict",
           "RuleGovernor", "detect_injection", "detect_malicious", "GovernorOutcome", "GovernorSupervisor",
           "GovernorUnavailable", "ProcessGovernor", "make_governor"]
