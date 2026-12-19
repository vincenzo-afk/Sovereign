"""Phase 10: compliance reports over the audit log (JSON and Markdown)."""
from __future__ import annotations

from collections import Counter

from .util import now_iso


def report(platform, *, tenant: str | None = None, since: str | None = None, until: str | None = None) -> dict:
    worlds = {w.world_id: w for w in platform.worlds.list(include_destroyed=True)}
    tenant_of = lambda wid: worlds[wid].r.get("tenant_id", "default") if wid in worlds else "platform"
    scope = [wid for wid in platform.audit.streams() if tenant is None or tenant_of(wid) == tenant]
    ev = []
    for wid in scope:
        ev += platform.audit.search(wid, **{k: v for k, v in (("since", since), ("until", until)) if v})
    decisions = Counter((e.get("contextual_information") or {}).get("decision") for e in ev
                        if (e.get("contextual_information") or {}).get("stage") == "completed")
    integrity = {wid: platform.audit.verify(wid) for wid in scope}
    high = [e for e in ev if e.get("risk_level") in ("HIGH", "CRITICAL")]
    return {
        "generated_at": now_iso(), "tenant": tenant or "*", "period": {"since": since, "until": until},
        "worlds": {"total": len([w for w in worlds.values() if tenant is None or w.r.get("tenant_id", "default") == tenant]),
                   "with_events": len([w for w in scope if w != "platform"])},
        "events": len(ev), "by_type": dict(Counter(e["event_type"] for e in ev)),
        "decisions": {k or "unknown": v for k, v in decisions.items()},
        "policy_prohibited": sum(1 for e in ev if e.get("policy_result") == "PROHIBITED"),
        "risk": dict(Counter(e.get("risk_level") for e in ev)),
        "terminations": [{"world_id": e["world_id"], "at": e["timestamp"],
                          "reason": (e.get("contextual_information") or {}).get("reason")}
                         for e in ev if e["event_type"] == "session_termination"],
        "high_risk_events": [{"event_id": e["event_id"], "world_id": e["world_id"], "capability": e.get("capability"),
                              "risk": e["risk_level"], "at": e["timestamp"]} for e in high[-100:]],
        "audit_integrity": {"all_ok": all(v["ok"] for v in integrity.values()),
                            "failed_streams": [w for w, v in integrity.items() if not v["ok"]]},
        "controls": {"policy_engine": "deterministic, fail-closed", "governor_floor": "rule Governor always applied",
                     "audit": "HMAC hash chain, append-only", "secrets_visible_to_governor": False},
    }


def to_markdown(r: dict) -> str:
    L = [f"# SOVEREIGN compliance report", "",
         f"- Generated: {r['generated_at']}", f"- Tenant: `{r['tenant']}`",
         f"- Period: {r['period']['since'] or 'beginning'} to {r['period']['until'] or 'now'}", "",
         "## Summary", "", "| Metric | Value |", "|---|---|",
         f"| Worlds | {r['worlds']['total']} |", f"| Audit events | {r['events']} |",
         f"| Requests denied by policy | {r['policy_prohibited']} |",
         f"| Session terminations | {len(r['terminations'])} |",
         f"| Audit chains intact | {'yes' if r['audit_integrity']['all_ok'] else 'NO: ' + ', '.join(r['audit_integrity']['failed_streams'])} |",
         "", "## Decisions", "", "| Decision | Count |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in sorted(r["decisions"].items())]
    L += ["", "## Risk distribution", "", "| Risk | Events |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in sorted(r["risk"].items(), key=lambda kv: str(kv[0]))]
    if r["terminations"]:
        L += ["", "## Terminations", "", "| World | At | Reason |", "|---|---|---|"]
        L += [f"| {t['world_id']} | {t['at']} | {t['reason'] or ''} |" for t in r["terminations"]]
    L += ["", "## Controls", ""] + [f"- **{k}**: {v}" for k, v in r["controls"].items()]
    return "\n".join(L) + "\n"
