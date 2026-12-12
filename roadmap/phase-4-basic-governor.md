> Part of the [SOVEREIGN specification](../README.md). See [ROADMAP.md](../ROADMAP.md) for the full phase index.

# Phase 4 — Basic Governor

1. **Mission declaration system** — implement the declaration process:
   why entering, what will be built, what resources are expected, what
   outcome is expected; stored and used for alignment evaluation.
2. **Basic decision logic** — simple allow/deny based on mission keyword
   matching, capability appropriateness (is the capability allowed in
   this profile?), and basic behavioral checks (recent suspicious
   requests?).
3. **Contextual awareness** — basic World State (installed packages,
   running processes, recent operations) used to avoid redundant
   operations and detect anomalies.
4. **Structured decision output** — decision type (ALLOW/DENY), reason
   code, basic metadata; no free-form prose; the Executor interprets
   structured output directly.
5. **Assistance mode (basic)** — environment prep from mission
   keywords, automatic package installation for known mission types,
   basic operational-failure resolution (retry, suggest alternatives).
6. **Enforcement mode (basic)** — deny hard-policy violations, warn on
   unusual requests, terminate sessions for repeated violations; simple
   pattern matching for malicious commands (`rm -rf /`, `curl | bash`,
   etc.).
7. **Audit integration** — log all Governor decisions with context:
   mission state, World State snapshot, decision reasoning, execution
   plan — alongside Policy Engine evaluations.
8. **Model integration** — connect to a basic LLM API (e.g. GPT-4 or
   Claude); structured prompts containing the request, mission, and
   World State; structured decisions returned; prompt engineering
   ensures consistent output format.

**Exit criteria**: the Governor approves/denies requests that reach it,
but killing the Governor mid-session leaves the World still safe (Phase
3's guarantees untouched) — verify with a literal automated test.
