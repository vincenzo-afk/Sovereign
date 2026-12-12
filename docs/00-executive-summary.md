> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# Executive Summary

### The problem

- Every agent currently rediscovers how to install dependencies,
  configure services, launch browsers, and manage infrastructure from
  scratch, every single session.
- **30–50% of an agent's context window** is routinely burned on
  repetitive operational tasks instead of the user's actual problem.
- Agents run raw shell commands on operating systems designed for
  humans, creating enormous attack surfaces and escape vectors.
- No mission-aware governance exists: "delete the build directory" and
  "delete the entire filesystem" look identical to a traditional
  sandbox.
- No structured handoff exists: when an agent hits a context/token
  limit, the next agent re-derives the entire project state from
  scratch.

### The solution

Four core objects, each fully specified later in this document:

- **The World** — a temporary, isolated execution environment created
  for one agent's mission ([03 the world](./03-the-world.md)).
- **The Governor** — the permanent authority and steward of the World;
  not a coding assistant ([04 the governor](./04-the-governor.md)).
- **The Visitor** — the autonomous AI agent that enters as a guest,
  supplies intent, does the intellectual work.
- **The Capability Marketplace** — turns "I need X" into a provisioned,
  credentialed, monitored resource ([07 capability marketplace](./07-capability-marketplace.md)).

### Who this is for

| Stakeholder | Value |
|---|---|
| AI agent developers | Agents spend tokens reasoning, not discovering infrastructure. |
| End users | Faster, more consistent results from pre-configured environments. |
| Platform operators | Strong multi-tenant isolation, full audit trails, resource governance. |
| Enterprise IT | Deploy autonomous agents in governed environments with deterministic security boundaries; meet compliance via immutable audit logs; control agent capability access via World profiles; integrate with existing IAM systems. |
| AI model providers | A purpose-built execution environment to differentiate on; model-agnostic by design so any capable AI can participate. |
| Researchers | Reproducible AI experiments in isolated, versioned environments; share complete World States for replication; checkpoint before risky operations; resume long-running experiments across sessions. |

### Primary use cases

Software development (full-stack, multi-language); machine learning
(training, tuning, GPU-accelerated); data analysis; document generation
(PDF/PPTX/DOCX/XLSX); research & automation (scoped browsing, scraping,
API integration); testing & QA; authorized security research;
infrastructure-as-code generation; legacy modernization; education &
rapid prototyping.

### The master specification sentence

> The World is not a VM that an AI controls. It is an AI-native
> operating environment in which the visiting agent supplies intent,
> while the Governor and deterministic infrastructure safely transform
> that intent into execution.

Every design decision in this document traces back to this sentence.
When a future design question isn't answered here, resolve it by
asking: *does this keep the deterministic infrastructure as the real
boundary, and does it let the agent spend its tokens on the mission
instead of the machine?*
