# SOVEREIGN

**An AI-native operating environment for autonomous agents.**

> *"The World is not a VM that an AI controls. It is an AI-native
> operating environment in which the visiting agent supplies intent,
> while the Governor and deterministic infrastructure safely transform
> that intent into execution."*

This repository is the **complete specification and build plan** for
SOVEREIGN: architecture, security design, API contracts, machine-readable
schemas, policy definitions, and a phased implementation roadmap. It is
written so that any engineer, or any AI coding agent, can clone this
repository and build SOVEREIGN correctly from the documents alone.

It also contains a **reference implementation** in Python (`sovereign/`,
roadmap Phases 0-6, Phase 7 export/import and multi-World scheduling,
Phase 8 Governor evaluation, and parts of Phase 9 hardening). The LLM
Governor runs on Groq (`SOVEREIGN_GOVERNOR=groq`, needs `GROQ_API_KEY`), with
a deterministic rule Governor underneath it with a test suite that
checks each phase's exit criteria. See [`IMPLEMENTATION.md`](./IMPLEMENTATION.md)
for the quick start and phase status, and [`THREAT-MODEL.md`](./THREAT-MODEL.md)
for the Phase 0 threat model.

## What is SOVEREIGN?

Every autonomous AI agent that enters as a guest
("Visitor") is admitted through a structured protocol (MCP) into a
temporary, isolated, mission-scoped sandbox ("World") instead of a raw
shell. A resident AI ("Governor") interprets the Visitor's intent and
turns it into infrastructure operations — but every Governor decision is
checked against a **deterministic, non-AI Policy Engine** that is the
actual, unbypassable security boundary. This means the system stays safe
even if the Governor is wrong, jailbroken, or offline. Worlds are
disposable by default but can be exported into versioned,
machine-readable packages so a *different* agent — even a different
model entirely — can resume the exact same project later. Everything the
system does is recorded in an immutable, structured audit log.

Read the full case in [`docs/00-executive-summary.md`](./docs/00-executive-summary.md).

## Repository layout

```
sovereign/
├── README.md                    ← you are here
├── ARCHITECTURE.md              ← system architecture at a glance
├── ROADMAP.md                   ← build order, Phase 0 → Phase 10
├── IMPLEMENTATION.md            ← reference implementation: quick start, phase status
├── THREAT-MODEL.md              ← Phase 0 deliverable
├── sovereign/                   ← reference implementation (Python)
├── deploy/apparmor/             ← AppArmor profile for World containers
├── tests/                       ← phase exit-criteria test suite
├── CONTRIBUTING.md              ← how to build this, engineering principles
├── docs/                        ← the full specification, one topic per file
│   ├── 00-executive-summary.md
│   ├── 01-vision-and-philosophy.md
│   ├── 02-architecture-overview.md
│   ├── 03-the-world.md
│   ├── 04-the-governor.md
│   ├── 05-security-architecture.md
│   ├── 06-mcp-api-spec.md
│   ├── 07-capability-marketplace.md
│   ├── 08-export-import-handoff.md
│   ├── 09-observability-and-audit.md
│   ├── 10-data-models-and-schemas.md
│   └── 11-glossary-faq-and-vision.md
├── specs/                       ← machine-readable contracts (JSON Schema, YAML)
│   ├── schemas/                 ← every data object, as JSON Schema
│   └── policies/                ← deterministic Policy Engine rules + World profiles
│       └── world-profiles/
└── roadmap/                     ← one file per implementation phase
    ├── 00-overview-and-principles.md
    ├── phase-0-threat-model.md
    ├── phase-1-minimal-world.md
    ├── phase-2-mcp-gateway.md
    ├── phase-3-policy-engine.md
    ├── phase-4-basic-governor.md
    ├── phase-5-capability-manager.md
    ├── phase-6-audit-observability.md
    └── phase-7-to-10-advanced.md
```

## How to read this repository

1. **Start with `docs/`, in numeric order.** Each file builds on the
   ones before it — `05-security-architecture.md` assumes you've read
   `03-the-world.md`, `06-mcp-api-spec.md` assumes you've read
   `04-the-governor.md`, and so on. `docs/10-data-models-and-schemas.md`
   is the **normative contract**: when prose elsewhere describes a field
   informally, the schema (and its machine-readable twin in
   `specs/schemas/`) wins.
2. **Then build in the order given in `ROADMAP.md`.** That file, and the
   per-phase documents under `roadmap/`, are the authoritative build
   sequence. Do not build the Governor before the Policy Engine. Do not
   build the Capability Marketplace before the MCP Gateway. The order is
   load-bearing — see `docs/05-security-architecture.md` §"The critical
   architectural rule" for why.
3. **Use `specs/` as ground truth while coding.** `specs/schemas/*.json`
   are real, valid JSON Schema files for every object in the system —
   `WorldState`, `Decision`, `CapabilityToken`, `AuditEvent`,
   `HandoffManifest`, the MCP request/response envelope, and more.
   `specs/policies/*.yaml` are real, valid YAML files for the
   deterministic network/filesystem/process/resource policies and the
   four canonical World profiles. These are not illustrations — they are
   meant to be loaded directly by a Policy Engine or profile registry
   implementation.
4. **Read `CONTRIBUTING.md` before writing your first line of code.** It
   states the seven engineering principles that keep the security model
   intact as the system grows.

## The one-paragraph summary

SOVEREIGN is a governed execution platform for autonomous AI agents.
Every agent enters a temporary, isolated, mission-scoped sandbox through
a structured protocol (MCP) instead of a raw shell. A resident AI (the
Governor) interprets the agent's intent and translates it into
infrastructure operations — but the Governor's decisions are always
checked against a deterministic, non-AI Policy Engine that is the actual
security boundary. Worlds are disposable by default but exportable into
versioned packages so a different agent, potentially a different model,
can resume the project later. Every action is recorded in an immutable
audit log.

## The critical architectural rule

> **The Governor can allow less than the infrastructure permits, but it
> can never authorize more than the infrastructure permits.**

This single rule is why the system stays safe under total Governor
compromise. Every design decision in this repository traces back to it.
See `docs/05-security-architecture.md` for the five worked examples that
make it concrete.

## What SOVEREIGN is not

Not a sandbox. Not a VM provider. Not a cloud IDE. Not a container
orchestration platform. Not a CI/CD system. Not a chatbot. Not a coding
assistant. Not infallible. Not a replacement for human oversight. See
`docs/01-vision-and-philosophy.md` §"What SOVEREIGN is NOT" for the full
list with rationale.

## Quick start

```
pip install -e ".[dev]"            # add [llm] for the Groq Governor
SOVEREIGN_BACKEND=local SOVEREIGN_ALLOW_INSECURE_LOCAL=1 python -m sovereign world create --agent me \
    --mission "Build a React todo app" --profile react-development
python -m pytest -q                # full test suite
```

Run `sovereign serve` and open **http://127.0.0.1:8702/admin/console** for the
operator console: live overview, Worlds with audit timelines and
freeze/terminate controls, a playground for sending requests through the full
policy → Governor → audit pipeline, audit search and hash-chain verification,
Governor status, tenants and agent keys, webhooks, and compliance reports.
Sign in with the token from `sovereign keys admin-token`.

## A live server for hosted AI models

SOVEREIGN speaks the Model Context Protocol (Streamable HTTP) at **`/mcp`** on the
agent port, so hosted models such as Claude, ChatGPT or any MCP client can connect
with an API key (`Authorization: Bearer sk_sov_…`):

1. **Enter:** `sovereign_enter` with a mission (and a `profile` if none matches automatically).
2. **Work:** each capability is a tool (`files_write`, `packages_request`, …) and runs through policy, the Governor and audit.
3. **Leave:** `sovereign_leave` (`export: true` keeps the work). `DELETE /mcp` or going idle also removes the visitor.

The agent port's `/` serves a public, black-and-white page explaining how to
connect; it shows no data. In the console, **Agents inside** shows who is in a
World right now and logs every arrival and departure.

To host it on a Linux server with automatic HTTPS, use `Dockerfile`,
`docker-compose.yml` and `deploy/Caddyfile`; see [docs/HOSTING.md](docs/HOSTING.md).
Never expose the `local` backend: it has no isolation.

## License

The specification predates the reference implementation.
License terms for any resulting implementation are for the project
owner to decide; no license is asserted over the architecture described
here beyond what the owner separately publishes.
