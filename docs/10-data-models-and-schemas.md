> Part of the [SOVEREIGN specification](../README.md). See the [docs index](./README.md) for reading order.

# Data Models & Schemas

This document is normative: where prose elsewhere in this repository
describes a field informally, this document is authoritative. Every
schema below also exists as a real, loadable JSON Schema file in
[`../specs/schemas/`](../specs/schemas/) — use those directly in your
implementation rather than re-typing the shapes shown here.

### MissionDeclaration

```jsonc
{
  "mission_id": "string (generated)",
  "description": "string (required)",
  "expected_resources": ["string"],
  "expected_outcome": "string",
  "declared_at": "ISO8601 timestamp",
  "world_profile_hint": "string | null"
}
```

### WorldProfile

```jsonc
{
  "profile_id": "string",
  "name": "string",                     // e.g. "react-development"
  "version": "semver string",
  "included_tools": ["string"],
  "included_runtimes": ["string"],
  "excluded_capabilities": ["string"],
  "default_quotas": {
    "cpu_cores": "number", "ram_gb": "number", "disk_gb": "number",
    "max_processes": "int", "max_file_descriptors": "int",
    "max_network_bandwidth_mbps": "int", "max_network_connections": "int",
    "max_gpu_hours": "number | null",
    "max_execution_time_seconds": "int",
    "max_concurrent_capabilities": { "<capability_type>": "int" }
  },
  "network_policy": {
    "egress_domain_allowlist": ["string"],
    "allowed_protocols": ["https", "http"],
    "blocked_ip_ranges": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1", "169.254.169.254"]
  }
}
```

### WorldState

```jsonc
{
  "world_id": "string",
  "mission_id": "string",
  "profile_id": "string",
  "status": "provisioning | active | completing | exporting | destroying | destroyed",
  "installed_services": [
    { "name": "string", "version": "string", "port": "int | null", "config_ref": "string" }
  ],
  "running_processes": [
    { "pid": "int", "parent_pid": "int | null", "command": "string", "started_at": "ISO8601" }
  ],
  "file_changes": [
    { "path": "string", "change_type": "create|modify|delete|rename", "timestamp": "ISO8601" }
  ],
  "active_capabilities": [ "CapabilityToken (see below)" ],
  "mission_context": {
    "declaration": "MissionDeclaration",
    "completed_objectives": ["string"],
    "unfinished_objectives": ["string"],
    "known_issues": ["string"],
    "recommended_next_actions": ["string"]
  },
  "recent_operations": [ "OperationLogEntry (see below)" ],
  "environment_metadata": {
    "kernel_version": "string",
    "container_runtime_version": "string",
    "quotas": "object (see WorldProfile.default_quotas)"
  },
  "created_at": "ISO8601",
  "updated_at": "ISO8601"
}
```

### Decision

```jsonc
{
  "request_id": "string",
  "mission_id": "string",
  "capability": "string",
  "risk_level": "LOW | MEDIUM | HIGH | CRITICAL",
  "policy_result": "PERMITTED | RESTRICTED | PROHIBITED | REQUIRES_REVIEW",
  "governor_result": "ALIGNED | SUSPICIOUS | DEVIANT | UNKNOWN | null",
  "decision": "ALLOW | DENY | WARN_AND_ALLOW | REQUIRE_CONFIRMATION | SANDBOX_EXECUTION | DEFER_TO_POLICY",
  "reason": "string | null",
  "required_resources": {
    "cpu": "string | null", "memory_mb": "int | null",
    "disk_mb": "int | null", "bandwidth_mbps": "int | null",
    "time_limit_seconds": "int | null"
  },
  "expiry": "ISO8601 | null",
  "audit_reference": "string"
}
```

**Invariant**: if `policy_result == "PROHIBITED"`, `decision` MUST be
`DENY` and `governor_result` MUST be `null` — the Governor is never
consulted ([02 architecture overview](./02-architecture-overview.md) step 4; [05 security architecture](./05-security-architecture.md) §"critical architectural rule"). Assert this
invariant in tests, not just control flow.

### CapabilityToken

```jsonc
{
  "capability_id": "string",
  "world_id": "string",
  "session_id": "string",
  "capability_type": "string",          // database, browser, network, preview_url, email, gpu, cache, ...
  "state": "requested | evaluating | approved | provisioning | active | suspended | revoked | destroyed",
  "scope": "string",
  "permissions": ["read", "write", "execute", "admin"],
  "credential_ref": "string | null",    // opaque pointer into Secret Manager — NEVER a raw value
  "resource_consumption": {
    "cpu_seconds": "number", "bytes_transferred": "number", "storage_mb": "number"
  },
  "created_at": "ISO8601",
  "expires_at": "ISO8601",
  "audit_reference": "string"
}
```

### AuditEvent (fourteen fields)

```jsonc
{
  "event_id": "string",
  "timestamp": "ISO8601 (nanosecond precision, UTC, NTP-synced)",
  "world_id": "string",
  "agent_id": "string",
  "session_id": "string",
  "request_id": "string | null",
  "event_type": "mission_declaration | environment_provisioning | package_installation | browser_activity | file_operation | dependency_download | command_execution | network_request | process_creation | resource_usage | policy_decision | warning | session_termination",
  "capability": "string",
  "policy_result": "PERMITTED | RESTRICTED | PROHIBITED | REQUIRES_REVIEW",
  "governor_result": "ALIGNED | SUSPICIOUS | DEVIANT | UNKNOWN",
  "risk_level": "LOW | MEDIUM | HIGH | CRITICAL",
  "resources_consumed": { "cpu_time": "number", "memory_mb": "number", "disk_io_mb": "number", "network_mb": "number", "gpu_seconds": "number" },
  "behavioral_signals": ["string"],
  "contextual_information": "object (event-type-specific)",
  "prior_event_hash": "string",
  "event_hash": "string"
}
```

### OperationLogEntry

```jsonc
{
  "timestamp": "ISO8601",
  "request_id": "string",
  "capability": "string",
  "decision_ref": "string",
  "resources_consumed": "object",
  "warnings": ["string"]
}
```

### HandoffManifest (twelve components)

```jsonc
{
  "manifest_schema_version": "semver string",
  "export_metadata": {
    "export_id": "string", "exported_at": "ISO8601",
    "exporting_world_id": "string", "exporting_agent_model": "string | null"
  },
  "original_mission": "MissionDeclaration",
  "current_project_status": "string",
  "completed_objectives": [
    { "description": "string", "completion_timestamp": "ISO8601", "verification_method": "string", "associated_files": ["string"] }
  ],
  "unfinished_objectives": [
    { "description": "string", "progress_percent": "int", "blocking_issues": ["string"], "next_steps": ["string"] }
  ],
  "known_issues": [
    { "description": "string", "severity": "LOW|MEDIUM|HIGH|CRITICAL", "location": "string", "suggested_fix": "string" }
  ],
  "known_decisions": [
    { "context": "string", "options_considered": ["string"], "chosen_option": "string", "rationale": "string", "decision_date": "ISO8601" }
  ],
  "files_changed": [
    { "path": "string", "change_type": "created|modified|deleted", "description": "string" }
  ],
  "services_running": [
    { "name": "string", "connection_info": "string" }
  ],
  "dependencies": [
    { "name": "string", "version": "string", "purpose": "string" }
  ],
  "important_artifacts": [
    { "path": "string", "description": "string" }
  ],
  "previous_execution_history": ["string"],
  "recommended_next_actions": ["string (prioritized)"]
}
```

### MCP request/response envelope

```jsonc
// Request
{
  "protocol_version": "string",
  "session_id": "string",
  "world_id": "string",
  "request_id": "string",
  "capability": "string",
  "params": "object (capability-specific)"
}

// Response
{
  "request_id": "string",
  "status": "ok | denied | error",
  "result": "object | null",
  "decision": "Decision | null",
  "audit_reference": "string"
}
```

### Cross-reference index

| Schema | Defined for use in |
|---|---|
| MissionDeclaration | [03 the world](./03-the-world.md), [06 mcp api spec](./06-mcp-api-spec.md), [08 export import handoff](./08-export-import-handoff.md) |
| WorldProfile | [03 the world](./03-the-world.md), [05 security architecture](./05-security-architecture.md) |
| WorldState | [03 the world](./03-the-world.md), [04 the governor](./04-the-governor.md) |
| Decision | [04 the governor](./04-the-governor.md), [05 security architecture](./05-security-architecture.md), [06 mcp api spec](./06-mcp-api-spec.md) |
| CapabilityToken | [07 capability marketplace](./07-capability-marketplace.md) |
| AuditEvent | [09 observability and audit](./09-observability-and-audit.md) |
| OperationLogEntry | [03 the world](./03-the-world.md) (embedded in WorldState) |
| HandoffManifest | [08 export import handoff](./08-export-import-handoff.md) |
| MCP envelope | [06 mcp api spec](./06-mcp-api-spec.md) |
