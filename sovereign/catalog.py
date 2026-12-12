"""The MCP capability catalog (docs/06): exact method names, typed params.

There is deliberately no generic shell capability. Every entry is
structured and individually policy-evaluable. The gateway validates
params against ``params`` (a JSON Schema) before anything else runs.
"""
from __future__ import annotations

S = {"type": "string"}
PATH = {"type": "string", "minLength": 1, "maxLength": 4096}


def obj(props: dict, required=()):
    return {"type": "object", "properties": props, "required": list(required), "additionalProperties": False}


CONFIRM = {"type": "boolean"}

# permission: which CapabilityToken permission the operation needs.
# sensitive: False means Policy-Engine approval alone is enough when no
# Governor is available (docs/04 "Timeout": non-sensitive ops may proceed).
CATALOG: dict[str, dict] = {
    "files.read": dict(permission="read", sensitive=False, params=obj({"path": PATH, "max_bytes": {"type": "integer", "minimum": 1}}, ["path"])),
    "files.write": dict(permission="write", sensitive=True, params=obj({"path": PATH, "content": S, "encoding": {"enum": ["utf-8", "base64"]}, "confirmed": CONFIRM}, ["path", "content"])),
    "files.list": dict(permission="read", sensitive=False, params=obj({"path": PATH, "recursive": {"type": "boolean"}}, ["path"])),
    "files.delete": dict(permission="write", sensitive=True, params=obj({"path": PATH, "recursive": {"type": "boolean"}, "confirmed": CONFIRM}, ["path"])),
    "packages.request": dict(permission="write", sensitive=True, params=obj({"name": {"type": "string", "minLength": 1, "maxLength": 214}, "version_spec": {"type": "string", "maxLength": 64}, "ecosystem": {"enum": ["npm", "pip"]}, "confirmed": CONFIRM}, ["name"])),
    "packages.list": dict(permission="read", sensitive=False, params=obj({})),
    "packages.remove": dict(permission="write", sensitive=True, params=obj({"name": {"type": "string", "minLength": 1, "maxLength": 214}, "ecosystem": {"enum": ["npm", "pip"]}}, ["name"])),
    "process.run": dict(permission="execute", sensitive=True, params=obj({
        "command": {"type": "string", "minLength": 1, "maxLength": 256},
        "args": {"type": "array", "items": {"type": "string", "maxLength": 8192}, "maxItems": 256},
        "cwd": PATH, "env": {"type": "object", "additionalProperties": {"type": "string"}},
        "timeout": {"type": "number", "exclusiveMinimum": 0}, "background": {"type": "boolean"}, "confirmed": CONFIRM}, ["command"])),
    "process.list": dict(permission="read", sensitive=False, params=obj({})),
    "process.kill": dict(permission="execute", sensitive=True, params=obj({"pid": {"type": "integer"}}, ["pid"])),
    "network.http_request": dict(permission="execute", sensitive=True, params=obj({
        "url": {"type": "string", "minLength": 1, "maxLength": 4096}, "method": {"enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]},
        "headers": {"type": "object", "additionalProperties": {"type": "string"}}, "body": S, "confirmed": CONFIRM}, ["url"])),
    "capability.list_available": dict(permission="read", sensitive=False, params=obj({})),
    "capability.request": dict(permission="admin", sensitive=True, params=obj({
        "type": {"type": "string", "minLength": 1, "maxLength": 64}, "intent": {"type": "string", "maxLength": 2000},
        "options": {"type": "object"}, "confirmed": CONFIRM}, ["type"])),
    "capability.release": dict(permission="admin", sensitive=False, params=obj({"capability_id": S}, ["capability_id"])),
    "capability.status": dict(permission="read", sensitive=False, params=obj({"capability_id": S}, ["capability_id"])),
    "database.query": dict(permission="write", sensitive=True, params=obj({"capability_id": S, "sql": {"type": "string", "minLength": 1, "maxLength": 100000}, "params": {"type": "array"}, "confirmed": CONFIRM}, ["capability_id", "sql"])),
    "cache.get": dict(permission="read", sensitive=False, params=obj({"capability_id": S, "key": S}, ["capability_id", "key"])),
    "cache.set": dict(permission="write", sensitive=True, params=obj({"capability_id": S, "key": S, "value": S, "ttl_seconds": {"type": "integer", "minimum": 1}}, ["capability_id", "key", "value"])),
    "email.read": dict(permission="read", sensitive=False, params=obj({"capability_id": S}, ["capability_id"])),
    "browser.navigate": dict(permission="execute", sensitive=True, params=obj({"capability_id": S, "url": S}, ["capability_id", "url"])),
    "browser.screenshot": dict(permission="read", sensitive=False, params=obj({"capability_id": S, "path": PATH}, ["capability_id", "path"])),
    "mission.update": dict(permission="write", sensitive=False, params=obj({
        "completed_objectives": {"type": "array", "items": S}, "unfinished_objectives": {"type": "array", "items": S},
        "known_issues": {"type": "array", "items": S}, "recommended_next_actions": {"type": "array", "items": S}, "status": S})),
    "mission.complete": dict(permission="admin", sensitive=False, params=obj({"export": {"type": "boolean"}})),
    "workspace.status": dict(permission="read", sensitive=False, params=obj({})),
    "workspace.snapshot": dict(permission="write", sensitive=False, params=obj({"description": S, "tags": {"type": "array", "items": S}, "auto_checkpoint_trigger": S})),
    "workspace.restore": dict(permission="admin", sensitive=True, params=obj({"snapshot_id": S}, ["snapshot_id"])),
    "workspace.export": dict(permission="read", sensitive=False, params=obj({
        "include_database": {"type": "boolean"}, "include_logs": {"type": "boolean"}, "compression": {"enum": ["gzip", "none"]},
        "encryption": {"type": "boolean"}, "include_secrets": {"type": "boolean"}, "confirmed": CONFIRM})),
}

READ_ONLY = {name for name, c in CATALOG.items() if not c["sensitive"]}


def is_known(capability: str) -> bool:
    return capability in CATALOG


def namespace(capability: str) -> str:
    return capability.split(".", 1)[0]
