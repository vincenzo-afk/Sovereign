"""Loads the machine-readable contracts in specs/ and validates against them.

The schemas and policies are loaded directly (CONTRIBUTING.md: "These are
meant to be loaded directly, not just read").
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

import yaml
from jsonschema import Draft7Validator
from referencing import Registry, Resource

SPEC_ROOT = Path(os.environ.get("SOVEREIGN_SPEC_ROOT", Path(__file__).resolve().parent.parent / "specs"))
SCHEMA_DIR = SPEC_ROOT / "schemas"
POLICY_DIR = SPEC_ROOT / "policies"
PROFILE_DIR = POLICY_DIR / "world-profiles"


class SchemaError(ValueError):
    pass


@lru_cache(maxsize=None)
def _registry() -> Registry:
    resources = []
    for f in SCHEMA_DIR.glob("*.schema.json"):
        doc = json.loads(f.read_text(encoding="utf-8"))
        res = Resource.from_contents(doc)
        resources.append((doc["$id"], res))
        resources.append((f.name, res))
    return Registry().with_resources(resources)


@lru_cache(maxsize=None)
def schema(name: str) -> dict:
    return json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def _validator(name: str, definition: str | None = None) -> Draft7Validator:
    s = schema(name)
    if definition:
        s = {"$ref": f"{s['$id']}#/definitions/{definition}"}
    return Draft7Validator(s, registry=_registry())


def validate(name: str, obj, definition: str | None = None) -> None:
    errors = sorted(_validator(name, definition).iter_errors(obj), key=lambda e: list(e.path))
    if errors:
        e = errors[0]
        where = "/".join(str(p) for p in e.path) or "<root>"
        raise SchemaError(f"{name}{'#' + definition if definition else ''}: {where}: {e.message}")


def is_valid(name: str, obj, definition: str | None = None) -> bool:
    try:
        validate(name, obj, definition)
        return True
    except SchemaError:
        return False


def load_yaml(path: Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise SchemaError(f"{path}: expected a mapping")
    return data


def platform_policies() -> dict:
    return {
        "network": load_yaml(POLICY_DIR / "network-policy.yaml"),
        "filesystem": load_yaml(POLICY_DIR / "filesystem-policy.yaml"),
        "process": load_yaml(POLICY_DIR / "process-policy.yaml"),
        "resources": load_yaml(POLICY_DIR / "resource-quotas.yaml"),
    }


def profile_files() -> dict[str, Path]:
    return {p.stem: p for p in sorted(PROFILE_DIR.glob("*.yaml"))}
