"""Snapshots, export/import and the AI-to-AI handoff manifest (docs/08).

Export package layout (``.sovx`` = tar.gz, optionally Fernet-encrypted):

    manifest.json        HandoffManifest (schema-validated), generated from WorldState
    world_state.json     WorldState at export time
    package.json         {"format_version", "export_id", "profile_id", "created_at"}
    workspace/...        source and generated files (dependency dirs excluded; reinstalled on import)
    history/execution.json  recent operations + execution history
    history/audit.jsonl  (include_logs) this World's audit stream
    database/<id>.sqlite (include_database) sqlite capability data
    checksums.json       sha256 of every file above
    signature            HMAC-SHA256(platform export key, checksums.json)

Secrets are never written to an export. ``include_secrets`` only records
which credentials existed (references), so the importer can re-provision.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import shutil
import tarfile
from pathlib import Path

from . import specs
from .util import new_id, now_iso

FORMAT_VERSION = "1.0.0"
MANIFEST_VERSION = "1.0.0"
EXCLUDE_DIRS = {"node_modules", ".sovereign", "__pycache__", ".venv", "venv"}
ARTIFACT_NAMES = {"README.md", "README", "package.json", "requirements.txt", "pyproject.toml", "Dockerfile",
                  "tsconfig.json", "vite.config.ts", "vite.config.js", "next.config.js", "setup.py", "Makefile"}
MAX_IMPORT_BYTES = 2 * 1024 ** 3


class PackageError(ValueError):
    pass


def _key(data_dir: Path) -> bytes:
    p = Path(data_dir) / "keys" / "export.key"
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.exists():
        p.write_bytes(secrets.token_bytes(32))
    return p.read_bytes()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _walk(root: Path):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS and not os.path.islink(os.path.join(dirpath, d))]
        for f in files:
            full = Path(dirpath) / f
            if full.is_symlink() or not full.is_file():
                continue
            yield full, full.relative_to(root).as_posix()


# --------------------------------------------------------------------------
# Snapshots
# --------------------------------------------------------------------------
def snapshot(data_dir: Path, world, backend, description="", tags=(), trigger=None) -> dict:
    sid = new_id("snap")
    dest = Path(data_dir) / "snapshots" / world.world_id / sid
    ws = backend.jail(world.world_id).mounts["/workspace"]
    shutil.copytree(ws, dest / "workspace", symlinks=True)
    meta = {"snapshot_id": sid, "world_id": world.world_id, "created_at": now_iso(), "description": description,
            "tags": list(tags), "auto_checkpoint_trigger": trigger,
            "state": {k: world.r[k] for k in ("packages", "mission_context", "file_changes", "services")}}
    (dest / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    world.r["snapshots"].append({k: meta[k] for k in ("snapshot_id", "created_at", "description", "tags")})
    world.save()
    return {k: meta[k] for k in ("snapshot_id", "created_at", "description", "tags", "auto_checkpoint_trigger")}


def restore(data_dir: Path, world, backend, snapshot_id: str) -> dict:
    safe = "".join(c for c in snapshot_id if c.isalnum() or c in "_-")
    src = Path(data_dir) / "snapshots" / world.world_id / safe
    if safe != snapshot_id or not (src / "meta.json").exists():
        raise PackageError("no such snapshot in this World")
    meta = json.loads((src / "meta.json").read_text(encoding="utf-8"))
    backend.kill_all(world.world_id)
    ws = backend.jail(world.world_id).mounts["/workspace"]
    shutil.rmtree(ws, ignore_errors=True)
    shutil.copytree(src / "workspace", ws, symlinks=True)
    for k, v in meta["state"].items():
        world.r[k] = v
    world.record_file_change("/workspace", "modify")
    world.save()
    return {"restored": snapshot_id, "processes": "terminated", "capabilities": "unchanged (still active)"}


# --------------------------------------------------------------------------
# Handoff manifest
# --------------------------------------------------------------------------
def handoff_manifest(world, backend, export_id: str, agent_model: str | None = None) -> dict:
    mc = world.r["mission_context"]
    changes: dict[str, str] = {}
    for fc in world.r["file_changes"]:
        prev = changes.get(fc["path"])
        ct = fc["change_type"]
        if ct == "delete":
            changes[fc["path"]] = "deleted" if prev != "created" else None
        elif ct == "create" and prev in (None, "deleted"):
            changes[fc["path"]] = "created" if prev is None else "modified"
        elif prev is None:
            changes[fc["path"]] = "modified"
    changes = {k: v for k, v in changes.items() if v}
    ws = backend.jail(world.world_id).mounts["/workspace"]
    artifacts = [{"path": f"/workspace/{rel}", "description": "project manifest / documentation"}
                 for _, rel in _walk(ws) if Path(rel).name in ARTIFACT_NAMES and rel.count("/") <= 1]
    denied = [d for d in world.r.get("known_decisions", [])][-50:]
    unfinished = mc.get("unfinished_objectives", [])
    next_actions = mc.get("recommended_next_actions") or [f"Continue: {u}" for u in unfinished] or ["Review workspace and mission; no outstanding objectives recorded"]
    manifest = {
        "manifest_schema_version": MANIFEST_VERSION,
        "export_metadata": {"export_id": export_id, "exported_at": now_iso(), "exporting_world_id": world.world_id,
                            "exporting_agent_model": agent_model},
        "original_mission": world.r["mission"],
        "current_project_status": (f"{mc.get('status', 'in_progress')}: {len(mc.get('completed_objectives', []))} objective(s) completed, "
                                   f"{len(unfinished)} unfinished, {len(changes)} file(s) changed, {len(world.r['packages'])} dependenc(ies)."),
        "completed_objectives": [{"description": c, "completion_timestamp": world.r["updated_at"],
                                  "verification_method": "visitor-reported via world.mission.update (not independently verified)",
                                  "associated_files": []} for c in mc.get("completed_objectives", [])],
        "unfinished_objectives": [{"description": u, "progress_percent": 0, "blocking_issues": [], "next_steps": []} for u in unfinished],
        "known_issues": [{"description": k, "severity": "MEDIUM", "location": "", "suggested_fix": ""} for k in mc.get("known_issues", [])],
        "known_decisions": denied,
        "files_changed": [{"path": p, "change_type": c, "description": ""} for p, c in sorted(changes.items())],
        "services_running": [{"name": s["name"], "connection_info": f"re-provision via world.capability.request (was {s.get('config_ref')})"}
                             for s in world.r["services"]],
        "dependencies": [{"name": p["name"], "version": p.get("version_spec") or "latest", "purpose": f"{p['ecosystem']} dependency"}
                         for p in world.r["packages"] if p.get("status") == "installed"],
        "important_artifacts": artifacts,
        "previous_execution_history": world.r["history"][-200:],
        "recommended_next_actions": next_actions,
    }
    specs.validate("handoff-manifest", manifest)
    return manifest


# --------------------------------------------------------------------------
# Export / import
# --------------------------------------------------------------------------
def export(data_dir: Path, world, backend, audit=None, capability_manager=None, *, include_database=False,
           include_logs=True, compression="gzip", encryption=False, include_secrets=False, agent_model=None) -> dict:
    export_id = new_id("export")
    files: dict[str, bytes] = {}
    ws = backend.jail(world.world_id).mounts["/workspace"]
    for full, rel in _walk(ws):
        files[f"workspace/{rel}"] = full.read_bytes()
    manifest = handoff_manifest(world, backend, export_id, agent_model)
    files["manifest.json"] = json.dumps(manifest, indent=1).encode()
    files["world_state.json"] = json.dumps(world.world_state(backend), indent=1).encode()
    files["package.json"] = json.dumps({"format_version": FORMAT_VERSION, "export_id": export_id, "profile_id": world.profile_id,
                                        "created_at": now_iso(), "packages": world.r["packages"],
                                        "credential_references": ([{"capability_id": c, "type": t["capability_type"]} for c, t in world.r["capabilities"].items()
                                                                   if t.get("credential_ref")] if include_secrets else [])}).encode()
    files["history/execution.json"] = json.dumps({"recent_operations": world.r["recent_operations"], "history": world.r["history"]}).encode()
    if include_logs and audit is not None:
        files["history/audit.jsonl"] = b"".join(json.dumps(e).encode() + b"\n" for e in audit.events(world.world_id))
    if include_database and capability_manager is not None:
        for cid, info in capability_manager.private.items():
            if info.get("engine") == "sqlite" and world.r["capabilities"].get(cid):
                files[f"database/{cid}.sqlite"] = Path(info["path"]).read_bytes()
    checksums = {name: _sha(data) for name, data in sorted(files.items())}
    files["checksums.json"] = json.dumps(checksums, indent=1, sort_keys=True).encode()
    files["signature"] = hmac.new(_key(data_dir), files["checksums.json"], hashlib.sha256).hexdigest().encode()

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz" if compression == "gzip" else "w") as tar:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), 0o644, 0
            tar.addfile(ti, io.BytesIO(data))
    blob = buf.getvalue()
    key_out = None
    if encryption:
        from cryptography.fernet import Fernet
        k = Fernet.generate_key()
        blob = b"SOVX-ENC1\n" + Fernet(k).encrypt(blob)
        key_out = k.decode()
    out_dir = Path(data_dir) / "exports"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{export_id}.sovx"
    path.write_bytes(blob)
    return {"export_id": export_id, "package_path": str(path), "size_bytes": len(blob), "sha256": _sha(blob),
            "files": len(files), "encrypted": bool(encryption), "decryption_key": key_out,
            "manifest_summary": {"status": manifest["current_project_status"], "next_actions": manifest["recommended_next_actions"][:5]}}


def read_package(data_dir: Path, package_path: str, decryption_key: str | None = None) -> dict[str, bytes]:
    """Validate and load a package into memory. Raises PackageError on any integrity problem."""
    p = Path(package_path)
    if not p.is_file() or p.stat().st_size > MAX_IMPORT_BYTES:
        raise PackageError("package not found or too large")
    blob = p.read_bytes()
    if blob.startswith(b"SOVX-ENC1\n"):
        if not decryption_key:
            raise PackageError("package is encrypted; decryption_key required")
        from cryptography.fernet import Fernet, InvalidToken
        try:
            blob = Fernet(decryption_key.encode()).decrypt(blob[len(b"SOVX-ENC1\n"):])
        except (InvalidToken, ValueError) as exc:
            raise PackageError("decryption failed") from exc
    files: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tar:
            for m in tar.getmembers():
                n = m.name
                if not m.isfile():
                    raise PackageError(f"illegal member type: {n}")
                if n.startswith("/") or "\\" in n or ".." in n.split("/") or ":" in n:
                    raise PackageError(f"illegal member path: {n}")
                total += m.size
                if total > MAX_IMPORT_BYTES:
                    raise PackageError("package expands beyond size limit")
                files[n] = tar.extractfile(m).read()
    except tarfile.TarError as exc:
        raise PackageError(f"corrupt package: {exc}") from exc
    for required in ("manifest.json", "package.json", "checksums.json", "signature"):
        if required not in files:
            raise PackageError(f"missing {required}")
    sig = hmac.new(_key(data_dir), files["checksums.json"], hashlib.sha256).hexdigest().encode()
    signed = hmac.compare_digest(sig, files["signature"].strip())
    checksums = json.loads(files["checksums.json"])
    for name, data in files.items():
        if name in ("checksums.json", "signature"):
            continue
        if checksums.get(name) != _sha(data):
            raise PackageError(f"checksum mismatch: {name}")
    if set(checksums) - set(files):
        raise PackageError("package is missing files listed in checksums")
    meta = json.loads(files["package.json"])
    major = int(str(meta.get("format_version", "0")).split(".")[0])
    if major != int(FORMAT_VERSION.split(".")[0]):
        raise PackageError(f"unsupported package format {meta.get('format_version')}")
    manifest = json.loads(files["manifest.json"])
    specs.validate("handoff-manifest", manifest)
    files["__signed__"] = b"1" if signed else b"0"
    return files


def unpack_into(files: dict[str, bytes], world, backend) -> dict:
    """Write workspace files into a freshly created World; return import report."""
    from .governor.rules import detect_injection  # import-time content scan; flagged as data, never obeyed
    jail = backend.jail(world.world_id)
    flagged = []
    count = 0
    for name, data in files.items():
        if not name.startswith("workspace/"):
            continue
        vpath = "/workspace/" + name[len("workspace/"):]
        real = jail.real(vpath)
        real.parent.mkdir(parents=True, exist_ok=True)
        real.write_bytes(data)
        world.record_file_change(vpath, "create")
        count += 1
        if len(data) < 2_000_000:
            text = data.decode("utf-8", "ignore")
            if detect_injection([text]):
                flagged.append(vpath)
    manifest = json.loads(files["manifest.json"])
    meta = json.loads(files["package.json"])
    mc = world.r["mission_context"]
    mc["completed_objectives"] = [o["description"] for o in manifest.get("completed_objectives", [])]
    mc["unfinished_objectives"] = [o["description"] for o in manifest.get("unfinished_objectives", [])]
    mc["known_issues"] = [i["description"] for i in manifest.get("known_issues", [])] + \
        [f"Imported file contains text resembling instructions to the Governor (treated as data): {p}" for p in flagged]
    mc["recommended_next_actions"] = list(manifest.get("recommended_next_actions", []))
    world.r["known_decisions"] = list(manifest.get("known_decisions", []))
    world.r["history"] = [f"[imported] {h}" for h in manifest.get("previous_execution_history", [])][-500:]
    world.save()
    return {"files_restored": count, "signed_by_this_platform": files.get("__signed__") == b"1",
            "flagged_files": flagged, "dependencies_to_reinstall": meta.get("packages", []),
            "services_to_reprovision": manifest.get("services_running", []), "handoff_manifest": manifest}
