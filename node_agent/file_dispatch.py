"""Verify and execute coordinator-signed remote file tasks on a worker."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509 import Certificate

from node_agent import file_ops

_ALLOWED = {"tree", "search", "read", "write", "edit", "diff"}
_WRITE = {"write", "edit"}


class FileTaskError(PermissionError):
    pass


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _cache_path(state_dir: Path) -> Path:
    return state_dir / "file-job-cache.json"


def _load_cache(path: Path) -> dict:
    try:
        if path.exists() and path.stat().st_size <= 4 * 1024 * 1024:
            value = json.loads(path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        pass
    return {}


def _save_cache(path: Path, cache: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    items = list(cache.items())[-100:]
    raw = json.dumps(dict(items), separators=(",", ":"), ensure_ascii=True)
    fd, temp_name = tempfile.mkstemp(prefix=".robist-job-cache-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def execute_signed_file_task(
    task_bundle: dict,
    *,
    node_id: str,
    coordinator_certificate: Certificate,
    worker_key: Ed25519PrivateKey,
    state_dir: Path,
) -> dict:
    """Return a worker-signed result bundle; replayed job IDs return the cached result."""
    try:
        envelope = task_bundle["envelope"]
        signature = base64.b64decode(task_bundle["coordinator_signature_b64"], validate=True)
        if not isinstance(envelope, dict) or envelope.get("protocol") != "robist-remote-file-task-v1":
            raise ValueError("unsupported task protocol")
        coordinator_key = coordinator_certificate.public_key()
        if not isinstance(coordinator_key, Ed25519PublicKey):
            raise ValueError("unsupported coordinator key")
        coordinator_key.verify(signature, _canonical(envelope))
        now = int(time.time())
        if envelope.get("node_id") != node_id:
            raise ValueError("task targets a different worker")
        if int(envelope.get("issued_at", 0)) > now + 15 or int(envelope.get("expires_at", 0)) <= now:
            raise ValueError("task is expired or not yet valid")
        if int(envelope.get("expires_at", 0)) - int(envelope.get("issued_at", 0)) > 120:
            raise ValueError("task lifetime exceeds policy")
        job_id = str(envelope.get("job_id", ""))
        grant_id = str(envelope.get("grant_id", ""))
        root = str(envelope.get("remote_root", ""))
        operation = str(envelope.get("operation", ""))
        args = envelope.get("args")
        if not job_id or not grant_id or not root or len(root) > 1024 or not Path(root).is_absolute():
            raise ValueError("task workspace root is not an absolute path")
        if not isinstance(args, dict) or operation not in _ALLOWED:
            raise ValueError("task fields are incomplete or unsupported")
        if len(_canonical(args)) > 2 * 1024 * 1024:
            raise ValueError("task arguments exceed the worker limit")
        if operation in _WRITE and envelope.get("allow_write") is not True:
            raise ValueError("task does not carry write permission")
    except Exception as exc:
        raise FileTaskError(f"Coordinator file-task verification failed: {exc}") from exc

    cache_path = _cache_path(state_dir)
    cache = _load_cache(cache_path)
    cached = cache.get(job_id)
    if isinstance(cached, dict):
        return cached

    result_payload = {
        "protocol": "robist-remote-file-result-v1",
        "job_id": job_id,
        "node_id": node_id,
        "operation": operation,
        "completed_at": int(time.time()),
        "ok": False,
        "result": None,
        "error": "",
    }
    try:
        if operation == "tree":
            result = file_ops.list_tree(root, str(args.get("relative_path", ".")),
                                        int(args.get("max_depth", 4)), int(args.get("max_entries", 200)))
        elif operation == "search":
            result = file_ops.search_workspace(root, str(args.get("relative_path", ".")),
                                                str(args.get("query", "")), str(args.get("mode", "content")),
                                                int(args.get("max_results", 100)))
        elif operation == "read":
            result = file_ops.read_workspace_file(root, str(args.get("relative_path", "")))
        elif operation == "write":
            result = file_ops.write_workspace_file(root, str(args.get("relative_path", "")),
                                                   str(args.get("content", "")))
        elif operation == "edit":
            result = file_ops.edit_workspace_file(root, str(args.get("relative_path", "")),
                                                  str(args.get("old_text", "")), str(args.get("new_text", "")))
        else:
            result = file_ops.diff_workspace_files(root, str(args.get("relative_path", "")),
                                                   str(args.get("proposed_content", "")))
        result_payload.update({"ok": True, "result": result})
    except Exception as exc:
        result_payload["error"] = f"{type(exc).__name__}: {exc}"[:1000]
    result_payload["completed_at"] = int(time.time())
    if len(_canonical(result_payload)) > 2 * 1024 * 1024:
        result_payload.update({"ok": False, "result": None, "error": "Result exceeds the signed transport payload limit."})
    result_signature = base64.b64encode(worker_key.sign(_canonical(result_payload))).decode("ascii")
    bundle = {"envelope": result_payload, "worker_signature_b64": result_signature}
    cache[job_id] = bundle
    _save_cache(cache_path, cache)
    return bundle
