"""Verify, isolate and sign coordinator-authorized remote executable jobs."""
from __future__ import annotations

import base64
import json
import os
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509 import Certificate

from node_agent import execution
from node_agent.appcontainer_runtime import run_isolated


class ExecutionTaskError(PermissionError):
    pass


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _normalize(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def _cache_path(state_dir: Path) -> Path:
    return state_dir / "execution-job-cache.json"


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
    raw = json.dumps(dict(list(cache.items())[-100:]), separators=(",", ":"), ensure_ascii=True)
    temp = path.with_name(path.name + ".tmp")
    try:
        with temp.open("w", encoding="utf-8") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def _validate_task(task_bundle: dict, *, node_id: str, coordinator_certificate: Certificate) -> dict:
    try:
        envelope = task_bundle["envelope"]
        signature = base64.b64decode(task_bundle["coordinator_signature_b64"], validate=True)
        if not isinstance(envelope, dict) or envelope.get("protocol") != "robist-remote-execution-task-v1":
            raise ValueError("unsupported task protocol")
        coordinator_key = coordinator_certificate.public_key()
        if not isinstance(coordinator_key, Ed25519PublicKey):
            raise ValueError("unsupported coordinator key")
        coordinator_key.verify(signature, _canonical(envelope))
        now = int(time.time())
        if envelope.get("node_id") != node_id:
            raise ValueError("task targets a different worker")
        issued = int(envelope.get("issued_at", 0))
        expires = int(envelope.get("expires_at", 0))
        if issued > now + 15 or expires <= now or expires - issued > 120:
            raise ValueError("task is expired or outside its validity window")
        job_id = str(envelope.get("job_id", ""))
        grant_id = str(envelope.get("grant_id", ""))
        root = str(envelope.get("remote_root", ""))
        executable = str(envelope.get("executable", ""))
        allowed = envelope.get("allowed_executables")
        argv = envelope.get("argv")
        timeout = int(envelope.get("timeout_seconds", 0))
        allow_write = envelope.get("allow_write")
        root_path = Path(root)
        if (not job_id or not grant_id or not root or len(root) > 1024
                or not root_path.is_absolute() or root.startswith("\\\\")
                or root_path == Path(root_path.anchor) or any(part == ".." for part in root_path.parts)):
            raise ValueError("task workspace root is invalid")
        if not isinstance(allowed, list) or not 1 <= len(allowed) <= 32:
            raise ValueError("task executable allowlist is invalid")
        normalized_allowed = {_normalize(str(item)) for item in allowed}
        if _normalize(executable) not in normalized_allowed:
            raise ValueError("executable is not authorized by the signed grant")
        if not isinstance(argv, list) or len(argv) > execution.MAX_ARGUMENTS:
            raise ValueError("argument list is invalid")
        total = 0
        for item in argv:
            if not isinstance(item, str) or "\x00" in item or len(item) > 8192:
                raise ValueError("argument list contains an invalid value")
            total += len(item.encode("utf-8"))
        if total > execution.MAX_ARGUMENT_BYTES:
            raise ValueError("argument list exceeds the size limit")
        if not 1 <= timeout <= execution.MAX_TIMEOUT_SECONDS:
            raise ValueError("execution timeout is outside policy")
        if allow_write is not False:
            raise ValueError("worker execution tasks must be read-only")
        return {
            "job_id": job_id, "grant_id": grant_id, "node_id": node_id,
            "root": root, "executable": executable, "argv": argv,
            "timeout": timeout, "allow_write": allow_write,
        }
    except Exception as exc:
        raise ExecutionTaskError(f"Coordinator execution-task verification failed: {exc}") from exc


def execute_signed_execution_task(
    task_bundle: dict, *, node_id: str, coordinator_certificate: Certificate,
    worker_key: Ed25519PrivateKey, state_dir: Path, stop_event=None,
) -> dict:
    task = _validate_task(task_bundle, node_id=node_id, coordinator_certificate=coordinator_certificate)
    cache_file = _cache_path(state_dir)
    cache = _load_cache(cache_file)
    cached = cache.get(task["job_id"])
    if isinstance(cached, dict):
        return cached
    try:
        result = run_isolated(
            task["root"], task["executable"], task["argv"],
            timeout_seconds=task["timeout"], stop_event=stop_event,
            allow_write=task["allow_write"], state_dir=state_dir,
        )
    except Exception as exc:
        result = {
            "status": "failed", "exit_code": -1, "stdout": "",
            "stderr": f"{type(exc).__name__}: {exc}"[:4000], "duration_seconds": 0.0,
        }
    status = result["status"]
    if status == "completed" and result["exit_code"] != 0:
        status = "failed"
    payload = {
        "protocol": "robist-remote-execution-result-v1",
        "job_id": task["job_id"], "grant_id": task["grant_id"], "node_id": node_id,
        "executable": _normalize(task["executable"]),
        "status": status, "exit_code": int(result["exit_code"]),
        "stdout": str(result["stdout"])[:execution.MAX_OUTPUT_BYTES],
        "stderr": str(result["stderr"])[:execution.MAX_OUTPUT_BYTES],
        "duration_seconds": float(result["duration_seconds"]),
        "completed_at": int(time.time()), "error": "",
    }
    if len(_canonical(payload)) > 160 * 1024:
        payload["stdout"] = payload["stdout"][:16000]
        payload["stderr"] = payload["stderr"][:16000]
        payload["error"] = "Signed execution result was truncated to the transport limit."
    bundle = {
        "envelope": payload,
        "worker_signature_b64": base64.b64encode(worker_key.sign(_canonical(payload))).decode("ascii"),
    }
    cache[task["job_id"]] = bundle
    _save_cache(cache_file, cache)
    return bundle


class ExecutionRunner:
    """Runs one job in a background thread so worker heartbeats continue."""

    def __init__(self, *, node_id: str, coordinator_certificate: Certificate,
                 worker_key: Ed25519PrivateKey, state_dir: Path):
        self.node_id = node_id
        self.coordinator_certificate = coordinator_certificate
        self.worker_key = worker_key
        self.state_dir = state_dir
        self._lock = threading.RLock()
        self._thread = None
        self._stop = None
        self._active_job_id = None
        self._result = None

    @property
    def active_job_id(self) -> str | None:
        with self._lock:
            return self._active_job_id

    def peek_result(self) -> dict | None:
        with self._lock:
            return self._result

    def acknowledge_result(self, job_id: str) -> None:
        with self._lock:
            if self._active_job_id == job_id and self._result is not None:
                self._result = None
                self._active_job_id = None
                self._thread = None
                self._stop = None

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            if self._active_job_id != job_id or self._stop is None:
                return False
            self._stop.set()
            return True

    def start(self, task_bundle: dict) -> bool:
        task = _validate_task(
            task_bundle, node_id=self.node_id,
            coordinator_certificate=self.coordinator_certificate,
        )
        with self._lock:
            if self._active_job_id is not None:
                return False
            self._active_job_id = task["job_id"]
            self._stop = threading.Event()
            stop_event = self._stop

            def run():
                try:
                    result = execute_signed_execution_task(
                        task_bundle, node_id=self.node_id,
                        coordinator_certificate=self.coordinator_certificate,
                        worker_key=self.worker_key, state_dir=self.state_dir,
                        stop_event=stop_event,
                    )
                except Exception as exc:
                    import logging
                    logging.getLogger("robist.node_agent").exception("Remote execution task failed before normal result creation: %s", exc)
                    payload = {
                        "protocol": "robist-remote-execution-result-v1",
                        "job_id": task["job_id"], "grant_id": task["grant_id"], "node_id": self.node_id,
                        "executable": _normalize(task["executable"]), "status": "failed",
                        "exit_code": -1, "stdout": "", "stderr": "",
                        "duration_seconds": 0.0, "completed_at": int(time.time()),
                        "error": "Worker isolation setup or result persistence failed.",
                    }
                    result = {
                        "envelope": payload,
                        "worker_signature_b64": base64.b64encode(
                            self.worker_key.sign(_canonical(payload))
                        ).decode("ascii"),
                    }
                with self._lock:
                    if self._active_job_id == task["job_id"]:
                        self._result = result

            self._thread = threading.Thread(target=run, name="RobistRemoteExecution", daemon=True)
            self._thread.start()
            return True
