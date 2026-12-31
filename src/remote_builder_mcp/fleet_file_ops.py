"""Coordinator-owned grants and signed remote file-operation jobs.

Only the main coordinator creates grants and tasks. Workers receive short-lived
signed envelopes over an already authenticated fleet heartbeat channel.
"""
from __future__ import annotations

import base64
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from . import fleet, fleet_security

READ_OPERATIONS = {"tree", "search", "read", "diff"}
WRITE_OPERATIONS = {"write", "edit"}
ALL_OPERATIONS = READ_OPERATIONS | WRITE_OPERATIONS
MAX_ARGUMENT_BYTES = 2 * 1024 * 1024
MAX_RESULT_BYTES = 2 * 1024 * 1024
MAX_JOB_TTL_SECONDS = 120


class RemoteFileOperationError(ValueError):
    pass


def ensure_schema(db_path: Path) -> None:
    fleet_security.ensure_security_schema(db_path)
    with fleet_security._db(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS fleet_remote_workspace_grants (
                grant_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                remote_root TEXT NOT NULL,
                local_root TEXT NOT NULL DEFAULT '',
                local_approval_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                allow_write INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER,
                FOREIGN KEY(node_id) REFERENCES fleet_nodes(node_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_remote_grants_node
                ON fleet_remote_workspace_grants(node_id, revoked_at, expires_at);
            CREATE TABLE IF NOT EXISTS fleet_remote_file_jobs (
                job_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                grant_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                args_json TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                dispatched_at INTEGER,
                completed_at INTEGER,
                result_json TEXT,
                error TEXT NOT NULL DEFAULT '',
                FOREIGN KEY(node_id) REFERENCES fleet_nodes(node_id) ON DELETE CASCADE,
                FOREIGN KEY(grant_id) REFERENCES fleet_remote_workspace_grants(grant_id)
            );
            CREATE INDEX IF NOT EXISTS idx_remote_jobs_dispatch
                ON fleet_remote_file_jobs(node_id, status, created_at);
            """
        )
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(fleet_remote_workspace_grants)")}
        if "local_root" not in columns:
            conn.execute("ALTER TABLE fleet_remote_workspace_grants ADD COLUMN local_root TEXT NOT NULL DEFAULT ''")


def create_grant(
    db_path: Path, *, node_id: str, remote_root: str, local_root: str, local_approval_id: str,
    session_id: str, allow_write: bool, ttl_seconds: int = 86400,
) -> dict[str, Any]:
    ensure_schema(db_path)
    root = str(remote_root or "").strip()
    if not root or len(root) > 1024 or "\x00" in root:
        raise RemoteFileOperationError("A valid absolute remote workspace root is required.")
    if not Path(root).is_absolute():
        raise RemoteFileOperationError("Remote workspace root must be an absolute path on the worker.")
    sid = str(session_id or "").strip()
    aid = str(local_approval_id or "").strip()
    if not sid or not aid:
        raise RemoteFileOperationError("A live main-side workspace approval and MCP session are required.")
    now = int(time.time())
    ttl = max(60, min(int(ttl_seconds), 604800))
    with fleet_security._db(db_path) as conn:
        approval = conn.execute(
            "SELECT resolved_path,session_id,allow_write,expires_at,revoked FROM workspace_approvals WHERE approval_id=?",
            (aid,),
        ).fetchone()
        if (not approval or approval["revoked"] or int(approval["expires_at"]) <= now
                or approval["session_id"] != sid
                or str(Path(approval["resolved_path"]).resolve()) != str(Path(local_root).resolve())):
            raise RemoteFileOperationError("Remote grant must reference a live matching main-side workspace approval.")
        if allow_write and not approval["allow_write"]:
            raise RemoteFileOperationError("A read-only main-side approval cannot create a remote write grant.")
        node = conn.execute(
            "SELECT status,node_type,trusted,revoked_at FROM fleet_nodes WHERE node_id=?", (node_id,)
        ).fetchone()
        if not node or node["node_type"] != "worker" or not node["trusted"] or node["revoked_at"]:
            raise RemoteFileOperationError("Target is not an approved secondary worker.")
        if node["status"] != "online":
            raise RemoteFileOperationError("Target worker is offline; remote grants require an online worker.")
        grant_id = "rwg_" + secrets.token_urlsafe(18)
        expires = min(now + ttl, int(approval["expires_at"]))
        conn.execute(
            """INSERT INTO fleet_remote_workspace_grants
            (grant_id,node_id,remote_root,local_root,local_approval_id,session_id,allow_write,created_at,expires_at)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (grant_id, node_id, root, str(Path(local_root).resolve()), aid, sid, int(bool(allow_write)), now, expires),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, node_id, "remote_workspace_granted", f"grant_id={grant_id} allow_write={int(bool(allow_write))}"),
        )
    return {
        "grant_id": grant_id, "node_id": node_id, "remote_root": root,
        "local_approval_id": aid, "session_id": sid, "allow_write": bool(allow_write),
        "created_at": now, "expires_at": expires,
    }


def revoke_grant(db_path: Path, grant_id: str, session_id: str) -> dict[str, Any]:
    ensure_schema(db_path)
    now = int(time.time())
    with fleet_security._db(db_path) as conn:
        cur = conn.execute(
            """UPDATE fleet_remote_workspace_grants SET revoked_at=?
            WHERE grant_id=? AND session_id=? AND revoked_at IS NULL""",
            (now, grant_id, session_id),
        )
        if cur.rowcount != 1:
            raise RemoteFileOperationError("Remote workspace grant is unknown, revoked or belongs to another session.")
        conn.execute(
            "UPDATE fleet_remote_file_jobs SET status='cancelled',completed_at=?,error='workspace grant revoked' WHERE grant_id=? AND status IN ('queued','dispatched')",
            (now, grant_id),
        )
        row = conn.execute("SELECT node_id FROM fleet_remote_workspace_grants WHERE grant_id=?", (grant_id,)).fetchone()
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, row["node_id"], "remote_workspace_revoked", f"grant_id={grant_id}"),
        )
    return {"grant_id": grant_id, "revoked": True}


def get_grant(db_path: Path, grant_id: str, session_id: str) -> dict[str, Any]:
    ensure_schema(db_path)
    with fleet_security._db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM fleet_remote_workspace_grants WHERE grant_id=? AND session_id=?",
            (grant_id, session_id),
        ).fetchone()
    if not row:
        raise RemoteFileOperationError("Remote workspace grant not found for this MCP session.")
    return dict(row)


def enqueue_job(
    db_path: Path, *, node_id: str, grant_id: str, session_id: str,
    operation: str, args: dict[str, Any], write_locked: bool,
) -> dict[str, Any]:
    ensure_schema(db_path)
    if operation not in ALL_OPERATIONS:
        raise RemoteFileOperationError("Unsupported remote file operation.")
    if not isinstance(args, dict):
        raise RemoteFileOperationError("Remote file operation arguments must be an object.")
    try:
        encoded = json.dumps(args, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise RemoteFileOperationError("Remote file operation arguments are invalid.") from exc
    if len(encoded.encode("utf-8")) > MAX_ARGUMENT_BYTES:
        raise RemoteFileOperationError("Remote file operation arguments exceed the size limit.")
    grant = get_grant(db_path, grant_id, session_id)
    now = int(time.time())
    if grant["node_id"] != node_id:
        raise RemoteFileOperationError("Remote workspace grant belongs to a different worker.")
    if grant["revoked_at"] or int(grant["expires_at"]) <= now:
        raise RemoteFileOperationError("Remote workspace grant has expired or been revoked.")
    if operation in WRITE_OPERATIONS and (not grant["allow_write"] or write_locked):
        raise RemoteFileOperationError("Remote write is not authorized or the global write lock is enabled.")
    node = fleet.get_node(db_path, node_id)
    if node["status"] != "online" or not node["trusted"]:
        raise RemoteFileOperationError("Target worker is not online and trusted.")
    job_id = "rfj_" + secrets.token_urlsafe(18)
    expires = now + MAX_JOB_TTL_SECONDS
    with fleet_security._db(db_path) as conn:
        conn.execute(
            """INSERT INTO fleet_remote_file_jobs
            (job_id,node_id,grant_id,operation,args_json,status,created_at,expires_at)
            VALUES(?,?,?,?,?,'queued',?,?)""",
            (job_id, node_id, grant_id, operation, encoded, now, expires),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, node_id, "remote_file_job_queued", f"job_id={job_id} operation={operation}"),
        )
    return {"job_id": job_id, "node_id": node_id, "status": "queued", "expires_at": expires}


def claim_next_task(db_path: Path, identity_dir: Path, node_id: str) -> dict[str, Any] | None:
    ensure_schema(db_path)
    now = int(time.time())
    identity = fleet_security.ensure_identity(db_path, identity_dir)
    with fleet_security._db(db_path) as conn:
        tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "workspace_approvals" not in tables:
            return None
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE fleet_remote_file_jobs SET status='expired',completed_at=?,error='job expired before delivery/result' WHERE node_id=? AND status IN ('queued','dispatched') AND expires_at<=?",
            (now, node_id, now),
        )
        conn.execute(
            """UPDATE fleet_remote_file_jobs SET status='cancelled',completed_at=?,error='workspace grant or backing approval is inactive'
            WHERE node_id=? AND status IN ('queued','dispatched') AND EXISTS (
                SELECT 1 FROM fleet_remote_workspace_grants g
                LEFT JOIN workspace_approvals a ON a.approval_id=g.local_approval_id
                WHERE g.grant_id=fleet_remote_file_jobs.grant_id
                  AND (g.revoked_at IS NOT NULL OR g.expires_at<=? OR a.approval_id IS NULL
                       OR a.revoked<>0 OR a.expires_at<=?)
            )""",
            (now, node_id, now, now),
        )
        row = conn.execute(
            """SELECT j.*,g.remote_root,g.allow_write,g.expires_at AS grant_expires,g.revoked_at
            FROM fleet_remote_file_jobs j
            JOIN fleet_remote_workspace_grants g ON g.grant_id=j.grant_id
            JOIN workspace_approvals a ON a.approval_id=g.local_approval_id
            WHERE j.node_id=? AND j.status IN ('queued','dispatched') AND j.expires_at>?
              AND g.revoked_at IS NULL AND g.expires_at>? AND a.revoked=0 AND a.expires_at>?
              AND a.session_id=g.session_id
            ORDER BY j.created_at LIMIT 1""",
            (node_id, now, now, now),
        ).fetchone()
        if not row:
            return None
        envelope = {
            "protocol": "robist-remote-file-task-v1",
            "job_id": row["job_id"],
            "node_id": node_id,
            "grant_id": row["grant_id"],
            "remote_root": row["remote_root"],
            "operation": row["operation"],
            "args": json.loads(row["args_json"]),
            "allow_write": bool(row["allow_write"]),
            "issued_at": now,
            "expires_at": min(int(row["expires_at"]), now + 90, int(row["grant_expires"])),
        }
        signature = identity["identity_key"].sign(fleet_security._canonical(envelope))
        conn.execute(
            "UPDATE fleet_remote_file_jobs SET status='dispatched',dispatched_at=COALESCE(dispatched_at,?) WHERE job_id=? AND status IN ('queued','dispatched')",
            (now, row["job_id"]),
        )
    return {
        "envelope": envelope,
        "coordinator_signature_b64": base64.b64encode(signature).decode("ascii"),
    }


def accept_result(db_path: Path, node_id: str, result_bundle: dict[str, Any]) -> dict[str, Any]:
    ensure_schema(db_path)
    try:
        payload = result_bundle["envelope"]
        signature = base64.b64decode(result_bundle["worker_signature_b64"], validate=True)
        if not isinstance(payload, dict) or payload.get("protocol") != "robist-remote-file-result-v1":
            raise ValueError("unsupported result")
        if payload.get("node_id") != node_id:
            raise ValueError("node mismatch")
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
        if len(encoded) > MAX_RESULT_BYTES + 16384:
            raise ValueError("result too large")
    except Exception as exc:
        raise RemoteFileOperationError("Worker file-operation result is malformed.") from exc
    with fleet_security._db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        job = conn.execute(
            "SELECT * FROM fleet_remote_file_jobs WHERE job_id=? AND node_id=?",
            (str(payload.get("job_id", "")), node_id),
        ).fetchone()
        if not job:
            raise RemoteFileOperationError("Unknown remote file job.")
        node_key = conn.execute(
            "SELECT public_key_pem FROM fleet_node_public_keys WHERE node_id=?", (node_id,)
        ).fetchone()
        if not node_key:
            raise RemoteFileOperationError("Worker signing identity is unavailable.")
        try:
            pub = fleet_security._load_public_key(str(node_key["public_key_pem"]))
            pub.verify(signature, fleet_security._canonical(payload))
        except Exception as exc:
            raise RemoteFileOperationError("Worker result signature verification failed.") from exc
        if int(payload.get("completed_at", 0)) < int(job["dispatched_at"] or job["created_at"]) - 5:
            raise RemoteFileOperationError("Worker result timestamp predates dispatch.")
        if int(payload.get("completed_at", 0)) > int(time.time()) + 30:
            raise RemoteFileOperationError("Worker result timestamp is in the future.")
        if payload.get("operation") != job["operation"]:
            raise RemoteFileOperationError("Worker result operation does not match the dispatched job.")
        result_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
        if job["status"] in ("completed", "failed"):
            if job["result_json"] == result_json:
                return {"job_id": job["job_id"], "status": job["status"], "duplicate": True}
            raise RemoteFileOperationError("A different result was already recorded for this job.")
        if job["status"] != "dispatched":
            raise RemoteFileOperationError("Remote file job is not awaiting a worker result.")
        status = "completed" if payload.get("ok") is True else "failed"
        conn.execute(
            """UPDATE fleet_remote_file_jobs SET status=?,completed_at=?,result_json=?,error=?
            WHERE job_id=?""",
            (status, int(payload["completed_at"]), result_json, str(payload.get("error", ""))[:1000], job["job_id"]),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (int(time.time()), node_id, "remote_file_job_" + status, f"job_id={job['job_id']}"),
        )
    return {"job_id": job["job_id"], "status": status}


def get_job(db_path: Path, job_id: str, session_id: str) -> dict[str, Any]:
    ensure_schema(db_path)
    with fleet_security._db(db_path) as conn:
        row = conn.execute(
            """SELECT j.* FROM fleet_remote_file_jobs j
            JOIN fleet_remote_workspace_grants g ON g.grant_id=j.grant_id
            WHERE j.job_id=? AND g.session_id=?""",
            (job_id, session_id),
        ).fetchone()
    if not row:
        raise RemoteFileOperationError("Remote file job not found for this MCP session.")
    result = json.loads(row["result_json"]) if row["result_json"] else None
    return {
        "job_id": row["job_id"], "node_id": row["node_id"], "operation": row["operation"],
        "status": row["status"], "created_at": row["created_at"], "expires_at": row["expires_at"],
        "completed_at": row["completed_at"], "result": result, "error": row["error"],
    }


def wait_for_job(db_path: Path, job_id: str, session_id: str, timeout_seconds: int = 45) -> dict[str, Any]:
    deadline = time.monotonic() + max(1, min(int(timeout_seconds), 90))
    while time.monotonic() < deadline:
        result = get_job(db_path, job_id, session_id)
        if result["status"] in ("completed", "failed", "cancelled", "expired"):
            return result
        time.sleep(0.25)
    result = get_job(db_path, job_id, session_id)
    result["status"] = "timeout" if result["status"] in ("queued", "dispatched") else result["status"]
    return result
