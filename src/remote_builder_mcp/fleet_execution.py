"""Coordinator-owned execution grants and signed remote executable jobs.

Execution is disabled unless a main-side grant explicitly allowlists an exact
worker executable and references a live workspace approval.
"""
from __future__ import annotations

import base64
import json
import math
import os
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import fleet, fleet_security

MAX_EXECUTABLES = 32
MAX_ARGUMENTS = 256
MAX_ARGUMENT_BYTES = 32768
MAX_TIMEOUT_SECONDS = 600
MAX_JOB_TTL_SECONDS = 900
MAX_RESULT_BYTES = 160 * 1024
_BLOCKED_EXECUTABLES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe",
}


class RemoteExecutionError(ValueError):
    pass


def _normalize_executable(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 1024 or "\x00" in value:
        raise RemoteExecutionError("Executable must be a bounded absolute Windows .exe path.")
    raw = value.strip()
    path = Path(raw)
    if raw.startswith("\\\\") or any(part == ".." for part in path.parts):
        raise RemoteExecutionError("Executable path cannot be UNC or contain parent traversal.")
    if not path.is_absolute() or path.suffix.lower() != ".exe":
        raise RemoteExecutionError("Only an absolute .exe executable path is permitted; shell commands are not accepted.")
    if path.name.lower() in _BLOCKED_EXECUTABLES:
        raise RemoteExecutionError("Interactive shells and script-host executables are not permitted.")
    return os.path.normcase(os.path.normpath(str(path)))


def ensure_schema(db_path: Path) -> None:
    fleet_security.ensure_security_schema(db_path)
    with fleet_security._db(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS fleet_remote_execution_grants (
                grant_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                remote_root TEXT NOT NULL,
                local_root TEXT NOT NULL,
                local_approval_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                allowed_executables_json TEXT NOT NULL,
                allow_write INTEGER NOT NULL DEFAULT 0,
                max_timeout_seconds INTEGER NOT NULL DEFAULT 180,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER,
                FOREIGN KEY(node_id) REFERENCES fleet_nodes(node_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_remote_execution_grants_node
                ON fleet_remote_execution_grants(node_id, revoked_at, expires_at);
            CREATE TABLE IF NOT EXISTS fleet_remote_execution_jobs (
                job_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                grant_id TEXT NOT NULL,
                executable TEXT NOT NULL,
                argv_json TEXT NOT NULL,
                timeout_seconds INTEGER NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                dispatched_at INTEGER,
                completed_at INTEGER,
                result_json TEXT,
                error TEXT NOT NULL DEFAULT '',
                FOREIGN KEY(node_id) REFERENCES fleet_nodes(node_id) ON DELETE CASCADE,
                FOREIGN KEY(grant_id) REFERENCES fleet_remote_execution_grants(grant_id)
            );
            CREATE INDEX IF NOT EXISTS idx_remote_execution_jobs_dispatch
                ON fleet_remote_execution_jobs(node_id, status, created_at);
            """
        )


def create_grant(
    db_path: Path, *, node_id: str, remote_root: str, local_root: str,
    local_approval_id: str, session_id: str, allowed_executables: list[str],
    allow_write: bool = False, max_timeout_seconds: int = 180, ttl_seconds: int = 3600,
) -> dict[str, Any]:
    ensure_schema(db_path)
    root = str(remote_root or "").strip()
    root_path = Path(root)
    if (not root or len(root) > 1024 or "\x00" in root or root.startswith("\\\\")
            or not root_path.is_absolute() or root_path == Path(root_path.anchor)
            or any(part == ".." for part in root_path.parts)):
        raise RemoteExecutionError("Remote execution workspace must be a non-root absolute worker-local path without traversal or UNC prefixes.")
    if not isinstance(allowed_executables, list) or not 1 <= len(allowed_executables) <= MAX_EXECUTABLES:
        raise RemoteExecutionError("Provide between 1 and 32 exact executable paths.")
    normalized = []
    for item in allowed_executables:
        path = _normalize_executable(item)
        if path not in normalized:
            normalized.append(path)
    if not normalized:
        raise RemoteExecutionError("At least one executable must be explicitly allowlisted.")
    if allow_write:
        raise RemoteExecutionError("Writable execution grants are disabled until isolated workspace writeback is implemented.")
    timeout_cap = max(1, min(int(max_timeout_seconds), MAX_TIMEOUT_SECONDS))
    ttl = max(60, min(int(ttl_seconds), 604800))
    now = int(time.time())
    sid = str(session_id or "").strip()
    aid = str(local_approval_id or "").strip()
    if not sid or not aid:
        raise RemoteExecutionError("A live main-side workspace approval and MCP session are required.")
    with fleet_security._db(db_path) as conn:
        approval = conn.execute(
            "SELECT resolved_path,session_id,allow_write,expires_at,revoked FROM workspace_approvals WHERE approval_id=?",
            (aid,),
        ).fetchone()
        if (not approval or approval["revoked"] or int(approval["expires_at"]) <= now
                or approval["session_id"] != sid
                or str(Path(approval["resolved_path"]).resolve()) != str(Path(local_root).resolve())):
            raise RemoteExecutionError("Execution grant must reference a live matching main-side workspace approval.")
        if allow_write and not approval["allow_write"]:
            raise RemoteExecutionError("A read-only workspace approval cannot authorize writable execution.")
        node = conn.execute(
            "SELECT status,node_type,trusted,revoked_at FROM fleet_nodes WHERE node_id=?", (node_id,)
        ).fetchone()
        if not node or node["node_type"] != "worker" or not node["trusted"] or node["revoked_at"]:
            raise RemoteExecutionError("Target is not an approved secondary worker.")
        if node["status"] != "online":
            raise RemoteExecutionError("Target worker is offline; execution grants require an online worker.")
        grant_id = "reg_" + secrets.token_urlsafe(18)
        expires = min(now + ttl, int(approval["expires_at"]))
        conn.execute(
            """INSERT INTO fleet_remote_execution_grants
            (grant_id,node_id,remote_root,local_root,local_approval_id,session_id,
             allowed_executables_json,allow_write,max_timeout_seconds,created_at,expires_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (grant_id,node_id,root,str(Path(local_root).resolve()),aid,sid,
             json.dumps(normalized,separators=(",",":")),int(bool(allow_write)),timeout_cap,now,expires),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now,node_id,"remote_execution_granted",f"grant_id={grant_id} allow_write={int(bool(allow_write))} executables={len(normalized)}"),
        )
    return {
        "grant_id":grant_id,"node_id":node_id,"remote_root":root,
        "local_approval_id":aid,"allowed_executables":normalized,
        "allow_write":bool(allow_write),"max_timeout_seconds":timeout_cap,
        "created_at":now,"expires_at":expires,
    }


def get_grant(db_path: Path, grant_id: str, session_id: str) -> dict[str, Any]:
    ensure_schema(db_path)
    with fleet_security._db(db_path) as conn:
        row=conn.execute(
            "SELECT * FROM fleet_remote_execution_grants WHERE grant_id=? AND session_id=?",
            (grant_id,session_id),
        ).fetchone()
    if not row:
        raise RemoteExecutionError("Remote execution grant not found for this MCP session.")
    result=dict(row)
    result["allowed_executables"]=json.loads(result.pop("allowed_executables_json"))
    result["allow_write"]=bool(result["allow_write"])
    return result


def revoke_grant(db_path: Path, grant_id: str, session_id: str) -> dict[str, Any]:
    ensure_schema(db_path)
    now=int(time.time())
    with fleet_security._db(db_path) as conn:
        cur=conn.execute(
            "UPDATE fleet_remote_execution_grants SET revoked_at=? WHERE grant_id=? AND session_id=? AND revoked_at IS NULL",
            (now,grant_id,session_id),
        )
        if cur.rowcount!=1:
            raise RemoteExecutionError("Execution grant is unknown, revoked or belongs to another session.")
        row=conn.execute("SELECT node_id FROM fleet_remote_execution_grants WHERE grant_id=?",(grant_id,)).fetchone()
        conn.execute(
            "UPDATE fleet_remote_execution_jobs SET status='cancelled',completed_at=?,error='execution grant revoked before dispatch' WHERE grant_id=? AND status='queued'",
            (now,grant_id),
        )
        conn.execute(
            "UPDATE fleet_remote_execution_jobs SET status='cancel_requested',error='execution grant revoked; worker cancellation required' WHERE grant_id=? AND status IN ('dispatched','cancel_requested')",
            (grant_id,),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now,row["node_id"],"remote_execution_grant_revoked",f"grant_id={grant_id}"),
        )
    return {"grant_id":grant_id,"revoked":True}


def enqueue_job(
    db_path: Path, *, node_id: str, grant_id: str, session_id: str,
    executable: str, argv: list[str], timeout_seconds: int, write_locked: bool,
) -> dict[str, Any]:
    ensure_schema(db_path)
    grant=get_grant(db_path,grant_id,session_id)
    if grant["node_id"]!=node_id or grant["revoked_at"] or int(grant["expires_at"])<=int(time.time()):
        raise RemoteExecutionError("Execution grant is expired, revoked or bound to another worker.")
    normalized=_normalize_executable(executable)
    if normalized not in grant["allowed_executables"]:
        raise RemoteExecutionError("Executable is not in the exact allowlist for this execution grant.")
    if not isinstance(argv,list) or len(argv)>MAX_ARGUMENTS:
        raise RemoteExecutionError("Argument list is invalid or exceeds the argument count limit.")
    total=0
    for item in argv:
        if not isinstance(item,str) or "\x00" in item or len(item)>8192:
            raise RemoteExecutionError("Every argument must be a bounded string without NUL bytes.")
        total+=len(item.encode("utf-8"))
    if total>MAX_ARGUMENT_BYTES:
        raise RemoteExecutionError("Argument list exceeds the size limit.")
    timeout=max(1,min(int(timeout_seconds),int(grant["max_timeout_seconds"])))
    if grant["allow_write"] and write_locked:
        raise RemoteExecutionError("Remote execution writes are paused by the global write-lock kill switch.")
    node=fleet.get_node(db_path,node_id)
    if node["status"]!="online" or not node["trusted"]:
        raise RemoteExecutionError("Target worker is not online and trusted.")
    now=int(time.time())
    job_id="rej_"+secrets.token_urlsafe(18)
    expires=min(now+MAX_JOB_TTL_SECONDS,int(grant["expires_at"]))
    with fleet_security._db(db_path) as conn:
        conn.execute(
            """INSERT INTO fleet_remote_execution_jobs
            (job_id,node_id,grant_id,executable,argv_json,timeout_seconds,status,created_at,expires_at)
            VALUES(?,?,?,?,?,?,'queued',?,?)""",
            (job_id,node_id,grant_id,normalized,json.dumps(argv,separators=(",",":")),timeout,now,expires),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now,node_id,"remote_execution_job_queued",f"job_id={job_id} executable={Path(normalized).name} timeout={timeout}"),
        )
    return {"job_id":job_id,"node_id":node_id,"status":"queued","expires_at":expires}


def claim_next_task(db_path: Path, identity_dir: Path, node_id: str) -> dict[str, Any] | None:
    ensure_schema(db_path)
    now=int(time.time())
    identity=fleet_security.ensure_identity(db_path,identity_dir)
    with fleet_security._db(db_path) as conn:
        tables={row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "workspace_approvals" not in tables:
            return None
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE fleet_remote_execution_jobs SET status='expired',completed_at=?,error='job expired before delivery/result' WHERE node_id=? AND status='queued' AND expires_at<=?",
            (now,node_id,now),
        )
        conn.execute(
            "UPDATE fleet_remote_execution_jobs SET status='cancelled',completed_at=?,error='worker reconnected without active execution state after cancellation' WHERE node_id=? AND status='cancel_requested'",
            (now,node_id),
        )
        conn.execute(
            """UPDATE fleet_remote_execution_jobs SET status='cancelled',completed_at=?,error='execution grant or backing approval is inactive'
            WHERE node_id=? AND status IN ('queued','dispatched','cancel_requested') AND EXISTS (
                SELECT 1 FROM fleet_remote_execution_grants g
                LEFT JOIN workspace_approvals a ON a.approval_id=g.local_approval_id
                WHERE g.grant_id=fleet_remote_execution_jobs.grant_id
                  AND (g.revoked_at IS NOT NULL OR g.expires_at<=? OR a.approval_id IS NULL
                       OR a.revoked<>0 OR a.expires_at<=? OR a.session_id<>g.session_id)
            )""",
            (now,node_id,now,now),
        )
        row=conn.execute(
            """SELECT j.*,g.remote_root,g.allowed_executables_json,g.allow_write,g.max_timeout_seconds,
                      g.expires_at AS grant_expires
            FROM fleet_remote_execution_jobs j
            JOIN fleet_remote_execution_grants g ON g.grant_id=j.grant_id
            JOIN workspace_approvals a ON a.approval_id=g.local_approval_id
            WHERE j.node_id=? AND j.status IN ('queued','dispatched') AND j.expires_at>?
              AND g.revoked_at IS NULL AND g.expires_at>? AND a.revoked=0 AND a.expires_at>?
              AND a.session_id=g.session_id
            ORDER BY j.created_at LIMIT 1""",
            (node_id,now,now,now),
        ).fetchone()
        if not row:
            return None
        envelope={
            "protocol":"robist-remote-execution-task-v1",
            "job_id":row["job_id"],"node_id":node_id,"grant_id":row["grant_id"],
            "remote_root":row["remote_root"],"executable":row["executable"],
            "argv":json.loads(row["argv_json"]),"timeout_seconds":int(row["timeout_seconds"]),
            "allowed_executables":json.loads(row["allowed_executables_json"]),
            "allow_write":bool(row["allow_write"]),
            "issued_at":now,"expires_at":min(int(row["expires_at"]),now+90,int(row["grant_expires"])),
        }
        signature=identity["identity_key"].sign(fleet_security._canonical(envelope))
        conn.execute(
            "UPDATE fleet_remote_execution_jobs SET status='dispatched',dispatched_at=COALESCE(dispatched_at,?) WHERE job_id=? AND status IN ('queued','dispatched')",
            (now,row["job_id"]),
        )
    return {"envelope":envelope,"coordinator_signature_b64":base64.b64encode(signature).decode("ascii")}


def cancel_job(db_path: Path, job_id: str, session_id: str) -> dict[str, Any]:
    ensure_schema(db_path)
    now=int(time.time())
    with fleet_security._db(db_path) as conn:
        row=conn.execute(
            """SELECT j.status,j.node_id FROM fleet_remote_execution_jobs j
            JOIN fleet_remote_execution_grants g ON g.grant_id=j.grant_id
            WHERE j.job_id=? AND g.session_id=?""",(job_id,session_id),
        ).fetchone()
        if not row:
            raise RemoteExecutionError("Execution job not found for this MCP session.")
        if row["status"]=="queued":
            status="cancelled"
        elif row["status"]=="dispatched":
            status="cancel_requested"
        else:
            return {"job_id":job_id,"status":row["status"]}
        conn.execute(
            "UPDATE fleet_remote_execution_jobs SET status=?,completed_at=?,error=? WHERE job_id=?",
            (status,now,"cancel requested by main coordinator",job_id),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now,row["node_id"],"remote_execution_cancel_requested",f"job_id={job_id}"),
        )
    return {"job_id":job_id,"status":status}


def get_cancel_request(db_path: Path, node_id: str, active_job_id: str | None) -> str | None:
    if not active_job_id:
        return None
    ensure_schema(db_path)
    now = int(time.time())
    with fleet_security._db(db_path) as conn:
        row=conn.execute(
            """SELECT j.job_id FROM fleet_remote_execution_jobs j
            JOIN fleet_remote_execution_grants g ON g.grant_id=j.grant_id
            LEFT JOIN workspace_approvals a ON a.approval_id=g.local_approval_id
            WHERE j.job_id=? AND j.node_id=? AND (
                j.status='cancel_requested' OR j.expires_at<=? OR g.revoked_at IS NOT NULL
                OR g.expires_at<=? OR a.approval_id IS NULL OR a.revoked<>0 OR a.expires_at<=?
            )""",
            (active_job_id,node_id,now,now,now),
        ).fetchone()
    return str(row["job_id"]) if row else None


def accept_result(db_path: Path, node_id: str, result_bundle: dict[str, Any]) -> dict[str, Any]:
    ensure_schema(db_path)
    try:
        payload=result_bundle["envelope"]
        signature=base64.b64decode(result_bundle["worker_signature_b64"],validate=True)
        if not isinstance(payload,dict) or payload.get("protocol")!="robist-remote-execution-result-v1":
            raise ValueError("unsupported result protocol")
        if payload.get("node_id")!=node_id:
            raise ValueError("node mismatch")
        encoded=json.dumps(payload,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("utf-8")
        if len(encoded)>MAX_RESULT_BYTES:
            raise ValueError("result too large")
        if payload.get("status") not in {"completed","failed","timeout","cancelled","output_limit"}:
            raise ValueError("invalid result status")
        if not isinstance(payload.get("stdout"), str) or not isinstance(payload.get("stderr"), str):
            raise ValueError("stdout/stderr must be strings")
        if not isinstance(payload.get("error", ""), str) or len(payload.get("error", "")) > 1000:
            raise ValueError("result error field is invalid")
        if len(payload["stdout"].encode("utf-8")) > 65536 or len(payload["stderr"].encode("utf-8")) > 65536:
            raise ValueError("output too large")
        exit_code = payload.get("exit_code")
        duration_raw = payload.get("duration_seconds", -1)
        if isinstance(duration_raw, bool):
            raise ValueError("execution duration is invalid")
        duration = float(duration_raw)
        completed_raw = payload.get("completed_at")
        if isinstance(completed_raw, bool) or not isinstance(completed_raw, int):
            raise ValueError("completion timestamp is invalid")
        if isinstance(exit_code, bool) or not isinstance(exit_code, int) or exit_code < -1 or exit_code > 4294967295:
            raise ValueError("exit code is invalid")
        if not math.isfinite(duration) or duration < 0 or duration > MAX_TIMEOUT_SECONDS + 5:
            raise ValueError("execution duration is invalid")
        if not isinstance(payload.get("job_id"), str) or not isinstance(payload.get("grant_id"), str):
            raise ValueError("job/grant identifiers are invalid")
        if not isinstance(payload.get("executable"), str):
            raise ValueError("executable path is invalid")
    except Exception as exc:
        raise RemoteExecutionError("Worker execution result is malformed.") from exc
    with fleet_security._db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        job=conn.execute(
            "SELECT * FROM fleet_remote_execution_jobs WHERE job_id=? AND node_id=?",
            (str(payload.get("job_id","")),node_id),
        ).fetchone()
        if not job:
            raise RemoteExecutionError("Unknown remote execution job.")
        node_key=conn.execute(
            "SELECT public_key_pem FROM fleet_node_public_keys WHERE node_id=?",(node_id,)
        ).fetchone()
        if not node_key:
            raise RemoteExecutionError("Worker signing identity is unavailable.")
        try:
            pub=fleet_security._load_public_key(str(node_key["public_key_pem"]))
            pub.verify(signature,fleet_security._canonical(payload))
        except Exception as exc:
            raise RemoteExecutionError("Worker execution result signature verification failed.") from exc
        try:
            result_executable = _normalize_executable(payload["executable"])
        except Exception as exc:
            raise RemoteExecutionError("Worker result executable path is invalid.") from exc
        if payload.get("grant_id") != job["grant_id"] or result_executable != job["executable"]:
            raise RemoteExecutionError("Worker result does not match the authorized grant or executable.")
        if duration > int(job["timeout_seconds"]) + 5:
            raise RemoteExecutionError("Worker reported an execution duration beyond the authorized timeout.")
        completed=int(payload.get("completed_at",0))
        if completed<int(job["dispatched_at"] or job["created_at"])-5 or completed>int(time.time())+30:
            raise RemoteExecutionError("Worker execution result timestamp is invalid.")
        if job["status"] in {"completed","failed","timeout","cancelled","output_limit"}:
            stored=json.loads(job["result_json"]) if job["result_json"] else None
            if stored==payload:
                return {"job_id":job["job_id"],"status":job["status"],"duplicate":True}
            raise RemoteExecutionError("A different result was already recorded for this job.")
        if job["status"] not in {"dispatched","cancel_requested"}:
            raise RemoteExecutionError("Remote execution job is not awaiting a worker result.")
        status=str(payload["status"])
        result_json=json.dumps(payload,separators=(",",":"),ensure_ascii=True)
        conn.execute(
            "UPDATE fleet_remote_execution_jobs SET status=?,completed_at=?,result_json=?,error=? WHERE job_id=?",
            (status,completed,result_json,str(payload.get("error",""))[:1000],job["job_id"]),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (int(time.time()),node_id,"remote_execution_job_"+status,f"job_id={job['job_id']}"),
        )
    return {"job_id":job["job_id"],"status":status}


def get_job(db_path: Path, job_id: str, session_id: str) -> dict[str, Any]:
    ensure_schema(db_path)
    with fleet_security._db(db_path) as conn:
        row=conn.execute(
            """SELECT j.* FROM fleet_remote_execution_jobs j
            JOIN fleet_remote_execution_grants g ON g.grant_id=j.grant_id
            WHERE j.job_id=? AND g.session_id=?""",(job_id,session_id),
        ).fetchone()
    if not row:
        raise RemoteExecutionError("Remote execution job not found for this MCP session.")
    result=json.loads(row["result_json"]) if row["result_json"] else None
    return {
        "job_id":row["job_id"],"node_id":row["node_id"],"executable":row["executable"],
        "status":row["status"],"created_at":row["created_at"],"expires_at":row["expires_at"],
        "completed_at":row["completed_at"],"result":result,"error":row["error"],
    }


def wait_for_job(db_path: Path, job_id: str, session_id: str, timeout_seconds: int = 45) -> dict[str, Any]:
    deadline=time.monotonic()+max(1,min(int(timeout_seconds),90))
    while time.monotonic()<deadline:
        result=get_job(db_path,job_id,session_id)
        if result["status"] in {"completed","failed","timeout","cancelled","output_limit","expired"}:
            return result
        time.sleep(0.25)
    result=get_job(db_path,job_id,session_id)
    if result["status"] in {"queued","dispatched","cancel_requested"}:
        result["status"]="wait_timeout"
    return result
