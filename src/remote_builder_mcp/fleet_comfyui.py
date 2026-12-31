"""Coordinator-owned approved ComfyUI templates and signed GPU workload jobs."""
from __future__ import annotations

import base64
import json
import secrets
import time
from typing import Any

from . import fleet, fleet_security, gpu_scheduler

MAX_TEMPLATE_BYTES = 512 * 1024
MAX_WORKFLOW_NODES = 128
MAX_JOB_TTL_SECONDS = 1800
MAX_ARTIFACT_TOTAL_BYTES = 1_500_000
MAX_ARTIFACTS = 4
SAFE_NODE_INPUTS = {
    "CheckpointLoaderSimple": {"ckpt_name"},
    "CLIPTextEncode": {"text", "clip"},
    "EmptyLatentImage": {"width", "height", "batch_size"},
    "KSampler": {"seed", "steps", "cfg", "sampler_name", "scheduler", "denoise", "model", "positive", "negative", "latent_image"},
    "VAEDecode": {"samples", "vae"},
    "SaveImage": {"filename_prefix", "images"},
}
PARAMETER_TYPES = {
    "positive_prompt": "string", "negative_prompt": "string",
    "seed": "integer", "steps": "integer", "cfg": "number",
    "width": "integer", "height": "integer", "batch_size": "integer",
}


class ComfyUIError(ValueError):
    pass


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _validate_workflow(workflow: Any, bindings: Any) -> tuple[dict, dict]:
    if not isinstance(workflow, dict) or not 1 <= len(workflow) <= MAX_WORKFLOW_NODES:
        raise ComfyUIError("Workflow must be a non-empty ComfyUI API graph with at most 128 nodes.")
    if len(_canonical(workflow)) > MAX_TEMPLATE_BYTES:
        raise ComfyUIError("Workflow template exceeds the 512 KiB limit.")
    clean = {}
    for node_id, node in workflow.items():
        if not isinstance(node_id, str) or not node_id.isdigit() or not isinstance(node, dict):
            raise ComfyUIError("Workflow node identifiers and definitions are invalid.")
        class_type = node.get("class_type")
        inputs = node.get("inputs")
        if class_type not in SAFE_NODE_INPUTS or not isinstance(inputs, dict):
            raise ComfyUIError(f"Node {node_id} uses an unsupported or unsafe node class: {class_type!r}.")
        if set(inputs) != SAFE_NODE_INPUTS[class_type]:
            raise ComfyUIError(f"Node {node_id} inputs do not match the approved built-in node schema.")
        if class_type == "SaveImage":
            prefix = inputs.get("filename_prefix")
            if not isinstance(prefix, str) or not prefix or len(prefix) > 80 or any(ch in prefix for ch in ("/", "\\", "..")):
                raise ComfyUIError("SaveImage filename prefix must be a safe basename prefix.")
        clean[node_id] = {"class_type": class_type, "inputs": inputs}
    if not isinstance(bindings, dict) or len(bindings) > len(PARAMETER_TYPES):
        raise ComfyUIError("Workflow parameter bindings must be a bounded object.")
    clean_bindings = {}
    for name, target in bindings.items():
        if name not in PARAMETER_TYPES or not isinstance(target, dict):
            raise ComfyUIError(f"Unsupported workflow parameter binding: {name!r}.")
        node_id, input_name = str(target.get("node_id", "")), str(target.get("input", ""))
        node = clean.get(node_id)
        if not node or input_name not in SAFE_NODE_INPUTS[node["class_type"]]:
            raise ComfyUIError(f"Binding {name!r} does not target an approved input on an approved node.")
        if input_name not in node["inputs"]:
            raise ComfyUIError(f"Binding {name!r} targets an input that is absent from the template.")
        clean_bindings[name] = {"node_id": node_id, "input": input_name, "type": PARAMETER_TYPES[name]}
    return clean, clean_bindings


def ensure_schema(db_path) -> None:
    gpu_scheduler.ensure_reservation_schema(db_path)
    with fleet_security._db(db_path) as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS fleet_comfyui_templates (
            template_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, approval_id TEXT NOT NULL,
            name TEXT NOT NULL, workflow_json TEXT NOT NULL, bindings_json TEXT NOT NULL,
            created_at INTEGER NOT NULL, revoked_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_comfyui_templates_session ON fleet_comfyui_templates(session_id,revoked_at);
        CREATE TABLE IF NOT EXISTS fleet_comfyui_jobs (
            job_id TEXT PRIMARY KEY, node_id TEXT NOT NULL, template_id TEXT NOT NULL,
            session_id TEXT NOT NULL, reservation_id TEXT NOT NULL, workflow_json TEXT NOT NULL,
            status TEXT NOT NULL, progress_json TEXT, prompt_id TEXT, created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL, dispatched_at INTEGER, completed_at INTEGER,
            result_json TEXT, error TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_comfyui_jobs_dispatch ON fleet_comfyui_jobs(node_id,status,created_at);
        """)


def register_template(db_path, *, session_id: str, approval_id: str, name: str,
                      workflow: dict, bindings: dict) -> dict:
    ensure_schema(db_path)
    sid, aid, label = str(session_id or "").strip(), str(approval_id or "").strip(), str(name or "").strip()
    if not sid or not aid or not label or len(label) > 100:
        raise ComfyUIError("Session, active workspace approval and a template name (max 100 chars) are required.")
    clean, clean_bindings = _validate_workflow(workflow, bindings)
    now = int(time.time())
    with fleet_security._db(db_path) as conn:
        approval = conn.execute(
            "SELECT session_id,expires_at,revoked FROM workspace_approvals WHERE approval_id=?", (aid,)
        ).fetchone()
        if not approval or approval["session_id"] != sid or approval["revoked"] or int(approval["expires_at"]) <= now:
            raise ComfyUIError("Template registration requires a live workspace approval owned by this MCP session.")
        template_id = "cwt_" + secrets.token_urlsafe(16)
        conn.execute(
            """INSERT INTO fleet_comfyui_templates
            (template_id,session_id,approval_id,name,workflow_json,bindings_json,created_at)
            VALUES(?,?,?,?,?,?,?)""",
            (template_id, sid, aid, label, json.dumps(clean,separators=(",",":")),
             json.dumps(clean_bindings,separators=(",",":")), now),
        )
        main_node = conn.execute("SELECT node_id FROM fleet_nodes WHERE node_type='main' LIMIT 1").fetchone()
        if main_node:
            conn.execute("INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                         (now, main_node["node_id"], "comfyui_template_registered", f"template_id={template_id} name={label}"))
    return {"template_id": template_id, "name": label, "node_count": len(clean),
            "parameters": list(clean_bindings), "created_at": now}


def list_templates(db_path, session_id: str) -> list[dict]:
    ensure_schema(db_path)
    with fleet_security._db(db_path) as conn:
        rows = conn.execute(
            """SELECT template_id,name,created_at,revoked_at,bindings_json FROM fleet_comfyui_templates
               WHERE session_id=? ORDER BY created_at DESC""", (session_id,)
        ).fetchall()
    return [{"template_id": r["template_id"], "name": r["name"], "created_at": r["created_at"],
             "revoked": r["revoked_at"] is not None, "parameters": list(json.loads(r["bindings_json"]))}
            for r in rows]


def revoke_template(db_path, template_id: str, session_id: str) -> dict:
    ensure_schema(db_path)
    now = int(time.time())
    with fleet_security._db(db_path) as conn:
        cur = conn.execute(
            "UPDATE fleet_comfyui_templates SET revoked_at=? WHERE template_id=? AND session_id=? AND revoked_at IS NULL",
            (now, template_id, session_id),
        )
        if cur.rowcount != 1:
            raise ComfyUIError("Template not found, already revoked or owned by another session.")
        conn.execute(
            "UPDATE fleet_comfyui_jobs SET status='cancelled',completed_at=?,error='template revoked before dispatch' WHERE template_id=? AND status='queued'",
            (now, template_id),
        )
        conn.execute(
            "UPDATE fleet_gpu_reservations SET released_at=? WHERE reservation_id IN (SELECT reservation_id FROM fleet_comfyui_jobs WHERE template_id=? AND status='cancelled') AND released_at IS NULL",
            (now, template_id),
        )
    return {"template_id": template_id, "revoked": True}


def enqueue_job(db_path, *, node_id: str, template_id: str, session_id: str,
                reservation_id: str, parameters: dict, timeout_seconds: int = 900) -> dict:
    ensure_schema(db_path)
    now = int(time.time())
    if not isinstance(parameters, dict) or len(parameters) > len(PARAMETER_TYPES):
        raise ComfyUIError("Workflow parameters must be a bounded object.")
    with fleet_security._db(db_path) as conn:
        template = conn.execute(
            "SELECT * FROM fleet_comfyui_templates WHERE template_id=? AND session_id=?",
            (template_id, session_id),
        ).fetchone()
        if not template or template["revoked_at"] is not None:
            raise ComfyUIError("Approved workflow template not found or revoked for this MCP session.")
        approval = conn.execute(
            "SELECT expires_at,revoked,session_id FROM workspace_approvals WHERE approval_id=?",
            (template["approval_id"],),
        ).fetchone()
        if not approval or approval["revoked"] or approval["session_id"] != session_id or int(approval["expires_at"]) <= now:
            raise ComfyUIError("The workspace approval backing this workflow template is no longer active.")
        reservation = conn.execute(
            """SELECT node_id,session_id,expires_at,released_at FROM fleet_gpu_reservations
               WHERE reservation_id=?""", (reservation_id,)
        ).fetchone()
        if (not reservation or reservation["session_id"] != session_id or reservation["node_id"] != node_id
                or reservation["released_at"] is not None or int(reservation["expires_at"]) <= now):
            raise ComfyUIError("A live GPU reservation owned by this session and target node is required.")
        bindings = json.loads(template["bindings_json"])
        workflow = json.loads(template["workflow_json"])
        if set(parameters) - set(bindings):
            raise ComfyUIError("Parameters include keys not declared by the approved template.")
        for name, value in parameters.items():
            spec = bindings[name]
            kind = spec["type"]
            valid = (isinstance(value, str) and len(value) <= 4000 and "\x00" not in value) if kind == "string" else (
                isinstance(value, (int, float)) and not isinstance(value, bool) and (kind == "number" or isinstance(value, int))
            )
            if not valid:
                raise ComfyUIError(f"Parameter {name!r} must be a bounded {kind}.")
            if kind == "integer":
                limits = {"seed": (0, 2**53), "steps": (1, 150), "width": (64, 2048), "height": (64, 2048), "batch_size": (1, 4)}
                lo, hi = limits[name]
                if not lo <= value <= hi:
                    raise ComfyUIError(f"Parameter {name!r} must be between {lo} and {hi}.")
            if name == "cfg" and not 0 <= float(value) <= 30:
                raise ComfyUIError("cfg must be between 0 and 30.")
            workflow[spec["node_id"]]["inputs"][spec["input"]] = value
        node = fleet.get_node(db_path, node_id)
        if node["status"] != "online" or not node["trusted"] or node["revoked_at"]:
            raise ComfyUIError("Target GPU worker must be online, trusted and not revoked.")
        timeout = max(30, min(int(timeout_seconds), MAX_JOB_TTL_SECONDS))
        if int(reservation["expires_at"]) < now + timeout + 30:
            raise ComfyUIError("GPU reservation must remain valid for the requested workflow timeout plus 30 seconds.")
        if int(approval["expires_at"]) < now + timeout + 30:
            raise ComfyUIError("Workspace approval must remain valid for the requested workflow timeout plus 30 seconds.")
        job_id = "cwj_" + secrets.token_urlsafe(18)
        expires = min(now + timeout + 30, int(reservation["expires_at"]), int(approval["expires_at"]))
        conn.execute(
            """INSERT INTO fleet_comfyui_jobs
            (job_id,node_id,template_id,session_id,reservation_id,workflow_json,status,created_at,expires_at)
            VALUES(?,?,?,?,?,?,'queued',?,?)""",
            (job_id,node_id,template_id,session_id,reservation_id,
             json.dumps(workflow,separators=(",",":")),now,expires),
        )
        conn.execute("INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                     (now,node_id,"comfyui_job_queued",f"job_id={job_id} template_id={template_id}"))
    return {"job_id": job_id, "node_id": node_id, "status": "queued", "expires_at": expires}


def claim_next_task(db_path, identity_dir, node_id: str) -> dict | None:
    ensure_schema(db_path)
    now = int(time.time())
    identity = fleet_security.ensure_identity(db_path, identity_dir)
    with fleet_security._db(db_path) as conn:
        tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "workspace_approvals" not in tables:
            return None
        conn.execute("BEGIN IMMEDIATE")
        expired = conn.execute(
            "SELECT job_id,reservation_id FROM fleet_comfyui_jobs WHERE node_id=? AND status='queued' AND expires_at<=?",
            (node_id,now),
        ).fetchall()
        for item in expired:
            conn.execute(
                "UPDATE fleet_comfyui_jobs SET status='expired',completed_at=?,error='job expired before execution' WHERE job_id=?",
                (now,item["job_id"]),
            )
            conn.execute(
                "UPDATE fleet_gpu_reservations SET released_at=? WHERE reservation_id=? AND released_at IS NULL",
                (now,item["reservation_id"]),
            )
        # A restarted agent has no active in-memory runner. Fail the prior dispatch rather
        # than replaying a potentially submitted ComfyUI prompt and generating duplicates.
        lost = conn.execute(
            "SELECT job_id,reservation_id FROM fleet_comfyui_jobs WHERE node_id=? AND status='dispatched'",
            (node_id,),
        ).fetchall()
        for item in lost:
            conn.execute("UPDATE fleet_comfyui_jobs SET status='failed',completed_at=?,error='worker restarted without recoverable active ComfyUI state' WHERE job_id=?",
                         (now,item["job_id"]))
            conn.execute("UPDATE fleet_gpu_reservations SET released_at=? WHERE reservation_id=? AND released_at IS NULL",
                         (now,item["reservation_id"]))
        row = conn.execute(
            """SELECT j.*,t.approval_id,a.expires_at AS approval_expires
               FROM fleet_comfyui_jobs j JOIN fleet_comfyui_templates t ON t.template_id=j.template_id
               JOIN workspace_approvals a ON a.approval_id=t.approval_id
               JOIN fleet_gpu_reservations r ON r.reservation_id=j.reservation_id
               WHERE j.node_id=? AND j.status IN ('queued','dispatched') AND j.expires_at>?
                 AND t.revoked_at IS NULL AND a.revoked=0 AND a.expires_at>?
                 AND r.released_at IS NULL AND r.expires_at>? AND r.session_id=j.session_id
               ORDER BY j.created_at LIMIT 1""", (node_id,now,now,now)
        ).fetchone()
        if not row:
            return None
        envelope = {
            "protocol": "robist-comfyui-task-v1", "job_id": row["job_id"], "node_id": node_id,
            "template_id": row["template_id"], "reservation_id": row["reservation_id"],
            "workflow": json.loads(row["workflow_json"]), "issued_at": now,
            "expires_at": min(int(row["expires_at"]), now + 90, int(row["approval_expires"])),
            "timeout_seconds": min(MAX_JOB_TTL_SECONDS, max(30, int(row["expires_at"]) - int(row["created_at"]) - 30)),
        }
        signature = identity["identity_key"].sign(_canonical(envelope))
        conn.execute(
            "UPDATE fleet_comfyui_jobs SET status='dispatched',dispatched_at=COALESCE(dispatched_at,?) WHERE job_id=?",
            (now,row["job_id"]),
        )
    return {"envelope": envelope, "coordinator_signature_b64": base64.b64encode(signature).decode("ascii")}


def get_cancel_request(db_path, node_id: str, active_job_id: str | None) -> str | None:
    if not active_job_id:
        return None
    ensure_schema(db_path)
    now = int(time.time())
    with fleet_security._db(db_path) as conn:
        row = conn.execute(
            """SELECT j.job_id FROM fleet_comfyui_jobs j
               JOIN fleet_comfyui_templates t ON t.template_id=j.template_id
               JOIN workspace_approvals a ON a.approval_id=t.approval_id
               WHERE j.job_id=? AND j.node_id=? AND (
                 j.status='cancel_requested' OR j.expires_at<=? OR t.revoked_at IS NOT NULL
                 OR a.revoked<>0 OR a.expires_at<=?)""",
            (active_job_id,node_id,now,now),
        ).fetchone()
    return str(row["job_id"]) if row else None


def cancel_job(db_path, job_id: str, session_id: str) -> dict:
    ensure_schema(db_path)
    now = int(time.time())
    with fleet_security._db(db_path) as conn:
        row = conn.execute(
            "SELECT status,node_id FROM fleet_comfyui_jobs WHERE job_id=? AND session_id=?",
            (job_id,session_id),
        ).fetchone()
        if not row:
            raise ComfyUIError("ComfyUI job not found for this MCP session.")
        if row["status"] == "queued":
            status = "cancelled"
            conn.execute("UPDATE fleet_comfyui_jobs SET status='cancelled',completed_at=? WHERE job_id=?", (now,job_id))
            conn.execute("UPDATE fleet_gpu_reservations SET released_at=? WHERE reservation_id=(SELECT reservation_id FROM fleet_comfyui_jobs WHERE job_id=?) AND released_at IS NULL",
                         (now,job_id))
        elif row["status"] in ("dispatched","running"):
            status = "cancel_requested"
            conn.execute("UPDATE fleet_comfyui_jobs SET status='cancel_requested' WHERE job_id=?", (job_id,))
        else:
            return {"job_id":job_id,"status":row["status"]}
        conn.execute("INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                     (now,row["node_id"],"comfyui_cancel_requested",f"job_id={job_id}"))
    return {"job_id":job_id,"status":status}


def accept_progress(db_path, node_id: str, progress: dict) -> dict:
    ensure_schema(db_path)
    try:
        payload = progress["envelope"]
        signature = base64.b64decode(progress["worker_signature_b64"], validate=True)
        if payload.get("protocol") != "robist-comfyui-progress-v1" or payload.get("node_id") != node_id:
            raise ValueError("invalid progress protocol or node")
        stamp = payload.get("timestamp")
        if isinstance(stamp,bool) or not isinstance(stamp,int) or abs(int(time.time())-stamp)>120:
            raise ValueError("progress timestamp is stale")
        if not isinstance(payload.get("job_id"),str) or not payload["job_id"] or len(payload["job_id"])>128:
            raise ValueError("progress job identifier is invalid")
        if not 0 <= float(payload["progress"]) <= 1 or not isinstance(payload.get("phase"),str) or len(payload["phase"])>40:
            raise ValueError("invalid progress value")
        if len(_canonical(payload)) > 8192:
            raise ValueError("progress payload too large")
    except Exception as exc:
        raise ComfyUIError("Worker ComfyUI progress report is malformed.") from exc
    with fleet_security._db(db_path) as conn:
        row = conn.execute("SELECT * FROM fleet_comfyui_jobs WHERE job_id=? AND node_id=?",
                           (str(payload.get("job_id","")),node_id)).fetchone()
        if not row:
            raise ComfyUIError("Unknown ComfyUI job progress report.")
        pubrow = conn.execute("SELECT public_key_pem FROM fleet_node_public_keys WHERE node_id=?",(node_id,)).fetchone()
        fleet_security._load_public_key(str(pubrow["public_key_pem"])).verify(signature,_canonical(payload))
        if row["status"] not in ("dispatched","running","cancel_requested"):
            raise ComfyUIError("ComfyUI job is not active.")
        conn.execute("UPDATE fleet_comfyui_jobs SET status=CASE WHEN status='dispatched' THEN 'running' ELSE status END,progress_json=? WHERE job_id=?",
                     (json.dumps(payload,separators=(",",":")),row["job_id"]))
    return {"job_id":row["job_id"],"status":"running","progress":float(payload["progress"])}


def accept_result(db_path, node_id: str, result_bundle: dict) -> dict:
    ensure_schema(db_path)
    try:
        payload = result_bundle["envelope"]
        signature = base64.b64decode(result_bundle["worker_signature_b64"], validate=True)
        if payload.get("protocol") != "robist-comfyui-result-v1" or payload.get("node_id") != node_id:
            raise ValueError("invalid result protocol or node")
        if len(_canonical(payload)) > 2_800_000:
            raise ValueError("result exceeds heartbeat limit")
        if payload.get("status") not in {"completed","failed","cancelled","timeout"}:
            raise ValueError("invalid result status")
        if not isinstance(payload.get("job_id"),str) or not payload["job_id"] or len(payload["job_id"])>128:
            raise ValueError("result job identifier is invalid")
        prompt_id = payload.get("prompt_id")
        if not isinstance(prompt_id,str) or len(prompt_id)>128:
            raise ValueError("result prompt identifier is invalid")
        if payload.get("status") == "completed" and not prompt_id:
            raise ValueError("completed result requires a ComfyUI prompt identifier")
        artifacts = payload.get("artifacts", [])
        if not isinstance(artifacts,list) or len(artifacts)>MAX_ARTIFACTS:
            raise ValueError("invalid artifact list")
        total = 0
        import hashlib
        for item in artifacts:
            if not isinstance(item,dict) or item.get("mime_type") not in {"image/png","image/jpeg","image/webp"}:
                raise ValueError("unsupported artifact")
            raw = base64.b64decode(item.get("data_b64",""),validate=True)
            total += len(raw)
            if len(raw)>MAX_ARTIFACT_TOTAL_BYTES or total>MAX_ARTIFACT_TOTAL_BYTES or int(item.get("size_bytes",-1)) != len(raw):
                raise ValueError("artifact transfer exceeds configured limit or has a size mismatch")
            signatures = {"image/png":raw.startswith(bytes([137, 80, 78, 71, 13, 10, 26, 10])),
                          "image/jpeg":raw.startswith(bytes([255, 216, 255])),
                          "image/webp":raw.startswith(b"RIFF") and raw[8:12] == b"WEBP"}
            if not signatures[item["mime_type"]] or item.get("sha256") != hashlib.sha256(raw).hexdigest():
                raise ValueError("artifact content type or checksum mismatch")
            filename = item.get("filename")
            if (not isinstance(filename,str) or not filename or len(filename)>180
                    or filename in {".",".."} or __import__("pathlib").Path(filename).name != filename
                    or any(not (ch.isalnum() or ch in " _.-") for ch in filename)):
                raise ValueError("artifact filename is invalid")
        completed = payload.get("completed_at")
        duration = payload.get("duration_seconds")
        if isinstance(completed,bool) or not isinstance(completed,int) or completed > int(time.time())+30:
            raise ValueError("result completion timestamp is invalid")
        if isinstance(duration,bool) or not isinstance(duration,(int,float)) or not 0 <= float(duration) <= MAX_JOB_TTL_SECONDS+30:
            raise ValueError("result duration is invalid")
        if payload.get("status") == "completed" and not artifacts:
            raise ValueError("completed workflow must include at least one output artifact")
        if payload.get("error") and (not isinstance(payload["error"],str) or len(payload["error"])>1000):
            raise ValueError("result error field is invalid")
    except Exception as exc:
        raise ComfyUIError("Worker ComfyUI result failed validation.") from exc
    with fleet_security._db(db_path) as conn:
        row = conn.execute("SELECT * FROM fleet_comfyui_jobs WHERE job_id=? AND node_id=?",
                           (str(payload.get("job_id","")),node_id)).fetchone()
        if not row:
            raise ComfyUIError("Unknown ComfyUI job result.")
        if int(payload["completed_at"]) < int(row["created_at"]) - 30:
            raise ComfyUIError("ComfyUI result predates the submitted job.")
        pubrow = conn.execute("SELECT public_key_pem FROM fleet_node_public_keys WHERE node_id=?",(node_id,)).fetchone()
        fleet_security._load_public_key(str(pubrow["public_key_pem"])).verify(signature,_canonical(payload))
        if row["status"] in ("completed","failed","cancelled","timeout"):
            if row["result_json"] == json.dumps(payload,separators=(",",":")):
                return {"job_id":row["job_id"],"status":row["status"],"duplicate":True}
            raise ComfyUIError("A different result was already accepted for this ComfyUI job.")
        if row["status"] not in ("dispatched","running","cancel_requested"):
            raise ComfyUIError("ComfyUI job is not awaiting a worker result.")
        status = payload["status"]
        result_json = json.dumps(payload,separators=(",",":"))
        conn.execute("UPDATE fleet_comfyui_jobs SET status=?,completed_at=?,result_json=?,error=? WHERE job_id=?",
                     (status,int(payload.get("completed_at",time.time())),result_json,str(payload.get("error",""))[:1000],row["job_id"]))
        conn.execute("UPDATE fleet_gpu_reservations SET released_at=? WHERE reservation_id=? AND released_at IS NULL",
                     (int(time.time()),row["reservation_id"]))
        conn.execute("INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                     (int(time.time()),node_id,"comfyui_job_"+status,f"job_id={row['job_id']} artifacts={len(artifacts)}"))
    return {"job_id":row["job_id"],"status":status}


def get_job(db_path, job_id: str, session_id: str) -> dict:
    ensure_schema(db_path)
    with fleet_security._db(db_path) as conn:
        row = conn.execute("SELECT * FROM fleet_comfyui_jobs WHERE job_id=? AND session_id=?",
                           (job_id,session_id)).fetchone()
    if not row:
        raise ComfyUIError("ComfyUI job not found for this MCP session.")
    result = json.loads(row["result_json"]) if row["result_json"] else None
    progress = json.loads(row["progress_json"]) if row["progress_json"] else None
    return {"job_id":row["job_id"],"node_id":row["node_id"],"template_id":row["template_id"],
            "status":row["status"],"progress":progress,"created_at":row["created_at"],
            "expires_at":row["expires_at"],"completed_at":row["completed_at"],
            "artifacts":result.get("artifacts",[]) if result else [],
            "error":row["error"]}


def wait_for_job(db_path, job_id: str, session_id: str, timeout_seconds: int = 45) -> dict:
    deadline = time.monotonic() + max(1,min(int(timeout_seconds),90))
    while time.monotonic() < deadline:
        result = get_job(db_path,job_id,session_id)
        if result["status"] in ("completed","failed","cancelled","timeout","expired"):
            return result
        time.sleep(0.5)
    return get_job(db_path,job_id,session_id)
