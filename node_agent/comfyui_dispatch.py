"""Signed ComfyUI task dispatch to the local worker API (loopback only)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509 import Certificate

SAFE_NODE_INPUTS = {
    "CheckpointLoaderSimple": {"ckpt_name"},
    "CLIPTextEncode": {"text", "clip"},
    "EmptyLatentImage": {"width", "height", "batch_size"},
    "KSampler": {"seed", "steps", "cfg", "sampler_name", "scheduler", "denoise", "model", "positive", "negative", "latent_image"},
    "VAEDecode": {"samples", "vae"},
    "SaveImage": {"filename_prefix", "images"},
}
MAX_ARTIFACT_TOTAL_BYTES = 1_500_000
MAX_ARTIFACTS = 4
MAX_API_RESPONSE = 4 * 1024 * 1024


class ComfyUITaskError(PermissionError):
    pass


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _request(path: str, *, method="GET", body: dict | None = None, timeout=10, max_bytes=MAX_API_RESPONSE) -> bytes:
    # Never accept an endpoint or host from a coordinator task; the agent talks only to local ComfyUI.
    url = "http://127.0.0.1:8188" + path
    data = json.dumps(body,separators=(",",":")).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url,data=data,headers={"Content-Type":"application/json"} if data else {},method=method)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req,timeout=timeout) as response:
            raw = response.read(max_bytes + 1)
    except (OSError, urllib.error.URLError) as exc:
        raise ComfyUITaskError(f"Local ComfyUI API is unavailable: {type(exc).__name__}") from exc
    if len(raw)>max_bytes:
        raise ComfyUITaskError("Local ComfyUI response exceeded its configured size limit.")
    return raw


def _validate_task(bundle: dict, *, node_id: str, coordinator_certificate: Certificate) -> dict:
    try:
        envelope=bundle["envelope"]
        signature=base64.b64decode(bundle["coordinator_signature_b64"],validate=True)
        if not isinstance(envelope,dict) or envelope.get("protocol")!="robist-comfyui-task-v1":
            raise ValueError("unsupported protocol")
        pub=coordinator_certificate.public_key()
        if not isinstance(pub,Ed25519PublicKey):
            raise ValueError("unsupported coordinator key")
        pub.verify(signature,_canonical(envelope))
        now=int(time.time())
        issued=int(envelope.get("issued_at",0)); expires=int(envelope.get("expires_at",0))
        if envelope.get("node_id")!=node_id or issued>now+15 or expires<=now or expires-issued>120:
            raise ValueError("task identity or validity window is invalid")
        workflow=envelope.get("workflow")
        if not isinstance(workflow,dict) or not 1<=len(workflow)<=128:
            raise ValueError("workflow graph size is invalid")
        for node_id_value,node in workflow.items():
            if not str(node_id_value).isdigit() or not isinstance(node,dict):
                raise ValueError("workflow node is malformed")
            class_type=node.get("class_type")
            if class_type not in SAFE_NODE_INPUTS or not isinstance(node.get("inputs"),dict):
                raise ValueError("workflow contains an unapproved ComfyUI node class")
            if set(node["inputs"]) != SAFE_NODE_INPUTS[class_type]:
                raise ValueError("workflow node inputs do not match the approved built-in node schema")
            if class_type == "SaveImage":
                prefix = node["inputs"].get("filename_prefix")
                if not isinstance(prefix,str) or not prefix or len(prefix)>80 or any(ch in prefix for ch in ("/","\\","..")):
                    raise ValueError("SaveImage filename prefix is invalid")
        timeout=int(envelope.get("timeout_seconds",0))
        if not 30<=timeout<=1800:
            raise ValueError("workflow timeout is outside policy")
        return {"job_id":str(envelope["job_id"]),"workflow":workflow,"timeout":timeout}
    except Exception as exc:
        raise ComfyUITaskError(f"Coordinator ComfyUI task verification failed: {exc}") from exc


def _download_artifacts(history_entry: dict) -> list[dict]:
    outputs=history_entry.get("outputs",{})
    artifacts=[]; total=0
    for node_output in outputs.values():
        if not isinstance(node_output,dict):
            continue
        for image in node_output.get("images",[]):
            if len(artifacts)>=MAX_ARTIFACTS:
                return artifacts
            if not isinstance(image,dict):
                continue
            filename=str(image.get("filename",""))
            subfolder=str(image.get("subfolder",""))
            safe_filename = bool(re.fullmatch(r"[A-Za-z0-9 _.-]{1,180}", filename)) and filename not in {".", ".."}
            subfolder_parts = subfolder.split("/") if subfolder else []
            safe_subfolder = (
                len(subfolder) <= 240 and "\\" not in subfolder and ":" not in subfolder
                and not subfolder.startswith("/") and all(
                    part not in {"", ".", ".."} and re.fullmatch(r"[A-Za-z0-9 _.-]{1,80}", part)
                    for part in subfolder_parts
                )
            )
            if not safe_filename or not safe_subfolder or image.get("type")!="output":
                continue
            query=urllib.parse.urlencode({"filename":filename,"subfolder":subfolder,"type":"output"})
            raw=_request("/view?"+query,timeout=20,max_bytes=MAX_ARTIFACT_TOTAL_BYTES)
            if raw.startswith(b"\x89PNG\r\n\x1a\n"):
                mime="image/png"; ext=".png"
            elif raw.startswith(b"\xff\xd8\xff"):
                mime="image/jpeg"; ext=".jpg"
            elif raw.startswith(b"RIFF") and raw[8:12]==b"WEBP":
                mime="image/webp"; ext=".webp"
            else:
                continue
            if total+len(raw)>MAX_ARTIFACT_TOTAL_BYTES:
                return artifacts
            total+=len(raw)
            artifacts.append({"filename":Path(filename).stem+ext,"mime_type":mime,
                              "size_bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
                              "data_b64":base64.b64encode(raw).decode("ascii")})
    return artifacts


def execute_signed_comfyui_task(bundle: dict, *, node_id: str,
                                coordinator_certificate: Certificate,
                                worker_key: Ed25519PrivateKey, stop_event=None,
                                progress_callback=None) -> dict:
    task=_validate_task(bundle,node_id=node_id,coordinator_certificate=coordinator_certificate)
    started=time.monotonic()
    response=json.loads(_request("/prompt",method="POST",body={"prompt":task["workflow"]},timeout=30).decode("utf-8"))
    prompt_id=str(response.get("prompt_id",""))
    if not prompt_id or len(prompt_id)>128:
        raise ComfyUITaskError("ComfyUI did not return a valid prompt identifier.")
    status="timeout"; error=""; artifacts=[]
    while time.monotonic()-started<task["timeout"]:
        if stop_event is not None and stop_event.is_set():
            try:
                _request("/interrupt",method="POST",body={"prompt_id":prompt_id},timeout=5,max_bytes=65536)
            except Exception:
                pass
            status="cancelled"; break
        try:
            history=json.loads(_request("/history/"+urllib.parse.quote(prompt_id,safe=""),timeout=10).decode("utf-8"))
        except Exception:
            history={}
        entry=history.get(prompt_id) if isinstance(history,dict) else None
        if isinstance(entry,dict):
            status_info=entry.get("status",{})
            if status_info.get("status_str")=="error" or status_info.get("completed") is False:
                status="failed"; error="ComfyUI reported workflow execution failure."; break
            artifacts=_download_artifacts(entry)
            status="completed" if artifacts else "failed"
            if not artifacts:
                error="ComfyUI completed without a supported output image artifact."
            break
        if progress_callback:
            progress_callback({"phase":"running","progress":0.05,"prompt_id":prompt_id})
        time.sleep(1.5)
    else:
        try:
            _request("/interrupt",method="POST",body={"prompt_id":prompt_id},timeout=5,max_bytes=65536)
        except Exception:
            pass
        error="ComfyUI workflow exceeded its execution timeout."
    payload={"protocol":"robist-comfyui-result-v1","job_id":task["job_id"],"node_id":node_id,
             "prompt_id":prompt_id,"status":status,"artifacts":artifacts,"error":error[:1000],
             "duration_seconds":round(time.monotonic()-started,2),"completed_at":int(time.time())}
    return {"envelope":payload,"worker_signature_b64":base64.b64encode(worker_key.sign(_canonical(payload))).decode("ascii")}


class ComfyUIRunner:
    """One ComfyUI job per worker; keeps heartbeat active and returns signed results."""
    def __init__(self, *, node_id: str, coordinator_certificate: Certificate,
                 worker_key: Ed25519PrivateKey):
        self.node_id=node_id; self.coordinator_certificate=coordinator_certificate; self.worker_key=worker_key
        self._lock=threading.RLock(); self._thread=None; self._stop=None; self._job_id=None
        self._result=None; self._progress=None

    @property
    def active_job_id(self):
        with self._lock: return self._job_id

    def peek_result(self):
        with self._lock: return self._result

    def peek_progress(self):
        with self._lock: return self._progress

    def acknowledge_result(self,job_id):
        with self._lock:
            if self._job_id==job_id and self._result is not None:
                self._job_id=None; self._result=None; self._progress=None; self._thread=None; self._stop=None

    def cancel(self,job_id):
        with self._lock:
            if self._job_id!=job_id or self._stop is None: return False
            self._stop.set(); return True

    def start(self,bundle):
        task=_validate_task(bundle,node_id=self.node_id,coordinator_certificate=self.coordinator_certificate)
        with self._lock:
            if self._job_id is not None: return False
            self._job_id=task["job_id"]; self._stop=threading.Event(); stop=self._stop
            def run():
                try:
                    result=execute_signed_comfyui_task(bundle,node_id=self.node_id,
                        coordinator_certificate=self.coordinator_certificate,worker_key=self.worker_key,
                        stop_event=stop,progress_callback=self._set_progress)
                except Exception as exc:
                    payload={"protocol":"robist-comfyui-result-v1","job_id":task["job_id"],
                        "node_id":self.node_id,"prompt_id":"","status":"failed","artifacts":[],
                        "error":f"{type(exc).__name__}: {exc}"[:1000],"duration_seconds":0.0,
                        "completed_at":int(time.time())}
                    result={"envelope":payload,"worker_signature_b64":base64.b64encode(
                        self.worker_key.sign(_canonical(payload))).decode("ascii")}
                with self._lock:
                    if self._job_id==task["job_id"]: self._result=result
            self._thread=threading.Thread(target=run,name="RobistComfyUI",daemon=True)
            self._thread.start(); return True

    def _set_progress(self,value):
        with self._lock:
            if self._job_id:
                payload={"protocol":"robist-comfyui-progress-v1","job_id":self._job_id,
                         "node_id":self.node_id,**value,"timestamp":int(time.time())}
                self._progress={"envelope":payload,"worker_signature_b64":base64.b64encode(
                    self.worker_key.sign(_canonical(payload))).decode("ascii")}
