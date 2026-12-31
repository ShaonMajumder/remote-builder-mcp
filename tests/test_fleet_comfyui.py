from __future__ import annotations

import base64
import hashlib
import json
import secrets
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_builder_mcp import fleet_comfyui, fleet_security
from node_agent.comfyui_dispatch import ComfyUITaskError, execute_signed_comfyui_task, _validate_task, _download_artifacts


class ComfyUIFleetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "fleet.sqlite3"
        self.identity_dir = self.root / "identity"
        self.identity = fleet_security.ensure_identity(self.db, self.identity_dir)
        self.node_id, self.worker_key, self.worker_cert = self._approved_worker()
        self.session_id = "comfyui-session"
        with fleet_security._db(self.db) as conn:
            conn.execute("""CREATE TABLE workspace_approvals (
                approval_id TEXT PRIMARY KEY, rel_path TEXT NOT NULL, resolved_path TEXT NOT NULL,
                session_id TEXT NOT NULL DEFAULT '', allow_write INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER)""")
            conn.execute("""INSERT INTO workspace_approvals
                (approval_id,rel_path,resolved_path,session_id,allow_write,created_at,expires_at,revoked)
                VALUES(?,?,?,?,?,?,?,0)""",
                ("apr_comfy",str(self.root),str(self.root),self.session_id,0,int(time.time()),int(time.time())+3600))
        self.coordinator_cert = x509.load_pem_x509_certificate(
            self.identity["coordinator_certificate_pem"].encode("ascii"))
        self.template = fleet_comfyui.register_template(
            self.db, session_id=self.session_id, approval_id="apr_comfy",
            name="SD15 basic", workflow=self.workflow(), bindings=self.bindings(),
        )
        fleet_comfyui.ensure_schema(self.db)
        self.reservation_id = "grv_test_reservation"
        with fleet_security._db(self.db) as conn:
            conn.execute("""INSERT INTO fleet_gpu_reservations
                (reservation_id,node_id,gpu_index,requested_vram_mib,session_id,created_at,expires_at)
                VALUES(?,?,?,?,?,?,?)""",
                (self.reservation_id,self.node_id,0,8000,self.session_id,int(time.time()),int(time.time())+3600))

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def workflow():
        return {
            "1":{"class_type":"CheckpointLoaderSimple","inputs":{"ckpt_name":"sd15.safetensors"}},
            "2":{"class_type":"CLIPTextEncode","inputs":{"text":"old positive","clip":["1",1]}},
            "3":{"class_type":"CLIPTextEncode","inputs":{"text":"old negative","clip":["1",1]}},
            "4":{"class_type":"EmptyLatentImage","inputs":{"width":512,"height":512,"batch_size":1}},
            "5":{"class_type":"KSampler","inputs":{"seed":1,"steps":20,"cfg":7.0,"sampler_name":"euler",
                "scheduler":"normal","denoise":1.0,"model":["1",0],"positive":["2",0],
                "negative":["3",0],"latent_image":["4",0]}},
            "6":{"class_type":"VAEDecode","inputs":{"samples":["5",0],"vae":["1",2]}},
            "7":{"class_type":"SaveImage","inputs":{"filename_prefix":"robist_output","images":["6",0]}},
        }

    @staticmethod
    def bindings():
        return {
            "positive_prompt":{"node_id":"2","input":"text"},
            "negative_prompt":{"node_id":"3","input":"text"},
            "seed":{"node_id":"5","input":"seed"},
            "steps":{"node_id":"5","input":"steps"},
            "cfg":{"node_id":"5","input":"cfg"},
            "width":{"node_id":"4","input":"width"},
            "height":{"node_id":"4","input":"height"},
            "batch_size":{"node_id":"4","input":"batch_size"},
        }

    def _approved_worker(self):
        invitation=fleet_security.create_invitation(self.db,self.identity_dir,coordinator_url="https://main.example")
        key=Ed25519PrivateKey.generate()
        public=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        node_id=str(uuid.uuid4())
        proof=key.sign(f"{invitation['invitation_id']}:{invitation['payload']['challenge_nonce']}".encode())
        fleet_security.submit_enrollment(self.db,self.identity_dir,invitation["invitation_id"],invitation["token"],
            node_id,public,base64.b64encode(proof).decode(),"COMFY-WORKER","Windows")
        fleet_security.approve_node(self.db,self.identity_dir,node_id,"comfy-worker")
        cert_pem=fleet_security.get_enrollment_provisioning(self.db,self.identity_dir,
            invitation["invitation_id"],invitation["token"],node_id)["envelope"]["certificate_pem"]
        cert=x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
        now=int(time.time()); nonce=secrets.token_hex(24)
        message={"protocol":"robist-fleet-heartbeat-v1","node_id":node_id,"timestamp":now,"nonce":nonce}
        sig=base64.b64encode(key.sign(fleet_security._canonical(message))).decode()
        fleet_security.verify_worker_heartbeat(self.db,self.identity_dir,node_id,now,nonce,cert_pem,sig,connection_path="lan")
        return node_id,key,cert

    def _job(self):
        return fleet_comfyui.enqueue_job(self.db,node_id=self.node_id,template_id=self.template["template_id"],
            session_id=self.session_id,reservation_id=self.reservation_id,
            parameters={"positive_prompt":"a red fox","seed":42,"steps":28,"width":768},timeout_seconds=120)

    def test_template_rejects_custom_nodes_and_unbound_inputs(self):
        bad=self.workflow()
        bad["99"]={"class_type":"ExecutePython","inputs":{}}
        with self.assertRaisesRegex(fleet_comfyui.ComfyUIError,"unsupported or unsafe"):
            fleet_comfyui.register_template(self.db,session_id=self.session_id,approval_id="apr_comfy",
                name="unsafe",workflow=bad,bindings={})
        with self.assertRaisesRegex(fleet_comfyui.ComfyUIError,"not declared"):
            fleet_comfyui.enqueue_job(self.db,node_id=self.node_id,template_id=self.template["template_id"],
                session_id=self.session_id,reservation_id=self.reservation_id,
                parameters={"ckpt_name":"../../evil.ckpt"})

    def test_enqueue_requires_owned_live_gpu_reservation(self):
        with self.assertRaisesRegex(fleet_comfyui.ComfyUIError,"reservation"):
            fleet_comfyui.enqueue_job(self.db,node_id=self.node_id,template_id=self.template["template_id"],
                session_id=self.session_id,reservation_id="not-owned",parameters={})

    def test_signed_task_progress_cancel_and_artifact_result_round_trip(self):
        job=self._job()
        task=fleet_comfyui.claim_next_task(self.db,self.identity_dir,self.node_id)
        self.assertEqual(task["envelope"]["job_id"],job["job_id"])
        self.identity["identity_key"].public_key().verify(
            base64.b64decode(task["coordinator_signature_b64"]),fleet_security._canonical(task["envelope"]))
        workflow=task["envelope"]["workflow"]
        self.assertEqual(workflow["2"]["inputs"]["text"],"a red fox")
        self.assertEqual(workflow["5"]["inputs"]["seed"],42)
        progress={"protocol":"robist-comfyui-progress-v1","job_id":job["job_id"],"node_id":self.node_id,
                  "phase":"running","progress":0.05,"timestamp":int(time.time())}
        signed_progress={"envelope":progress,"worker_signature_b64":base64.b64encode(
            self.worker_key.sign(fleet_security._canonical(progress))).decode()}
        self.assertEqual(fleet_comfyui.accept_progress(self.db,self.node_id,signed_progress)["status"],"running")
        self.assertEqual(fleet_comfyui.cancel_job(self.db,job["job_id"],self.session_id)["status"],"cancel_requested")
        self.assertEqual(fleet_comfyui.get_cancel_request(self.db,self.node_id,job["job_id"]),job["job_id"])
        raw=b"\x89PNG\r\n\x1a\nrobist-test-image"
        artifact={"filename":"output.png","mime_type":"image/png","size_bytes":len(raw),
                  "sha256":hashlib.sha256(raw).hexdigest(),"data_b64":base64.b64encode(raw).decode()}
        payload={"protocol":"robist-comfyui-result-v1","job_id":job["job_id"],"node_id":self.node_id,
                 "prompt_id":"prompt-123","status":"completed","artifacts":[artifact],"error":"",
                 "duration_seconds":2.0,"completed_at":int(time.time())}
        result={"envelope":payload,"worker_signature_b64":base64.b64encode(
            self.worker_key.sign(fleet_security._canonical(payload))).decode()}
        self.assertEqual(fleet_comfyui.accept_result(self.db,self.node_id,result)["status"],"completed")
        stored=fleet_comfyui.get_job(self.db,job["job_id"],self.session_id)
        self.assertEqual(stored["artifacts"][0]["sha256"],artifact["sha256"])
        with fleet_security._db(self.db) as conn:
            row=conn.execute("SELECT released_at FROM fleet_gpu_reservations WHERE reservation_id=?",
                (self.reservation_id,)).fetchone()
        self.assertIsNotNone(row["released_at"])

    def test_approval_must_cover_the_requested_workflow_timeout(self):
        with fleet_security._db(self.db) as conn:
            conn.execute("UPDATE workspace_approvals SET expires_at=? WHERE approval_id=?",
                         (int(time.time()) + 60, "apr_comfy"))
        with self.assertRaisesRegex(fleet_comfyui.ComfyUIError, "Workspace approval"):
            self._job()

    def test_worker_rejects_artifact_subfolder_traversal(self):
        history = {"outputs": {"7": {"images": [
            {"filename": "output.png", "subfolder": "../outside", "type": "output"}
        ]}}}
        with patch("node_agent.comfyui_dispatch._request") as request:
            self.assertEqual(_download_artifacts(history), [])
            request.assert_not_called()

    def test_expired_queued_job_releases_its_gpu_reservation(self):
        job = self._job()
        with fleet_security._db(self.db) as conn:
            conn.execute("UPDATE fleet_comfyui_jobs SET expires_at=? WHERE job_id=?",
                         (int(time.time()) - 1, job["job_id"]))
        self.assertIsNone(fleet_comfyui.claim_next_task(self.db, self.identity_dir, self.node_id))
        with fleet_security._db(self.db) as conn:
            row = conn.execute("SELECT status FROM fleet_comfyui_jobs WHERE job_id=?",
                               (job["job_id"],)).fetchone()
            reservation = conn.execute("SELECT released_at FROM fleet_gpu_reservations WHERE reservation_id=?",
                                       (self.reservation_id,)).fetchone()
        self.assertEqual(row["status"], "expired")
        self.assertIsNotNone(reservation["released_at"])

    def test_signed_heartbeat_dispatches_work_and_returns_cancel_request(self):
        job = self._job()
        cert_pem = self.worker_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

        def heartbeat(active_job_id=None):
            now = int(time.time())
            nonce = secrets.token_hex(24)
            message = {
                "protocol": "robist-fleet-heartbeat-v1",
                "node_id": self.node_id,
                "timestamp": now,
                "nonce": nonce,
            }
            if active_job_id:
                message["active_comfyui_job_id"] = active_job_id
            signature = base64.b64encode(
                self.worker_key.sign(fleet_security._canonical(message))
            ).decode("ascii")
            return fleet_security.verify_worker_heartbeat(
                self.db, self.identity_dir, self.node_id, now, nonce,
                cert_pem, signature, connection_path="lan",
                active_comfyui_job_id=active_job_id,
            )

        first = heartbeat()
        signed = first["signed_response"]
        self.identity["identity_key"].public_key().verify(
            base64.b64decode(first["coordinator_signature_b64"]),
            fleet_security._canonical(signed),
        )
        self.assertEqual(signed["comfyui_task"]["envelope"]["job_id"], job["job_id"])

        fleet_comfyui.cancel_job(self.db, job["job_id"], self.session_id)
        second = heartbeat(active_job_id=job["job_id"])
        self.assertEqual(second["signed_response"]["cancel_comfyui_job_id"], job["job_id"])
        self.identity["identity_key"].public_key().verify(
            base64.b64decode(second["coordinator_signature_b64"]),
            fleet_security._canonical(second["signed_response"]),
        )

    def test_worker_cancellation_interrupts_only_its_own_prompt(self):
        now = int(time.time())
        envelope = {"protocol":"robist-comfyui-task-v1","job_id":"cwj_cancel",
                    "node_id":self.node_id,"template_id":self.template["template_id"],
                    "reservation_id":self.reservation_id,"workflow":self.workflow(),
                    "issued_at":now,"expires_at":now+60,"timeout_seconds":30}
        task = {"envelope":envelope,"coordinator_signature_b64":base64.b64encode(
            self.identity["identity_key"].sign(fleet_security._canonical(envelope))).decode()}
        stop = threading.Event()
        stop.set()
        calls = []

        def fake_request(path, method="GET", body=None, timeout=10, max_bytes=4*1024*1024):
            calls.append((path, body))
            if path == "/prompt":
                return json.dumps({"prompt_id":"owned-prompt"}).encode()
            if path == "/interrupt":
                return b"{}"
            raise AssertionError(path)

        with patch("node_agent.comfyui_dispatch._request", side_effect=fake_request):
            result = execute_signed_comfyui_task(
                task, node_id=self.node_id, coordinator_certificate=self.coordinator_cert,
                worker_key=self.worker_key, stop_event=stop,
            )
        self.assertEqual(result["envelope"]["status"], "cancelled")
        self.assertIn(("/interrupt", {"prompt_id":"owned-prompt"}), calls)

    def test_worker_dispatch_verifies_signature_and_retrieves_bounded_image(self):
        now=int(time.time())
        envelope={"protocol":"robist-comfyui-task-v1","job_id":"cwj_test","node_id":self.node_id,
                  "template_id":self.template["template_id"],"reservation_id":self.reservation_id,
                  "workflow":self.workflow(),"issued_at":now,"expires_at":now+60,"timeout_seconds":30}
        task={"envelope":envelope,"coordinator_signature_b64":base64.b64encode(
            self.identity["identity_key"].sign(fleet_security._canonical(envelope))).decode()}
        _validate_task(task,node_id=self.node_id,coordinator_certificate=self.coordinator_cert)
        tampered={"envelope":dict(envelope),"coordinator_signature_b64":task["coordinator_signature_b64"]}
        tampered["envelope"]["node_id"]="other"
        with self.assertRaisesRegex(ComfyUITaskError,"verification failed"):
            _validate_task(tampered,node_id=self.node_id,coordinator_certificate=self.coordinator_cert)
        png=b"\x89PNG\r\n\x1a\nunit-test"
        def fake_request(path,method="GET",body=None,timeout=10,max_bytes=4*1024*1024):
            if path=="/prompt":
                return json.dumps({"prompt_id":"prompt-123"}).encode()
            if path=="/history/prompt-123":
                return json.dumps({"prompt-123":{"status":{"status_str":"success","completed":True},
                    "outputs":{"7":{"images":[{"filename":"out.png","subfolder":"","type":"output"}]}}}}).encode()
            if path.startswith("/view?"):
                return png
            raise AssertionError(path)
        with patch("node_agent.comfyui_dispatch._request",side_effect=fake_request):
            result=execute_signed_comfyui_task(task,node_id=self.node_id,
                coordinator_certificate=self.coordinator_cert,worker_key=self.worker_key)
        self.worker_key.public_key().verify(base64.b64decode(result["worker_signature_b64"]),
            fleet_security._canonical(result["envelope"]))
        self.assertEqual(result["envelope"]["status"],"completed")
        self.assertEqual(result["envelope"]["artifacts"][0]["sha256"],hashlib.sha256(png).hexdigest())


if __name__=="__main__":
    unittest.main()
