from __future__ import annotations

import base64
import json
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_builder_mcp import fleet, fleet_comfyui, fleet_execution, fleet_file_ops, fleet_security


class FleetNodeRevocationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "fleet.sqlite3"
        self.identity_dir = self.root / "identity"
        fleet_security.ensure_identity(self.db, self.identity_dir)
        invitation = fleet_security.create_invitation(
            self.db, self.identity_dir, coordinator_url="https://main.example"
        )
        self.worker_key = Ed25519PrivateKey.generate()
        public_pem = self.worker_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        self.node_id = str(uuid.uuid4())
        proof = self.worker_key.sign(
            f"{invitation['invitation_id']}:{invitation['payload']['challenge_nonce']}".encode()
        )
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            self.node_id, public_pem, base64.b64encode(proof).decode("ascii"),
            "REVOKE-TEST-WORKER", "Windows",
        )
        fleet_security.approve_node(self.db, self.identity_dir, self.node_id, "revoke-test-worker")
        fleet_file_ops.ensure_schema(self.db)
        fleet_execution.ensure_schema(self.db)
        fleet_comfyui.ensure_schema(self.db)
        now = int(time.time())
        self.reservation_id = "grv_revoke_test"
        with fleet_security._db(self.db) as conn:
            conn.execute(
                """INSERT INTO fleet_gpu_reservations
                (reservation_id,node_id,gpu_index,requested_vram_mib,session_id,created_at,expires_at)
                VALUES(?,?,?,?,?,?,?)""",
                (self.reservation_id,self.node_id,0,6000,"revoke-session",now,now+3600),
            )
            conn.execute(
                """INSERT INTO fleet_remote_workspace_grants
                (grant_id,node_id,remote_root,local_root,local_approval_id,session_id,allow_write,created_at,expires_at)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                ("rwg_revoke",self.node_id,"C:/worker","C:/main","apr","revoke-session",0,now,now+3600),
            )
            conn.execute(
                """INSERT INTO fleet_remote_file_jobs
                (job_id,node_id,grant_id,operation,args_json,status,created_at,expires_at)
                VALUES(?,?,?,?,?,?,?,?)""",
                ("rfj_revoke",self.node_id,"rwg_revoke","read","{}","dispatched",now,now+300),
            )
            conn.execute(
                """INSERT INTO fleet_remote_execution_grants
                (grant_id,node_id,remote_root,local_root,local_approval_id,session_id,
                 allowed_executables_json,allow_write,max_timeout_seconds,created_at,expires_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("reg_revoke",self.node_id,"C:/worker","C:/main","apr","revoke-session","[]",0,30,now,now+3600),
            )
            conn.execute(
                """INSERT INTO fleet_remote_execution_jobs
                (job_id,node_id,grant_id,executable,argv_json,timeout_seconds,status,created_at,expires_at)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                ("rej_revoke",self.node_id,"reg_revoke","python.exe","[]",30,"cancel_requested",now,now+300),
            )
            conn.execute(
                """INSERT INTO fleet_comfyui_templates
                (template_id,session_id,approval_id,name,workflow_json,bindings_json,created_at)
                VALUES(?,?,?,?,?,?,?)""",
                ("cwt_revoke","revoke-session","apr","test","{}","{}",now),
            )
            conn.execute(
                """INSERT INTO fleet_comfyui_jobs
                (job_id,node_id,template_id,session_id,reservation_id,workflow_json,status,created_at,expires_at)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                ("cwj_revoke",self.node_id,"cwt_revoke","revoke-session",self.reservation_id,"{}","running",now,now+300),
            )

    def tearDown(self):
        self.temp.cleanup()

    def test_revocation_invalidates_credentials_grants_jobs_and_gpu_capacity(self):
        result = fleet_security.revoke_node(self.db, self.node_id)
        self.assertEqual(result["status"], "revoked")
        self.assertEqual(result["cancelled_file_jobs"], 1)
        self.assertEqual(result["cancelled_execution_jobs"], 1)
        self.assertEqual(result["cancelled_comfyui_jobs"], 1)
        self.assertEqual(result["released_gpu_reservations"], 1)

        with fleet_security._db(self.db) as conn:
            node = conn.execute("SELECT status,trusted,connection_path,revoked_at FROM fleet_nodes WHERE node_id=?",
                                (self.node_id,)).fetchone()
            credential = conn.execute("SELECT revoked_at FROM fleet_node_credentials WHERE node_id=?",
                                      (self.node_id,)).fetchone()
            grants = conn.execute(
                """SELECT
                (SELECT revoked_at FROM fleet_remote_workspace_grants WHERE grant_id='rwg_revoke') AS file_grant,
                (SELECT revoked_at FROM fleet_remote_execution_grants WHERE grant_id='reg_revoke') AS exec_grant"""
            ).fetchone()
            jobs = conn.execute(
                """SELECT
                (SELECT status FROM fleet_remote_file_jobs WHERE job_id='rfj_revoke') AS file_job,
                (SELECT status FROM fleet_remote_execution_jobs WHERE job_id='rej_revoke') AS exec_job,
                (SELECT status FROM fleet_comfyui_jobs WHERE job_id='cwj_revoke') AS comfy_job"""
            ).fetchone()
            reservation = conn.execute(
                "SELECT released_at FROM fleet_gpu_reservations WHERE reservation_id=?",
                (self.reservation_id,),
            ).fetchone()

        self.assertEqual(node["status"], "revoked")
        self.assertEqual(node["trusted"], 0)
        self.assertEqual(node["connection_path"], "")
        self.assertIsNotNone(node["revoked_at"])
        self.assertIsNotNone(credential["revoked_at"])
        self.assertIsNotNone(grants["file_grant"])
        self.assertIsNotNone(grants["exec_grant"])
        self.assertEqual(jobs["file_job"], "cancelled")
        self.assertEqual(jobs["exec_job"], "cancelled")
        self.assertEqual(jobs["comfy_job"], "cancelled")
        self.assertIsNotNone(reservation["released_at"])

    def test_main_node_cannot_be_revoked(self):
        main = fleet.ensure_local_node(self.db, self.root)
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "main node cannot be revoked"):
            fleet_security.revoke_node(self.db, main["node_id"])

    def test_repeat_revocation_is_rejected(self):
        fleet_security.revoke_node(self.db, self.node_id)
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "already revoked"):
            fleet_security.revoke_node(self.db, self.node_id)


if __name__ == "__main__":
    unittest.main()
