from __future__ import annotations

import base64
import secrets
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_builder_mcp import fleet_file_ops, fleet_security
from node_agent.file_dispatch import FileTaskError, execute_signed_file_task


class RemoteFileDispatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "fleet.sqlite3"
        self.identity_dir = self.root / "identity"
        self.workspace = self.root / "worker-workspace"
        self.workspace.mkdir()
        (self.workspace / "hello.txt").write_text("hello worker", encoding="utf-8")
        self.identity = fleet_security.ensure_identity(self.db, self.identity_dir)
        self.node_id, self.worker_key = self._approved_online_worker()
        self.session_id = "test-mcp-session"
        with fleet_security._db(self.db) as conn:
            conn.execute(
                """CREATE TABLE workspace_approvals (
                    approval_id TEXT PRIMARY KEY, rel_path TEXT NOT NULL, resolved_path TEXT NOT NULL,
                    session_id TEXT NOT NULL DEFAULT '', allow_write INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER
                )"""
            )
            conn.execute(
                """INSERT INTO workspace_approvals
                (approval_id,rel_path,resolved_path,session_id,allow_write,created_at,expires_at,revoked)
                VALUES(?,?,?,?,?,?,?,0)""",
                ("apr_test", str(self.root), str(self.root), self.session_id, 1,
                 int(time.time()), int(time.time()) + 3600),
            )
        self.grant = fleet_file_ops.create_grant(
            self.db, node_id=self.node_id, remote_root=str(self.workspace),
            local_root=str(self.root), local_approval_id="apr_test", session_id=self.session_id,
            allow_write=True, ttl_seconds=3600,
        )
        self.coordinator_cert = x509.load_pem_x509_certificate(
            self.identity["coordinator_certificate_pem"].encode("ascii")
        )

    def tearDown(self):
        self.temp.cleanup()

    def _approved_online_worker(self):
        invitation = fleet_security.create_invitation(
            self.db, self.identity_dir, coordinator_url="https://main.example"
        )
        key = Ed25519PrivateKey.generate()
        public_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        node_id = str(uuid.uuid4())
        proof = key.sign(
            f"{invitation['invitation_id']}:{invitation['payload']['challenge_nonce']}".encode()
        )
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, base64.b64encode(proof).decode("ascii"), "FILE-WORKER", "Windows",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "file-worker")
        cert = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )["envelope"]["certificate_pem"]
        now = int(time.time())
        nonce = secrets.token_hex(24)
        message = {"protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
                   "timestamp": now, "nonce": nonce}
        signature = base64.b64encode(key.sign(fleet_security._canonical(message))).decode("ascii")
        fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, nonce, cert, signature, connection_path="lan"
        )
        return node_id, key

    def test_signed_task_dispatch_and_worker_signed_result(self):
        job = fleet_file_ops.enqueue_job(
            self.db, node_id=self.node_id, grant_id=self.grant["grant_id"],
            session_id=self.session_id, operation="read",
            args={"relative_path": "hello.txt"}, write_locked=False,
        )
        task = fleet_file_ops.claim_next_task(self.db, self.identity_dir, self.node_id)
        self.assertIsNotNone(task)
        self.identity["identity_key"].public_key().verify(
            base64.b64decode(task["coordinator_signature_b64"]),
            fleet_security._canonical(task["envelope"]),
        )
        result = execute_signed_file_task(
            task, node_id=self.node_id, coordinator_certificate=self.coordinator_cert,
            worker_key=self.worker_key, state_dir=self.root / "worker-state",
        )
        self.assertTrue(result["envelope"]["ok"])
        self.assertEqual(result["envelope"]["result"]["content"], "hello worker")
        self.assertEqual(fleet_file_ops.accept_result(self.db, self.node_id, result)["status"], "completed")
        self.assertTrue(fleet_file_ops.accept_result(self.db, self.node_id, result)["duplicate"])
        stored = fleet_file_ops.get_job(self.db, job["job_id"], self.session_id)
        self.assertEqual(stored["status"], "completed")
        self.assertEqual(stored["result"]["result"]["content"], "hello worker")
        replay = execute_signed_file_task(
            task, node_id=self.node_id, coordinator_certificate=self.coordinator_cert,
            worker_key=self.worker_key, state_dir=self.root / "worker-state",
        )
        self.assertEqual(replay, result)

    def test_worker_rejects_tampered_or_wrong_node_task(self):
        job = fleet_file_ops.enqueue_job(
            self.db, node_id=self.node_id, grant_id=self.grant["grant_id"],
            session_id=self.session_id, operation="read",
            args={"relative_path": "hello.txt"}, write_locked=False,
        )
        task = fleet_file_ops.claim_next_task(self.db, self.identity_dir, self.node_id)
        tampered = {"envelope": dict(task["envelope"]),
                    "coordinator_signature_b64": task["coordinator_signature_b64"]}
        tampered["envelope"]["args"] = {"relative_path": "..\\outside.txt"}
        with self.assertRaisesRegex(FileTaskError, "verification failed"):
            execute_signed_file_task(
                tampered, node_id=self.node_id, coordinator_certificate=self.coordinator_cert,
                worker_key=self.worker_key, state_dir=self.root / "worker-state",
            )
        with self.assertRaisesRegex(FileTaskError, "different worker"):
            execute_signed_file_task(
                task, node_id=str(uuid.uuid4()), coordinator_certificate=self.coordinator_cert,
                worker_key=self.worker_key, state_dir=self.root / "worker-state",
            )

    def test_write_lock_and_revocation_block_write_jobs(self):
        with self.assertRaisesRegex(fleet_file_ops.RemoteFileOperationError, "write"):
            fleet_file_ops.enqueue_job(
                self.db, node_id=self.node_id, grant_id=self.grant["grant_id"],
                session_id=self.session_id, operation="write",
                args={"relative_path": "new.txt", "content": "blocked"}, write_locked=True,
            )
        fleet_file_ops.revoke_grant(self.db, self.grant["grant_id"], self.session_id)
        with self.assertRaisesRegex(fleet_file_ops.RemoteFileOperationError, "expired or been revoked"):
            fleet_file_ops.enqueue_job(
                self.db, node_id=self.node_id, grant_id=self.grant["grant_id"],
                session_id=self.session_id, operation="read",
                args={"relative_path": "hello.txt"}, write_locked=False,
            )


if __name__ == "__main__":
    unittest.main()
