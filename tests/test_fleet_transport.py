from __future__ import annotations

import base64
import json
import secrets
import sys
import socket
import time
import ssl
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_builder_mcp import fleet_execution, fleet_file_ops, fleet_security, fleet_transport
from node_agent.enroll import _dpapi
from node_agent.file_dispatch import execute_signed_file_task
from node_agent.execution_dispatch import execute_signed_execution_task
from unittest.mock import patch
from node_agent.installer import _protect_machine


class FleetMutualTLSIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.root = root
        self.db = root / "fleet.sqlite3"
        self.identity_dir = root / "logs" / "fleet_identity"
        self.identity = fleet_security.ensure_identity(self.db, self.identity_dir)

    def tearDown(self):
        self.temp.cleanup()

    def test_machine_scope_dpapi_migration_round_trips(self):
        secret = b"test-only-worker-private-key-material"
        protected = _protect_machine(secret)
        self.assertNotEqual(protected, secret)
        self.assertEqual(_dpapi(protected, False), secret)

    def test_tls13_requires_valid_worker_client_certificate(self):
        invitation = fleet_security.create_invitation(
            self.db, self.identity_dir, coordinator_url="https://main.example"
        )
        worker_key = Ed25519PrivateKey.generate()
        public_pem = worker_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        node_id = str(uuid.uuid4())
        proof = worker_key.sign(
            f"{invitation['invitation_id']}:{invitation['payload']['challenge_nonce']}".encode()
        )
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, base64.b64encode(proof).decode("ascii"), "TLS-WORKER", "Windows",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "tls-worker")
        provision = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )
        worker_cert_pem = provision["envelope"]["certificate_pem"]
        ca_pem = provision["envelope"]["node_ca_certificate_pem"]
        server_context = fleet_transport._server_context(self.db, self.identity_dir)

        client_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=ca_pem)
        client_context.minimum_version = ssl.TLSVersion.TLSv1_3
        client_context.maximum_version = ssl.TLSVersion.TLSv1_3
        client_context.check_hostname = False
        with tempfile.TemporaryDirectory() as files:
            cert_path = Path(files) / "worker.pem"
            key_path = Path(files) / "worker-key.pem"
            cert_path.write_text(worker_cert_pem, encoding="ascii")
            key_path.write_bytes(worker_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ))
            client_context.load_cert_chain(str(cert_path), str(key_path))
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            observed = {}

            def accept_one():
                try:
                    raw, _ = listener.accept()
                    fleet_transport._serve_client(raw, server_context, self.db, self.identity_dir)
                except Exception as exc:
                    observed["error"] = repr(exc)
                finally:
                    listener.close()

            thread = threading.Thread(target=accept_one, daemon=True)
            thread.start()
            telemetry = {
                "schema_version": 1, "collected_at": int(time.time()),
                "cpu": {"model": "LAN Test CPU", "logical_cores": 8, "utilization_percent": 18.0},
                "memory": {"total_bytes": 16_000_000_000, "available_bytes": 8_000_000_000,
                           "used_bytes": 8_000_000_000, "utilization_percent": 50.0},
                "disks": [], "gpu": [], "process_count": 50, "top_processes": [],
            }
            nonce = secrets.token_hex(24)
            message = {
                "protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
                "timestamp": telemetry["collected_at"], "nonce": nonce, "telemetry": telemetry,
            }
            signature = base64.b64encode(worker_key.sign(fleet_security._canonical(message))).decode("ascii")
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with client_context.wrap_socket(raw, server_hostname="localhost") as client:
                    self.assertEqual(client.version(), "TLSv1.3")
                    client.sendall(json.dumps({
                        "timestamp": message["timestamp"], "nonce": nonce,
                        "signature_b64": signature, "telemetry": telemetry,
                    }, separators=(",", ":")).encode("utf-8") + b"\n")
                    response = json.loads(client.makefile("rb").readline(16385).decode("utf-8"))
                    self.assertEqual(response["signed_response"]["connection_path"], "lan")
            thread.join(timeout=5)

        self.assertNotIn("error", observed, observed.get("error"))
        stored = fleet_security.fleet.get_node(self.db, node_id)
        self.assertEqual(stored["telemetry"]["cpu"]["model"], "LAN Test CPU")
        self.assertEqual(stored["telemetry"]["memory"]["utilization_percent"], 50.0)


    def test_tls13_channel_dispatches_signed_file_task_and_accepts_worker_result(self):
        invitation = fleet_security.create_invitation(
            self.db, self.identity_dir, coordinator_url="https://main.example"
        )
        worker_key = Ed25519PrivateKey.generate()
        public_pem = worker_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        node_id = str(uuid.uuid4())
        proof = worker_key.sign(
            f"{invitation['invitation_id']}:{invitation['payload']['challenge_nonce']}".encode()
        )
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, base64.b64encode(proof).decode("ascii"), "FILE-TLS-WORKER", "Windows",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "file-tls-worker")
        provision = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )["envelope"]
        worker_cert_pem = provision["certificate_pem"]
        now = int(time.time())
        nonce = secrets.token_hex(24)
        heartbeat = {"protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
                     "timestamp": now, "nonce": nonce}
        heartbeat_sig = base64.b64encode(worker_key.sign(fleet_security._canonical(heartbeat))).decode("ascii")
        fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, nonce, worker_cert_pem, heartbeat_sig, connection_path="lan"
        )

        workspace = self.root / "worker-workspace"
        workspace.mkdir()
        (workspace / "hello.txt").write_text("transport file result", encoding="utf-8")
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
                ("apr_tls", str(self.root), str(self.root), "tls-session", 1, now, now + 3600),
            )
        grant = fleet_file_ops.create_grant(
            self.db, node_id=node_id, remote_root=str(workspace), local_root=str(self.root),
            local_approval_id="apr_tls", session_id="tls-session", allow_write=True, ttl_seconds=3600,
        )
        job = fleet_file_ops.enqueue_job(
            self.db, node_id=node_id, grant_id=grant["grant_id"], session_id="tls-session",
            operation="read", args={"relative_path": "hello.txt"}, write_locked=False,
        )
        execution_grant = fleet_execution.create_grant(
            self.db, node_id=node_id, remote_root=str(workspace), local_root=str(self.root),
            local_approval_id="apr_tls", session_id="tls-session",
            allowed_executables=[sys.executable], allow_write=False, ttl_seconds=3600,
        )
        execution_job = fleet_execution.enqueue_job(
            self.db, node_id=node_id, grant_id=execution_grant["grant_id"],
            session_id="tls-session", executable=sys.executable,
            argv=["--version"], timeout_seconds=30, write_locked=False,
        )

        server_context = fleet_transport._server_context(self.db, self.identity_dir)
        client_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=provision["node_ca_certificate_pem"])
        client_context.minimum_version = ssl.TLSVersion.TLSv1_3
        client_context.maximum_version = ssl.TLSVersion.TLSv1_3
        client_context.check_hostname = False
        with tempfile.TemporaryDirectory() as files:
            cert_path = Path(files) / "worker.pem"
            key_path = Path(files) / "worker-key.pem"
            cert_path.write_text(worker_cert_pem, encoding="ascii")
            key_path.write_bytes(worker_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ))
            client_context.load_cert_chain(str(cert_path), str(key_path))
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            observed = {}

            def accept_one():
                try:
                    raw, _address = listener.accept()
                    fleet_transport._serve_client(raw, server_context, self.db, self.identity_dir)
                except Exception as exc:
                    observed["error"] = repr(exc)
                finally:
                    listener.close()

            thread = threading.Thread(target=accept_one, daemon=True)
            thread.start()
            coordinator_cert = x509.load_pem_x509_certificate(
                self.identity["coordinator_certificate_pem"].encode("ascii")
            )
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with client_context.wrap_socket(raw, server_hostname="localhost") as client:
                    self.assertEqual(client.version(), "TLSv1.3")
                    client.settimeout(20)
                    reader = client.makefile("rb")

                    def heartbeat(file_result=None, execution_result=None, active_execution_job_id=None):
                        ts = int(time.time())
                        n = secrets.token_hex(24)
                        message = {"protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
                                   "timestamp": ts, "nonce": n}
                        wire = {"timestamp": ts, "nonce": n}
                        if file_result is not None:
                            message["file_result"] = file_result
                            wire["file_result"] = file_result
                        if execution_result is not None:
                            message["execution_result"] = execution_result
                            wire["execution_result"] = execution_result
                        if active_execution_job_id:
                            message["active_execution_job_id"] = active_execution_job_id
                            wire["active_execution_job_id"] = active_execution_job_id
                        wire["signature_b64"] = base64.b64encode(
                            worker_key.sign(fleet_security._canonical(message))
                        ).decode("ascii")
                        client.sendall(json.dumps(wire, separators=(",", ":")).encode("utf-8") + b"\n")
                        response = json.loads(reader.readline(3 * 1024 * 1024 + 1).decode("utf-8"))
                        signed = response["signed_response"]
                        coordinator_cert.public_key().verify(
                            base64.b64decode(response["coordinator_signature_b64"]),
                            fleet_security._canonical(signed),
                        )
                        return signed

                    first = heartbeat()
                    task = first["file_task"]
                    self.assertEqual(task["envelope"]["job_id"], job["job_id"])
                    worker_result = execute_signed_file_task(
                        task, node_id=node_id, coordinator_certificate=coordinator_cert,
                        worker_key=worker_key, state_dir=self.root / "worker-state",
                    )
                    second = heartbeat(worker_result)
                    self.assertIsNone(second["file_task"])
                    execution_task = second["execution_task"]
                    self.assertEqual(execution_task["envelope"]["job_id"], execution_job["job_id"])
                    with patch("node_agent.execution_dispatch.run_isolated", return_value={
                        "status": "completed", "exit_code": 0, "stdout": "tls-execution-ok",
                        "stderr": "", "duration_seconds": 0.1,
                    }):
                        execution_result = execute_signed_execution_task(
                            execution_task, node_id=node_id, coordinator_certificate=coordinator_cert,
                            worker_key=worker_key, state_dir=self.root / "worker-state",
                        )
                    third = heartbeat(
                        execution_result=execution_result,
                        active_execution_job_id=execution_job["job_id"],
                    )
                    self.assertIsNone(third["execution_task"])
            thread.join(timeout=5)

        self.assertNotIn("error", observed, observed.get("error"))
        stored = fleet_file_ops.get_job(self.db, job["job_id"], "tls-session")
        self.assertEqual(stored["status"], "completed")
        self.assertEqual(stored["result"]["result"]["content"], "transport file result")
        execution_stored = fleet_execution.get_job(self.db, execution_job["job_id"], "tls-session")
        self.assertEqual(execution_stored["status"], "completed")
        self.assertEqual(execution_stored["result"]["stdout"], "tls-execution-ok")


    def test_tls13_transport_performs_pending_device_key_promotion(self):
        invitation = fleet_security.create_invitation(
            self.db, self.identity_dir, coordinator_url="https://main.example"
        )
        old_key = Ed25519PrivateKey.generate()
        old_public_pem = old_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        node_id = str(uuid.uuid4())
        enrollment_proof = base64.b64encode(old_key.sign(
            f"{invitation['invitation_id']}:{invitation['payload']['challenge_nonce']}".encode()
        )).decode("ascii")
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, old_public_pem, enrollment_proof, "ROTATION-TLS-WORKER", "Windows",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, f"rotation-tls-{node_id[:8]}")
        provision = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )
        old_cert_pem = provision["envelope"]["certificate_pem"]
        ca_pem = provision["envelope"]["node_ca_certificate_pem"]
        rotation = fleet_security.request_device_key_rotation(self.db, node_id)

        def exchange(worker_key, cert_pem, message, path_label):
            server_context = fleet_transport._server_context(self.db, self.identity_dir)
            client_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=ca_pem)
            client_context.minimum_version = ssl.TLSVersion.TLSv1_3
            client_context.maximum_version = ssl.TLSVersion.TLSv1_3
            client_context.check_hostname = False
            with tempfile.TemporaryDirectory() as files:
                cert_path = Path(files) / "worker.pem"
                key_path = Path(files) / "worker-key.pem"
                cert_path.write_text(cert_pem, encoding="ascii")
                key_path.write_bytes(worker_key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                ))
                client_context.load_cert_chain(str(cert_path), str(key_path))
                listener = socket.socket()
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                port = listener.getsockname()[1]
                observed = {}
                def serve():
                    try:
                        raw, _ = listener.accept()
                        fleet_transport._serve_client(raw, server_context, self.db, self.identity_dir)
                    except Exception as exc:
                        observed["error"] = repr(exc)
                    finally:
                        listener.close()
                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                now = int(time.time())
                nonce = secrets.token_hex(24)
                signed_message = {
                    "protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
                    "timestamp": now, "nonce": nonce, **message,
                }
                signature = base64.b64encode(worker_key.sign(fleet_security._canonical(signed_message))).decode("ascii")
                with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                    with client_context.wrap_socket(raw, server_hostname="localhost") as client:
                        self.assertEqual(client.version(), "TLSv1.3")
                        payload = {"timestamp": now, "nonce": nonce, "signature_b64": signature, **message}
                        client.sendall(json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n")
                        response = json.loads(client.makefile("rb").readline(16385).decode("utf-8"))
                thread.join(timeout=5)
                self.assertNotIn("error", observed, f"{path_label}: {observed.get('error')}")
                return response

        first = exchange(old_key, old_cert_pem, {}, "challenge")
        with fleet_security._db(self.db) as conn:
            last_seen_before_promotion = conn.execute(
                "SELECT last_seen_at FROM fleet_nodes WHERE node_id=?", (node_id,)
            ).fetchone()["last_seen_at"]
        challenge = first["signed_response"]["device_key_rotation_request"]
        new_key = Ed25519PrivateKey.generate()
        old_raw = old_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        new_raw = new_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        old_fp = __import__("hashlib").sha256(old_raw).hexdigest()
        new_fp = __import__("hashlib").sha256(new_raw).hexdigest()
        transcript = {
            "protocol": "robist-device-key-rotation-proof-v1", "node_id": node_id,
            "rotation_id": rotation["rotation_id"], "challenge": challenge["challenge"],
            "old_fingerprint": old_fp, "new_fingerprint": new_fp,
        }
        new_public_pem = new_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        dual_proof = {
            "rotation_id": rotation["rotation_id"], "new_public_key_pem": new_public_pem,
            "old_signature_b64": base64.b64encode(old_key.sign(fleet_security._canonical(transcript))).decode("ascii"),
            "new_signature_b64": base64.b64encode(new_key.sign(fleet_security._canonical(transcript))).decode("ascii"),
        }
        second = exchange(old_key, old_cert_pem, {"device_key_rotation_proof": dual_proof}, "dual-proof")
        pending_envelope = second["signed_response"]["device_key_rotation_certificate"]
        third = exchange(
            new_key, pending_envelope["certificate_pem"],
            {"device_key_rotation_commit": {"rotation_id": rotation["rotation_id"]}},
            "pending-key-proof",
        )
        self.assertEqual(
            third["signed_response"]["device_key_rotation_committed"]["rotation_id"],
            rotation["rotation_id"],
        )
        stored = fleet_security.fleet.get_node(self.db, node_id)
        self.assertEqual(stored["status"], "online")
        self.assertEqual(stored["last_seen_at"], last_seen_before_promotion)
        with fleet_security._db(self.db) as conn:
            registered = conn.execute(
                "SELECT public_key_pem FROM fleet_node_public_keys WHERE node_id=?", (node_id,)
            ).fetchone()["public_key_pem"]
        self.assertEqual(registered, new_public_pem)



if __name__ == "__main__":
    unittest.main()
