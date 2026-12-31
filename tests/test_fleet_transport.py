from __future__ import annotations

import base64
import json
import secrets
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

from remote_builder_mcp import fleet_security, fleet_transport
from node_agent.enroll import _dpapi
from node_agent.installer import _protect_machine


class FleetMutualTLSIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db = root / "fleet.sqlite3"
        self.identity_dir = root / "logs" / "fleet_identity"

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


if __name__ == "__main__":
    unittest.main()
