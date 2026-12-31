from __future__ import annotations

import base64
import tempfile
import unittest
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_builder_mcp import fleet_security
from node_agent.enroll import EnrollmentError, _verify_coordinator


class FleetSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db = root / "fleet.sqlite3"
        self.identity_dir = root / "logs" / "fleet_identity"

    def tearDown(self):
        self.temp.cleanup()

    def _worker(self, invitation):
        key = Ed25519PrivateKey.generate()
        public_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        node_id = str(uuid.uuid4())
        proof = key.sign(
            f"{invitation['invitation_id']}:{invitation['payload']['challenge_nonce']}".encode()
        )
        return key, node_id, public_pem, base64.b64encode(proof).decode("ascii")

    def test_invitation_requires_secure_coordinator_url(self):
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "HTTPS"):
            fleet_security.create_invitation(self.db, self.identity_dir, coordinator_url="http://main.example")

    def test_invitation_is_signed_and_short_lived(self):
        invitation = fleet_security.create_invitation(self.db, self.identity_dir, 600, "https://main.example")
        self.assertTrue(fleet_security.verify_invitation_bundle(invitation))
        self.assertEqual(invitation["payload"]["coordinator_url"], "https://main.example")
        self.assertNotIn("token", invitation["payload"])

    def test_transport_server_certificate_is_signed_by_node_ca(self):
        material = fleet_security.ensure_transport_certificate(self.db, self.identity_dir)
        server_cert = __import__("cryptography.x509", fromlist=["load_pem_x509_certificate"]).load_pem_x509_certificate(
            Path(material["certificate_path"]).read_bytes()
        )
        ca_cert = __import__("cryptography.x509", fromlist=["load_pem_x509_certificate"]).load_pem_x509_certificate(
            material["node_ca_certificate_pem"].encode("ascii")
        )
        self.assertEqual(server_cert.issuer, ca_cert.subject)
        ca_cert.public_key().verify(server_cert.signature, server_cert.tbs_certificate_bytes)
        san = server_cert.extensions.get_extension_for_class(
            __import__("cryptography.x509", fromlist=["SubjectAlternativeName"]).SubjectAlternativeName
        ).value
        self.assertIn(f"urn:robist:coordinator:{fleet_security.ensure_identity(self.db, self.identity_dir)['coordinator_id']}",
                      san.get_values_for_type(__import__("cryptography.x509", fromlist=["UniformResourceIdentifier"]).UniformResourceIdentifier))

    def test_worker_rejects_unpinned_coordinator_fingerprint(self):
        invitation = fleet_security.create_invitation(self.db, self.identity_dir, coordinator_url="https://main.example")
        _verify_coordinator(invitation, invitation["coordinator_fingerprint_sha256"])
        with self.assertRaisesRegex(EnrollmentError, "fingerprint"):
            _verify_coordinator(invitation, "00" * 32)

    def test_enrollment_requires_token_and_private_key_proof(self):
        invitation = fleet_security.create_invitation(self.db, self.identity_dir, coordinator_url="https://main.example")
        _, node_id, public_pem, proof = self._worker(invitation)
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "proof failed"):
            fleet_security.submit_enrollment(
                self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
                node_id, public_pem, base64.b64encode(b"bad-proof").decode(),
                "GPU-PC", "Windows 11",
            )
        pending = fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, proof, "GPU-PC", "Windows 11",
        )
        self.assertEqual(pending["status"], "pending")
        self.assertFalse(pending["trusted"])
        self.assertFalse(pending["execution_allowed"])

    def test_approval_issues_certificate_but_not_online_access(self):
        invitation = fleet_security.create_invitation(self.db, self.identity_dir, coordinator_url="https://main.example")
        _, node_id, public_pem, proof = self._worker(invitation)
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, proof, "GPU-PC", "Windows 11",
        )
        result = fleet_security.approve_node(self.db, self.identity_dir, node_id, "gpu-node")
        self.assertEqual(result["status"], "approved")
        self.assertFalse(result["execution_allowed"])
        provision = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )
        self.assertTrue(provision["approved"])
        self.assertEqual(provision["envelope"]["node_id"], node_id)

    def test_signed_heartbeat_marks_worker_online_and_replay_is_rejected(self):
        invitation = fleet_security.create_invitation(self.db, self.identity_dir, coordinator_url="https://main.example")
        key, node_id, public_pem, proof = self._worker(invitation)
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, proof, "GPU-PC", "Windows 11",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "gpu-node")
        cert = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )["envelope"]["certificate_pem"]
        now = int(__import__("time").time())
        nonce = __import__("secrets").token_hex(24)
        message = {
            "protocol": "robist-fleet-heartbeat-v1",
            "node_id": node_id,
            "timestamp": now,
            "nonce": nonce,
        }
        signature = base64.b64encode(key.sign(fleet_security._canonical(message))).decode("ascii")
        result = fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, nonce, cert, signature, connection_path="lan"
        )
        self.assertEqual(result["signed_response"]["status"], "approved")
        self.assertEqual(result["signed_response"]["connection_path"], "lan")
        online_node = fleet_security.fleet.get_node(self.db, node_id)
        self.assertEqual(online_node["status"], "online")
        self.assertEqual(online_node["connection_path"], "lan")
        with fleet_security._db(self.db) as conn:
            conn.execute("UPDATE fleet_nodes SET last_seen_at=? WHERE node_id=?", (now - 60, node_id))
        self.assertEqual(fleet_security.fleet.list_nodes(self.db)[1]["status"], "offline")
        reconnect_nonce = __import__("secrets").token_hex(24)
        reconnect_message = {
            "protocol": "robist-fleet-heartbeat-v1",
            "node_id": node_id,
            "timestamp": now,
            "nonce": reconnect_nonce,
        }
        reconnect_signature = base64.b64encode(key.sign(fleet_security._canonical(reconnect_message))).decode("ascii")
        fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, reconnect_nonce, cert,
            reconnect_signature, connection_path="lan",
        )
        self.assertEqual(fleet_security.fleet.get_node(self.db, node_id)["status"], "online")
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "Replayed"):
            fleet_security.verify_worker_heartbeat(
                self.db, self.identity_dir, node_id, now, nonce, cert, signature
            )

    def test_revoked_worker_receives_coordinator_signed_drain_command(self):
        invitation = fleet_security.create_invitation(
            self.db, self.identity_dir, coordinator_url="https://main.example"
        )
        key, node_id, public_pem, proof = self._worker(invitation)
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, proof, "GPU-PC", "Windows 11",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "gpu-node")
        cert = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )["envelope"]["certificate_pem"]
        fleet_security.revoke_node(self.db, node_id)

        now = int(__import__("time").time())
        nonce = __import__("secrets").token_hex(24)
        message = {
            "protocol": "robist-fleet-heartbeat-v1",
            "node_id": node_id,
            "timestamp": now,
            "nonce": nonce,
        }
        worker_signature = base64.b64encode(key.sign(fleet_security._canonical(message))).decode("ascii")
        response = fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, nonce, cert, worker_signature,
            connection_path="relay",
        )
        signed = response["signed_response"]
        coordinator = fleet_security.ensure_identity(self.db, self.identity_dir)["identity_key"].public_key()
        coordinator.verify(
            base64.b64decode(response["coordinator_signature_b64"], validate=True),
            fleet_security._canonical(signed),
        )
        self.assertEqual(signed["status"], "revoked")
        self.assertEqual(signed["control_command"]["type"], "drain")
        self.assertEqual(signed["control_command"]["node_id"], node_id)
        self.assertEqual(signed["control_command"]["command_id"], nonce)
        self.assertIsNone(signed["file_task"])
        self.assertIsNone(signed["execution_task"])
        self.assertIsNone(signed["comfyui_task"])
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "Replayed"):
            fleet_security.verify_worker_heartbeat(
                self.db, self.identity_dir, node_id, now, nonce, cert, worker_signature,
                connection_path="relay",
            )

    def test_worker_signed_telemetry_is_validated_and_persisted(self):
        invitation = fleet_security.create_invitation(self.db, self.identity_dir, coordinator_url="https://main.example")
        key, node_id, public_pem, proof = self._worker(invitation)
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, proof, "GPU-PC", "Windows 11",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "gpu-node")
        cert = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )["envelope"]["certificate_pem"]
        now = int(__import__("time").time())
        nonce = __import__("secrets").token_hex(24)
        telemetry = {
            "schema_version": 1,
            "collected_at": now,
            "cpu": {"model": "Test CPU", "logical_cores": 16, "utilization_percent": 23.5},
            "memory": {"total_bytes": 32_000_000_000, "available_bytes": 12_000_000_000,
                       "used_bytes": 20_000_000_000, "utilization_percent": 62.5},
            "disks": [{"mount": "C:\\", "total_bytes": 1_000_000, "used_bytes": 400_000,
                       "free_bytes": 600_000, "utilization_percent": 40.0}],
            "gpu": [{"index": 0, "name": "NVIDIA Test GPU", "memory_total_mib": 12288,
                     "memory_used_mib": 2048, "utilization_gpu_percent": 35,
                     "utilization_memory_percent": 20, "temperature_c": 55}],
            "process_count": 123,
            "top_processes": [{"pid": 100, "name": "python.exe", "cpu_percent": 4.5, "memory_percent": 2.1}],
        }
        message = {
            "protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
            "timestamp": now, "nonce": nonce, "telemetry": telemetry,
        }
        signature = base64.b64encode(key.sign(fleet_security._canonical(message))).decode("ascii")
        result = fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, nonce, cert, signature,
            connection_path="relay", telemetry=telemetry,
        )
        self.assertEqual(result["signed_response"]["status"], "approved")
        self.assertEqual(result["signed_response"]["connection_path"], "relay")
        node = fleet_security.fleet.get_node(self.db, node_id)
        self.assertEqual(node["telemetry"]["gpu"][0]["name"], "NVIDIA Test GPU")
        self.assertEqual(node["telemetry"]["memory"]["utilization_percent"], 62.5)
        self.assertEqual(node["telemetry_at"], now)
        snapshot = fleet_security.fleet.get_fleet_telemetry(self.db, node_id)["nodes"][0]
        self.assertTrue(snapshot["fresh"])

        tampered = dict(telemetry)
        tampered["cpu"] = {**telemetry["cpu"], "utilization_percent": 99}
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "proof-of-possession"):
            fleet_security.verify_worker_heartbeat(
                self.db, self.identity_dir, node_id, now, __import__("secrets").token_hex(24),
                cert, signature, connection_path="lan", telemetry=tampered,
            )

    def test_malformed_worker_telemetry_is_rejected(self):
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "schema"):
            fleet_security._validate_worker_telemetry({"schema_version": 99})
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "8 KiB"):
            fleet_security._validate_worker_telemetry({
                "schema_version": 1, "collected_at": int(__import__("time").time()),
                "cpu": {"model": "x" * 9000}, "memory": {}, "disks": [], "gpu": [],
                "process_count": 0, "top_processes": [],
            })

    def test_revoked_worker_cannot_send_heartbeat(self):
        invitation = fleet_security.create_invitation(self.db, self.identity_dir, coordinator_url="https://main.example")
        key, node_id, public_pem, proof = self._worker(invitation)
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, proof, "GPU-PC", "Windows 11",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "gpu-node")
        cert = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )["envelope"]["certificate_pem"]
        fleet_security.revoke_node(self.db, node_id)
        now = int(__import__("time").time())
        nonce = __import__("secrets").token_hex(24)
        message = {"protocol": "robist-fleet-heartbeat-v1", "node_id": node_id, "timestamp": now, "nonce": nonce}
        signature = base64.b64encode(key.sign(fleet_security._canonical(message))).decode("ascii")
        response = fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, nonce, cert, signature
        )
        self.assertEqual(response["signed_response"]["status"], "revoked")
        self.assertEqual(response["signed_response"]["control_command"]["type"], "drain")

    def test_invitation_is_single_use_and_revocation_blocks_provisioning(self):
        invitation = fleet_security.create_invitation(self.db, self.identity_dir, coordinator_url="https://main.example")
        _, node_id, public_pem, proof = self._worker(invitation)
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, proof, "GPU-PC", "Windows 11",
        )
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "already used"):
            fleet_security.submit_enrollment(
                self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
                str(uuid.uuid4()), public_pem, proof, "OTHER-PC", "Windows 11",
            )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "gpu-node")
        result = fleet_security.revoke_node(self.db, node_id)
        self.assertEqual(result["status"], "revoked")
        provision = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )
        self.assertEqual(provision["status"], "revoked")
        self.assertFalse(provision["approved"])


if __name__ == "__main__":
    unittest.main()