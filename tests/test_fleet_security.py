from __future__ import annotations

import base64
import json
import sqlite3
import tempfile
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID
from node_agent.agent import _accept_certificate_renewal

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


class FleetCertificateRenewalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db = root / "fleet.sqlite3"
        self.identity_dir = root / "identity"

    def tearDown(self):
        self.temp.cleanup()

    def _approved_worker(self):
        invitation = fleet_security.create_invitation(
            self.db, self.identity_dir, coordinator_url="https://main.example"
        )
        key = Ed25519PrivateKey.generate()
        public_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        node_id = str(uuid.uuid4())
        proof = base64.b64encode(key.sign(
            f"{invitation['invitation_id']}:{invitation['payload']['challenge_nonce']}".encode()
        )).decode("ascii")
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, proof, "GPU-PC", "Windows 11",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "gpu-node")
        provisioning = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )
        state_dir = self.identity_dir.parent / "worker-state"
        state_dir.mkdir()
        state_dir.joinpath("node-ca-certificate.pem").write_text(
            provisioning["envelope"]["node_ca_certificate_pem"], encoding="ascii"
        )
        state_dir.joinpath("coordinator-certificate.pem").write_text(
            provisioning["envelope"]["coordinator_certificate_pem"], encoding="ascii"
        )
        state_dir.joinpath("worker-certificate.pem").write_text(
            provisioning["envelope"]["certificate_pem"], encoding="ascii"
        )
        state_dir.joinpath("enrollment-state.json").write_text(
            json.dumps({"node_id": node_id, "status": "approved"}), encoding="utf-8"
        )
        return key, node_id, provisioning["envelope"]["certificate_pem"], state_dir

    def test_dashboard_credential_status_reports_expiry_pending_and_revocation(self):
        _, node_id, _, _ = self._approved_worker()
        status = fleet_security.get_node_credential_status(self.db, node_id)
        self.assertEqual(status["status"], "valid")
        self.assertGreater(status["days_remaining"], 30)
        self.assertFalse(status["renewal_pending"])

        now = int(time.time())
        conn = sqlite3.connect(self.db)
        try:
            conn.execute(
                """UPDATE fleet_node_credentials
                   SET expires_at=?,pending_issued_at=?,pending_expires_at=?
                   WHERE node_id=?""",
                (now + 20 * 86400, now, now + 90 * 86400, node_id),
            )
            conn.commit()
        finally:
            conn.close()
        status = fleet_security.get_node_credential_status(self.db, node_id)
        self.assertEqual(status["status"], "expiring")
        self.assertTrue(status["renewal_pending"])
        self.assertEqual(status["days_remaining"], 20)

        conn = sqlite3.connect(self.db)
        try:
            conn.execute(
                "UPDATE fleet_node_credentials SET revoked_at=? WHERE node_id=?",
                (now, node_id),
            )
            conn.commit()
        finally:
            conn.close()
        self.assertEqual(
            fleet_security.get_node_credential_status(self.db, node_id)["status"],
            "revoked",
        )

    def _heartbeat(self, key, node_id, cert_pem, connection_path="relay", **extra):
        now = int(time.time())
        nonce = __import__("secrets").token_hex(24)
        message = {
            "protocol": "robist-fleet-heartbeat-v1",
            "node_id": node_id,
            "timestamp": now,
            "nonce": nonce,
            **extra,
        }
        signature = base64.b64encode(key.sign(fleet_security._canonical(message))).decode("ascii")
        return fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, nonce, cert_pem, signature,
            connection_path=connection_path, **extra,
        )

    def test_proactive_renewal_is_coordinator_signed_and_keeps_device_identity(self):
        key, node_id, old_pem, state_dir = self._approved_worker()
        old_cert = x509.load_pem_x509_certificate(old_pem.encode("ascii"))
        with fleet_security._db(self.db) as conn:
            conn.execute(
                "UPDATE fleet_node_credentials SET expires_at=? WHERE node_id=?",
                (int(time.time()) + 5 * 86400, node_id),
            )
        result = self._heartbeat(key, node_id, old_pem, "lan")
        signed = result["signed_response"]
        coordinator = fleet_security.ensure_identity(self.db, self.identity_dir)["identity_key"].public_key()
        coordinator.verify(
            base64.b64decode(result["coordinator_signature_b64"], validate=True),
            fleet_security._canonical(signed),
        )
        renewal = signed["certificate_renewal"]
        new_cert = x509.load_pem_x509_certificate(renewal["certificate_pem"].encode("ascii"))
        self.assertNotEqual(new_cert.serial_number, old_cert.serial_number)
        self.assertEqual(new_cert.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ), key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        self.assertEqual(renewal["node_id"], node_id)
        self.assertGreater(renewal["expires_at"], int(time.time()) + 89 * 86400)
        with fleet_security._db(self.db) as conn:
            stored = conn.execute(
                "SELECT certificate_pem,expires_at,pending_certificate_pem,pending_expires_at FROM fleet_node_credentials WHERE node_id=?",
                (node_id,),
            ).fetchone()
        self.assertEqual(stored["certificate_pem"], old_pem)
        self.assertEqual(stored["pending_certificate_pem"], renewal["certificate_pem"])
        self.assertEqual(stored["pending_expires_at"], renewal["expires_at"])
        # A lost response causes the same pending certificate to be offered again.
        retry = self._heartbeat(key, node_id, old_pem, "relay")["signed_response"]["certificate_renewal"]
        self.assertEqual(retry["serial_number"], renewal["serial_number"])
        _accept_certificate_renewal(signed, node_id, key, state_dir)
        installed = x509.load_pem_x509_certificate((state_dir / "worker-certificate.pem").read_bytes())
        self.assertEqual(installed.serial_number, new_cert.serial_number)
        # The next proof with the replacement cert commits the promotion coordinator-side.
        accepted = self._heartbeat(key, node_id, renewal["certificate_pem"], "relay")
        self.assertNotIn("certificate_renewal", accepted["signed_response"])
        with fleet_security._db(self.db) as conn:
            promoted = conn.execute(
                "SELECT certificate_pem,expires_at,pending_certificate_pem FROM fleet_node_credentials WHERE node_id=?",
                (node_id,),
            ).fetchone()
        self.assertEqual(promoted["certificate_pem"], renewal["certificate_pem"])
        self.assertEqual(promoted["expires_at"], renewal["expires_at"])
        self.assertIsNone(promoted["pending_certificate_pem"])
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "does not match"):
            self._heartbeat(key, node_id, old_pem, "relay")
        state = json.loads((state_dir / "enrollment-state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["credential_expires"], renewal["expires_at"])

    def test_expired_certificate_recovers_over_relay_without_accepting_telemetry(self):
        key, node_id, old_pem, state_dir = self._approved_worker()
        identity = fleet_security.ensure_identity(self.db, self.identity_dir)
        ca_cert = x509.load_pem_x509_certificate(identity["node_ca_certificate_pem"].encode("ascii"))
        now_dt = datetime.now(timezone.utc)
        old_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Robist Node {node_id}")]))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now_dt - timedelta(days=3))
            .not_valid_after(now_dt - timedelta(minutes=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(identity["node_ca_key"].public_key()), critical=False)
            .add_extension(x509.SubjectAlternativeName([
                x509.UniformResourceIdentifier(f"urn:robist:node:{node_id}")
            ]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(identity["node_ca_key"], algorithm=None)
        )
        expired_pem = old_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        with fleet_security._db(self.db) as conn:
            conn.execute(
                "UPDATE fleet_node_credentials SET certificate_pem=?,serial_number=?,expires_at=? WHERE node_id=?",
                (expired_pem, format(old_cert.serial_number, "x"), int(old_cert.not_valid_after_utc.timestamp()), node_id),
            )
        before = fleet_security.fleet.get_node(self.db, node_id)
        result = self._heartbeat(key, node_id, expired_pem, "relay")
        signed = result["signed_response"]
        self.assertEqual(signed["status"], "approved")
        self.assertIn("certificate_renewal", signed)
        self.assertIsNone(signed.get("file_task"))
        self.assertIsNone(signed.get("execution_task"))
        self.assertIsNone(signed.get("comfyui_task"))
        node = fleet_security.fleet.get_node(self.db, node_id)
        self.assertEqual(node["last_seen_at"], before["last_seen_at"])
        renewal = signed["certificate_renewal"]
        _accept_certificate_renewal(signed, node_id, key, state_dir)
        recovered = self._heartbeat(key, node_id, renewal["certificate_pem"], "relay")
        self.assertNotIn("certificate_renewal", recovered["signed_response"])
        with fleet_security._db(self.db) as conn:
            promoted = conn.execute(
                "SELECT certificate_pem,pending_certificate_pem FROM fleet_node_credentials WHERE node_id=?",
                (node_id,),
            ).fetchone()
        self.assertEqual(promoted["certificate_pem"], renewal["certificate_pem"])
        self.assertIsNone(promoted["pending_certificate_pem"])

    def test_expired_certificate_cannot_recover_over_lan(self):
        key, node_id, old_pem, _ = self._approved_worker()
        with fleet_security._db(self.db) as conn:
            conn.execute(
                "UPDATE fleet_node_credentials SET expires_at=? WHERE node_id=?",
                (int(time.time()) - 1, node_id),
            )
        now = int(time.time())
        nonce = __import__("secrets").token_hex(24)
        message = {"protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
                   "timestamp": now, "nonce": nonce}
        signature = base64.b64encode(key.sign(fleet_security._canonical(message))).decode("ascii")
        with self.assertRaisesRegex(fleet_security.FleetSecurityError, "only through"):
            fleet_security.verify_worker_heartbeat(
                self.db, self.identity_dir, node_id, now, nonce, old_pem, signature,
                connection_path="lan",
            )

    def test_existing_credential_schema_migrates_pending_renewal_columns(self):
        legacy_db = self.identity_dir.parent / "legacy.sqlite3"
        conn = sqlite3.connect(legacy_db)
        try:
            conn.execute(
                """CREATE TABLE fleet_node_credentials (
                    node_id TEXT PRIMARY KEY, certificate_pem TEXT NOT NULL,
                    serial_number TEXT NOT NULL UNIQUE, issued_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL, revoked_at INTEGER
                )"""
            )
            conn.commit()
        finally:
            conn.close()
        fleet_security.ensure_security_schema(legacy_db)
        conn = sqlite3.connect(legacy_db)
        try:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(fleet_node_credentials)")}
        finally:
            conn.close()
        self.assertTrue({
            "pending_certificate_pem", "pending_serial_number",
            "pending_issued_at", "pending_expires_at",
        }.issubset(columns))

    def test_proactive_renewal_waits_until_worker_has_no_active_job(self):
        fleet_security.fleet.ensure_schema(self.db)
        from remote_builder_mcp import fleet_execution
        fleet_execution.ensure_schema(self.db)
        with fleet_security._db(self.db) as conn:
            conn.execute(
                """CREATE TABLE workspace_approvals (
                    approval_id TEXT PRIMARY KEY, rel_path TEXT NOT NULL,
                    resolved_path TEXT NOT NULL, session_id TEXT NOT NULL DEFAULT '',
                    allow_write INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at INTEGER
                )"""
            )
        key, node_id, old_pem, _ = self._approved_worker()
        with fleet_security._db(self.db) as conn:
            conn.execute(
                "UPDATE fleet_node_credentials SET expires_at=? WHERE node_id=?",
                (int(time.time()) + 5 * 86400, node_id),
            )
        busy = self._heartbeat(
            key, node_id, old_pem, "relay", active_execution_job_id="job-still-running"
        )
        self.assertNotIn("certificate_renewal", busy["signed_response"])
        idle = self._heartbeat(key, node_id, old_pem, "relay")
        self.assertIn("certificate_renewal", idle["signed_response"])

    def test_worker_rejects_renewal_bound_to_another_device_key(self):
        key, node_id, _, state_dir = self._approved_worker()
        now = int(time.time())
        signed = {
            "certificate_renewal": {
                "protocol": "robist-worker-certificate-renewal-v1",
                "node_id": node_id,
                "issued_at": now,
                "expires_at": now + 90 * 86400,
                "serial_number": "01",
                "public_key_fingerprint": "00" * 32,
                "certificate_pem": "invalid",
            }
        }
        with self.assertRaisesRegex(RuntimeError, "not bound"):
            _accept_certificate_renewal(signed, node_id, key, state_dir)


if __name__ == "__main__":
    unittest.main()