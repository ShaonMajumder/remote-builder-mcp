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
    unittest.main()\n