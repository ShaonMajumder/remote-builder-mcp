from __future__ import annotations

import base64
import json
import secrets
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_builder_mcp import fleet_security, fleet_updates
from node_agent import update_manager
from node_agent.agent import _update_failure_id


class FleetAgentUpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db = root / "fleet.sqlite3"
        self.identity_dir = root / "identity"
        self.identity = fleet_security.ensure_identity(self.db, self.identity_dir)
        invitation = fleet_security.create_invitation(self.db, self.identity_dir, coordinator_url="https://main.example")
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
            self.node_id, public_pem, base64.b64encode(proof).decode("ascii"), "UPDATE-TEST", "Windows",
        )
        fleet_security.approve_node(self.db, self.identity_dir, self.node_id, "update-test")
        self.cert = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], self.node_id
        )["envelope"]["certificate_pem"]

    def tearDown(self):
        self.temp.cleanup()

    def test_publish_release_signs_manifest_and_targets_only_selected_worker(self):
        result = fleet_updates.publish_release(
            self.db, self.identity_dir, version="1.2.3", package_url="https://releases.example/agent.zip",
            package_sha256="a" * 64, package_size_bytes=4096, target_node_ids=[self.node_id],
            session_id="test-session", release_notes="staged rollout",
        )
        offer = fleet_updates.get_update_offer(self.db, self.node_id, "0.0.0")
        self.assertEqual(result["status"], "published")
        self.assertIsNotNone(offer)
        self.identity["identity_key"].public_key().verify(
            base64.b64decode(offer["signature_b64"]), fleet_updates._canonical(offer["manifest"])
        )
        self.assertEqual(offer["manifest"]["version"], "1.2.3")
        self.assertIsNone(fleet_updates.get_update_offer(self.db, self.node_id, "1.2.3"))
        with self.assertRaisesRegex(fleet_updates.FleetUpdateError, "monotonically"):
            fleet_updates.publish_release(
                self.db, self.identity_dir, version="1.1.9", package_url="https://releases.example/older.zip",
                package_sha256="c" * 64, package_size_bytes=4096, target_node_ids=[self.node_id],
                session_id="test-session",
            )
        failed = fleet_updates.mark_update_failed(self.db, self.node_id, result["release_id"], "test failure")
        self.assertEqual(failed["status"], "failed")
        self.assertIsNone(fleet_updates.get_update_offer(self.db, self.node_id, "0.0.0"))
        revoked = fleet_updates.revoke_release(self.db, result["release_id"])
        self.assertEqual(revoked["status"], "revoked")
        self.assertIsNone(fleet_updates.get_update_offer(self.db, self.node_id, "0.0.0"))

    def test_signed_heartbeat_offers_update_only_to_target_and_failure_unblocks_jobs(self):
        release = fleet_updates.publish_release(
            self.db, self.identity_dir, version="2.0.0", package_url="https://releases.example/agent.zip",
            package_sha256="b" * 64, package_size_bytes=4096, target_node_ids=[self.node_id],
            session_id="test-session",
        )
        for failed_release_id in (None, release["release_id"]):
            now = int(time.time())
            nonce = secrets.token_hex(24)
            message = {
                "protocol": "robist-fleet-heartbeat-v1", "node_id": self.node_id,
                "timestamp": now, "nonce": nonce, "agent_version": "0.0.0",
            }
            if failed_release_id:
                message["update_failed_release_id"] = failed_release_id
            signature = base64.b64encode(self.worker_key.sign(fleet_security._canonical(message))).decode("ascii")
            response = fleet_security.verify_worker_heartbeat(
                self.db, self.identity_dir, self.node_id, now, nonce,
                self.cert, signature, agent_version="0.0.0",
                update_failed_release_id=failed_release_id,
            )
            if failed_release_id:
                self.assertIsNone(response["signed_response"]["update_offer"])
            else:
                self.assertEqual(response["signed_response"]["update_offer"]["manifest"]["release_id"], release["release_id"])

    def test_release_rejects_http_and_unapproved_targets(self):
        with self.assertRaisesRegex(fleet_updates.FleetUpdateError, "HTTPS"):
            fleet_updates.publish_release(
                self.db, self.identity_dir, version="1.2.3", package_url="http://example.com/a.zip",
                package_sha256="a" * 64, package_size_bytes=4096, target_node_ids=[self.node_id],
                session_id="test-session",
            )
        with self.assertRaisesRegex(fleet_updates.FleetUpdateError, "active secondary worker"):
            fleet_updates.publish_release(
                self.db, self.identity_dir, version="1.2.3", package_url="https://example.com/a.zip",
                package_sha256="a" * 64, package_size_bytes=4096, target_node_ids=["unknown-worker"],
                session_id="test-session",
            )

    def test_worker_downloads_hash_checks_stages_and_launches_verified_update(self):
        import hashlib
        import io
        import os
        import zipfile
        from unittest.mock import patch

        cert = __import__("cryptography.x509", fromlist=["load_pem_x509_certificate"]).load_pem_x509_certificate(
            self.identity["coordinator_certificate_pem"].encode("ascii")
        )
        archive_buffer = io.BytesIO()
        with zipfile.ZipFile(archive_buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("RobistNodeAgent.exe", b"MZ" + b"x" * (1024 * 1024))
        package = archive_buffer.getvalue()
        manifest = {
            "protocol": "robist-agent-update-v1", "release_id": "far_11111111111111111111111111111111", "version": "1.2.3",
            "package_url": "https://releases.example/agent.zip",
            "package_sha256": hashlib.sha256(package).hexdigest(), "package_size_bytes": len(package),
            "target_node_ids": [self.node_id], "created_at": int(time.time()), "release_notes": "test",
        }
        signature = base64.b64encode(self.identity["identity_key"].sign(update_manager._canonical(manifest))).decode("ascii")
        bundle = {"manifest": manifest, "signature_b64": signature}

        class FakeResponse(io.BytesIO):
            headers = {"Content-Length": str(len(package))}
            def __enter__(self): return self
            def __exit__(self, *_args): self.close()

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "ProgramData" / "Robist" / "NodeAgent"
            state.mkdir(parents=True)
            (state / "agent-version.txt").write_text("0.1.0", encoding="ascii")
            install_root = root / "ProgramFiles" / "Robist" / "NodeAgent"
            install_root.mkdir(parents=True)
            (install_root / "apply_update.ps1").write_text("# trusted helper", encoding="utf-8")
            with patch.dict(os.environ, {"ProgramFiles": str(root / "ProgramFiles")}), \
                 patch("node_agent.update_manager.urllib.request.build_opener") as build_opener, \
                 patch("node_agent.update_manager.subprocess.Popen") as popen:
                build_opener.return_value.open.return_value = FakeResponse(package)
                result = update_manager.stage_and_launch_update(
                    bundle, self.node_id, cert, state,
                )
            self.assertEqual(result["status"], "staged")
            staged = state / "updates" / "far_11111111111111111111111111111111" / "RobistNodeAgent.exe"
            self.assertEqual(staged.read_bytes()[:2], b"MZ")
            popen.assert_called_once()
            self.assertIn("-Version", popen.call_args.args[0])
            self.assertIn("1.2.3", popen.call_args.args[0])
            self.assertIn("-ReleaseId", popen.call_args.args[0])
            self.assertIn("far_11111111111111111111111111111111", popen.call_args.args[0])

    def test_rollback_result_is_reported_to_coordinator_on_next_heartbeat(self):
        release_id = "far_33333333333333333333333333333333"
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            (state / "update-result.json").write_text(
                json.dumps({"status": "rolled_back", "release_id": release_id}), encoding="utf-8"
            )
            self.assertEqual(_update_failure_id(state), release_id)

    def test_update_redirects_cannot_downgrade_to_http(self):
        handler = update_manager._HTTPSOnlyRedirectHandler()
        with self.assertRaisesRegex(update_manager.UpdateError, "remain HTTPS"):
            handler.redirect_request(None, None, 302, "Found", {}, "http://insecure.example/package.zip")

    def test_worker_rejects_tampered_or_wrong_target_manifest(self):
        cert = __import__("cryptography.x509", fromlist=["load_pem_x509_certificate"]).load_pem_x509_certificate(
            self.identity["coordinator_certificate_pem"].encode("ascii")
        )
        manifest = {
            "protocol": "robist-agent-update-v1", "release_id": "far_22222222222222222222222222222222", "version": "1.2.3",
            "package_url": "https://releases.example/agent.zip", "package_sha256": "a" * 64,
            "package_size_bytes": 4096, "target_node_ids": [self.node_id], "created_at": int(time.time()),
            "release_notes": "test",
        }
        signature = base64.b64encode(self.identity["identity_key"].sign(update_manager._canonical(manifest))).decode("ascii")
        bundle = {"manifest": manifest, "signature_b64": signature}
        self.assertEqual(update_manager._validate_manifest(bundle, self.node_id, cert)["version"], "1.2.3")
        tampered = {"manifest": {**manifest, "version": "9.9.9"}, "signature_b64": signature}
        with self.assertRaisesRegex(update_manager.UpdateError, "signature"):
            update_manager._validate_manifest(tampered, self.node_id, cert)
        with self.assertRaisesRegex(update_manager.UpdateError, "not assigned"):
            update_manager._validate_manifest(bundle, "other-node", cert)


if __name__ == "__main__":
    unittest.main()
