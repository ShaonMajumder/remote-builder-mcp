from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from node_agent import installer, enroll


class NodeIdentityLifecycleTests(unittest.TestCase):
    def test_revoked_identity_is_removed_before_fresh_pairing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            local = root / "user" / "Robist" / "NodeAgent"
            machine = root / "machine" / "Robist" / "NodeAgent"
            local.mkdir(parents=True)
            machine.mkdir(parents=True)
            (local / "device-key.dpapi").write_bytes(b"user-dpapi")
            (local / "node-id.txt").write_text("old-node", encoding="ascii")
            (machine / "device-key.dpapi").write_bytes(b"machine-dpapi")
            (machine / "enrollment-state.json").write_text(
                json.dumps({"node_id": "old-node", "status": "revoked"}), encoding="utf-8"
            )
            self.assertTrue(installer._prepare_fresh_pairing(local, machine))
            self.assertFalse(local.exists())
            self.assertFalse(machine.exists())
            self.assertFalse(installer._prepare_fresh_pairing(local, machine))

    def test_approved_identity_is_not_removed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            local = root / "user"
            machine = root / "machine"
            local.mkdir()
            machine.mkdir()
            (local / "device-key.dpapi").write_bytes(b"keep")
            (local / "enrollment-state.json").write_text(
                json.dumps({"node_id": "worker", "status": "approved"}), encoding="utf-8"
            )
            self.assertFalse(installer._prepare_fresh_pairing(local, machine))
            self.assertTrue((local / "device-key.dpapi").exists())

    def test_uninstall_state_cleanup_removes_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / "Robist" / "NodeAgent"
            state.mkdir(parents=True)
            (state / "device-key.dpapi").write_bytes(b"dpapi")
            (state / "worker-certificate.pem").write_text("certificate", encoding="ascii")
            installer._remove_agent_state(state)
            self.assertFalse(state.exists())

    def test_corrupt_dpapi_key_fails_closed_and_preserves_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            key_path = state / "device-key.dpapi"
            node_id_path = state / "node-id.txt"
            protected_blob = b"original-protected-key"
            key_path.write_bytes(protected_blob)
            node_id_path.write_text("existing-node-id", encoding="ascii")
            with patch.object(enroll, "_dpapi", side_effect=OSError("DPAPI access denied")):
                with self.assertRaisesRegex(enroll.EnrollmentError, "key was left untouched"):
                    enroll._load_device_key(state)
            self.assertEqual(key_path.read_bytes(), protected_blob)
            self.assertEqual(node_id_path.read_text(encoding="ascii"), "existing-node-id")
            self.assertFalse((state / "device-key.tmp").exists())

    def test_invalid_unprotected_key_length_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            key_path = state / "device-key.dpapi"
            key_path.write_bytes(b"protected")
            with patch.object(enroll, "_dpapi", return_value=b"too-short"):
                with self.assertRaisesRegex(enroll.EnrollmentError, "key was left untouched"):
                    enroll._load_device_key(state)
            self.assertEqual(key_path.read_bytes(), b"protected")


if __name__ == "__main__":
    unittest.main()
