from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from node_agent import installer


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


if __name__ == "__main__":
    unittest.main()
