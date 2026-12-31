from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

from node_agent.agent import WorkerRevokedError, _accept_revocation_command


class NodeRevocationDrainTests(unittest.TestCase):
    def test_signed_drain_command_cancels_active_work_and_persists_revocation(self):
        execution = Mock()
        execution.active_job_id = "execution-123"
        comfyui = Mock()
        comfyui.active_job_id = "comfy-456"
        nonce = "a" * 48
        signed = {
            "status": "revoked",
            "control_command": {
                "type": "drain", "reason": "worker_revoked", "node_id": "worker-1",
                "command_id": nonce, "issued_at": int(time.time()),
            },
        }
        with tempfile.TemporaryDirectory() as temp:
            state_path = Path(temp)
            state_file = state_path / "enrollment-state.json"
            state_file.write_text(json.dumps({"node_id": "worker-1", "status": "approved"}), encoding="utf-8")
            with self.assertRaises(WorkerRevokedError):
                _accept_revocation_command(signed, "worker-1", nonce, execution, comfyui, state_path)
            persisted = json.loads(state_file.read_text(encoding="utf-8"))
        execution.cancel.assert_called_once_with("execution-123")
        comfyui.cancel.assert_called_once_with("comfy-456")
        self.assertEqual(persisted["status"], "revoked")
        self.assertEqual(persisted["revocation_command_id"], nonce)

    def test_invalid_drain_command_does_not_cancel_or_revoke(self):
        execution = Mock()
        execution.active_job_id = "execution-123"
        comfyui = Mock()
        comfyui.active_job_id = "comfy-456"
        nonce = "b" * 48
        signed = {
            "status": "revoked",
            "control_command": {
                "type": "drain", "reason": "worker_revoked", "node_id": "another-worker",
                "command_id": nonce, "issued_at": int(time.time()),
            },
        }
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(RuntimeError, "malformed or stale"):
                _accept_revocation_command(signed, "worker-1", nonce, execution, comfyui, Path(temp))
        execution.cancel.assert_not_called()
        comfyui.cancel.assert_not_called()


if __name__ == "__main__":
    unittest.main()
