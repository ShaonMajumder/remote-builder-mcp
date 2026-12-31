from __future__ import annotations

import base64
import json
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_builder_mcp import fleet_security, server
from node_agent.agent import WorkerRemoteUninstallStarted, _accept_revocation_command


class RemoteUninstallCoordinatorTests(unittest.TestCase):
    def test_mcp_remote_uninstall_requires_exact_confirmation(self):
        with self.assertRaisesRegex(ValueError, "confirmation='UNINSTALL'"):
            server.uninstall_fleet_node("worker-id", "REMOVE")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db = root / "fleet.sqlite3"
        self.identity_dir = root / "logs" / "fleet_identity"

    def tearDown(self):
        self.temp.cleanup()

    def test_authorized_uninstall_is_delivered_as_coordinator_signed_heartbeat_command(self):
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
        cert = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )["envelope"]["certificate_pem"]

        queued = fleet_security.request_remote_uninstall(self.db, node_id)
        self.assertEqual(queued["status"], "revoked")
        self.assertEqual(queued["delivery"], "pending_worker_heartbeat")
        now = int(time.time())
        nonce = __import__("secrets").token_hex(24)
        message = {"protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
                   "timestamp": now, "nonce": nonce}
        signature = base64.b64encode(key.sign(fleet_security._canonical(message))).decode("ascii")
        response = fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, nonce, cert, signature, connection_path="relay"
        )
        signed = response["signed_response"]
        coordinator = fleet_security.ensure_identity(self.db, self.identity_dir)["identity_key"].public_key()
        coordinator.verify(
            base64.b64decode(response["coordinator_signature_b64"], validate=True),
            fleet_security._canonical(signed),
        )
        command = signed["control_command"]
        self.assertEqual(signed["status"], "revoked")
        self.assertEqual(command["type"], "remote_uninstall")
        self.assertEqual(command["reason"], "coordinator_authorized_uninstall")
        self.assertEqual(command["node_id"], node_id)
        self.assertEqual(command["command_id"], nonce)
        self.assertEqual(command["request_id"], queued["request_id"])
        with fleet_security._db(self.db) as conn:
            row = conn.execute(
                "SELECT last_sent_at FROM fleet_node_control_requests WHERE node_id=?", (node_id,)
            ).fetchone()
        self.assertIsNotNone(row["last_sent_at"])
        # The durable request is re-offered on subsequent authenticated heartbeats
        # until the agent exits; this covers a lost first response without a shell fallback.
        retry_nonce = __import__("secrets").token_hex(24)
        retry_message = {"protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
                         "timestamp": int(time.time()), "nonce": retry_nonce}
        retry_signature = base64.b64encode(key.sign(fleet_security._canonical(retry_message))).decode("ascii")
        retry = fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, retry_message["timestamp"], retry_nonce,
            cert, retry_signature, connection_path="relay",
        )["signed_response"]["control_command"]
        self.assertEqual(retry["type"], "remote_uninstall")
        self.assertEqual(retry["request_id"], queued["request_id"])
        self.assertEqual(retry["command_id"], retry_nonce)
        self.assertIsNone(signed["file_task"])
        self.assertIsNone(signed["execution_task"])
        self.assertIsNone(signed["comfyui_task"])


class RemoteUninstallWorkerTests(unittest.TestCase):
    def test_signed_remote_uninstall_cancels_work_persists_revocation_and_launches_helper(self):
        execution = Mock()
        execution.active_job_id = "exec-1"
        comfyui = Mock()
        comfyui.active_job_id = "comfy-1"
        nonce = "c" * 48
        request_id = str(uuid.uuid4())
        signed = {
            "status": "revoked",
            "control_command": {
                "type": "remote_uninstall", "reason": "coordinator_authorized_uninstall",
                "node_id": "worker-1", "command_id": nonce, "request_id": request_id,
                "issued_at": int(time.time()),
            },
        }
        with tempfile.TemporaryDirectory() as temp:
            state_path = Path(temp)
            state_file = state_path / "enrollment-state.json"
            state_file.write_text(json.dumps({"node_id": "worker-1", "status": "approved"}), encoding="utf-8")
            with patch("node_agent.agent._launch_remote_uninstall") as launch:
                with self.assertRaises(WorkerRemoteUninstallStarted):
                    _accept_revocation_command(signed, "worker-1", nonce, execution, comfyui, state_path)
            launch.assert_called_once()
            self.assertEqual(launch.call_args.args[0]["request_id"], request_id)
            persisted = json.loads(state_file.read_text(encoding="utf-8"))
        execution.cancel.assert_called_once_with("exec-1")
        comfyui.cancel.assert_called_once_with("comfy-1")
        self.assertEqual(persisted["status"], "revoked")
        self.assertEqual(persisted["remote_uninstall_request_id"], request_id)

    def test_remote_uninstall_helper_is_staged_outside_app_directory_and_launched(self):
        from node_agent.agent import _launch_remote_uninstall
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            program_files = root / "ProgramFiles"
            program_data = root / "ProgramData"
            app = program_files / "Robist" / "NodeAgent"
            app.mkdir(parents=True)
            (app / "remote_uninstall.ps1").write_text("Write-Output 'cleanup'", encoding="utf-8")
            request_id = str(uuid.uuid4())
            with patch.dict("os.environ", {"ProgramFiles": str(program_files), "PROGRAMDATA": str(program_data)}):
                with patch("node_agent.agent.subprocess.Popen") as popen, patch("node_agent.agent.subprocess.run") as run:
                    _launch_remote_uninstall({"request_id": request_id}, root / "state")
            staged = program_data / "Robist" / "RemoteUninstall" / f"remote-uninstall-{request_id}.ps1"
            self.assertTrue(staged.is_file())
            self.assertEqual(staged.read_text(encoding="utf-8"), "Write-Output 'cleanup'")
            self.assertEqual(run.call_count, 2)
            self.assertIn("SYSTEM:(OI)(CI)F", run.call_args_list[0].args[0])
            self.assertIn("SYSTEM:F", run.call_args_list[1].args[0])
            args = popen.call_args.args[0]
            self.assertEqual(args[0], "powershell.exe")
            self.assertEqual(args[-1], request_id)

    def test_remote_uninstall_wrong_node_is_rejected_before_side_effects(self):
        execution = Mock()
        comfyui = Mock()
        nonce = "d" * 48
        signed = {
            "status": "revoked",
            "control_command": {
                "type": "remote_uninstall", "reason": "coordinator_authorized_uninstall",
                "node_id": "other-node", "command_id": nonce, "request_id": str(uuid.uuid4()),
                "issued_at": int(time.time()),
            },
        }
        with tempfile.TemporaryDirectory() as temp:
            with patch("node_agent.agent._launch_remote_uninstall") as launch:
                with self.assertRaisesRegex(RuntimeError, "malformed or stale"):
                    _accept_revocation_command(signed, "worker-1", nonce, execution, comfyui, Path(temp))
        launch.assert_not_called()
        execution.cancel.assert_not_called()
        comfyui.cancel.assert_not_called()


if __name__ == "__main__":
    unittest.main()
