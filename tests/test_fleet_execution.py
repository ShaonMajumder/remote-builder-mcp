from __future__ import annotations

import base64
import os
import secrets
import socket
import threading
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_builder_mcp import fleet_execution, fleet_security
from node_agent.execution import ExecutionError, validate_execution_request
from node_agent.appcontainer_runtime import run_isolated
from node_agent.execution_dispatch import ExecutionRunner, ExecutionTaskError, execute_signed_execution_task


class RemoteExecutionGrantTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "fleet.sqlite3"
        self.identity_dir = self.root / "identity"
        self.workspace = self.root / "worker-workspace"
        self.workspace.mkdir()
        self.identity = fleet_security.ensure_identity(self.db, self.identity_dir)
        self.node_id, self.worker_key, self.worker_cert = self._approved_online_worker()
        self.session_id = "execution-session"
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
                ("apr_execution", str(self.root), str(self.root), self.session_id, 1,
                 int(time.time()), int(time.time()) + 3600),
            )
        self.executable = str(Path(sys.executable))
        self.grant = fleet_execution.create_grant(
            self.db, node_id=self.node_id, remote_root=str(self.workspace),
            local_root=str(self.root), local_approval_id="apr_execution",
            session_id=self.session_id, allowed_executables=[self.executable],
            allow_write=False, max_timeout_seconds=120, ttl_seconds=3600,
        )
        self.coordinator_cert = x509.load_pem_x509_certificate(
            self.identity["coordinator_certificate_pem"].encode("ascii")
        )

    def tearDown(self):
        self.temp.cleanup()

    def _approved_online_worker(self):
        invitation = fleet_security.create_invitation(
            self.db, self.identity_dir, coordinator_url="https://main.example"
        )
        key = Ed25519PrivateKey.generate()
        public_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        node_id = str(uuid.uuid4())
        proof = key.sign(
            f"{invitation['invitation_id']}:{invitation['payload']['challenge_nonce']}".encode()
        )
        fleet_security.submit_enrollment(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"],
            node_id, public_pem, base64.b64encode(proof).decode("ascii"), "EXECUTION-WORKER", "Windows",
        )
        fleet_security.approve_node(self.db, self.identity_dir, node_id, "execution-worker")
        cert_pem = fleet_security.get_enrollment_provisioning(
            self.db, self.identity_dir, invitation["invitation_id"], invitation["token"], node_id
        )["envelope"]["certificate_pem"]
        cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
        now = int(time.time())
        nonce = secrets.token_hex(24)
        message = {"protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
                   "timestamp": now, "nonce": nonce}
        signature = base64.b64encode(key.sign(fleet_security._canonical(message))).decode("ascii")
        fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, node_id, now, nonce, cert_pem, signature, connection_path="lan"
        )
        return node_id, key, cert

    def _job_and_task(self):
        job = fleet_execution.enqueue_job(
            self.db, node_id=self.node_id, grant_id=self.grant["grant_id"],
            session_id=self.session_id, executable=self.executable,
            argv=["--version"], timeout_seconds=60, write_locked=False,
        )
        task = fleet_execution.claim_next_task(self.db, self.identity_dir, self.node_id)
        self.assertIsNotNone(task)
        return job, task

    def test_signed_execution_result_round_trip_and_replay(self):
        job, task = self._job_and_task()
        fake_result = {
            "status": "completed", "exit_code": 0,
            "stdout": "Python 3 test", "stderr": "", "duration_seconds": 0.1,
        }
        with patch("node_agent.execution_dispatch.run_isolated", return_value=fake_result):
            result = execute_signed_execution_task(
                task, node_id=self.node_id, coordinator_certificate=self.coordinator_cert,
                worker_key=self.worker_key, state_dir=self.root / "worker-state",
            )
        self.identity["identity_key"].public_key().verify(
            base64.b64decode(task["coordinator_signature_b64"]),
            fleet_security._canonical(task["envelope"]),
        )
        self.worker_key.public_key().verify(
            base64.b64decode(result["worker_signature_b64"]),
            fleet_security._canonical(result["envelope"]),
        )
        self.assertEqual(fleet_execution.accept_result(self.db, self.node_id, result)["status"], "completed")
        self.assertTrue(fleet_execution.accept_result(self.db, self.node_id, result)["duplicate"])
        stored = fleet_execution.get_job(self.db, job["job_id"], self.session_id)
        self.assertEqual(stored["result"]["stdout"], "Python 3 test")
        with patch("node_agent.execution_dispatch.run_isolated") as run:
            replay = execute_signed_execution_task(
                task, node_id=self.node_id, coordinator_certificate=self.coordinator_cert,
                worker_key=self.worker_key, state_dir=self.root / "worker-state",
            )
            run.assert_not_called()
        self.assertEqual(replay, result)

    def test_signed_execution_dispatch_and_result_over_heartbeat(self):
        job = fleet_execution.enqueue_job(
            self.db, node_id=self.node_id, grant_id=self.grant["grant_id"],
            session_id=self.session_id, executable=self.executable,
            argv=["--version"], timeout_seconds=60, write_locked=False,
        )
        now = int(time.time())
        nonce = secrets.token_hex(24)
        message = {"protocol": "robist-fleet-heartbeat-v1", "node_id": self.node_id,
                   "timestamp": now, "nonce": nonce}
        signature = base64.b64encode(self.worker_key.sign(fleet_security._canonical(message))).decode("ascii")
        response = fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, self.node_id, now, nonce,
            self.worker_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            signature, connection_path="lan",
        )
        signed = response["signed_response"]
        self.identity["identity_key"].public_key().verify(
            base64.b64decode(response["coordinator_signature_b64"]),
            fleet_security._canonical(signed),
        )
        task = signed["execution_task"]
        self.assertEqual(task["envelope"]["job_id"], job["job_id"])
        with patch("node_agent.execution_dispatch.run_isolated", return_value={
            "status": "completed", "exit_code": 0, "stdout": "worker-ok",
            "stderr": "", "duration_seconds": 0.2,
        }):
            result = execute_signed_execution_task(
                task, node_id=self.node_id, coordinator_certificate=self.coordinator_cert,
                worker_key=self.worker_key, state_dir=self.root / "worker-state",
            )
        now = int(time.time())
        nonce = secrets.token_hex(24)
        message = {"protocol": "robist-fleet-heartbeat-v1", "node_id": self.node_id,
                   "timestamp": now, "nonce": nonce, "execution_result": result,
                   "active_execution_job_id": job["job_id"]}
        signature = base64.b64encode(self.worker_key.sign(fleet_security._canonical(message))).decode("ascii")
        ack = fleet_security.verify_worker_heartbeat(
            self.db, self.identity_dir, self.node_id, now, nonce,
            self.worker_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            signature, connection_path="lan", execution_result=result,
            active_execution_job_id=job["job_id"],
        )
        self.assertIsNone(ack["signed_response"]["execution_task"])
        stored = fleet_execution.get_job(self.db, job["job_id"], self.session_id)
        self.assertEqual(stored["status"], "completed")
        self.assertEqual(stored["result"]["stdout"], "worker-ok")

    def test_execution_runner_keeps_job_active_until_result_ack(self):
        _job, task = self._job_and_task()
        runner = ExecutionRunner(
            node_id=self.node_id, coordinator_certificate=self.coordinator_cert,
            worker_key=self.worker_key, state_dir=self.root / "worker-state",
        )
        started = threading.Event()

        def fake_execute(*args, stop_event=None, **kwargs):
            started.set()
            stop_event.wait(2)
            return {"envelope": {"job_id": task["envelope"]["job_id"]},
                    "worker_signature_b64": "test-signature"}

        with patch("node_agent.execution_dispatch.execute_signed_execution_task", side_effect=fake_execute):
            self.assertTrue(runner.start(task))
            self.assertTrue(started.wait(2))
            self.assertEqual(runner.active_job_id, task["envelope"]["job_id"])
            self.assertTrue(runner.cancel(task["envelope"]["job_id"]))
            deadline = time.monotonic() + 3
            while runner.peek_result() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertIsNotNone(runner.peek_result())
            runner.acknowledge_result(task["envelope"]["job_id"])
            self.assertIsNone(runner.active_job_id)

    def test_worker_rejects_tampered_or_wrong_node_task(self):
        _job, task = self._job_and_task()
        tampered = {"envelope": dict(task["envelope"]),
                    "coordinator_signature_b64": task["coordinator_signature_b64"]}
        tampered["envelope"]["argv"] = ["--evil"]
        with self.assertRaisesRegex(ExecutionTaskError, "verification failed"):
            execute_signed_execution_task(
                tampered, node_id=self.node_id, coordinator_certificate=self.coordinator_cert,
                worker_key=self.worker_key, state_dir=self.root / "worker-state",
            )
        with self.assertRaisesRegex(ExecutionTaskError, "different worker"):
            execute_signed_execution_task(
                task, node_id=str(uuid.uuid4()), coordinator_certificate=self.coordinator_cert,
                worker_key=self.worker_key, state_dir=self.root / "worker-state",
            )

    def test_grant_rejects_unc_root_and_parent_traversal(self):
        with self.assertRaisesRegex(fleet_execution.RemoteExecutionError, "non-root absolute"):
            fleet_execution.create_grant(
                self.db, node_id=self.node_id, remote_root=str(self.workspace / ".." / "outside"),
                local_root=str(self.root), local_approval_id="apr_execution",
                session_id=self.session_id, allowed_executables=[self.executable],
            )

    def test_exact_executable_allowlist_and_shell_denial(self):
        with self.assertRaisesRegex(fleet_execution.RemoteExecutionError, "allowlist"):
            fleet_execution.enqueue_job(
                self.db, node_id=self.node_id, grant_id=self.grant["grant_id"],
                session_id=self.session_id, executable=str(Path(sys.executable).parent / "other.exe"),
                argv=[], timeout_seconds=10, write_locked=False,
            )
        with self.assertRaisesRegex(fleet_execution.RemoteExecutionError, "shell"):
            fleet_execution.create_grant(
                self.db, node_id=self.node_id, remote_root=str(self.workspace),
                local_root=str(self.root), local_approval_id="apr_execution",
                session_id=self.session_id, allowed_executables=[r"C:\Windows\System32\cmd.exe"],
            )

    def test_writable_execution_grant_is_rejected_and_revocation_blocks_jobs(self):
        with self.assertRaisesRegex(fleet_execution.RemoteExecutionError, "Writable execution grants"):
            fleet_execution.create_grant(
                self.db, node_id=self.node_id, remote_root=str(self.workspace),
                local_root=str(self.root), local_approval_id="apr_execution",
                session_id=self.session_id, allowed_executables=[self.executable],
                allow_write=True, ttl_seconds=3600,
            )
        fleet_execution.revoke_grant(self.db, self.grant["grant_id"], self.session_id)
        with self.assertRaisesRegex(fleet_execution.RemoteExecutionError, "expired, revoked"):
            fleet_execution.enqueue_job(
                self.db, node_id=self.node_id, grant_id=self.grant["grant_id"],
                session_id=self.session_id, executable=self.executable,
                argv=[], timeout_seconds=10, write_locked=False,
            )

    def test_revoking_grant_requests_cancellation_of_running_job(self):
        job, _task = self._job_and_task()
        fleet_execution.revoke_grant(self.db, self.grant["grant_id"], self.session_id)
        self.assertEqual(
            fleet_execution.get_cancel_request(self.db, self.node_id, job["job_id"]),
            job["job_id"],
        )

    def test_cancel_running_job_is_reported_to_worker(self):
        job, _task = self._job_and_task()
        result = fleet_execution.cancel_job(self.db, job["job_id"], self.session_id)
        self.assertEqual(result["status"], "cancel_requested")
        self.assertEqual(
            fleet_execution.get_cancel_request(self.db, self.node_id, job["job_id"]),
            job["job_id"],
        )


@unittest.skipUnless(os.name == "nt", "Windows AppContainer is required")
class AppContainerExecutionTests(unittest.TestCase):
    def test_runs_inside_appcontainer_and_cleans_temporary_state(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = root / "workspace"
            state = root / "service-state"
            workspace.mkdir()
            state.mkdir()
            result = run_isolated(
                workspace, r"C:\Windows\System32\whoami.exe", ["/groups"],
                timeout_seconds=15, state_dir=state, allow_write=False,
            )
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["exit_code"], 0)
            self.assertIn("Low Mandatory Level", result["stdout"])
            self.assertIn("S-1-16-4096", result["stdout"])
            self.assertEqual(list(state.iterdir()), [])

    def test_output_is_bounded_by_pipe_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = root / "workspace"
            state = root / "service-state"
            workspace.mkdir()
            state.mkdir()
            (workspace / "many.txt").write_text(("x" * 100 + "\n") * 1500, encoding="ascii")
            result = run_isolated(
                workspace, r"C:\Windows\System32\findstr.exe",
                ["/r", ".", str(workspace / "many.txt")],
                timeout_seconds=15, state_dir=state, allow_write=False,
            )
            self.assertEqual(result["status"], "output_limit")
            self.assertLessEqual(len(result["stdout"].encode("utf-8")), 65536)
            self.assertEqual(list(state.iterdir()), [])

    def test_appcontainer_cannot_read_service_state_or_change_workspace_acl(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = root / "workspace"
            state = root / "service-state"
            workspace.mkdir()
            state.mkdir()
            secret = state / "device-key.dpapi"
            secret.write_text("DO_NOT_READ_THIS_SERVICE_SECRET", encoding="ascii")
            read = run_isolated(
                workspace, r"C:\Windows\System32\findstr.exe",
                ["/r", ".", str(secret)], timeout_seconds=10, state_dir=state,
            )
            self.assertNotEqual(read["exit_code"], 0)
            self.assertNotIn("DO_NOT_READ_THIS_SERVICE_SECRET", read["stdout"] + read["stderr"])
            acl = run_isolated(
                workspace, r"C:\Windows\System32\icacls.exe",
                [str(workspace), "/grant", "Everyone:F"],
                timeout_seconds=10, state_dir=state,
            )
            self.assertNotEqual(acl["exit_code"], 0)
            self.assertIn("Access is denied", acl["stderr"])

    def test_appcontainer_cannot_connect_to_loopback(self):
        curl = Path(r"C:\Windows\System32\curl.exe")
        if not curl.exists():
            self.skipTest("Windows curl.exe is unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = root / "workspace"
            state = root / "service-state"
            workspace.mkdir()
            state.mkdir()
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(3)
            connected = []

            def accept_once():
                try:
                    conn, _ = listener.accept()
                    connected.append(True)
                    conn.close()
                except OSError:
                    connected.append(False)

            thread = threading.Thread(target=accept_once, daemon=True)
            thread.start()
            port = listener.getsockname()[1]
            result = run_isolated(
                workspace, str(curl), ["--max-time", "2", f"http://127.0.0.1:{port}/"],
                timeout_seconds=5, state_dir=state,
            )
            thread.join(timeout=4)
            listener.close()
            self.assertFalse(connected and connected[0])
            self.assertNotEqual(result["exit_code"], 0)

    def test_cancellation_terminates_the_isolated_process(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = root / "workspace"
            state = root / "service-state"
            workspace.mkdir()
            state.mkdir()
            large_file = workspace / "long-scan.txt"
            large_file.write_bytes(b"x\\n" * 8_000_000)
            stop = threading.Event()
            timer = threading.Timer(0.001, stop.set)
            timer.start()
            try:
                result = run_isolated(
                    workspace, r"C:\Windows\System32\findstr.exe",
                    ["/c:NEVER_MATCH_THIS", str(large_file)],
                    timeout_seconds=30, state_dir=state, stop_event=stop,
                )
            finally:
                timer.cancel()
            self.assertEqual(result["status"], "cancelled")

    def test_executable_outside_workspace_and_trusted_directories_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = root / "workspace"
            state = root / "service-state"
            workspace.mkdir()
            state.mkdir()
            untrusted_exe = root / "untrusted.exe"
            untrusted_exe.write_bytes(b"not-a-real-executable")
            with self.assertRaisesRegex(ExecutionError, "trusted Windows/Program Files"):
                run_isolated(
                    workspace, str(untrusted_exe), [], timeout_seconds=10, state_dir=state,
                )

    def test_writable_workspace_mode_is_not_enabled(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = root / "workspace"
            state = root / "service-state"
            workspace.mkdir()
            state.mkdir()
            with self.assertRaisesRegex(ExecutionError, "Writable remote execution is disabled"):
                run_isolated(
                    workspace, r"C:\Windows\System32\whoami.exe", ["/user"],
                    timeout_seconds=10, state_dir=state, allow_write=True,
                )

    def test_shell_executable_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp) / "workspace"
            state = Path(temp) / "state"
            workspace.mkdir()
            state.mkdir()
            with self.assertRaisesRegex(ExecutionError, "shell"):
                run_isolated(
                    workspace, r"C:\Windows\System32\cmd.exe", ["/c", "whoami"],
                    timeout_seconds=10, state_dir=state,
                )


if __name__ == "__main__":
    unittest.main()
