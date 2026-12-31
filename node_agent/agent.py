"""Persistent Robist worker agent with signed telemetry and isolated approved jobs."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import random
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.request
from logging.handlers import RotatingFileHandler
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID

from node_agent.telemetry import collect_telemetry
from node_agent.file_dispatch import execute_signed_file_task
from node_agent.execution_dispatch import ExecutionRunner
from node_agent.comfyui_dispatch import ComfyUIRunner
from node_agent import update_manager


def state_dir() -> Path:
    base = Path(os.environ.get("PROGRAMDATA") or r"C:\ProgramData")
    return base / "Robist" / "NodeAgent"


def _dpapi_unprotect(raw: bytes) -> bytes:
    from node_agent.enroll import _dpapi
    return _dpapi(raw, False)


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


class WorkerRevokedError(RuntimeError):
    """Raised only after verifying the coordinator-signed worker revocation command."""


class WorkerUpdateStarted(RuntimeError):
    """Raised after a verified update has been staged and its updater helper launched."""


class WorkerCertificateRenewed(RuntimeError):
    """Raised after a coordinator-signed replacement certificate is installed atomically."""


def _accept_certificate_renewal(
    signed_response: dict,
    node_id: str,
    worker_key: Ed25519PrivateKey,
    state_path: Path,
) -> None:
    # Callers invoke this only after verifying the coordinator signature on
    # the complete heartbeat acknowledgement.
    renewal = signed_response.get("certificate_renewal")
    if not isinstance(renewal, dict):
        return
    if renewal.get("protocol") != "robist-worker-certificate-renewal-v1" or renewal.get("node_id") != node_id:
        raise RuntimeError("Coordinator certificate renewal identity mismatch.")
    if renewal.get("serial_number") is None:
        raise RuntimeError("Coordinator certificate renewal is missing its serial number.")
    now = int(time.time())
    issued_at = int(renewal.get("issued_at", 0))
    expires_at = int(renewal.get("expires_at", 0))
    if issued_at > now + 60 or expires_at <= now + 3600 or expires_at > now + 100 * 86400:
        raise RuntimeError("Coordinator certificate renewal validity window is invalid.")
    key_fingerprint = hashlib.sha256(
        worker_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).hexdigest()
    if renewal.get("public_key_fingerprint") != key_fingerprint:
        raise RuntimeError("Coordinator certificate renewal is not bound to this device key.")
    ca_cert = x509.load_pem_x509_certificate((state_path / "node-ca-certificate.pem").read_bytes())
    cert = x509.load_pem_x509_certificate(str(renewal["certificate_pem"]).encode("ascii"))
    if cert.issuer != ca_cert.subject or cert.serial_number != int(str(renewal["serial_number"]), 16):
        raise RuntimeError("Renewed worker certificate issuer or serial mismatch.")
    ca_public = ca_cert.public_key()
    if not isinstance(ca_public, Ed25519PublicKey):
        raise RuntimeError("Unsupported Node CA key.")
    ca_public.verify(cert.signature, cert.tbs_certificate_bytes)
    cert_public = cert.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key_public = worker_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if cert_public != key_public:
        raise RuntimeError("Renewed worker certificate changed the approved device key.")
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if f"urn:robist:node:{node_id}" not in san.get_values_for_type(x509.UniformResourceIdentifier):
        raise RuntimeError("Renewed worker certificate node identity mismatch.")
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        raise RuntimeError("Renewed worker certificate is not valid for client authentication.")
    if cert.not_valid_before_utc.timestamp() > now or cert.not_valid_after_utc.timestamp() != expires_at:
        raise RuntimeError("Renewed worker certificate validity does not match its signed envelope.")
    if cert.not_valid_after_utc.timestamp() - cert.not_valid_before_utc.timestamp() > 91 * 86400:
        raise RuntimeError("Renewed worker certificate lifetime exceeds policy.")

    # Persist informational metadata first and replace the certificate last.
    # If the process is interrupted, the old credential remains usable until
    # the atomic certificate rename has completed.
    state_path_data = json.loads((state_path / "enrollment-state.json").read_text(encoding="utf-8"))
    state_path_data["credential_expires"] = expires_at
    state_path_data["credential_serial"] = str(renewal["serial_number"])
    state_path_data["status"] = "approved"
    state_file = state_path / "enrollment-state.json"
    temp_state = state_file.with_suffix(".json.renewing")
    temp_state.write_text(json.dumps(state_path_data, indent=2), encoding="utf-8")
    os.replace(temp_state, state_file)
    cert_path = state_path / "worker-certificate.pem"
    temp_cert = cert_path.with_suffix(".pem.renewing")
    temp_cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    os.replace(temp_cert, cert_path)


class WorkerRemoteUninstallStarted(WorkerRevokedError):
    """Raised after a signed remote-uninstall command has launched the cleanup helper."""


def _launch_remote_uninstall(command: dict, state_path: Path) -> None:
    root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Robist" / "NodeAgent"
    helper = root / "remote_uninstall.ps1"
    if not helper.is_file():
        raise WorkerRevokedError("Worker is revoked, but the remote uninstall helper is missing; local cleanup is required.")
    request_id = str(command.get("request_id", ""))
    if not request_id or len(request_id) > 64 or any(ch not in "0123456789abcdef-" for ch in request_id.lower()):
        raise RuntimeError("Signed remote-uninstall request identifier is malformed.")
    pending_dir = Path(os.environ.get("PROGRAMDATA") or r"C:\ProgramData") / "Robist" / "RemoteUninstall"
    pending_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["icacls", str(pending_dir), "/inheritance:r", "/grant:r",
         "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F"],
        check=True, capture_output=True,
    )
    pending = pending_dir / f"remote-uninstall-{request_id}.ps1"
    shutil.copy2(helper, pending)
    subprocess.run(
        ["icacls", str(pending), "/inheritance:r", "/grant:r", "SYSTEM:F", "Administrators:F"],
        check=True, capture_output=True,
    )
    creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-File", str(pending), "-AgentPid", str(os.getpid()), "-RequestId", request_id],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True, creationflags=creationflags,
    )


def _accept_revocation_command(
    signed: dict, node_id: str, nonce: str,
    execution_runner: ExecutionRunner | None,
    comfyui_runner: ComfyUIRunner | None,
    state_path: Path,
) -> None:
    command = signed.get("control_command")
    command_type = command.get("type") if isinstance(command, dict) else None
    expected_reason = "coordinator_authorized_uninstall" if command_type == "remote_uninstall" else "worker_revoked"
    if (signed.get("status") != "revoked" or not isinstance(command, dict)
            or command_type not in ("drain", "remote_uninstall")
            or command.get("reason") != expected_reason
            or command.get("node_id") != node_id
            or command.get("command_id") != nonce
            or abs(int(command.get("issued_at", 0)) - int(time.time())) > 60):
        raise RuntimeError("Coordinator revocation command is malformed or stale.")
    if execution_runner:
        active = execution_runner.active_job_id
        if active:
            execution_runner.cancel(active)
    if comfyui_runner:
        active = comfyui_runner.active_job_id
        if active:
            comfyui_runner.cancel(active)
    state_file = state_path / "enrollment-state.json"
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
        if state.get("node_id") != node_id:
            raise RuntimeError("Local enrollment identity does not match the signed revocation command.")
        state["status"] = "revoked"
        state["revoked_at"] = int(command["issued_at"])
        state["revocation_command_id"] = nonce
        if command_type == "remote_uninstall":
            state["remote_uninstall_request_id"] = str(command.get("request_id", ""))
        temporary = state_file.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(temporary, state_file)
    except WorkerRevokedError:
        raise
    except Exception as exc:
        raise RuntimeError("Could not persist the coordinator-signed worker revocation state.") from exc
    if command_type == "remote_uninstall":
        _launch_remote_uninstall(command, state_path)
        raise WorkerRemoteUninstallStarted("Coordinator-authorized remote uninstall helper started; the agent will exit.")
    raise WorkerRevokedError("This worker has been revoked by its coordinator; active work was asked to stop.")


def _mark_healthy(path: Path) -> None:
    version = update_manager.installed_version(path)
    payload = {"version": version, "timestamp": int(time.time()), "pid": os.getpid()}
    temporary = path / "agent-health.json.tmp"
    temporary.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    os.replace(temporary, path / "agent-health.json")


def _update_failure_id(path: Path) -> str | None:
    for filename in ("update-result.json", "update-failed.json"):
        try:
            payload = json.loads((path / filename).read_text(encoding="utf-8"))
            status = str(payload.get("status", "failed"))
            if filename == "update-result.json" and status not in ("rolled_back", "rollback_failed"):
                continue
            release_id = str(payload.get("release_id", ""))
            if release_id.startswith("far_") and len(release_id) == 36:
                return release_id
        except Exception:
            continue
    return None


def _handle_update_offer(signed: dict, node_id: str, coordinator_cert: x509.Certificate, path: Path) -> None:
    offer = signed.get("update_offer")
    if not offer:
        return
    try:
        result = update_manager.stage_and_launch_update(
            offer, node_id=node_id, coordinator_certificate=coordinator_cert, state_dir=path,
        )
        if result.get("status") == "staged":
            raise WorkerUpdateStarted(f"Agent update {result['version']} staged; restarting for atomic replacement.")
    except WorkerUpdateStarted:
        raise
    except Exception as exc:
        manifest = offer.get("manifest", {}) if isinstance(offer, dict) else {}
        release_id = str(manifest.get("release_id", ""))
        if release_id.startswith("far_") and len(release_id) <= 80:
            failure = {"release_id": release_id, "reason": str(exc)[:500], "failed_at": int(time.time())}
            temporary = path / "update-failed.json.tmp"
            temporary.write_text(json.dumps(failure, separators=(",", ":")), encoding="utf-8")
            os.replace(temporary, path / "update-failed.json")
        logging.getLogger("robist.node_agent").warning("Signed agent update was not applied: %s", exc)



def _rotation_state_path(state_path: Path) -> Path:
    return state_path / "device-key-rotation.json"


def _write_json_atomic(path: Path, value: dict) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2), encoding="utf-8")
    os.replace(temporary, path)


def _accept_device_key_rotation_request(
    signed_response: dict, node_id: str, active_key: Ed25519PrivateKey, state_path: Path
) -> None:
    request = signed_response.get("device_key_rotation_request")
    if not isinstance(request, dict):
        return
    if (request.get("protocol") != "robist-device-key-rotation-request-v1"
            or request.get("node_id") != node_id
            or int(request.get("expires_at", 0)) <= int(time.time())):
        raise RuntimeError("Coordinator device-key rotation request is invalid or expired.")
    old_raw = active_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    old_fp = hashlib.sha256(old_raw).hexdigest()
    if not hmac.compare_digest(old_fp, str(request.get("old_fingerprint", ""))):
        raise RuntimeError("Device-key rotation request does not match the active worker identity.")
    state_file = _rotation_state_path(state_path)
    if state_file.exists():
        try:
            current = json.loads(state_file.read_text(encoding="utf-8"))
            if current.get("rotation_id") == request["rotation_id"]:
                return
        except Exception:
            # The active key is still intact. A new coordinator challenge is the
            # only safe way to replace unreadable pending-only rotation state.
            pass
    from node_agent.enroll import _dpapi
    pending_key = Ed25519PrivateKey.generate()
    raw = pending_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    protected = _dpapi(raw, True)
    pending_path = state_path / "device-key.pending.dpapi"
    temp = pending_path.with_name(pending_path.name + ".tmp")
    temp.write_bytes(protected)
    os.replace(temp, pending_path)
    pending_public_pem = pending_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    _write_json_atomic(state_file, {
        "protocol": "robist-device-key-rotation-local-v1",
        "status": "proof_pending",
        "node_id": node_id,
        "rotation_id": str(request["rotation_id"]),
        "challenge": str(request["challenge"]),
        "expires_at": int(request["expires_at"]),
        "old_fingerprint": old_fp,
        "new_public_key_pem": pending_public_pem,
    })


def _device_key_rotation_heartbeat_fields(state_path: Path, node_id: str, active_key: Ed25519PrivateKey) -> dict:
    state_file = _rotation_state_path(state_path)
    if not state_file.is_file():
        return {}
    rotation = json.loads(state_file.read_text(encoding="utf-8"))
    if rotation.get("node_id") != node_id:
        raise RuntimeError("Pending device-key rotation belongs to another node.")
    from node_agent.enroll import _dpapi
    pending_path = state_path / "device-key.pending.dpapi"
    try:
        if not pending_path.is_file():
            raise RuntimeError("pending private key file is missing")
        pending_key = Ed25519PrivateKey.from_private_bytes(_dpapi(pending_path.read_bytes(), False))
    except Exception:
        return {"device_key_rotation_abort": {
            "rotation_id": str(rotation["rotation_id"]), "reason": "pending_key_unavailable"
        }}
    if rotation.get("status") == "staged":
        return {"device_key_rotation_commit": {"rotation_id": str(rotation["rotation_id"])}}
    if rotation.get("status") != "proof_pending":
        return {"device_key_rotation_abort": {
            "rotation_id": str(rotation["rotation_id"]), "reason": "pending_state_unrecognized"
        }}
    old_raw = active_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    new_raw = pending_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    old_fp = hashlib.sha256(old_raw).hexdigest()
    new_fp = hashlib.sha256(new_raw).hexdigest()
    if old_fp != rotation.get("old_fingerprint"):
        raise RuntimeError("Active identity changed during device-key rotation.")
    transcript = {
        "protocol": "robist-device-key-rotation-proof-v1",
        "node_id": node_id,
        "rotation_id": str(rotation["rotation_id"]),
        "challenge": str(rotation["challenge"]),
        "old_fingerprint": old_fp,
        "new_fingerprint": new_fp,
    }
    return {"device_key_rotation_proof": {
        "rotation_id": str(rotation["rotation_id"]),
        "new_public_key_pem": str(rotation["new_public_key_pem"]),
        "old_signature_b64": base64.b64encode(active_key.sign(_canonical(transcript))).decode("ascii"),
        "new_signature_b64": base64.b64encode(pending_key.sign(_canonical(transcript))).decode("ascii"),
    }}


def _accept_device_key_rotation_certificate(signed_response: dict, node_id: str, state_path: Path) -> None:
    envelope = signed_response.get("device_key_rotation_certificate")
    if not isinstance(envelope, dict):
        return
    if envelope.get("protocol") != "robist-device-key-rotation-certificate-v1" or envelope.get("node_id") != node_id:
        raise RuntimeError("Coordinator device-key rotation certificate identity mismatch.")
    state_file = _rotation_state_path(state_path)
    rotation = json.loads(state_file.read_text(encoding="utf-8"))
    if rotation.get("rotation_id") != envelope.get("rotation_id") or rotation.get("status") != "proof_pending":
        raise RuntimeError("Device-key rotation certificate does not match the pending local request.")
    from node_agent.enroll import _dpapi
    pending_key = Ed25519PrivateKey.from_private_bytes(
        _dpapi((state_path / "device-key.pending.dpapi").read_bytes(), False)
    )
    pending_raw = pending_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pending_fp = hashlib.sha256(pending_raw).hexdigest()
    if not hmac.compare_digest(pending_fp, str(envelope.get("new_fingerprint", ""))):
        raise RuntimeError("Staged rotation certificate fingerprint does not match the pending private key.")
    ca_cert = x509.load_pem_x509_certificate((state_path / "node-ca-certificate.pem").read_bytes())
    cert = x509.load_pem_x509_certificate(str(envelope["certificate_pem"]).encode("ascii"))
    ca_public = ca_cert.public_key()
    if (not isinstance(ca_public, Ed25519PublicKey) or cert.issuer != ca_cert.subject
            or ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is not True):
        raise RuntimeError("Staged rotation certificate is not issued by the trusted Node CA.")
    ca_public.verify(cert.signature, cert.tbs_certificate_bytes)
    cert_public = cert.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if cert_public != pending_raw:
        raise RuntimeError("Staged rotation certificate public key mismatch.")
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if f"urn:robist:node:{node_id}" not in san.get_values_for_type(x509.UniformResourceIdentifier):
        raise RuntimeError("Staged rotation certificate node identity mismatch.")
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        raise RuntimeError("Staged rotation certificate lacks client-auth usage.")
    now = int(time.time())
    expires_at = int(envelope["expires_at"])
    commit_expires_at = int(envelope.get("commit_expires_at", 0))
    cert_not_before = int(cert.not_valid_before_utc.timestamp())
    if (cert_not_before > now + 60 or int(cert.not_valid_after_utc.timestamp()) != expires_at
            or expires_at <= now or expires_at > now + 91 * 86400
            or commit_expires_at <= now or commit_expires_at > now + 7 * 86400
            or commit_expires_at > expires_at):
        raise RuntimeError("Staged rotation certificate or commit-window validity is invalid.")
    if format(cert.serial_number, "x") != str(envelope["serial_number"]):
        raise RuntimeError("Staged rotation certificate serial mismatch.")
    cert_path = state_path / "worker-certificate.pending.pem"
    temp = cert_path.with_name(cert_path.name + ".tmp")
    temp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    os.replace(temp, cert_path)
    rotation.update({"status": "staged", "serial_number": str(envelope["serial_number"]),
                     "credential_expires": expires_at,
                     "expires_at": commit_expires_at})
    _write_json_atomic(state_file, rotation)



def _discard_device_key_rotation(signed_response: dict, node_id: str, state_path: Path) -> None:
    cancelled = signed_response.get("device_key_rotation_cancelled")
    if not isinstance(cancelled, dict):
        return
    state_file = _rotation_state_path(state_path)
    if not state_file.is_file():
        return
    rotation = json.loads(state_file.read_text(encoding="utf-8"))
    if rotation.get("node_id") != node_id or rotation.get("rotation_id") != cancelled.get("rotation_id"):
        raise RuntimeError("Coordinator cancellation does not match the local pending rotation.")
    # The active identity was never replaced; remove only pending material.
    (state_path / "device-key.pending.dpapi").unlink(missing_ok=True)
    (state_path / "worker-certificate.pending.pem").unlink(missing_ok=True)
    state_file.unlink(missing_ok=True)


def _promote_device_key_rotation(signed_response: dict, node_id: str, state_path: Path) -> None:
    committed = signed_response.get("device_key_rotation_committed")
    if not isinstance(committed, dict):
        return
    state_file = _rotation_state_path(state_path)
    rotation = json.loads(state_file.read_text(encoding="utf-8"))
    if (rotation.get("status") != "staged" or rotation.get("node_id") != node_id
            or rotation.get("rotation_id") != committed.get("rotation_id")):
        raise RuntimeError("Coordinator rotation commit does not match the locally staged identity.")
    from node_agent.enroll import _dpapi
    protected_key = (state_path / "device-key.pending.dpapi").read_bytes()
    new_key = Ed25519PrivateKey.from_private_bytes(_dpapi(protected_key, False))
    new_fp = hashlib.sha256(new_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )).hexdigest()
    if not hmac.compare_digest(new_fp, str(committed.get("new_fingerprint", ""))):
        raise RuntimeError("Coordinator committed a different device-key fingerprint.")
    pending_cert = (state_path / "worker-certificate.pending.pem").read_bytes()
    # Keep the staged pair and marker until both active files have been replaced.
    # A crash at any point therefore resumes with the staged pair on next startup.
    key_tmp = state_path / "device-key.dpapi.promoting"
    cert_tmp = state_path / "worker-certificate.pem.promoting"
    key_tmp.write_bytes(protected_key)
    cert_tmp.write_bytes(pending_cert)
    os.replace(key_tmp, state_path / "device-key.dpapi")
    os.replace(cert_tmp, state_path / "worker-certificate.pem")
    enrollment_state_path = state_path / "enrollment-state.json"
    enrollment_state = json.loads(enrollment_state_path.read_text(encoding="utf-8"))
    enrollment_state["credential_serial"] = str(rotation["serial_number"])
    enrollment_state["credential_expires"] = int(rotation["credential_expires"])
    enrollment_state["status"] = "approved"
    _write_json_atomic(enrollment_state_path, enrollment_state)
    state_file.unlink(missing_ok=True)
    (state_path / "device-key.pending.dpapi").unlink(missing_ok=True)
    (state_path / "worker-certificate.pending.pem").unlink(missing_ok=True)


def _load_identity(path: Path):
    state = json.loads((path / "enrollment-state.json").read_text(encoding="utf-8"))
    node_id = str(state["node_id"])
    rotation_file = _rotation_state_path(path)
    rotation = json.loads(rotation_file.read_text(encoding="utf-8")) if rotation_file.is_file() else {}
    staged = rotation.get("status") == "staged"
    ca_cert = x509.load_pem_x509_certificate((path / "node-ca-certificate.pem").read_bytes())
    coordinator_cert = x509.load_pem_x509_certificate((path / "coordinator-certificate.pem").read_bytes())
    if staged:
        try:
            cert = x509.load_pem_x509_certificate((path / "worker-certificate.pending.pem").read_bytes())
            key = Ed25519PrivateKey.from_private_bytes(_dpapi_unprotect((path / "device-key.pending.dpapi").read_bytes()))
        except Exception:
            # The pending pair is not authoritative until coordinator commit.
            # Fall back only to the original active pair and send a signed abort.
            cert = x509.load_pem_x509_certificate((path / "worker-certificate.pem").read_bytes())
            key = Ed25519PrivateKey.from_private_bytes(_dpapi_unprotect((path / "device-key.dpapi").read_bytes()))
    else:
        cert = x509.load_pem_x509_certificate((path / "worker-certificate.pem").read_bytes())
        key = Ed25519PrivateKey.from_private_bytes(_dpapi_unprotect((path / "device-key.dpapi").read_bytes()))
    cert_pub = cert.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if cert_pub != key_pub:
        raise RuntimeError("Worker private key does not match its approved certificate.")
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if f"urn:robist:node:{node_id}" not in san.get_values_for_type(x509.UniformResourceIdentifier):
        raise RuntimeError("Worker certificate node identity mismatch.")
    return state, key, cert, ca_cert, coordinator_cert


def _relay_heartbeat(url: str, node_id: str, key: Ed25519PrivateKey, cert_pem: str,
                     coordinator_cert: x509.Certificate, state_path: Path,
                     file_result: dict | None = None,
                     execution_runner: ExecutionRunner | None = None,
                     comfyui_runner: ComfyUIRunner | None = None) -> dict | None:
    now = int(time.time())
    nonce = os.urandom(24).hex()
    rotation_fields = _device_key_rotation_heartbeat_fields(state_path, node_id, key)
    rotating = bool(rotation_fields)
    message = {
        "protocol": "robist-fleet-heartbeat-v1", "node_id": node_id,
        "timestamp": now, "nonce": nonce,
    }
    telemetry = None
    update_failure_id = None
    if rotating:
        message.update(rotation_fields)
    else:
        telemetry = collect_telemetry()
        message["telemetry"] = telemetry
        message["agent_version"] = update_manager.installed_version(state_path)
        update_failure_id = _update_failure_id(state_path)
        if update_failure_id:
            message["update_failed_release_id"] = update_failure_id
    if file_result is not None and not rotating:
        message["file_result"] = file_result
    execution_result = execution_runner.peek_result() if execution_runner and not rotating else None
    active_execution_job_id = execution_runner.active_job_id if execution_runner and not rotating else None
    if execution_result is not None:
        message["execution_result"] = execution_result
    if active_execution_job_id:
        message["active_execution_job_id"] = active_execution_job_id
    comfyui_result = comfyui_runner.peek_result() if comfyui_runner and not rotating else None
    active_comfyui_job_id = comfyui_runner.active_job_id if comfyui_runner and not rotating else None
    comfyui_progress = comfyui_runner.peek_progress() if comfyui_runner and not rotating else None
    if comfyui_result is not None:
        message["comfyui_result"] = comfyui_result
    if active_comfyui_job_id:
        message["active_comfyui_job_id"] = active_comfyui_job_id
    if comfyui_progress is not None:
        message["comfyui_progress"] = comfyui_progress
    signature = base64.b64encode(key.sign(_canonical(message))).decode("ascii")
    payload = {**message, "certificate_pem": cert_pem, "signature_b64": signature}
    request = urllib.request.Request(
        url.rstrip("/") + "/fleet/relay/heartbeat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        result = json.loads(response.read(3 * 1024 * 1024).decode("utf-8"))
    signed = result.get("signed_response")
    if not isinstance(signed, dict):
        raise RuntimeError("Coordinator response is missing its signed envelope.")
    coordinator_pub = coordinator_cert.public_key()
    if not isinstance(coordinator_pub, Ed25519PublicKey):
        raise RuntimeError("Unsupported coordinator identity key.")
    coordinator_pub.verify(base64.b64decode(result["coordinator_signature_b64"], validate=True), _canonical(signed))
    if (signed.get("protocol") != "robist-fleet-heartbeat-ack-v1"
            or signed.get("node_id") != node_id or signed.get("nonce") != nonce
            or signed.get("status") not in ("approved", "revoked")
            or abs(int(signed.get("timestamp", 0)) - int(time.time())) > 60):
        raise RuntimeError("Coordinator heartbeat response identity/status mismatch.")
    if signed.get("status") == "revoked":
        _accept_revocation_command(signed, node_id, nonce, execution_runner, comfyui_runner, state_path)
    _accept_device_key_rotation_request(signed, node_id, key, state_path)
    if signed.get("device_key_rotation_certificate"):
        _accept_device_key_rotation_certificate(signed, node_id, state_path)
        raise WorkerCertificateRenewed("Coordinator-issued device key and certificate staged; reconnecting with pending identity.")
    if signed.get("device_key_rotation_committed"):
        _promote_device_key_rotation(signed, node_id, state_path)
        raise WorkerCertificateRenewed("Coordinator committed device-key rotation; active identity promoted.")
    if signed.get("device_key_rotation_cancelled"):
        _discard_device_key_rotation(signed, node_id, state_path)
        raise WorkerCertificateRenewed("Coordinator cancelled pending device-key rotation; original identity retained.")
    if signed.get("certificate_renewal"):
        _accept_certificate_renewal(signed, node_id, key, state_path)
        raise WorkerCertificateRenewed("Coordinator-issued worker certificate was renewed.")
    _handle_update_offer(signed, node_id, coordinator_cert, state_path)
    _mark_healthy(state_path)
    if execution_runner and execution_result is not None:
        execution_runner.acknowledge_result(str(execution_result.get("envelope", {}).get("job_id", "")))
    if execution_runner and signed.get("cancel_execution_job_id"):
        execution_runner.cancel(str(signed["cancel_execution_job_id"]))
    if comfyui_runner and comfyui_result is not None:
        comfyui_runner.acknowledge_result(str(comfyui_result.get("envelope",{}).get("job_id","")))
    if comfyui_runner and signed.get("cancel_comfyui_job_id"):
        comfyui_runner.cancel(str(signed["cancel_comfyui_job_id"]))
    comfyui_task = signed.get("comfyui_task")
    if comfyui_runner and comfyui_task:
        comfyui_runner.start(comfyui_task)
    execution_task = signed.get("execution_task")
    if execution_runner and execution_task:
        execution_runner.start(execution_task)
    task = signed.get("file_task")
    return execute_signed_file_task(
        task, node_id=node_id, coordinator_certificate=coordinator_cert,
        worker_key=key, state_dir=state_path,
    ) if task else None




def _discover_lan(coordinator_id: str, timeout: float = 3.0) -> tuple[str, int] | None:
    try:
        from zeroconf import IPVersion, ServiceBrowser, ServiceListener, Zeroconf
    except ImportError:
        return None
    found = []
    ready = threading.Event()

    class Listener(ServiceListener):
        def add_service(self, zc, service_type, name):
            info = zc.get_service_info(service_type, name, timeout=1500)
            if not info:
                return
            props = {k.decode("utf-8"): v.decode("utf-8") for k, v in info.properties.items()}
            if props.get("coordinator_id") != coordinator_id:
                return
            addresses = info.parsed_addresses(version=IPVersion.V4Only)
            if addresses:
                found.append((addresses[0], int(info.port)))
                ready.set()

        def update_service(self, zc, service_type, name):
            self.add_service(zc, service_type, name)

        def remove_service(self, zc, service_type, name):
            return

    zc = Zeroconf(ip_version=IPVersion.V4Only)
    browser = ServiceBrowser(zc, "_robist-builder._tcp.local.", Listener())
    try:
        ready.wait(timeout)
        return found[0] if found else None
    finally:
        browser.cancel()
        zc.close()


def _verify_coordinator_tls(peer_der: bytes, coordinator_id: str) -> None:
    cert = x509.load_der_x509_certificate(peer_der)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    expected = f"urn:robist:coordinator:{coordinator_id}"
    if expected not in san.get_values_for_type(x509.UniformResourceIdentifier):
        raise RuntimeError("LAN TLS endpoint is not the pinned main coordinator.")


def _temporary_worker_key(state_path: Path, key: Ed25519PrivateKey) -> Path:
    import tempfile
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    handle = tempfile.NamedTemporaryFile(prefix="robist-worker-", suffix=".pem", dir=state_path, delete=False)
    try:
        handle.write(pem)
        return Path(handle.name)
    finally:
        handle.close()


def _lan_session(stop_event: threading.Event, path: Path, state: dict, key: Ed25519PrivateKey,
                 cert: x509.Certificate, ca_cert: x509.Certificate, coordinator_cert: x509.Certificate,
                 execution_runner: ExecutionRunner | None = None,
                 comfyui_runner: ComfyUIRunner | None = None) -> bool:
    endpoint = _discover_lan(str(state["coordinator_id"]))
    if not endpoint:
        return False
    host, port = endpoint
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cadata=ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    key_path = _temporary_worker_key(path, key)
    try:
        context.load_cert_chain(
            certfile=str(path / "worker-certificate.pem"),
            keyfile=str(key_path),
        )
    finally:
        key_path.unlink(missing_ok=True)
    raw = socket.create_connection((host, port), timeout=8)
    with context.wrap_socket(raw, server_hostname=host) as channel:
        peer = channel.getpeercert(binary_form=True)
        if not peer:
            raise RuntimeError("Main coordinator did not present its TLS certificate.")
        _verify_coordinator_tls(peer, str(state["coordinator_id"]))
        reader = channel.makefile("rb")
        writer = channel.makefile("wb")
        coordinator_pub = coordinator_cert.public_key()
        if not isinstance(coordinator_pub, Ed25519PublicKey):
            raise RuntimeError("Unsupported coordinator signing key.")
        pending_file_result = None
        while not stop_event.is_set():
            now = int(time.time())
            nonce = os.urandom(24).hex()
            rotation_fields = _device_key_rotation_heartbeat_fields(path, str(state["node_id"]), key)
            rotating = bool(rotation_fields)
            message = {
                "protocol": "robist-fleet-heartbeat-v1",
                "node_id": state["node_id"],
                "timestamp": now,
                "nonce": nonce,
            }
            telemetry = None
            update_failure_id = None
            if rotating:
                message.update(rotation_fields)
            else:
                telemetry = collect_telemetry()
                message["telemetry"] = telemetry
                message["agent_version"] = update_manager.installed_version(path)
                update_failure_id = _update_failure_id(path)
                if update_failure_id:
                    message["update_failed_release_id"] = update_failure_id
            if pending_file_result is not None and not rotating:
                message["file_result"] = pending_file_result
            execution_result = execution_runner.peek_result() if execution_runner and not rotating else None
            active_execution_job_id = execution_runner.active_job_id if execution_runner and not rotating else None
            if execution_result is not None:
                message["execution_result"] = execution_result
            if active_execution_job_id:
                message["active_execution_job_id"] = active_execution_job_id
            comfyui_result = comfyui_runner.peek_result() if comfyui_runner and not rotating else None
            active_comfyui_job_id = comfyui_runner.active_job_id if comfyui_runner and not rotating else None
            comfyui_progress = comfyui_runner.peek_progress() if comfyui_runner and not rotating else None
            if comfyui_result is not None:
                message["comfyui_result"] = comfyui_result
            if active_comfyui_job_id:
                message["active_comfyui_job_id"] = active_comfyui_job_id
            if comfyui_progress is not None:
                message["comfyui_progress"] = comfyui_progress
            signature = base64.b64encode(key.sign(_canonical(message))).decode("ascii")
            wire_payload = {
                "timestamp": now, "nonce": nonce, "signature_b64": signature,
            }
            if not rotating:
                wire_payload["telemetry"] = telemetry
                wire_payload["agent_version"] = message["agent_version"]
            if update_failure_id:
                wire_payload["update_failed_release_id"] = update_failure_id
            if pending_file_result is not None:
                wire_payload["file_result"] = pending_file_result
            if execution_result is not None:
                wire_payload["execution_result"] = execution_result
            if active_execution_job_id:
                wire_payload["active_execution_job_id"] = active_execution_job_id
            if comfyui_result is not None:
                wire_payload["comfyui_result"] = comfyui_result
            if active_comfyui_job_id:
                wire_payload["active_comfyui_job_id"] = active_comfyui_job_id
            if comfyui_progress is not None:
                wire_payload["comfyui_progress"] = comfyui_progress
            wire_payload.update(rotation_fields)
            writer.write(json.dumps(wire_payload, separators=(",", ":")).encode("utf-8") + b"\n")
            writer.flush()
            line = reader.readline(3 * 1024 * 1024 + 1)
            if not line or len(line) > 3 * 1024 * 1024:
                raise RuntimeError("Main coordinator closed the LAN worker channel.")
            result = json.loads(line.decode("utf-8"))
            signed = result["signed_response"]
            coordinator_pub.verify(
                base64.b64decode(result["coordinator_signature_b64"], validate=True),
                _canonical(signed),
            )
            if (signed.get("protocol") != "robist-fleet-heartbeat-ack-v1"
                    or signed.get("node_id") != state["node_id"] or signed.get("nonce") != nonce
                    or signed.get("status") not in ("approved", "revoked")
                    or signed.get("connection_path") != "lan"
                    or abs(int(signed.get("timestamp", 0)) - int(time.time())) > 60):
                raise RuntimeError("Main coordinator LAN heartbeat acknowledgement is invalid.")
            if signed.get("status") == "revoked":
                _accept_revocation_command(signed, str(state["node_id"]), nonce, execution_runner, comfyui_runner, path)
            _accept_device_key_rotation_request(signed, str(state["node_id"]), key, path)
            if signed.get("device_key_rotation_certificate"):
                _accept_device_key_rotation_certificate(signed, str(state["node_id"]), path)
                raise WorkerCertificateRenewed("Coordinator-issued device key and certificate staged; reconnecting with pending identity.")
            if signed.get("device_key_rotation_committed"):
                _promote_device_key_rotation(signed, str(state["node_id"]), path)
                raise WorkerCertificateRenewed("Coordinator committed device-key rotation; active identity promoted.")
            if signed.get("device_key_rotation_cancelled"):
                _discard_device_key_rotation(signed, str(state["node_id"]), path)
                raise WorkerCertificateRenewed("Coordinator cancelled pending device-key rotation; original identity retained.")
            if signed.get("certificate_renewal"):
                _accept_certificate_renewal(signed, str(state["node_id"]), key, path)
                raise WorkerCertificateRenewed("Coordinator-issued worker certificate was renewed.")
            _handle_update_offer(signed, str(state["node_id"]), coordinator_cert, path)
            _mark_healthy(path)
            if execution_runner and execution_result is not None:
                execution_runner.acknowledge_result(str(execution_result.get("envelope", {}).get("job_id", "")))
            if execution_runner and signed.get("cancel_execution_job_id"):
                execution_runner.cancel(str(signed["cancel_execution_job_id"]))
            if comfyui_runner and comfyui_result is not None:
                comfyui_runner.acknowledge_result(str(comfyui_result.get("envelope",{}).get("job_id","")))
            if comfyui_runner and signed.get("cancel_comfyui_job_id"):
                comfyui_runner.cancel(str(signed["cancel_comfyui_job_id"]))
            comfyui_task = signed.get("comfyui_task")
            if comfyui_runner and comfyui_task:
                comfyui_runner.start(comfyui_task)
            execution_task = signed.get("execution_task")
            if execution_runner and execution_task:
                execution_runner.start(execution_task)
            task = signed.get("file_task")
            pending_file_result = execute_signed_file_task(
                task, node_id=state["node_id"], coordinator_certificate=coordinator_cert,
                worker_key=key, state_dir=path,
            ) if task else None
            stop_event.wait(15.0)
    return True

def run_agent(stop_event: threading.Event) -> None:
    path = state_dir()
    path.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(path / "agent.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    logging.basicConfig(level=logging.INFO, handlers=[handler], format="%(asctime)s %(levelname)s %(message)s")
    logger = logging.getLogger("robist.node_agent")
    state, key, cert, ca_cert, coordinator_cert = _load_identity(path)
    execution_runner = ExecutionRunner(
        node_id=str(state["node_id"]), coordinator_certificate=coordinator_cert,
        worker_key=key, state_dir=path,
    )
    comfyui_runner = ComfyUIRunner(
        node_id=str(state["node_id"]), coordinator_certificate=coordinator_cert, worker_key=key,
    )
    logger.info("Node Agent started for node %s", state.get("node_id"))
    if state.get("status") == "revoked":
        logger.error("This worker identity is revoked; refusing to reconnect.")
        return
    if state.get("status") != "approved":
        raise RuntimeError("This worker is not approved.")
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    coordinator_url = str(state.get("coordinator_url") or "https://builder-mcp.robist.com").rstrip("/")
    coordinator_id = str(state.get("coordinator_id") or "")
    if not coordinator_id:
        common_names = coordinator_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        prefix = "Robist Coordinator "
        if common_names and common_names[0].value.startswith(prefix):
            coordinator_id = common_names[0].value[len(prefix):]
            state["coordinator_id"] = coordinator_id
            state["coordinator_url"] = coordinator_url
            (path / "enrollment-state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
    if not coordinator_id:
        raise RuntimeError("Coordinator identity is missing. Re-pair this worker from the main PC.")
    delay = 3.0
    pending_file_result = None
    while not stop_event.is_set():
        try:
            if _lan_session(stop_event, path, state, key, cert, ca_cert, coordinator_cert, execution_runner, comfyui_runner):
                delay = 3.0
                continue
        except WorkerCertificateRenewed as exc:
            logger.info("%s", exc)
            state, key, cert, ca_cert, coordinator_cert = _load_identity(path)
            cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
            delay = 3.0
            continue
        except WorkerRevokedError as exc:
            logger.error("%s", exc)
            stop_event.set()
            break
        except WorkerUpdateStarted as exc:
            logger.info("%s", exc)
            stop_event.set()
            break
        except Exception as exc:
            logger.info("LAN channel unavailable; trying HTTPS relay: %s", exc)
        try:
            pending_file_result = _relay_heartbeat(
                coordinator_url, state["node_id"], key, cert_pem, coordinator_cert,
                path, pending_file_result, execution_runner, comfyui_runner,
            )
            delay = 10.0
            stop_event.wait(15.0)
        except WorkerCertificateRenewed as exc:
            logger.info("%s", exc)
            state, key, cert, ca_cert, coordinator_cert = _load_identity(path)
            cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
            delay = 3.0
            continue
        except WorkerRevokedError as exc:
            logger.error("%s", exc)
            stop_event.set()
            break
        except WorkerUpdateStarted as exc:
            logger.info("%s", exc)
            stop_event.set()
            break
        except Exception as exc:
            logger.warning("Coordinator heartbeat failed: %s", exc)
            stop_event.wait(delay + random.uniform(0, min(delay * 0.25, 5.0)))
            delay = min(delay * 2.0, 60.0)
