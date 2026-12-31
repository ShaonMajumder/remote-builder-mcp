"""Robist secondary Windows node enrollment bootstrap.

This is an enrollment-only client. It does not expose a listener, run jobs,
or establish the later persistent mTLS worker channel.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
import platform
import socket
import time
import urllib.error
import urllib.request
import uuid
from ctypes import wintypes
from pathlib import Path
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class EnrollmentError(RuntimeError):
    pass


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _blob(raw: bytes):
    buf = ctypes.create_string_buffer(raw)
    return _DataBlob(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte))), buf


def _dpapi(raw: bytes, protect: bool) -> bytes:
    if os.name != "nt":
        raise EnrollmentError("Robist Node Agent enrollment currently requires Windows.")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ptr = ctypes.POINTER(_DataBlob)
    crypt32.CryptProtectData.argtypes = [ptr, wintypes.LPCWSTR, ptr, wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ptr]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [ptr, ctypes.POINTER(wintypes.LPWSTR), ptr, wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ptr]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    source, keepalive = _blob(raw)
    target = _DataBlob()
    if protect:
        ok = crypt32.CryptProtectData(ctypes.byref(source), "Robist Node Device Key", None, None, None, 0, ctypes.byref(target))
    else:
        description = wintypes.LPWSTR()
        ok = crypt32.CryptUnprotectData(ctypes.byref(source), ctypes.byref(description), None, None, None, 0, ctypes.byref(target))
        if description:
            kernel32.LocalFree(ctypes.cast(description, wintypes.HLOCAL))
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(target.pbData, target.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(target.pbData, wintypes.HLOCAL))


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _post(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json", "Accept": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return json.loads(response.read(65536).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", errors="replace")
        raise EnrollmentError(f"Coordinator returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise EnrollmentError(f"Cannot reach coordinator: {exc}") from exc


def _verify_coordinator(bundle: dict, expected_fingerprint: str) -> Ed25519PublicKey:
    payload = bundle.get("payload")
    if not isinstance(payload, dict) or payload.get("protocol") != "robist-node-enrollment-v1":
        raise EnrollmentError("Unsupported enrollment invitation format.")
    cert = x509.load_pem_x509_certificate(payload["coordinator_certificate_pem"].encode("ascii"))
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    expected = expected_fingerprint.lower().replace(":", "").strip()
    if fingerprint != expected or fingerprint != payload["coordinator_fingerprint_sha256"]:
        raise EnrollmentError("Coordinator fingerprint does not match the value verified on the main PC.")
    pub = cert.public_key()
    if not isinstance(pub, Ed25519PublicKey) or cert.subject != cert.issuer:
        raise EnrollmentError("Coordinator identity certificate is invalid.")
    pub.verify(cert.signature, cert.tbs_certificate_bytes)
    pub.verify(base64.b64decode(bundle["coordinator_signature_b64"], validate=True), _canonical(payload))
    ca_cert = x509.load_pem_x509_certificate(payload["node_ca_certificate_pem"].encode("ascii"))
    if ca_cert.fingerprint(hashes.SHA256()).hex() != payload["node_ca_fingerprint_sha256"]:
        raise EnrollmentError("Node CA certificate fingerprint mismatch.")
    ca_pub = ca_cert.public_key()
    if not isinstance(ca_pub, Ed25519PublicKey) or ca_cert.subject != ca_cert.issuer:
        raise EnrollmentError("Node CA certificate is invalid.")
    ca_pub.verify(ca_cert.signature, ca_cert.tbs_certificate_bytes)
    if int(payload["expires_at"]) < int(time.time()):
        raise EnrollmentError("Enrollment invitation has expired.")
    url = urlparse(str(payload.get("coordinator_url", "")))
    if url.scheme != "https" and url.hostname not in ("127.0.0.1", "localhost"):
        raise EnrollmentError("Coordinator URL must use HTTPS.")
    if not url.netloc:
        raise EnrollmentError("Invitation does not contain a coordinator URL.")
    return pub


def _state_dir() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home())
    path = base / "Robist" / "NodeAgent"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _load_device_key(state_dir: Path) -> Ed25519PrivateKey:
    path = state_dir / "device-key.dpapi"
    if path.exists():
        # Never silently replace an unreadable enrolled key. Doing so would
        # create a different device identity while reusing the old node ID,
        # and could turn local corruption into an unsafe implicit re-enrollment.
        try:
            raw = _dpapi(path.read_bytes(), False)
            if len(raw) != 32:
                raise ValueError("protected Ed25519 key has an invalid length")
            return Ed25519PrivateKey.from_private_bytes(raw)
        except Exception as exc:
            raise EnrollmentError(
                "The existing protected worker identity key cannot be opened. "
                "The key was left untouched and no replacement identity was generated. "
                "Do not delete device-key.dpapi or node-id.txt. Ask the main-PC "
                "operator to revoke this worker and use the approved fresh-pairing "
                "flow, or restore the original Windows profile/DPAPI context. "
                f"Underlying error: {type(exc).__name__}"
            ) from exc
    key = Ed25519PrivateKey.generate()
    tmp = path.with_suffix(".tmp")
    try:
        tmp.write_bytes(_dpapi(key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        ), True))
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()
    return key


def enroll(invitation_path: Path, expected_fingerprint: str, poll_seconds: int = 5, on_status=None) -> dict:
    bundle = json.loads(invitation_path.read_text(encoding="utf-8"))
    coordinator_pub = _verify_coordinator(bundle, expected_fingerprint)
    payload = bundle["payload"]
    coordinator_url = payload["coordinator_url"].rstrip("/")
    invitation_id = payload["invitation_id"]
    token = bundle["token"]
    state_dir = _state_dir()
    key = _load_device_key(state_dir)
    node_id_path = state_dir / "node-id.txt"
    if node_id_path.exists():
        node_id = node_id_path.read_text(encoding="ascii").strip()
    else:
        node_id = str(uuid.uuid4())
        node_id_path.write_text(node_id, encoding="ascii")
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    proof = key.sign(f"{invitation_id}:{payload['challenge_nonce']}".encode("utf-8"))
    already_enrolled = False
    try:
        existing = _post(coordinator_url + "/fleet/provision", {
            "invitation_id": invitation_id, "token": token, "node_id": node_id,
        })
        already_enrolled = existing.get("status") in ("pending", "approved")
    except EnrollmentError as exc:
        if "not bound to this worker identity" not in str(exc):
            raise
    if not already_enrolled:
        enrollment = _post(coordinator_url + "/fleet/enroll", {
            "invitation_id": invitation_id,
            "token": token,
            "node_id": node_id,
            "public_key_pem": public_pem,
            "proof_signature_b64": base64.b64encode(proof).decode("ascii"),
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "capabilities": ["health", "file_read", "file_write", "pytest", "command_execution"],
            "hardware": {"cpu_count": os.cpu_count() or 0},
        })
        message = f"Enrollment request: {enrollment.get('status')} ({node_id})"
        print(message)
        if on_status:
            on_status(message)
    else:
        message = f"Resuming existing enrollment: {existing.get('status')} ({node_id})"
        print(message)
        if on_status:
            on_status(message)
    deadline = int(time.time()) + 900
    while time.time() < deadline:
        result = _post(coordinator_url + "/fleet/provision", {
            "invitation_id": invitation_id, "token": token, "node_id": node_id,
        })
        if result.get("status") in ("rejected", "revoked"):
            raise EnrollmentError(f"Main PC {result['status']} this device.")
        if result.get("approved"):
            envelope = result["envelope"]
            coordinator_pub.verify(
                base64.b64decode(result["coordinator_signature_b64"], validate=True),
                _canonical(envelope),
            )
            ca_cert = x509.load_pem_x509_certificate(envelope["node_ca_certificate_pem"].encode("ascii"))
            worker_cert = x509.load_pem_x509_certificate(envelope["certificate_pem"].encode("ascii"))
            if ca_cert.fingerprint(hashes.SHA256()).hex() != payload["node_ca_fingerprint_sha256"]:
                raise EnrollmentError("Provisioned Node CA does not match the invitation trust bundle.")
            if envelope["coordinator_certificate_pem"] != payload["coordinator_certificate_pem"]:
                raise EnrollmentError("Provisioning coordinator identity changed after invitation.")
            ca_pub = ca_cert.public_key()
            if not isinstance(ca_pub, Ed25519PublicKey):
                raise EnrollmentError("Unsupported Node CA certificate.")
            ca_pub.verify(worker_cert.signature, worker_cert.tbs_certificate_bytes)
            local_pub = key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            cert_pub = worker_cert.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            san = worker_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            expected_uri = f"urn:robist:node:{node_id}"
            eku = worker_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if local_pub != cert_pub or envelope["node_id"] != node_id or expected_uri not in san.get_values_for_type(x509.UniformResourceIdentifier):
                raise EnrollmentError("Provisioned certificate does not match this device identity.")
            if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
                raise EnrollmentError("Provisioned certificate is not valid for client authentication.")
            (state_dir / "worker-certificate.pem").write_text(envelope["certificate_pem"], encoding="ascii")
            (state_dir / "node-ca-certificate.pem").write_text(envelope["node_ca_certificate_pem"], encoding="ascii")
            (state_dir / "coordinator-certificate.pem").write_text(envelope["coordinator_certificate_pem"], encoding="ascii")
            (state_dir / "enrollment-state.json").write_text(json.dumps({
                "node_id": node_id, "status": "approved", "remote_execution_enabled": False,
                "coordinator_url": coordinator_url,
                "coordinator_id": payload["coordinator_id"],
                "certificate_expires_at": envelope["expires_at"],
            }, indent=2), encoding="utf-8")
            print("Approved by main PC. Device identity and certificate stored; worker transport is not enabled yet.")
            return {"node_id": node_id, "status": "approved", "state_dir": str(state_dir)}
        message = "Waiting for approval on main PC..."
        print(message)
        if on_status:
            on_status(message)
        time.sleep(max(2, min(15, poll_seconds)))
    raise EnrollmentError("Approval wait timed out. The pending request remains visible on the main PC.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Robist Node Agent enrollment bootstrap")
    parser.add_argument("invitation", type=Path, help="Invitation JSON exported from the main PC")
    parser.add_argument("--verify-coordinator-fingerprint", required=True, help="SHA-256 fingerprint confirmed in the main dashboard")
    args = parser.parse_args()
    result = enroll(args.invitation, args.verify_coordinator_fingerprint)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
