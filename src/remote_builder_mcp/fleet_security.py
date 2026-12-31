"""Main-PC cryptographic identity, enrollment invitations and worker certificates.

Private keys are DPAPI-protected on Windows and never stored in SQLite.
This module deliberately does not establish a worker as online: that requires
the later authenticated mTLS transport phase.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import sqlite3
import time
import uuid
from contextlib import contextmanager
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID

from . import fleet


class FleetSecurityError(ValueError):
    pass


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _blob(raw: bytes) -> tuple[_DataBlob, Any]:
    buf = ctypes.create_string_buffer(raw)
    return _DataBlob(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte))), buf


def _dpapi(raw: bytes, *, protect: bool) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Fleet private-key protection currently requires Windows DPAPI.")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    blob_ptr = ctypes.POINTER(_DataBlob)
    crypt32.CryptProtectData.argtypes = [
        blob_ptr, wintypes.LPCWSTR, blob_ptr, wintypes.LPVOID, wintypes.LPVOID,
        wintypes.DWORD, blob_ptr,
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        blob_ptr, ctypes.POINTER(wintypes.LPWSTR), blob_ptr, wintypes.LPVOID,
        wintypes.LPVOID, wintypes.DWORD, blob_ptr,
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    source, source_buf = _blob(raw)
    target = _DataBlob()
    if protect:
        ok = crypt32.CryptProtectData(
            ctypes.byref(source), "Robist Fleet Key", None, None, None, 0, ctypes.byref(target)
        )
    else:
        description = wintypes.LPWSTR()
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(source), ctypes.byref(description), None, None, None, 0, ctypes.byref(target)
        )
        if description:
            kernel32.LocalFree(ctypes.cast(description, wintypes.HLOCAL))
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(target.pbData, target.cbData)
    finally:
        kernel32.LocalFree(target.pbData)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _private_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def _load_or_create_key(path: Path) -> Ed25519PrivateKey:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = _dpapi(path.read_bytes(), protect=False)
        return Ed25519PrivateKey.from_private_bytes(raw)
    key = Ed25519PrivateKey.generate()
    protected = _dpapi(_private_bytes(key), protect=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_bytes(protected)
    os.replace(temp, path)
    return key


def _pem_public(key: Ed25519PublicKey) -> str:
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _load_public_key(pem: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, Ed25519PublicKey):
        raise FleetSecurityError("Only Ed25519 worker keys are supported.")
    return key


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def _db(db_path: Path):
    conn = _connect(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def ensure_security_schema(db_path: Path) -> None:
    fleet.ensure_schema(db_path)
    with _db(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS fleet_pairing_invitations (
                invitation_id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL,
                coordinator_id TEXT NOT NULL,
                challenge_nonce TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                consumed_at INTEGER,
                enrolled_node_id TEXT,
                revoked_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_fleet_invites_expiry
                ON fleet_pairing_invitations(expires_at, consumed_at, revoked_at);
            CREATE TABLE IF NOT EXISTS fleet_node_public_keys (
                node_id TEXT PRIMARY KEY,
                public_key_pem TEXT NOT NULL,
                FOREIGN KEY(node_id) REFERENCES fleet_nodes(node_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS fleet_node_credentials (
                node_id TEXT PRIMARY KEY,
                certificate_pem TEXT NOT NULL,
                serial_number TEXT NOT NULL UNIQUE,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER,
                pending_certificate_pem TEXT,
                pending_serial_number TEXT,
                pending_issued_at INTEGER,
                pending_expires_at INTEGER,
                pending_public_key_pem TEXT,
                pending_rotation_id TEXT,
                FOREIGN KEY(node_id) REFERENCES fleet_nodes(node_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS fleet_device_key_rotations (
                rotation_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                challenge TEXT NOT NULL,
                requested_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                status TEXT NOT NULL,
                old_fingerprint TEXT NOT NULL,
                new_fingerprint TEXT,
                certificate_serial TEXT,
                committed_at INTEGER,
                FOREIGN KEY(node_id) REFERENCES fleet_nodes(node_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_fleet_device_rotation_node
                ON fleet_device_key_rotations(node_id, requested_at);
            CREATE TABLE IF NOT EXISTS fleet_heartbeat_nonces (
                nonce TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                seen_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_fleet_heartbeat_nonce_seen
                ON fleet_heartbeat_nonces(seen_at);
            CREATE TABLE IF NOT EXISTS fleet_node_control_requests (
                node_id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL UNIQUE,
                command_type TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                last_sent_at INTEGER,
                FOREIGN KEY(node_id) REFERENCES fleet_nodes(node_id) ON DELETE CASCADE
            );
            """
        )
        credential_columns = {row["name"] for row in conn.execute("PRAGMA table_info(fleet_node_credentials)")}
        for column, definition in (
            ("pending_certificate_pem", "TEXT"),
            ("pending_serial_number", "TEXT"),
            ("pending_issued_at", "INTEGER"),
            ("pending_expires_at", "INTEGER"),
            ("pending_public_key_pem", "TEXT"),
            ("pending_rotation_id", "TEXT"),
        ):
            if column not in credential_columns:
                conn.execute(f"ALTER TABLE fleet_node_credentials ADD COLUMN {column} {definition}")
        invite_columns = {row["name"] for row in conn.execute("PRAGMA table_info(fleet_pairing_invitations)")}
        if "enrolled_node_id" not in invite_columns:
            conn.execute("ALTER TABLE fleet_pairing_invitations ADD COLUMN enrolled_node_id TEXT")


def ensure_identity(db_path: Path, identity_dir: Path) -> dict[str, Any]:
    ensure_security_schema(db_path)
    with _db(db_path) as conn:
        local_id_row = conn.execute(
            "SELECT setting_value FROM fleet_settings WHERE setting_name='local_node_id'"
        ).fetchone()
    if local_id_row:
        main = fleet.get_node(db_path, str(local_id_row["setting_value"]))
    else:
        main = fleet.ensure_local_node(db_path, identity_dir.parent.parent)
    coordinator_key = _load_or_create_key(identity_dir / "coordinator_identity.dpapi")
    ca_key = _load_or_create_key(identity_dir / "node_ca_signing.dpapi")
    coordinator_cert_path = identity_dir / "coordinator_identity.pem"
    ca_cert_path = identity_dir / "node_ca_certificate.pem"
    now = _utc_now()

    if coordinator_cert_path.exists():
        coordinator_cert = x509.load_pem_x509_certificate(coordinator_cert_path.read_bytes())
    else:
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Robist Coordinator {main['node_id']}")])
        coordinator_cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(coordinator_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=None, decipher_only=None,
            ), critical=True)
            .sign(coordinator_key, algorithm=None)
        )
        coordinator_cert_path.write_bytes(coordinator_cert.public_bytes(serialization.Encoding.PEM))

    if ca_cert_path.exists():
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    else:
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Robist Node CA {main['node_id']}")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=None, decipher_only=None,
            ), critical=True)
            .sign(ca_key, algorithm=None)
        )
        ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    if coordinator_cert.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) != coordinator_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ):
        raise FleetSecurityError("Coordinator identity key does not match its certificate.")
    if ca_cert.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) != ca_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ):
        raise FleetSecurityError("Node CA signing key does not match its certificate.")
    if ca_cert.subject != ca_cert.issuer or not ca_cert.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value.ca:
        raise FleetSecurityError("Node CA certificate is not a valid self-signed CA.")
    ca_key.public_key().verify(ca_cert.signature, ca_cert.tbs_certificate_bytes)
    coordinator_key.public_key().verify(
        coordinator_cert.signature, coordinator_cert.tbs_certificate_bytes
    )
    coordinator_pem = coordinator_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    fingerprint = coordinator_cert.fingerprint(hashes.SHA256()).hex()
    return {
        "coordinator_id": main["node_id"],
        "coordinator_certificate_pem": coordinator_pem,
        "coordinator_fingerprint_sha256": fingerprint,
        "node_ca_certificate_pem": ca_pem,
        "node_ca_fingerprint_sha256": ca_cert.fingerprint(hashes.SHA256()).hex(),
        "identity_key": coordinator_key,
        "node_ca_key": ca_key,
    }


def create_invitation(
    db_path: Path,
    identity_dir: Path,
    ttl_seconds: int = 600,
    coordinator_url: str = "",
) -> dict[str, Any]:
    if not 60 <= int(ttl_seconds) <= 900:
        raise FleetSecurityError("Invitation TTL must be between 60 and 900 seconds.")
    coordinator_url = coordinator_url.rstrip("/")
    parsed_url = urlparse(coordinator_url)
    if not parsed_url.netloc or (
        parsed_url.scheme != "https" and parsed_url.hostname not in ("127.0.0.1", "localhost")
    ):
        raise FleetSecurityError("Coordinator URL must use HTTPS (HTTP is allowed only for localhost testing).")
    identity = ensure_identity(db_path, identity_dir)
    invitation_id = str(uuid.uuid4())
    token = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    now = int(time.time())
    expires = now + int(ttl_seconds)
    payload = {
        "protocol": "robist-node-enrollment-v1",
        "coordinator_url": coordinator_url.rstrip("/"),
        "invitation_id": invitation_id,
        "coordinator_id": identity["coordinator_id"],
        "created_at": now,
        "expires_at": expires,
        "challenge_nonce": nonce,
        "coordinator_certificate_pem": identity["coordinator_certificate_pem"],
        "coordinator_fingerprint_sha256": identity["coordinator_fingerprint_sha256"],
        "node_ca_certificate_pem": identity["node_ca_certificate_pem"],
        "node_ca_fingerprint_sha256": identity["node_ca_fingerprint_sha256"],
    }
    signature = identity["identity_key"].sign(_canonical(payload))
    with _db(db_path) as conn:
        conn.execute(
            """INSERT INTO fleet_pairing_invitations
            (invitation_id,token_hash,coordinator_id,challenge_nonce,created_at,expires_at)
            VALUES(?,?,?,?,?,?)""",
            (invitation_id, hashlib.sha256(token.encode()).hexdigest(), identity["coordinator_id"], nonce, now, expires),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, identity["coordinator_id"], "enrollment_invitation_created", f"invitation_id={invitation_id} expires_at={expires}"),
        )
    return {
        "invitation_id": invitation_id,
        "token": token,
        "payload": payload,
        "coordinator_signature_b64": base64.b64encode(signature).decode("ascii"),
        "coordinator_fingerprint_sha256": identity["coordinator_fingerprint_sha256"],
        "expires_at": expires,
        "warning": "Enrollment-only bearer token. Transfer securely. Approval is still required; this invitation grants no execution access.",
    }


def verify_invitation_bundle(bundle: dict[str, Any]) -> bool:
    payload = bundle.get("payload")
    if not isinstance(payload, dict) or payload.get("protocol") != "robist-node-enrollment-v1":
        raise FleetSecurityError("Unsupported enrollment invitation.")
    cert = x509.load_pem_x509_certificate(payload["coordinator_certificate_pem"].encode("ascii"))
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    if not secrets.compare_digest(fingerprint, str(payload.get("coordinator_fingerprint_sha256", ""))):
        raise FleetSecurityError("Coordinator certificate fingerprint mismatch.")
    pub = cert.public_key()
    if not isinstance(pub, Ed25519PublicKey):
        raise FleetSecurityError("Unsupported coordinator identity key.")
    signature = base64.b64decode(bundle["coordinator_signature_b64"], validate=True)
    pub.verify(signature, _canonical(payload))
    if int(payload["expires_at"]) < int(time.time()):
        raise FleetSecurityError("Enrollment invitation has expired.")
    return True


def submit_enrollment(
    db_path: Path,
    identity_dir: Path,
    invitation_id: str,
    token: str,
    node_id: str,
    public_key_pem: str,
    proof_signature_b64: str,
    hostname: str,
    platform_name: str,
    capabilities: list[str] | None = None,
    hardware: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ensure_security_schema(db_path)
    if not token or not invitation_id:
        raise FleetSecurityError("Invitation credentials are required.")
    hostname = str(hostname).strip()[:255]
    platform_name = str(platform_name).strip()[:128]
    if not hostname or not platform_name:
        raise FleetSecurityError("Worker hostname and platform are required.")
    capabilities = [str(item)[:64] for item in (capabilities or [])[:32] if str(item).strip()]
    hardware = hardware if isinstance(hardware, dict) else {}
    pub = _load_public_key(public_key_pem)
    with _db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM fleet_pairing_invitations WHERE invitation_id=?", (invitation_id,)
        ).fetchone()
        if not row:
            raise FleetSecurityError("Unknown invitation.")
        now = int(time.time())
        if row["revoked_at"] is not None or row["consumed_at"] is not None or row["expires_at"] < now:
            raise FleetSecurityError("Invitation is expired, revoked or already used.")
        expected = hashlib.sha256(token.encode()).hexdigest()
        if not secrets.compare_digest(expected, row["token_hash"]):
            raise FleetSecurityError("Invalid invitation token.")
        nonce = str(row["challenge_nonce"])
        try:
            proof = base64.b64decode(proof_signature_b64, validate=True)
            pub.verify(proof, f"{invitation_id}:{nonce}".encode("utf-8"))
        except Exception as exc:
            raise FleetSecurityError("Worker key-possession proof failed.") from exc

        normalized_node_id = str(uuid.UUID(node_id))
        fingerprint = hashlib.sha256(pub.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )).hexdigest()
        if conn.execute("SELECT 1 FROM fleet_nodes WHERE node_id=?", (normalized_node_id,)).fetchone():
            raise FleetSecurityError("Node identity already exists.")
        if conn.execute("SELECT 1 FROM fleet_nodes WHERE public_key_fingerprint=?", (fingerprint,)).fetchone():
            raise FleetSecurityError("Worker public key is already registered.")
        conn.execute(
            """INSERT INTO fleet_nodes(
                node_id,nickname,hostname,node_type,platform,agent_version,public_key_fingerprint,
                status,connection_path,capabilities_json,hardware_json,policy_json,trusted,created_at,last_seen_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (normalized_node_id, f"{hostname[:110]}-{normalized_node_id[:8]}", hostname[:255], "worker", platform_name[:128], "",
             fingerprint, "pending", "", json.dumps(capabilities or []), json.dumps(hardware or {}),
             json.dumps({"workspace_approval_required": True, "remote_execution": False}), 0, now, now),
        )
        conn.execute(
            "INSERT INTO fleet_node_public_keys(node_id,public_key_pem) VALUES(?,?)",
            (normalized_node_id, public_key_pem),
        )
        conn.execute(
            "UPDATE fleet_pairing_invitations SET consumed_at=?,enrolled_node_id=? WHERE invitation_id=? AND consumed_at IS NULL",
            (now, normalized_node_id, invitation_id),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, normalized_node_id, "enrollment_pending", f"hostname={hostname[:128]} fingerprint={fingerprint}"),
        )
    return {"node_id": normalized_node_id, "hostname": hostname[:128], "status": "pending", "trusted": False,
            "public_key_fingerprint": fingerprint, "execution_allowed": False}


def _renewal_envelope(
    node_id: str,
    cert_pem: str,
    serial: str,
    issued_at: int,
    expires_at: int,
    public_key: Ed25519PublicKey,
) -> dict[str, Any]:
    return {
        "protocol": "robist-worker-certificate-renewal-v1",
        "node_id": node_id,
        "certificate_pem": cert_pem,
        "serial_number": serial,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "public_key_fingerprint": hashlib.sha256(
            public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).hexdigest(),
    }


def _issue_worker_certificate(
    conn: sqlite3.Connection,
    identity: dict[str, Any],
    node_id: str,
    public_key: Ed25519PublicKey,
    now: int,
) -> dict[str, Any]:
    """Stage a replacement certificate; keep the current one valid until proof of install."""
    current = conn.execute(
        """SELECT pending_certificate_pem,pending_serial_number,pending_issued_at,pending_expires_at
           FROM fleet_node_credentials WHERE node_id=? AND revoked_at IS NULL""",
        (node_id,),
    ).fetchone()
    if not current:
        raise FleetSecurityError("Worker credential could not be renewed.")
    if current["pending_certificate_pem"] and int(current["pending_expires_at"] or 0) > now:
        return _renewal_envelope(
            node_id, str(current["pending_certificate_pem"]), str(current["pending_serial_number"]),
            int(current["pending_issued_at"]), int(current["pending_expires_at"]), public_key,
        )

    now_dt = datetime.fromtimestamp(now, timezone.utc)
    expiry_dt = now_dt + timedelta(days=90)
    ca_cert = x509.load_pem_x509_certificate(identity["node_ca_certificate_pem"].encode("ascii"))
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Robist Node {node_id}")]))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_dt - timedelta(minutes=5))
        .not_valid_after(expiry_dt)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(identity["node_ca_key"].public_key()), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"urn:robist:node:{node_id}")]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(identity["node_ca_key"], algorithm=None)
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    serial = format(cert.serial_number, "x")
    expires_at = int(expiry_dt.timestamp())
    updated = conn.execute(
        """UPDATE fleet_node_credentials
           SET pending_certificate_pem=?,pending_serial_number=?,pending_issued_at=?,pending_expires_at=?
           WHERE node_id=? AND revoked_at IS NULL""",
        (cert_pem, serial, now, expires_at, node_id),
    )
    if updated.rowcount != 1:
        raise FleetSecurityError("Worker credential could not be renewed.")
    conn.execute(
        "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
        (now, node_id, "worker_certificate_renewal_offered", f"certificate_serial={serial};expires_at={expires_at}"),
    )
    return _renewal_envelope(node_id, cert_pem, serial, now, expires_at, public_key)


def approve_node(db_path: Path, identity_dir: Path, node_id: str, nickname: str | None = None) -> dict[str, Any]:
    identity = ensure_identity(db_path, identity_dir)
    with _db(db_path) as conn:
        node = conn.execute("SELECT * FROM fleet_nodes WHERE node_id=?", (node_id,)).fetchone()
        if not node or node["node_type"] != "worker":
            raise FleetSecurityError("Unknown secondary worker.")
        if node["status"] != "pending" or node["trusted"]:
            raise FleetSecurityError("Only an untrusted pending node can be approved.")
        key_row = conn.execute(
            "SELECT public_key_pem FROM fleet_node_public_keys WHERE node_id=?", (node_id,)
        ).fetchone()
        if not key_row:
            raise FleetSecurityError("Worker public key material is unavailable; certificate issuance refused.")
        public_key = _load_public_key(str(key_row["public_key_pem"]))
        fingerprint = hashlib.sha256(public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )).hexdigest()
        if not secrets.compare_digest(fingerprint, str(node["public_key_fingerprint"])):
            raise FleetSecurityError("Stored worker public key fingerprint mismatch.")
        now_dt = _utc_now()
        expiry_dt = now_dt + timedelta(days=90)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Robist Node {node_id}")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(x509.load_pem_x509_certificate(identity["node_ca_certificate_pem"].encode()).subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now_dt - timedelta(minutes=5))
            .not_valid_after(expiry_dt)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(identity["node_ca_key"].public_key()), critical=False)
            .add_extension(
                x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"urn:robist:node:{node_id}")]),
                critical=False,
            )
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(identity["node_ca_key"], algorithm=None)
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        serial = format(cert.serial_number, "x")
        final_nickname = (nickname or "").strip() or str(node["hostname"])
        final_nickname = final_nickname[:128]
        conn.execute(
            "UPDATE fleet_nodes SET nickname=?,status='approved',trusted=1,policy_json=? WHERE node_id=?",
            (final_nickname, json.dumps({"workspace_approval_required": True, "remote_execution": False}), node_id),
        )
        conn.execute(
            """INSERT INTO fleet_node_credentials(node_id,certificate_pem,serial_number,issued_at,expires_at)
            VALUES(?,?,?,?,?)""",
            (node_id, cert_pem, serial, int(time.time()), int(expiry_dt.timestamp())),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (int(time.time()), node_id, "node_approved", f"certificate_serial={serial}"),
        )
    envelope = {"node_id": node_id, "certificate_pem": cert_pem,
                "node_ca_certificate_pem": identity["node_ca_certificate_pem"],
                "coordinator_certificate_pem": identity["coordinator_certificate_pem"],
                "issued_at": int(time.time()), "expires_at": int(expiry_dt.timestamp())}
    signature = identity["identity_key"].sign(_canonical(envelope))
    return {"node_id": node_id, "status": "approved", "trusted": True, "certificate_pem": cert_pem,
            "node_ca_certificate_pem": identity["node_ca_certificate_pem"],
            "coordinator_certificate_pem": identity["coordinator_certificate_pem"],
            "provisioning_signature_b64": base64.b64encode(signature).decode("ascii"),
            "expires_at": int(expiry_dt.timestamp()), "execution_allowed": False}


def get_enrollment_provisioning(
    db_path: Path,
    identity_dir: Path,
    invitation_id: str,
    token: str,
    node_id: str,
) -> dict[str, Any]:
    identity = ensure_identity(db_path, identity_dir)
    with _db(db_path) as conn:
        invite = conn.execute(
            "SELECT * FROM fleet_pairing_invitations WHERE invitation_id=?", (invitation_id,)
        ).fetchone()
        if not invite or invite["revoked_at"] is not None:
            raise FleetSecurityError("Enrollment invitation is unavailable or revoked.")
        if not secrets.compare_digest(
            hashlib.sha256(token.encode()).hexdigest(), str(invite["token_hash"])
        ):
            raise FleetSecurityError("Invalid enrollment token.")
        if invite["enrolled_node_id"] != node_id:
            raise FleetSecurityError("Invitation is not bound to this worker identity.")
        node = conn.execute("SELECT status FROM fleet_nodes WHERE node_id=?", (node_id,)).fetchone()
        if not node:
            raise FleetSecurityError("Pending worker record was not found.")
        if node["status"] == "pending":
            return {"node_id": node_id, "status": "pending", "approved": False}
        if node["status"] in ("rejected", "revoked"):
            return {"node_id": node_id, "status": node["status"], "approved": False}
        if node["status"] != "approved":
            raise FleetSecurityError("Worker is not in a provisionable state.")
        credential = conn.execute(
            "SELECT * FROM fleet_node_credentials WHERE node_id=? AND revoked_at IS NULL", (node_id,)
        ).fetchone()
        if not credential or credential["expires_at"] <= int(time.time()):
            raise FleetSecurityError("No valid worker certificate is available.")
        envelope = {
            "protocol": "robist-node-provisioning-v1",
            "node_id": node_id,
            "certificate_pem": credential["certificate_pem"],
            "node_ca_certificate_pem": identity["node_ca_certificate_pem"],
            "coordinator_certificate_pem": identity["coordinator_certificate_pem"],
            "issued_at": credential["issued_at"],
            "expires_at": credential["expires_at"],
            "execution_allowed": False,
        }
        signature = identity["identity_key"].sign(_canonical(envelope))
    return {
        "node_id": node_id,
        "status": "approved",
        "approved": True,
        "envelope": envelope,
        "coordinator_signature_b64": base64.b64encode(signature).decode("ascii"),
    }


def reject_node(db_path: Path, node_id: str) -> dict[str, Any]:
    with _db(db_path) as conn:
        row = conn.execute("SELECT status,node_type FROM fleet_nodes WHERE node_id=?", (node_id,)).fetchone()
        if not row or row["node_type"] != "worker" or row["status"] != "pending":
            raise FleetSecurityError("Only a pending secondary worker can be rejected.")
        now = int(time.time())
        conn.execute("UPDATE fleet_nodes SET status='rejected',trusted=0 WHERE node_id=?", (node_id,))
        conn.execute("INSERT INTO fleet_events(ts,node_id,event) VALUES(?,?,?)", (now, node_id, "enrollment_rejected"))
    return {"node_id": node_id, "status": "rejected", "trusted": False}


def revoke_node(db_path: Path, node_id: str) -> dict[str, Any]:
    """Revoke a worker and atomically invalidate its grants, jobs and GPU reservations."""
    # Import lazily to avoid module import cycles. Ensure every optional job table
    # exists before the single revocation transaction begins.
    from . import fleet_comfyui, fleet_execution, fleet_file_ops

    ensure_security_schema(db_path)
    fleet_file_ops.ensure_schema(db_path)
    fleet_execution.ensure_schema(db_path)
    fleet_comfyui.ensure_schema(db_path)

    target = str(node_id or "").strip()
    if not target or len(target) > 128:
        raise FleetSecurityError("A valid worker node ID is required.")
    now = int(time.time())
    with _db(db_path) as conn:
        row = conn.execute(
            "SELECT node_type,status,revoked_at FROM fleet_nodes WHERE node_id=?", (target,)
        ).fetchone()
        if not row or row["node_type"] != "worker":
            raise FleetSecurityError("Unknown secondary worker; the main node cannot be revoked.")
        if row["revoked_at"] is not None or row["status"] == "revoked":
            raise FleetSecurityError("Worker is already revoked.")

        conn.execute(
            "UPDATE fleet_nodes SET status='revoked',trusted=0,connection_path='',revoked_at=? WHERE node_id=?",
            (now, target),
        )
        conn.execute(
            "UPDATE fleet_node_credentials SET revoked_at=? WHERE node_id=? AND revoked_at IS NULL",
            (now, target),
        )
        conn.execute(
            """UPDATE fleet_device_key_rotations SET status='cancelled'
               WHERE node_id=? AND status IN ('requested','proof_verified')""",
            (target,),
        )
        conn.execute(
            "UPDATE fleet_remote_workspace_grants SET revoked_at=? WHERE node_id=? AND revoked_at IS NULL",
            (now, target),
        )
        file_jobs = conn.execute(
            """UPDATE fleet_remote_file_jobs
               SET status='cancelled',completed_at=?,error='worker node revoked by coordinator'
               WHERE node_id=? AND status IN ('queued','dispatched')""",
            (now, target),
        ).rowcount
        conn.execute(
            "UPDATE fleet_remote_execution_grants SET revoked_at=? WHERE node_id=? AND revoked_at IS NULL",
            (now, target),
        )
        execution_jobs = conn.execute(
            """UPDATE fleet_remote_execution_jobs
               SET status='cancelled',completed_at=?,error='worker node revoked by coordinator'
               WHERE node_id=? AND status IN ('queued','dispatched','cancel_requested')""",
            (now, target),
        ).rowcount
        comfyui_jobs = conn.execute(
            """UPDATE fleet_comfyui_jobs
               SET status='cancelled',completed_at=?,error='worker node revoked by coordinator'
               WHERE node_id=? AND status IN ('queued','dispatched','running','cancel_requested')""",
            (now, target),
        ).rowcount
        reservations = conn.execute(
            """UPDATE fleet_gpu_reservations SET released_at=?
               WHERE node_id=? AND released_at IS NULL""",
            (now, target),
        ).rowcount
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, target, "node_revoked",
             f"file_jobs={file_jobs};execution_jobs={execution_jobs};comfyui_jobs={comfyui_jobs};reservations={reservations}"),
        )
    return {
        "node_id": target, "status": "revoked", "trusted": False, "execution_allowed": False,
        "cancelled_file_jobs": file_jobs, "cancelled_execution_jobs": execution_jobs,
        "cancelled_comfyui_jobs": comfyui_jobs, "released_gpu_reservations": reservations,
    }


def request_remote_uninstall(db_path: Path, node_id: str) -> dict[str, Any]:
    """Revoke a worker and queue a signed uninstall command for its next heartbeat."""
    ensure_security_schema(db_path)
    result = revoke_node(db_path, node_id)
    request_id = str(uuid.uuid4())
    now = int(time.time())
    with _db(db_path) as conn:
        conn.execute(
            """INSERT INTO fleet_node_control_requests
               (node_id,request_id,command_type,issued_at,last_sent_at)
               VALUES(?,?, 'remote_uninstall', ?, NULL)""",
            (result["node_id"], request_id, now),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, result["node_id"], "remote_uninstall_requested", f"request_id={request_id}"),
        )
    return {
        **result,
        "control_command": "remote_uninstall",
        "request_id": request_id,
        "delivery": "pending_worker_heartbeat",
    }


def list_invitations(db_path: Path) -> list[dict[str, Any]]:
    ensure_security_schema(db_path)
    with _db(db_path) as conn:
        rows = conn.execute(
            """SELECT invitation_id,coordinator_id,created_at,expires_at,consumed_at,revoked_at
            FROM fleet_pairing_invitations ORDER BY created_at DESC"""
        ).fetchall()
    return [dict(row) for row in rows]


def revoke_invitation(db_path: Path, invitation_id: str) -> dict[str, Any]:
    with _db(db_path) as conn:
        invite = conn.execute(
            "SELECT coordinator_id FROM fleet_pairing_invitations WHERE invitation_id=?", (invitation_id,)
        ).fetchone()
        cur = conn.execute(
            "UPDATE fleet_pairing_invitations SET revoked_at=? WHERE invitation_id=? AND consumed_at IS NULL AND revoked_at IS NULL",
            (int(time.time()), invitation_id),
        )
        if cur.rowcount != 1:
            raise FleetSecurityError("Invitation is missing, consumed or already revoked.")
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (int(time.time()), str(invite["coordinator_id"]) if invite else "", "enrollment_invitation_revoked", f"invitation_id={invitation_id}"),
        )
    return {"invitation_id": invitation_id, "status": "revoked"}

def _validate_worker_telemetry(value: Any) -> dict[str, Any] | None:
    """Validate and bound the worker snapshot before it is persisted or signed."""
    if value is None:
        return None  # compatibility with pre-telemetry heartbeat clients
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise FleetSecurityError("Worker telemetry schema is unsupported.")
    try:
        encoded = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise FleetSecurityError("Worker telemetry contains invalid values.") from exc
    if len(encoded) > 8192:
        raise FleetSecurityError("Worker telemetry exceeds the 8 KiB limit.")
    collected_at = value.get("collected_at")
    now = int(time.time())
    if isinstance(collected_at, bool) or not isinstance(collected_at, int) or abs(now - collected_at) > 120:
        raise FleetSecurityError("Worker telemetry timestamp is stale or invalid.")

    def number(item: Any, label: str, maximum: float = 100_000_000_000_000) -> float | None:
        if item is None:
            return None
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise FleetSecurityError(f"Worker telemetry {label} must be numeric.")
        if not math.isfinite(float(item)) or float(item) < 0 or float(item) > maximum:
            raise FleetSecurityError(f"Worker telemetry {label} is outside permitted bounds.")
        return item

    cpu = value.get("cpu")
    memory = value.get("memory")
    disks = value.get("disks")
    gpu = value.get("gpu")
    processes = value.get("top_processes")
    if not isinstance(cpu, dict) or not isinstance(memory, dict):
        raise FleetSecurityError("Worker telemetry CPU or memory section is malformed.")
    if not all(isinstance(items, list) and len(items) <= limit for items, limit in ((disks, 8), (gpu, 8), (processes, 10))):
        raise FleetSecurityError("Worker telemetry collection count exceeds permitted bounds.")
    if not isinstance(cpu.get("model", ""), str) or len(cpu.get("model", "")) > 128:
        raise FleetSecurityError("Worker CPU model is malformed.")
    if isinstance(cpu.get("logical_cores", 0), bool) or not isinstance(cpu.get("logical_cores", 0), int) or not 0 <= cpu.get("logical_cores", 0) <= 512:
        raise FleetSecurityError("Worker CPU core count is invalid.")
    number(cpu.get("utilization_percent"), "CPU utilization", 100)
    for key in ("total_bytes", "available_bytes", "used_bytes"):
        number(memory.get(key), f"memory {key}")
    number(memory.get("utilization_percent"), "memory utilization", 100)
    clean_disks = []
    for item in disks:
        if not isinstance(item, dict) or not isinstance(item.get("mount"), str) or len(item["mount"]) > 96:
            raise FleetSecurityError("Worker disk telemetry is malformed.")
        clean_disks.append({
            "mount": item["mount"],
            "total_bytes": number(item.get("total_bytes"), "disk total"),
            "used_bytes": number(item.get("used_bytes"), "disk used"),
            "free_bytes": number(item.get("free_bytes"), "disk free"),
            "utilization_percent": number(item.get("utilization_percent"), "disk utilization", 100),
        })
    clean_gpu = []
    for item in gpu:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or len(item["name"]) > 128:
            raise FleetSecurityError("Worker GPU telemetry is malformed.")
        if isinstance(item.get("index", 0), bool) or not isinstance(item.get("index", 0), int):
            raise FleetSecurityError("Worker GPU index is invalid.")
        clean_gpu.append({
            "index": int(number(item.get("index", 0), "GPU index", 64) or 0),
            "name": item["name"],
            "memory_total_mib": number(item.get("memory_total_mib"), "GPU total memory"),
            "memory_used_mib": number(item.get("memory_used_mib"), "GPU used memory"),
            "utilization_gpu_percent": number(item.get("utilization_gpu_percent"), "GPU utilization", 100),
            "utilization_memory_percent": number(item.get("utilization_memory_percent"), "GPU memory utilization", 100),
            "temperature_c": number(item.get("temperature_c"), "GPU temperature", 150),
        })
    clean_processes = []
    for item in processes:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or len(item["name"]) > 96:
            raise FleetSecurityError("Worker process telemetry is malformed.")
        if isinstance(item.get("pid", 0), bool) or not isinstance(item.get("pid", 0), int):
            raise FleetSecurityError("Worker process PID is invalid.")
        clean_processes.append({
            "pid": int(number(item.get("pid", 0), "process PID", 2_147_483_647) or 0),
            "name": item["name"],
            "cpu_percent": number(item.get("cpu_percent"), "process CPU", 1000),
            "memory_percent": number(item.get("memory_percent"), "process memory", 100),
        })
    process_count = value.get("process_count")
    if process_count is not None and (isinstance(process_count, bool) or not isinstance(process_count, int) or not 0 <= process_count <= 1_000_000):
        raise FleetSecurityError("Worker process count is invalid.")
    return {
        "schema_version": 1,
        "collected_at": collected_at,
        "cpu": {
            "model": cpu.get("model", "")[:128],
            "logical_cores": cpu.get("logical_cores", 0),
            "utilization_percent": number(cpu.get("utilization_percent"), "CPU utilization", 100),
        },
        "memory": {
            "total_bytes": number(memory.get("total_bytes"), "memory total"),
            "available_bytes": number(memory.get("available_bytes"), "memory available"),
            "used_bytes": number(memory.get("used_bytes"), "memory used"),
            "utilization_percent": number(memory.get("utilization_percent"), "memory utilization", 100),
        },
        "disks": clean_disks,
        "gpu": clean_gpu,
        "process_count": process_count,
        "top_processes": clean_processes,
    }



def request_device_key_rotation(db_path: Path, node_id: str, lifetime_seconds: int = 86400) -> dict[str, Any]:
    """Create an expiring, one-use coordinator challenge for an approved worker."""
    ensure_security_schema(db_path)
    now = int(time.time())
    if not 300 <= int(lifetime_seconds) <= 7 * 86400:
        raise FleetSecurityError("Device-key rotation lifetime must be between 5 minutes and 7 days.")
    rotation_id = str(uuid.uuid4())
    challenge = secrets.token_hex(32)
    with _db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        node = conn.execute(
            """SELECT n.status,n.trusted,n.revoked_at,k.public_key_pem,
                      c.revoked_at AS credential_revoked,c.expires_at AS credential_expires,
                      c.pending_certificate_pem,c.pending_rotation_id
               FROM fleet_nodes n JOIN fleet_node_public_keys k ON k.node_id=n.node_id
               JOIN fleet_node_credentials c ON c.node_id=n.node_id WHERE n.node_id=?""",
            (node_id,),
        ).fetchone()
        if not node or node["status"] not in ("approved", "online", "offline") or not node["trusted"]:
            raise FleetSecurityError("Only an approved worker can rotate its device key.")
        if node["revoked_at"] is not None or node["credential_revoked"] is not None:
            raise FleetSecurityError("A revoked worker cannot rotate its device key.")
        if int(node["credential_expires"] or 0) <= now + 30 * 86400:
            raise FleetSecurityError("Renew the worker certificate before requesting device-key rotation.")
        if node["pending_certificate_pem"] and not node["pending_rotation_id"]:
            raise FleetSecurityError("Complete or cancel the pending certificate renewal before rotating the device key.")
        conn.execute(
            """UPDATE fleet_device_key_rotations SET status='expired'
               WHERE node_id=? AND status IN ('requested','proof_verified') AND expires_at<=?""",
            (node_id, now),
        )
        active = conn.execute(
            """SELECT rotation_id FROM fleet_device_key_rotations
               WHERE node_id=? AND status IN ('requested','proof_verified','certificate_staged')
               ORDER BY requested_at DESC LIMIT 1""",
            (node_id,),
        ).fetchone()
        if active:
            raise FleetSecurityError("A device-key rotation is already in progress.")
        old_key = _load_public_key(str(node["public_key_pem"]))
        old_raw = old_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        old_fp = hashlib.sha256(old_raw).hexdigest()
        conn.execute(
            """INSERT INTO fleet_device_key_rotations
               (rotation_id,node_id,challenge,requested_at,expires_at,status,old_fingerprint)
               VALUES(?,?,?,?,?,'requested',?)""",
            (rotation_id, node_id, challenge, now, now + int(lifetime_seconds), old_fp),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, node_id, "device_key_rotation_requested", f"rotation_id={rotation_id};expires_at={now + int(lifetime_seconds)}"),
        )
    return {"status": "requested", "node_id": node_id, "rotation_id": rotation_id, "expires_at": now + int(lifetime_seconds)}


def cancel_device_key_rotation(db_path: Path, node_id: str, rotation_id: str) -> dict[str, Any]:
    """Cancel an incomplete rotation without changing the active worker identity."""
    ensure_security_schema(db_path)
    now = int(time.time())
    with _db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """SELECT status FROM fleet_device_key_rotations
               WHERE node_id=? AND rotation_id=?""", (node_id, rotation_id)
        ).fetchone()
        if not row:
            raise FleetSecurityError("Device-key rotation was not found.")
        if row["status"] == "committed":
            raise FleetSecurityError("A committed device-key rotation cannot be rolled back; revoke/re-pair if compromised.")
        if row["status"] == "cancelled":
            return {"status": "cancelled", "node_id": node_id, "rotation_id": rotation_id}
        conn.execute(
            """UPDATE fleet_device_key_rotations SET status='cancelled'
               WHERE node_id=? AND rotation_id=? AND status!='committed'""", (node_id, rotation_id)
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, node_id, "device_key_rotation_cancelled", f"rotation_id={rotation_id}"),
        )
    return {"status": "cancelled", "node_id": node_id, "rotation_id": rotation_id}


def get_device_key_rotation_status(db_path: Path, node_id: str) -> dict[str, Any]:
    ensure_security_schema(db_path)
    with _db(db_path) as conn:
        row = conn.execute(
            """SELECT rotation_id,status,requested_at,expires_at,new_fingerprint,certificate_serial,committed_at
               FROM fleet_device_key_rotations WHERE node_id=? ORDER BY requested_at DESC LIMIT 1""",
            (node_id,),
        ).fetchone()
    if not row:
        return {"node_id": node_id, "status": "not_requested"}
    return {"node_id": node_id, **dict(row)}


def _issue_rotation_certificate(identity: dict[str, Any], node_id: str, public_key: Ed25519PublicKey, now: int) -> tuple[str, str, int]:
    now_dt = datetime.fromtimestamp(now, timezone.utc)
    expiry_dt = now_dt + timedelta(days=90)
    ca_cert = x509.load_pem_x509_certificate(identity["node_ca_certificate_pem"].encode("ascii"))
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Robist Node {node_id}")]))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_dt - timedelta(minutes=5))
        .not_valid_after(expiry_dt)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(identity["node_ca_key"].public_key()), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"urn:robist:node:{node_id}")]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(identity["node_ca_key"], algorithm=None)
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii"), format(cert.serial_number, "x"), int(expiry_dt.timestamp())


def _rotation_response(identity: dict[str, Any], node_id: str, nonce: str, now: int, connection_path: str, **fields: Any) -> dict[str, Any]:
    signed = {
        "protocol": "robist-fleet-heartbeat-ack-v1", "node_id": node_id, "nonce": nonce,
        "timestamp": now, "status": "approved", "connection_path": connection_path,
        "file_task": None, "execution_task": None, "comfyui_task": None, **fields,
    }
    return {"signed_response": signed, "coordinator_signature_b64": base64.b64encode(identity["identity_key"].sign(_canonical(signed))).decode("ascii")}


def verify_worker_heartbeat(
    db_path: Path,
    identity_dir: Path,
    node_id: str,
    timestamp: int,
    nonce: str,
    certificate_pem: str,
    signature_b64: str,
    connection_path: str = "relay",
    telemetry: dict[str, Any] | None = None,
    file_result: dict[str, Any] | None = None,
    execution_result: dict[str, Any] | None = None,
    active_execution_job_id: str | None = None,
    comfyui_result: dict[str, Any] | None = None,
    active_comfyui_job_id: str | None = None,
    comfyui_progress: dict[str, Any] | None = None,
    agent_version: str | None = None,
    update_failed_release_id: str | None = None,
    device_key_rotation_proof: dict[str, Any] | None = None,
    device_key_rotation_commit: dict[str, Any] | None = None,
    device_key_rotation_abort: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Authenticate worker heartbeat, telemetry and signed task results."""
    now = int(time.time())
    if abs(now - int(timestamp)) > 60:
        raise FleetSecurityError("Heartbeat timestamp is outside the permitted window.")
    if len(nonce) != 48 or any(ch not in "0123456789abcdef" for ch in nonce.lower()):
        raise FleetSecurityError("Heartbeat nonce is malformed.")
    identity = ensure_identity(db_path, identity_dir)
    clean_telemetry = _validate_worker_telemetry(telemetry)
    clean_agent_version = str(agent_version).strip() if agent_version is not None else None
    if clean_agent_version is not None and not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", clean_agent_version):
        raise FleetSecurityError("Worker agent version is malformed.")
    try:
        cert = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
        ca_cert = x509.load_pem_x509_certificate(identity["node_ca_certificate_pem"].encode("ascii"))
        ca_public = ca_cert.public_key()
        if not isinstance(ca_public, Ed25519PublicKey) or cert.issuer != ca_cert.subject:
            raise FleetSecurityError("Worker certificate issuer is not the active Node CA.")
        if not ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise FleetSecurityError("Configured Node CA certificate is not a CA.")
        ca_public.verify(cert.signature, cert.tbs_certificate_bytes)
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if f"urn:robist:node:{node_id}" not in san.get_values_for_type(x509.UniformResourceIdentifier):
            raise FleetSecurityError("Worker certificate identity does not match node ID.")
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise FleetSecurityError("Worker certificate is not valid for client authentication.")
        if cert.not_valid_before_utc.timestamp() > now:
            raise FleetSecurityError("Worker certificate is not yet valid.")
        message = {
            "protocol": "robist-fleet-heartbeat-v1",
            "node_id": node_id,
            "timestamp": int(timestamp),
            "nonce": nonce,
        }
        if clean_telemetry is not None:
            message["telemetry"] = telemetry
        if file_result is not None:
            message["file_result"] = file_result
        if execution_result is not None:
            message["execution_result"] = execution_result
        if active_execution_job_id is not None:
            if not isinstance(active_execution_job_id, str) or not active_execution_job_id or len(active_execution_job_id) > 128:
                raise FleetSecurityError("Active execution job identifier is malformed.")
            message["active_execution_job_id"] = active_execution_job_id
        if comfyui_result is not None:
            message["comfyui_result"] = comfyui_result
        if active_comfyui_job_id is not None:
            if not isinstance(active_comfyui_job_id, str) or not active_comfyui_job_id or len(active_comfyui_job_id) > 128:
                raise FleetSecurityError("Active ComfyUI job identifier is malformed.")
            message["active_comfyui_job_id"] = active_comfyui_job_id
        if comfyui_progress is not None:
            message["comfyui_progress"] = comfyui_progress
        if clean_agent_version is not None:
            message["agent_version"] = clean_agent_version
        if update_failed_release_id is not None:
            if not isinstance(update_failed_release_id, str) or not update_failed_release_id.startswith("far_") or len(update_failed_release_id) > 80:
                raise FleetSecurityError("Update failure release identifier is malformed.")
            message["update_failed_release_id"] = update_failed_release_id
        if device_key_rotation_proof is not None:
            if not isinstance(device_key_rotation_proof, dict):
                raise FleetSecurityError("Device-key rotation proof is malformed.")
            message["device_key_rotation_proof"] = device_key_rotation_proof
        if device_key_rotation_commit is not None:
            if not isinstance(device_key_rotation_commit, dict):
                raise FleetSecurityError("Device-key rotation commit is malformed.")
            message["device_key_rotation_commit"] = device_key_rotation_commit
        if device_key_rotation_abort is not None:
            if not isinstance(device_key_rotation_abort, dict):
                raise FleetSecurityError("Device-key rotation abort is malformed.")
            message["device_key_rotation_abort"] = device_key_rotation_abort
        signature = base64.b64decode(signature_b64, validate=True)
    except FleetSecurityError:
        raise
    except Exception as exc:
        raise FleetSecurityError("Worker heartbeat certificate or signature is malformed.") from exc

    with _db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        node = conn.execute(
            """SELECT n.*,c.certificate_pem,c.serial_number,c.expires_at AS credential_expires,
                      c.revoked_at AS credential_revoked,c.pending_certificate_pem,
                      c.pending_serial_number,c.pending_issued_at,c.pending_expires_at,
                      c.pending_public_key_pem,c.pending_rotation_id,k.public_key_pem
               FROM fleet_nodes n
               JOIN fleet_node_credentials c ON c.node_id=n.node_id
               JOIN fleet_node_public_keys k ON k.node_id=n.node_id
               WHERE n.node_id=?""",
            (node_id,),
        ).fetchone()
        if not node or node["node_type"] != "worker":
            raise FleetSecurityError("Unknown worker identity.")
        stored_cert = x509.load_pem_x509_certificate(str(node["certificate_pem"]).encode("ascii"))
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        current_cert_matches = cert_der == stored_cert.public_bytes(serialization.Encoding.DER)
        pending_cert = (
            x509.load_pem_x509_certificate(str(node["pending_certificate_pem"]).encode("ascii"))
            if node["pending_certificate_pem"] else None
        )
        pending_cert_matches = bool(
            pending_cert and cert_der == pending_cert.public_bytes(serialization.Encoding.DER)
        )
        if not current_cert_matches and not pending_cert_matches:
            raise FleetSecurityError("Worker certificate does not match the coordinator registry.")
        current_public_key = _load_public_key(str(node["public_key_pem"]))
        pending_public_key = _load_public_key(str(node["pending_public_key_pem"])) if node["pending_public_key_pem"] else None
        cert_public = cert.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        current_raw = current_public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        pending_raw = pending_public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) if pending_public_key else None
        registry_public = pending_raw if pending_cert_matches and pending_raw else current_raw
        if cert_public != registry_public:
            raise FleetSecurityError("Worker certificate public key does not match the approved device key.")
        public_key = pending_public_key if pending_cert_matches and pending_public_key else current_public_key
        try:
            public_key.verify(signature, _canonical(message))
        except Exception as exc:
            raise FleetSecurityError("Worker heartbeat proof-of-possession failed.") from exc
        conn.execute("DELETE FROM fleet_heartbeat_nonces WHERE seen_at < ?", (now - 300,))
        try:
            conn.execute(
                "INSERT INTO fleet_heartbeat_nonces(nonce,node_id,seen_at) VALUES(?,?,?)",
                (nonce, node_id, now),
            )

        except sqlite3.IntegrityError as exc:
            raise FleetSecurityError("Replayed heartbeat nonce.") from exc

        # Revocation takes precedence over every rotation control message. A worker
        # that was revoked mid-rotation must receive the signed drain response, never
        # a rotation acknowledgement or a promotion path.
        revoked_identity = (
            node["status"] == "revoked" or node["revoked_at"] is not None
            or node["credential_revoked"] is not None
        )
        if revoked_identity:
            device_key_rotation_abort = None
            device_key_rotation_proof = None
            device_key_rotation_commit = None

        if not revoked_identity and any((
            device_key_rotation_abort is not None,
            device_key_rotation_proof is not None,
            device_key_rotation_commit is not None,
        )) and any((
            telemetry is not None, file_result is not None, execution_result is not None,
            active_execution_job_id is not None, comfyui_result is not None,
            active_comfyui_job_id is not None, comfyui_progress is not None,
            agent_version is not None, update_failed_release_id is not None,
        )):
            raise FleetSecurityError("Device-key rotation control heartbeats must be proof-only.")

        # Device-key rotation is a proof-only control exchange. It is deliberately
        # handled before telemetry ingestion, result acknowledgement or job dispatch.
        if device_key_rotation_abort is not None:
            rotation_id = str(device_key_rotation_abort.get("rotation_id", ""))
            rotation = conn.execute(
                "SELECT * FROM fleet_device_key_rotations WHERE node_id=? AND rotation_id=?",
                (node_id, rotation_id),
            ).fetchone()
            if not rotation or rotation["status"] == "committed":
                raise FleetSecurityError("Device-key rotation abort is unknown or too late to roll back.")
            if not current_cert_matches or hashlib.sha256(current_raw).hexdigest() != str(rotation["old_fingerprint"]):
                raise FleetSecurityError("Only the still-active old identity may abort a pending rotation.")
            if rotation["status"] not in ("cancelled", "expired"):
                conn.execute(
                    "UPDATE fleet_device_key_rotations SET status='cancelled' WHERE node_id=? AND rotation_id=?",
                    (node_id, rotation_id),
                )
                conn.execute(
                    "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                    (now, node_id, "device_key_rotation_aborted_by_worker", f"rotation_id={rotation_id};reason={str(device_key_rotation_abort.get('reason',''))[:80]}"),
                )
            return _rotation_response(identity, node_id, nonce, now, connection_path,
                device_key_rotation_cancelled={"rotation_id": rotation_id, "reason": "pending_identity_unavailable"})

        if device_key_rotation_proof is not None:
            proof = device_key_rotation_proof
            rotation_id = str(proof.get("rotation_id", ""))
            rotation = conn.execute(
                "SELECT * FROM fleet_device_key_rotations WHERE node_id=? AND rotation_id=?",
                (node_id, rotation_id),
            ).fetchone()
            if not rotation:
                raise FleetSecurityError("Device-key rotation request is unknown.")
            if rotation["status"] in ("cancelled", "expired"):
                return _rotation_response(identity, node_id, nonce, now, connection_path,
                    device_key_rotation_cancelled={"rotation_id": rotation_id, "reason": "request_cancelled_or_expired"})
            if rotation["status"] in ("requested", "proof_verified") and int(rotation["expires_at"]) <= now:
                conn.execute(
                    "UPDATE fleet_device_key_rotations SET status='expired' WHERE node_id=? AND rotation_id=?",
                    (node_id, rotation_id),
                )
                return _rotation_response(identity, node_id, nonce, now, connection_path,
                    device_key_rotation_cancelled={"rotation_id": rotation_id, "reason": "rotation_expired"})
            if rotation["status"] not in ("requested", "proof_verified"):
                raise FleetSecurityError("Device-key rotation request is no longer active.")
            if (node["revoked_at"] is not None or node["credential_revoked"] is not None
                    or node["status"] not in ("approved", "online", "offline") or not node["trusted"]):
                raise FleetSecurityError("Only a currently trusted, non-revoked worker can rotate device keys.")
            if cert.not_valid_after_utc.timestamp() <= now:
                raise FleetSecurityError("Renew the expired worker certificate before rotating its device key.")
            old_fp = hashlib.sha256(current_raw).hexdigest()
            if not hmac.compare_digest(old_fp, str(rotation["old_fingerprint"])):
                raise FleetSecurityError("Device-key rotation old-key fingerprint is stale.")
            try:
                new_key = _load_public_key(str(proof["new_public_key_pem"]))
                new_raw = new_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                new_fp = hashlib.sha256(new_raw).hexdigest()
                transcript = {
                    "protocol": "robist-device-key-rotation-proof-v1",
                    "node_id": node_id,
                    "rotation_id": rotation_id,
                    "challenge": str(rotation["challenge"]),
                    "old_fingerprint": old_fp,
                    "new_fingerprint": new_fp,
                }
                current_public_key.verify(
                    base64.b64decode(str(proof["old_signature_b64"]), validate=True), _canonical(transcript)
                )
                new_key.verify(
                    base64.b64decode(str(proof["new_signature_b64"]), validate=True), _canonical(transcript)
                )
            except Exception as exc:
                raise FleetSecurityError("Device-key rotation dual proof failed.") from exc
            if rotation["status"] == "proof_verified":
                commit_expires_at = int(rotation["expires_at"])
                pending_cert_pem = str(node["pending_certificate_pem"] or "")
                pending_serial = str(node["pending_serial_number"] or "")
                pending_expiry = int(node["pending_expires_at"] or 0)
                if (not pending_cert_pem or node["pending_rotation_id"] != rotation_id
                        or str(node["pending_public_key_pem"] or "") != str(proof["new_public_key_pem"])):
                    raise FleetSecurityError("Staged device-key rotation does not match the repeated proof.")
            else:
                pending_cert_pem, pending_serial, pending_expiry = _issue_rotation_certificate(
                    identity, node_id, new_key, now
                )
                conn.execute(
                    """UPDATE fleet_node_credentials SET pending_certificate_pem=?,pending_serial_number=?,
                       pending_issued_at=?,pending_expires_at=?,pending_public_key_pem=?,pending_rotation_id=?
                       WHERE node_id=? AND revoked_at IS NULL""",
                    (pending_cert_pem, pending_serial, now, pending_expiry, str(proof["new_public_key_pem"]), rotation_id, node_id),
                )
                commit_expires_at = now + 7 * 86400
                conn.execute(
                    """UPDATE fleet_device_key_rotations SET status='proof_verified',new_fingerprint=?,
                       certificate_serial=?,expires_at=? WHERE node_id=? AND rotation_id=? AND status='requested'""",
                    (new_fp, pending_serial, commit_expires_at, node_id, rotation_id),
                )
                conn.execute(
                    "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                    (now, node_id, "device_key_rotation_dual_proof_verified", f"rotation_id={rotation_id};new_fingerprint={new_fp}"),
                )
            envelope = {
                "protocol": "robist-device-key-rotation-certificate-v1",
                "node_id": node_id,
                "rotation_id": rotation_id,
                "certificate_pem": pending_cert_pem,
                "serial_number": pending_serial,
                "expires_at": pending_expiry,
                "new_fingerprint": new_fp,
                "commit_expires_at": commit_expires_at,
                "node_ca_certificate_pem": identity["node_ca_certificate_pem"],
            }
            return _rotation_response(identity, node_id, nonce, now, connection_path,
                                      device_key_rotation_certificate=envelope)

        if device_key_rotation_commit is not None:
            rotation_id = str(device_key_rotation_commit.get("rotation_id", ""))
            rotation = conn.execute(
                "SELECT * FROM fleet_device_key_rotations WHERE node_id=? AND rotation_id=?",
                (node_id, rotation_id),
            ).fetchone()
            if not rotation:
                raise FleetSecurityError("Device-key rotation commit does not match a coordinator request.")
            if rotation["status"] == "committed":
                if hashlib.sha256(current_raw).hexdigest() != str(rotation["new_fingerprint"]):
                    raise FleetSecurityError("Committed device-key rotation identity has changed.")
                return _rotation_response(identity, node_id, nonce, now, connection_path,
                    device_key_rotation_committed={"rotation_id": rotation_id, "new_fingerprint": rotation["new_fingerprint"]})
            if rotation["status"] in ("cancelled", "expired"):
                return _rotation_response(identity, node_id, nonce, now, connection_path,
                    device_key_rotation_cancelled={"rotation_id": rotation_id, "reason": "rotation_cancelled_or_expired"})
            if rotation["status"] == "proof_verified" and int(rotation["expires_at"]) <= now:
                conn.execute(
                    "UPDATE fleet_device_key_rotations SET status='expired' WHERE node_id=? AND rotation_id=?",
                    (node_id, rotation_id),
                )
                return _rotation_response(identity, node_id, nonce, now, connection_path,
                    device_key_rotation_cancelled={"rotation_id": rotation_id, "reason": "promotion_window_expired"})
            if (rotation["status"] != "proof_verified" or not pending_cert_matches
                    or node["pending_rotation_id"] != rotation_id or not pending_public_key):
                raise FleetSecurityError("Device-key rotation is not ready for promotion.")
            if node["revoked_at"] is not None or node["credential_revoked"] is not None:
                raise FleetSecurityError("Revocation prevents device-key promotion.")
            if (telemetry is not None or file_result is not None or execution_result is not None
                    or comfyui_result is not None or comfyui_progress is not None
                    or active_execution_job_id or active_comfyui_job_id or agent_version is not None
                    or update_failed_release_id is not None):
                raise FleetSecurityError("Device-key promotion heartbeat must be proof-only.")
            conn.execute(
                "UPDATE fleet_node_public_keys SET public_key_pem=? WHERE node_id=?",
                (str(node["pending_public_key_pem"]), node_id),
            )
            conn.execute(
                """UPDATE fleet_node_credentials SET certificate_pem=pending_certificate_pem,
                   serial_number=pending_serial_number,issued_at=pending_issued_at,expires_at=pending_expires_at,
                   pending_certificate_pem=NULL,pending_serial_number=NULL,pending_issued_at=NULL,
                   pending_expires_at=NULL,pending_public_key_pem=NULL,pending_rotation_id=NULL
                   WHERE node_id=? AND revoked_at IS NULL""", (node_id,)
            )
            conn.execute(
                """UPDATE fleet_device_key_rotations SET status='committed',committed_at=?
                   WHERE node_id=? AND rotation_id=? AND status='proof_verified'""", (now, node_id, rotation_id)
            )
            conn.execute(
                "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                (now, node_id, "device_key_rotation_committed", f"rotation_id={rotation_id};fingerprint={rotation['new_fingerprint']}"),
            )
            return _rotation_response(identity, node_id, nonce, now, connection_path,
                device_key_rotation_committed={"rotation_id": rotation_id, "new_fingerprint": rotation["new_fingerprint"]})

        # Once a cancelled/expired rotation worker has reconnected with the still-active
        # old identity, retire its unused staged certificate before renewal or a new rotation.
        if current_cert_matches and node["pending_rotation_id"]:
            cancelled_rotation = conn.execute(
                """SELECT status FROM fleet_device_key_rotations
                   WHERE node_id=? AND rotation_id=?""",
                (node_id, node["pending_rotation_id"]),
            ).fetchone()
            if cancelled_rotation and cancelled_rotation["status"] in ("cancelled", "expired"):
                conn.execute(
                    """UPDATE fleet_node_credentials SET pending_certificate_pem=NULL,
                       pending_serial_number=NULL,pending_issued_at=NULL,pending_expires_at=NULL,
                       pending_public_key_pem=NULL,pending_rotation_id=NULL
                       WHERE node_id=? AND pending_rotation_id=?""",
                    (node_id, node["pending_rotation_id"]),
                )
                node = conn.execute(
                    """SELECT n.*,c.certificate_pem,c.serial_number,c.expires_at AS credential_expires,
                              c.revoked_at AS credential_revoked,c.pending_certificate_pem,
                              c.pending_serial_number,c.pending_issued_at,c.pending_expires_at,
                              c.pending_public_key_pem,c.pending_rotation_id,k.public_key_pem
                       FROM fleet_nodes n JOIN fleet_node_credentials c ON c.node_id=n.node_id
                       JOIN fleet_node_public_keys k ON k.node_id=n.node_id WHERE n.node_id=?""",
                    (node_id,),
                ).fetchone()
                pending_cert = None
                pending_cert_matches = False

        pending_certificate_presented = bool(
            pending_cert_matches and cert.not_valid_after_utc.timestamp() > now
        )
        credential_expired = bool(
            cert.not_valid_after_utc.timestamp() <= now
            or (current_cert_matches and int(node["credential_expires"]) <= now)
        )
        if (pending_certificate_presented and node["status"] in ("approved", "online", "offline")
                and node["trusted"] and node["revoked_at"] is None and node["credential_revoked"] is None):
            conn.execute(
                """UPDATE fleet_node_credentials
                   SET certificate_pem=pending_certificate_pem,serial_number=pending_serial_number,
                       issued_at=pending_issued_at,expires_at=pending_expires_at,
                       pending_certificate_pem=NULL,pending_serial_number=NULL,
                       pending_issued_at=NULL,pending_expires_at=NULL
                   WHERE node_id=? AND revoked_at IS NULL""",
                (node_id,),
            )
            conn.execute(
                "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                (now, node_id, "worker_certificate_renewal_accepted", f"certificate_serial={node['pending_serial_number']}"),
            )
            credential_expired = False
            node_credential_expires = int(node["pending_expires_at"])
        else:
            node_credential_expires = int(node["credential_expires"])
        if credential_expired and connection_path != "relay":
            raise FleetSecurityError("Expired worker certificates can recover only through the authenticated HTTPS relay.")

        # A revoked worker may make one final authenticated heartbeat solely to
        # receive a coordinator-signed drain command. Never accept its results,
        # update its online state, or dispatch more work on this path.
        if node["status"] == "revoked" or node["revoked_at"] is not None or node["credential_revoked"] is not None:
            pending_control = conn.execute(
                """SELECT request_id,command_type FROM fleet_node_control_requests
                   WHERE node_id=?""",
                (node_id,),
            ).fetchone()
            command_type = str(pending_control["command_type"]) if pending_control else "drain"
            control_command = {
                "type": command_type,
                "reason": "coordinator_authorized_uninstall" if command_type == "remote_uninstall" else "worker_revoked",
                "node_id": node_id,
                "command_id": nonce,
                "request_id": str(pending_control["request_id"]) if pending_control else "",
                "issued_at": now,
            }
            signed_response = {
                "protocol": "robist-fleet-heartbeat-ack-v1",
                "node_id": node_id,
                "nonce": nonce,
                "timestamp": now,
                "status": "revoked",
                "connection_path": connection_path,
                "control_command": control_command,
                "file_task": None,
                "execution_task": None,
                "comfyui_task": None,
            }
            event = "worker_remote_uninstall_command_sent" if command_type == "remote_uninstall" else "worker_revocation_drain_delivered"
            conn.execute(
                "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                (now, node_id, event, f"command_id={nonce};request_id={control_command['request_id']}"),
            )
            if pending_control:
                conn.execute(
                    "UPDATE fleet_node_control_requests SET last_sent_at=? WHERE node_id=?",
                    (now, node_id),
                )
            response_signature = identity["identity_key"].sign(_canonical(signed_response))
            return {
                "signed_response": signed_response,
                "coordinator_signature_b64": base64.b64encode(response_signature).decode("ascii"),
            }

        if node["status"] not in ("approved", "online", "offline") or not node["trusted"]:
            raise FleetSecurityError("Worker is not approved.")
        if node["credential_revoked"] is not None:
            raise FleetSecurityError("Worker credential has been revoked.")

        # Expired credentials may recover only through relay, with the exact
        # registered certificate and a fresh device-key proof. Do not ingest
        # telemetry/results or dispatch work until the replacement is installed.
        if credential_expired:
            renewal = _issue_worker_certificate(conn, identity, node_id, public_key, now)
            signed_response = {
                "protocol": "robist-fleet-heartbeat-ack-v1",
                "node_id": node_id,
                "nonce": nonce,
                "timestamp": now,
                "status": "approved",
                "connection_path": connection_path,
                "certificate_renewal": renewal,
                "file_task": None,
                "execution_task": None,
                "comfyui_task": None,
            }
            response_signature = identity["identity_key"].sign(_canonical(signed_response))
            return {
                "signed_response": signed_response,
                "coordinator_signature_b64": base64.b64encode(response_signature).decode("ascii"),
            }

        changed = node["status"] != "online" or node["connection_path"] != connection_path
        if clean_telemetry is not None:
            conn.execute(
                """UPDATE fleet_nodes SET status='online',connection_path=?,last_seen_at=?,
                   telemetry_json=?,telemetry_at=?,agent_version=COALESCE(?,agent_version) WHERE node_id=?""",
                (connection_path, now, json.dumps(clean_telemetry, separators=(",", ":")),
                 clean_telemetry["collected_at"], clean_agent_version, node_id),
            )
        else:
            conn.execute(
                """UPDATE fleet_nodes SET status='online',connection_path=?,last_seen_at=?,
                   agent_version=COALESCE(?,agent_version) WHERE node_id=?""",
                (connection_path, now, clean_agent_version, node_id),
            )
        if changed:
            conn.execute(
                "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                (now, node_id, "worker_connected", f"authenticated {connection_path} heartbeat"),
            )

    if update_failed_release_id is not None:
        from . import fleet_updates
        try:
            fleet_updates.mark_update_failed(
                db_path, node_id, update_failed_release_id,
                "Worker rejected or failed to stage the signed update package.",
            )
        except fleet_updates.FleetUpdateError as exc:
            raise FleetSecurityError("Worker reported a failure for an invalid or untargeted update release.") from exc
    if file_result is not None:
        from . import fleet_file_ops
        fleet_file_ops.accept_result(db_path, node_id, file_result)
    if execution_result is not None:
        from . import fleet_execution
        fleet_execution.accept_result(db_path, node_id, execution_result)
    from . import fleet_file_ops, fleet_execution, fleet_comfyui
    if comfyui_progress is not None:
        fleet_comfyui.accept_progress(db_path, node_id, comfyui_progress)
    if comfyui_result is not None:
        fleet_comfyui.accept_result(db_path, node_id, comfyui_result)
    file_task = None
    execution_task = None
    comfyui_task = None
    cancel_execution_job_id = None
    cancel_comfyui_job_id = None
    if active_execution_job_id:
        cancel_execution_job_id = fleet_execution.get_cancel_request(db_path, node_id, active_execution_job_id)
    if active_comfyui_job_id:
        cancel_comfyui_job_id = fleet_comfyui.get_cancel_request(db_path, node_id, active_comfyui_job_id)
    update_offer = None
    rotation_offer = None
    if not active_execution_job_id and not active_comfyui_job_id:
        from . import fleet_updates
        current_version = clean_agent_version or str(node["agent_version"] or "0.0.0")
        if clean_agent_version is not None:
            update_offer = fleet_updates.get_update_offer(db_path, node_id, current_version)
        if (update_offer is None and file_result is None and execution_result is None
                and comfyui_result is None and comfyui_progress is None
                and node_credential_expires - now > 30 * 24 * 60 * 60
                and not node["pending_certificate_pem"]):
            with _db(db_path) as conn:
                rotation_offer = conn.execute(
                    """SELECT rotation_id,challenge,expires_at,old_fingerprint FROM fleet_device_key_rotations
                       WHERE node_id=? AND status='requested' AND expires_at>? ORDER BY requested_at DESC LIMIT 1""",
                    (node_id, now),
                ).fetchone()
        if update_offer is None and rotation_offer is None:
            file_task = fleet_file_ops.claim_next_task(db_path, identity_dir, node_id)
            if file_task is None:
                execution_task = fleet_execution.claim_next_task(db_path, identity_dir, node_id)
            if file_task is None and execution_task is None:
                comfyui_task = fleet_comfyui.claim_next_task(db_path, identity_dir, node_id)
    certificate_renewal = None
    pending_renewal = bool(
        node["pending_certificate_pem"] and int(node["pending_expires_at"] or 0) > now
        and not pending_certificate_presented
    )
    renewal_safe_idle = (
        not active_execution_job_id and not active_comfyui_job_id
        and file_result is None and execution_result is None and comfyui_result is None
    )
    if renewal_safe_idle and (pending_renewal or node_credential_expires - now <= 30 * 24 * 60 * 60):
        with _db(db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            certificate_renewal = _issue_worker_certificate(conn, identity, node_id, public_key, now)

    signed_response = {
        "protocol": "robist-fleet-heartbeat-ack-v1",
        "node_id": node_id,
        "nonce": nonce,
        "timestamp": now,
        "status": "approved",
        "connection_path": connection_path,
        "file_task": file_task,
        "execution_task": execution_task,
        "cancel_execution_job_id": cancel_execution_job_id,
        "comfyui_task": comfyui_task,
        "cancel_comfyui_job_id": cancel_comfyui_job_id,
        "update_offer": update_offer,
    }
    if certificate_renewal is not None:
        signed_response["certificate_renewal"] = certificate_renewal
    if rotation_offer:
        signed_response["device_key_rotation_request"] = {
            "protocol": "robist-device-key-rotation-request-v1", "node_id": node_id,
            "rotation_id": rotation_offer["rotation_id"], "challenge": rotation_offer["challenge"],
            "expires_at": int(rotation_offer["expires_at"]), "old_fingerprint": rotation_offer["old_fingerprint"],
        }
    signature = identity["identity_key"].sign(_canonical(signed_response))
    return {
        "signed_response": signed_response,
        "coordinator_signature_b64": base64.b64encode(signature).decode("ascii"),
    }


def get_node_credential_status(db_path: Path, node_id: str) -> dict[str, Any]:
    """Return non-secret worker certificate lifecycle metadata for the main dashboard."""
    ensure_security_schema(db_path)
    with _db(db_path) as conn:
        row = conn.execute(
            """SELECT issued_at,expires_at,revoked_at,pending_issued_at,pending_expires_at
               FROM fleet_node_credentials WHERE node_id=?""",
            (str(node_id).strip(),),
        ).fetchone()
    now = int(time.time())
    if not row:
        return {"status": "missing", "expires_at": None, "days_remaining": None, "renewal_pending": False}
    expires_at = int(row["expires_at"] or 0)
    days_remaining = int((expires_at - now) // 86400) if expires_at else None
    if row["revoked_at"] is not None:
        status = "revoked"
    elif not expires_at or expires_at <= now:
        status = "expired"
    elif days_remaining is not None and days_remaining <= 30:
        status = "expiring"
    else:
        status = "valid"
    pending_expires_at = int(row["pending_expires_at"] or 0)
    return {
        "status": status,
        "expires_at": expires_at or None,
        "days_remaining": days_remaining,
        "renewal_pending": bool(row["pending_issued_at"] and pending_expires_at > now),
        "pending_expires_at": pending_expires_at or None,
    }


def ensure_transport_certificate(db_path: Path, identity_dir: Path) -> dict[str, str]:
    """Create/load a coordinator TLS server certificate signed by the fleet Node CA."""
    identity = ensure_identity(db_path, identity_dir)
    key_path = identity_dir / "coordinator_transport_key.dpapi"
    cert_path = identity_dir / "coordinator_transport_certificate.pem"
    key = _load_or_create_key(key_path)
    if cert_path.exists():
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        cert_pub = cert.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        key_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if cert_pub != key_pub:
            raise FleetSecurityError("Coordinator transport key does not match its certificate.")
    else:
        now = _utc_now()
        names: list[x509.GeneralName] = [
            x509.UniformResourceIdentifier(f"urn:robist:coordinator:{identity['coordinator_id']}"),
            x509.DNSName(socket.gethostname()),
            x509.DNSName("localhost"),
        ]
        try:
            for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
                parsed = ipaddress.ip_address(ip)
                if not parsed.is_loopback:
                    names.append(x509.IPAddress(parsed))
        except Exception:
            pass
        ca_cert = x509.load_pem_x509_certificate(identity["node_ca_certificate_pem"].encode("ascii"))
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Robist Coordinator {identity['coordinator_id'][:32]}")]))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(identity["node_ca_key"].public_key()), critical=False)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(identity["node_ca_key"], algorithm=None)
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return {
        "certificate_path": str(cert_path),
        "key_path": str(key_path),
        "node_ca_certificate_pem": identity["node_ca_certificate_pem"],
        "coordinator_id": identity["coordinator_id"],
    }
