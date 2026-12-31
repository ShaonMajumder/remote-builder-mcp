"""Main-PC authenticated LAN worker transport (TLS 1.3 mTLS, heartbeat only)."""
from __future__ import annotations

import json
import logging
import socket
import ssl
import tempfile
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import fleet_security

log = logging.getLogger("remote_builder_mcp.fleet_transport")
SERVICE_TYPE = "_robist-builder._tcp.local."
PORT = 8766
_MAX_LINE = 3 * 1024 * 1024


def _server_context(db_path: Path, identity_dir: Path) -> ssl.SSLContext:
    material = fleet_security.ensure_transport_certificate(db_path, identity_dir)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cadata=material["node_ca_certificate_pem"])
    key_raw = fleet_security._dpapi(Path(material["key_path"]).read_bytes(), protect=False)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    private_key = Ed25519PrivateKey.from_private_bytes(key_raw)
    pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(prefix="robist-coordinator-", suffix=".pem", delete=False) as handle:
            temp_path = Path(handle.name)
            handle.write(pem)
        context.load_cert_chain(material["certificate_path"], str(temp_path))
    finally:
        if temp_path:
            temp_path.unlink(missing_ok=True)
    return context


def _client_node_id(peer_der: bytes) -> tuple[str, str]:
    cert = x509.load_der_x509_certificate(peer_der)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    values = san.get_values_for_type(x509.UniformResourceIdentifier)
    prefix = "urn:robist:node:"
    node_id = next((value[len(prefix):] for value in values if value.startswith(prefix)), "")
    if not node_id:
        raise ValueError("Worker certificate has no node identity URI.")
    return node_id, cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _serve_client(raw: socket.socket, context: ssl.SSLContext, db_path: Path, identity_dir: Path) -> None:
    try:
        with context.wrap_socket(raw, server_side=True) as client:
            peer = client.getpeercert(binary_form=True)
            if not peer:
                return
            node_id, cert_pem = _client_node_id(peer)
            reader = client.makefile("rb")
            writer = client.makefile("wb")
            while True:
                line = reader.readline(_MAX_LINE + 1)
                if not line or len(line) > _MAX_LINE:
                    return
                try:
                    payload = json.loads(line.decode("utf-8"))
                    result = fleet_security.verify_worker_heartbeat(
                        db_path, identity_dir, node_id,
                        int(payload["timestamp"]), str(payload["nonce"]),
                        cert_pem, str(payload["signature_b64"]), connection_path="lan",
                        telemetry=payload.get("telemetry"),
                        file_result=payload.get("file_result"),
                        execution_result=payload.get("execution_result"),
                        active_execution_job_id=payload.get("active_execution_job_id"),
                        comfyui_result=payload.get("comfyui_result"),
                        active_comfyui_job_id=payload.get("active_comfyui_job_id"),
                        comfyui_progress=payload.get("comfyui_progress"),
                        agent_version=payload.get("agent_version"),
                        update_failed_release_id=payload.get("update_failed_release_id"),
                        device_key_rotation_proof=payload.get("device_key_rotation_proof"),
                        device_key_rotation_commit=payload.get("device_key_rotation_commit"),
                        device_key_rotation_abort=payload.get("device_key_rotation_abort"),
                    )
                    writer.write(json.dumps(result, separators=(",", ":")).encode("utf-8") + b"\n")
                    writer.flush()
                except Exception as exc:
                    log.warning("Rejected worker transport message for %s: %s", node_id, exc)
                    return
    except (ssl.SSLError, OSError, ValueError) as exc:
        log.info("Worker transport session closed: %s", exc)


def _advertise(coordinator_id: str, port: int):
    from zeroconf import IPVersion, ServiceInfo, Zeroconf
    addresses = []
    for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET, socket.SOCK_STREAM):
        ip = item[4][0]
        if not ip.startswith("127.") and ip not in ("0.0.0.0",):
            packed = socket.inet_aton(ip)
            if packed not in addresses:
                addresses.append(packed)
    if not addresses:
        return None, None
    zc = Zeroconf(ip_version=IPVersion.V4Only)
    info = ServiceInfo(
        SERVICE_TYPE,
        f"Robist-{coordinator_id[:8]}.{SERVICE_TYPE}",
        addresses=addresses,
        port=port,
        properties={"coordinator_id": coordinator_id, "protocol": "robist-fleet-v1"},
        server=f"{socket.gethostname().lower()}.local.",
    )
    zc.register_service(info)
    return zc, info


def start_transport(db_path: Path, identity_dir: Path, host: str = "0.0.0.0", port: int = PORT) -> threading.Thread:
    context = _server_context(db_path, identity_dir)
    identity = fleet_security.ensure_identity(db_path, identity_dir)

    def run() -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(16)
        server.settimeout(1.0)
        advertised = None
        try:
            try:
                advertised = _advertise(identity["coordinator_id"], port)
            except Exception as exc:
                log.warning("mDNS advertisement unavailable; relay remains available: %s", exc)
            log.info("Fleet TLS 1.3 mTLS listener active on %s:%s", host, port)
            while True:
                try:
                    raw, _address = server.accept()
                except socket.timeout:
                    continue
                threading.Thread(
                    target=_serve_client, args=(raw, context, db_path, identity_dir), daemon=True
                ).start()
        finally:
            server.close()
            if advertised and advertised[0]:
                zc, info = advertised
                zc.unregister_service(info)
                zc.close()

    thread = threading.Thread(target=run, name="RobistFleetTLS", daemon=True)
    thread.start()
    return thread
