from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_PACKAGE_BYTES = 250 * 1024 * 1024
MAX_EXECUTABLE_BYTES = 300 * 1024 * 1024


class _HTTPSOnlyRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise UpdateError("Update download redirects must remain HTTPS.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class UpdateError(RuntimeError):
    pass


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _validate_manifest(bundle: dict, node_id: str, coordinator_certificate: x509.Certificate) -> dict:
    if not isinstance(bundle, dict) or not isinstance(bundle.get("manifest"), dict):
        raise UpdateError("Signed update manifest is missing.")
    manifest = bundle["manifest"]
    signature = base64.b64decode(str(bundle.get("signature_b64", "")), validate=True)
    public_key = coordinator_certificate.public_key()
    if not isinstance(public_key, Ed25519PublicKey):
        raise UpdateError("Coordinator update signing key is unsupported.")
    try:
        public_key.verify(signature, _canonical(manifest))
    except Exception as exc:
        raise UpdateError("Update manifest coordinator signature is invalid.") from exc
    if manifest.get("protocol") != "robist-agent-update-v1":
        raise UpdateError("Unsupported agent update protocol.")
    targets = manifest.get("target_node_ids")
    if not isinstance(targets, list) or node_id not in targets:
        raise UpdateError("This update is not assigned to this worker.")
    version = str(manifest.get("version", ""))
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", version):
        raise UpdateError("Update version is malformed.")
    package_url = str(manifest.get("package_url", ""))
    parsed = urlsplit(package_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise UpdateError("Update package URL must be a public HTTPS URL without embedded credentials or fragments.")
    digest = str(manifest.get("package_sha256", "")).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise UpdateError("Update package SHA-256 is malformed.")
    size = manifest.get("package_size_bytes")
    if isinstance(size, bool) or not isinstance(size, int) or size < 1 or size > MAX_PACKAGE_BYTES:
        raise UpdateError("Update package size is outside the permitted limit.")
    if not isinstance(manifest.get("release_id"), str) or not re.fullmatch(r"far_[0-9a-f]{32}", manifest["release_id"]):
        raise UpdateError("Update release identifier is malformed.")
    return manifest


def _download(manifest: dict, destination: Path) -> None:
    request = urllib.request.Request(
        manifest["package_url"], headers={"User-Agent": "Robist-Node-Agent-Updater/1"}
    )
    digest = hashlib.sha256()
    total = 0
    temporary = destination.with_suffix(destination.suffix + ".part")
    try:
        opener = urllib.request.build_opener(_HTTPSOnlyRedirectHandler())
        with opener.open(request, timeout=45) as response, temporary.open("wb") as output:
            length = response.headers.get("Content-Length")
            if length and int(length) != manifest["package_size_bytes"]:
                raise UpdateError("Update package Content-Length does not match the signed manifest.")
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > manifest["package_size_bytes"] or total > MAX_PACKAGE_BYTES:
                    raise UpdateError("Update package exceeded its signed size limit.")
                digest.update(chunk)
                output.write(chunk)
        if total != manifest["package_size_bytes"] or digest.hexdigest() != manifest["package_sha256"]:
            raise UpdateError("Update package size or SHA-256 does not match the signed manifest.")
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def stage_and_launch_update(bundle: dict, node_id: str, coordinator_certificate: x509.Certificate,
                             state_dir: Path) -> dict:
    manifest = _validate_manifest(bundle, node_id, coordinator_certificate)
    current_version = installed_version(state_dir)
    if current_version == manifest["version"]:
        return {"status": "already_current", "version": current_version}
    root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Robist" / "NodeAgent"
    updater = root / "apply_update.ps1"
    if not updater.is_file():
        raise UpdateError("Installed updater helper is missing; reinstall the signed agent package before updating.")
    stage_root = Path(state_dir) / "updates" / manifest["release_id"]
    stage_root.mkdir(parents=True, exist_ok=True)
    package = stage_root / "agent-update.zip"
    _download(manifest, package)
    staged_exe = stage_root / "RobistNodeAgent.exe"
    try:
        with zipfile.ZipFile(package, "r") as archive:
            entries = archive.infolist()
            if len(entries) != 1 or entries[0].filename != "RobistNodeAgent.exe" or entries[0].is_dir():
                raise UpdateError("Update archive must contain exactly RobistNodeAgent.exe.")
            info = entries[0]
            if info.file_size < 1024 * 1024 or info.file_size > MAX_EXECUTABLE_BYTES:
                raise UpdateError("Updated agent executable size is outside the permitted limit.")
            with archive.open(info, "r") as source, staged_exe.open("xb") as output:
                copied = 0
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > MAX_EXECUTABLE_BYTES:
                        raise UpdateError("Extracted executable exceeded its size limit.")
                    output.write(chunk)
        with staged_exe.open("rb") as stream:
            if stream.read(2) != b"MZ":
                raise UpdateError("Update archive does not contain a Windows executable.")
        command = [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(updater), "-ParentPid", str(os.getpid()), "-InstallRoot", str(root),
            "-StagedExe", str(staged_exe), "-StateRoot", str(state_dir), "-Version", manifest["version"],
            "-ReleaseId", manifest["release_id"],
        ]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(command, close_fds=True, creationflags=flags)
        return {"status": "staged", "version": manifest["version"], "release_id": manifest["release_id"]}
    except Exception:
        shutil.rmtree(stage_root, ignore_errors=True)
        raise


def installed_version(state_dir: Path) -> str:
    path = Path(state_dir) / "agent-version.txt"
    try:
        value = path.read_text(encoding="ascii").strip()
        return value if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", value) else "0.0.0"
    except OSError:
        return "0.0.0"
