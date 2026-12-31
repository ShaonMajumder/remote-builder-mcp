from __future__ import annotations

import json
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import fleet_security


class FleetUpdateError(ValueError):
    pass


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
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


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def ensure_schema(db_path: Path) -> None:
    with _db(db_path) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS fleet_agent_releases (
            release_id TEXT PRIMARY KEY,
            version TEXT NOT NULL UNIQUE,
            manifest_json TEXT NOT NULL,
            signature_b64 TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            created_by TEXT NOT NULL,
            revoked_at INTEGER
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_fleet_agent_releases_active ON fleet_agent_releases(revoked_at, created_at DESC)")
        conn.execute("""CREATE TABLE IF NOT EXISTS fleet_agent_update_failures (
            node_id TEXT NOT NULL,
            release_id TEXT NOT NULL,
            failed_at INTEGER NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(node_id,release_id)
        )""")


def _numeric_version(value: str) -> tuple[int, int, int]:
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)", value)
    if not match:
        raise FleetUpdateError("Version is malformed.")
    return tuple(int(part) for part in match.groups())


def publish_release(db_path: Path, identity_dir: Path, *, version: str, package_url: str,
                    package_sha256: str, package_size_bytes: int, target_node_ids: list[str],
                    session_id: str, release_notes: str = "") -> dict[str, Any]:
    ensure_schema(db_path)
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", str(version or "")):
        raise FleetUpdateError("Version must use semantic version format, e.g. 1.2.3.")
    with _db(db_path) as conn:
        latest = conn.execute(
            "SELECT version FROM fleet_agent_releases ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
    if latest and _numeric_version(str(version)) <= _numeric_version(str(latest["version"])):
        raise FleetUpdateError("Agent update versions must increase monotonically; downgrades are not publishable.")
    parsed = urlsplit(str(package_url or ""))
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise FleetUpdateError("Package URL must be HTTPS without embedded credentials or fragments.")
    digest = str(package_sha256 or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise FleetUpdateError("A valid SHA-256 digest is required.")
    if isinstance(package_size_bytes, bool) or not isinstance(package_size_bytes, int) or not 1 <= package_size_bytes <= 250 * 1024 * 1024:
        raise FleetUpdateError("Package size must be between 1 byte and 250 MiB.")
    if not isinstance(target_node_ids, list) or not target_node_ids or len(target_node_ids) > 100:
        raise FleetUpdateError("Select between 1 and 100 target worker nodes for staged rollout.")
    targets = sorted(set(str(item).strip() for item in target_node_ids))
    if len(targets) != len(target_node_ids) or any(not item or len(item) > 128 for item in targets):
        raise FleetUpdateError("Target node IDs must be unique non-empty identifiers.")
    if not str(session_id or "").strip() or len(str(session_id)) > 256:
        raise FleetUpdateError("A valid MCP session ID is required.")
    notes = str(release_notes or "").strip()
    if len(notes) > 1000:
        raise FleetUpdateError("Release notes are limited to 1000 characters.")
    with _db(db_path) as conn:
        for node_id in targets:
            row = conn.execute("SELECT node_type,status,revoked_at FROM fleet_nodes WHERE node_id=?", (node_id,)).fetchone()
            if not row or row["node_type"] != "worker" or row["status"] == "revoked" or row["revoked_at"] is not None:
                raise FleetUpdateError(f"Target {node_id} is not an active secondary worker.")
    now = int(time.time())
    release_id = "far_" + uuid.uuid4().hex
    manifest = {
        "protocol": "robist-agent-update-v1", "release_id": release_id,
        "version": str(version), "package_url": str(package_url),
        "package_sha256": digest, "package_size_bytes": package_size_bytes,
        "target_node_ids": targets, "created_at": now, "release_notes": notes,
    }
    identity = fleet_security.ensure_identity(db_path, identity_dir)
    import base64
    signature = base64.b64encode(identity["identity_key"].sign(_canonical(manifest))).decode("ascii")
    with _db(db_path) as conn:
        try:
            conn.execute(
                "INSERT INTO fleet_agent_releases(release_id,version,manifest_json,signature_b64,created_at,created_by) VALUES(?,?,?,?,?,?)",
                (release_id, str(version), json.dumps(manifest, separators=(",", ":")), signature, now, str(session_id)),
            )
        except sqlite3.IntegrityError as exc:
            raise FleetUpdateError("An agent release with this version already exists.") from exc
    return {"release_id": release_id, "version": str(version), "target_node_ids": targets,
            "package_sha256": digest, "package_size_bytes": package_size_bytes, "status": "published"}


def get_update_offer(db_path: Path, node_id: str, current_version: str) -> dict[str, Any] | None:
    ensure_schema(db_path)
    with _db(db_path) as conn:
        rows = conn.execute(
            "SELECT manifest_json,signature_b64 FROM fleet_agent_releases WHERE revoked_at IS NULL ORDER BY created_at DESC LIMIT 20"
        ).fetchall()
    for row in rows:
        manifest = json.loads(row["manifest_json"])
        if node_id not in manifest.get("target_node_ids", []):
            continue
        if manifest.get("version") == current_version:
            return None
        with _db(db_path) as conn:
            failed = conn.execute(
                "SELECT 1 FROM fleet_agent_update_failures WHERE node_id=? AND release_id=?",
                (node_id, manifest["release_id"]),
            ).fetchone()
        # Never fall back to an older targeted release after a newer release
        # failed; that could turn staged rollout into an unintended downgrade.
        return None if failed else {"manifest": manifest, "signature_b64": row["signature_b64"]}
    return None


def mark_update_failed(db_path: Path, node_id: str, release_id: str, reason: str = "") -> dict[str, Any]:
    ensure_schema(db_path)
    with _db(db_path) as conn:
        row = conn.execute(
            "SELECT manifest_json FROM fleet_agent_releases WHERE release_id=?",
            (str(release_id),),
        ).fetchone()
        if not row:
            raise FleetUpdateError("Unknown or revoked agent release.")
        manifest = json.loads(row["manifest_json"])
        if node_id not in manifest.get("target_node_ids", []):
            raise FleetUpdateError("Worker is not a target of this release.")
        now = int(time.time())
        conn.execute(
            """INSERT INTO fleet_agent_update_failures(node_id,release_id,failed_at,reason)
               VALUES(?,?,?,?) ON CONFLICT(node_id,release_id)
               DO UPDATE SET failed_at=excluded.failed_at,reason=excluded.reason""",
            (node_id, str(release_id), now, str(reason or "")[:500]),
        )
    return {"node_id": node_id, "release_id": str(release_id), "status": "failed", "failed_at": now}


def revoke_release(db_path: Path, release_id: str) -> dict[str, Any]:
    ensure_schema(db_path)
    now = int(time.time())
    with _db(db_path) as conn:
        changed = conn.execute(
            "UPDATE fleet_agent_releases SET revoked_at=? WHERE release_id=? AND revoked_at IS NULL",
            (now, str(release_id)),
        ).rowcount
    if not changed:
        raise FleetUpdateError("Unknown or already revoked agent release.")
    return {"release_id": str(release_id), "status": "revoked", "revoked_at": now}
