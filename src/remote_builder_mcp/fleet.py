"""Main-node fleet registry primitives.

The main MCP is also a local worker. Authenticated secondary workers update
their connectivity and bounded telemetry through the coordinator's transport
and security layers; this module owns the authoritative registry views.
"""
from __future__ import annotations

import json
import os
import platform
import socket
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _db(db_path: Path):
    from contextlib import contextmanager

    @contextmanager
    def managed():
        conn = _connect(db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    return managed()


def _hardware_snapshot() -> dict[str, Any]:
    data: dict[str, Any] = {
        "cpu_count": os.cpu_count() or 0,
        "memory_total_bytes": None,
        "gpu": [],
    }
    try:
        import psutil  # type: ignore
        data["memory_total_bytes"] = int(psutil.virtual_memory().total)
    except Exception:
        pass
    # GPU inventory is best-effort and must never make the local node unavailable.
    try:
        import subprocess
        proc = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=3, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = [part.strip() for part in line.split(",", 1)]
                if parts and parts[0]:
                    data["gpu"].append({
                        "name": parts[0],
                        "memory_total_mib": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None,
                    })
    except Exception:
        pass
    return data


def ensure_schema(db_path: Path) -> None:
    with _db(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS fleet_settings (
                setting_name TEXT PRIMARY KEY,
                setting_value TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS fleet_nodes (
                node_id TEXT PRIMARY KEY,
                nickname TEXT NOT NULL,
                hostname TEXT NOT NULL,
                node_type TEXT NOT NULL DEFAULT 'worker',
                platform TEXT NOT NULL DEFAULT '',
                agent_version TEXT NOT NULL DEFAULT '',
                public_key_fingerprint TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                connection_path TEXT NOT NULL DEFAULT '',
                capabilities_json TEXT NOT NULL DEFAULT '[]',
                hardware_json TEXT NOT NULL DEFAULT '{}',
                policy_json TEXT NOT NULL DEFAULT '{}',
                trusted INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                revoked_at INTEGER,
                UNIQUE(nickname)
            );
            CREATE INDEX IF NOT EXISTS idx_fleet_nodes_status
                ON fleet_nodes(status, last_seen_at DESC);
            CREATE TABLE IF NOT EXISTS fleet_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                node_id TEXT NOT NULL,
                event TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_fleet_events_node
                ON fleet_events(node_id, ts DESC);
            """
        )
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(fleet_nodes)")}
        if "telemetry_json" not in columns:
            conn.execute("ALTER TABLE fleet_nodes ADD COLUMN telemetry_json TEXT NOT NULL DEFAULT '{}'")
        if "telemetry_at" not in columns:
            conn.execute("ALTER TABLE fleet_nodes ADD COLUMN telemetry_at INTEGER")


def ensure_local_node(db_path: Path, repo_root: Path) -> dict[str, Any]:
    ensure_schema(db_path)
    now = int(time.time())
    hostname = socket.gethostname()
    hardware = _hardware_snapshot()
    capabilities = [
        "health", "file_read", "file_write", "command_execution",
        "pytest", "desktop_control", "local_workspace",
    ]
    with _db(db_path) as conn:
        row = conn.execute(
            "SELECT setting_value FROM fleet_settings WHERE setting_name='local_node_id'"
        ).fetchone()
        node_id = str(row["setting_value"]) if row else str(uuid.uuid4())
        conn.execute(
            "INSERT OR IGNORE INTO fleet_settings(setting_name,setting_value,updated_at) VALUES('local_node_id',?,?)",
            (node_id, now),
        )
        conn.execute(
            """
            INSERT INTO fleet_nodes(
                node_id,nickname,hostname,node_type,platform,agent_version,status,
                connection_path,capabilities_json,hardware_json,policy_json,trusted,
                created_at,last_seen_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(node_id) DO UPDATE SET
                hostname=excluded.hostname, platform=excluded.platform,
                status='online', connection_path='local',
                capabilities_json=excluded.capabilities_json,
                hardware_json=excluded.hardware_json, last_seen_at=excluded.last_seen_at
            """,
            (
                node_id, "main-node", hostname, "main",
                f"{platform.system()} {platform.release()}", "1.0.0",
                "online", "local", json.dumps(capabilities), json.dumps(hardware),
                json.dumps({"local_execution": True, "workspace_approval_required": True}),
                1, now, now,
            ),
        )
        conn.execute(
            "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
            (now, node_id, "main_node_heartbeat", str(repo_root)),
        )
        row = conn.execute("SELECT * FROM fleet_nodes WHERE node_id=?", (node_id,)).fetchone()
        return _row_dict(row)


def _row_dict(row: sqlite3.Row) -> dict[str, Any]:
    result = dict(row)
    for field in ("capabilities_json", "hardware_json", "policy_json", "telemetry_json"):
        try:
            result[field.removesuffix("_json")] = json.loads(result.pop(field))
        except (TypeError, ValueError):
            result[field.removesuffix("_json")] = {}
    result["trusted"] = bool(result["trusted"])
    return result


def list_nodes(db_path: Path) -> list[dict[str, Any]]:
    ensure_schema(db_path)
    with _db(db_path) as conn:
        now = int(time.time())
        stale = conn.execute(
            "SELECT node_id FROM fleet_nodes WHERE node_type='worker' AND status='online' AND last_seen_at < ?",
            (now - 45,),
        ).fetchall()
        for item in stale:
            conn.execute(
                "UPDATE fleet_nodes SET status='offline',connection_path='' WHERE node_id=? AND status='online'",
                (item["node_id"],),
            )
            conn.execute(
                "INSERT INTO fleet_events(ts,node_id,event,detail) VALUES(?,?,?,?)",
                (now, item["node_id"], "worker_disconnected", "heartbeat timeout"),
            )
        rows = conn.execute(
            "SELECT * FROM fleet_nodes ORDER BY CASE node_type WHEN 'main' THEN 0 ELSE 1 END, nickname"
        ).fetchall()
        return [_row_dict(row) for row in rows]


def get_node(db_path: Path, node_id: str) -> dict[str, Any]:
    ensure_schema(db_path)
    with _db(db_path) as conn:
        row = conn.execute("SELECT * FROM fleet_nodes WHERE node_id=?", (node_id.strip(),)).fetchone()
    if not row:
        raise ValueError(f"Unknown node_id: {node_id}")
    return _row_dict(row)


def get_fleet_telemetry(db_path: Path, node_id: str | None = None) -> dict[str, Any]:
    """Return coordinator-stored telemetry, never querying workers directly."""
    nodes = [get_node(db_path, node_id)] if node_id else list_nodes(db_path)
    now = int(time.time())
    results = []
    for node in nodes:
        observed_at = node.get("telemetry_at")
        results.append({
            "node_id": node["node_id"],
            "nickname": node["nickname"],
            "hostname": node["hostname"],
            "status": node["status"],
            "connection_path": node["connection_path"],
            "telemetry_at": observed_at,
            "telemetry_age_seconds": max(0, now - int(observed_at)) if observed_at else None,
            "fresh": bool(observed_at and now - int(observed_at) <= 60),
            "hardware_inventory": node.get("hardware") or {},
            "telemetry": node.get("telemetry") or {},
        })
    return {"generated_at": now, "nodes": results}


def local_health_check(db_path: Path, workspace_root: Path | None = None) -> dict[str, Any]:
    node = ensure_local_node(db_path, Path.cwd())
    workspace_ok = bool(workspace_root and workspace_root.is_dir())
    transport_ready = False
    try:
        with socket.create_connection(("127.0.0.1", 8766), timeout=0.25):
            transport_ready = True
    except OSError:
        pass
    checks = {
        "database": db_path.exists(),
        "workspace_root": workspace_ok,
        "main_worker": True,
        "remote_transport": transport_ready,
        "remote_execution": False,
    }
    return {
        "healthy": all(checks[name] for name in ("database", "workspace_root", "main_worker")),
        "node_id": node["node_id"],
        "nickname": node["nickname"],
        "hostname": node["hostname"],
        "status": node["status"],
        "checked_at": int(time.time()),
        "checks": checks,
        "note": (
            "Main-node local execution is available. Authenticated worker transport is listening; "
            "remote execution remains disabled."
            if transport_ready else
            "Main-node local execution is available. Authenticated worker transport is not listening."
        ),
        "hardware": node["hardware"],
    }
