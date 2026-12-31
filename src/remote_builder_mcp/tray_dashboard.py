import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from PIL import Image, ImageDraw
import pystray

try:
    from remote_builder_mcp import fleet, fleet_security
except ImportError:  # direct script execution from the package directory
    import fleet  # type: ignore[no-redef]
    import fleet_security  # type: ignore[no-redef]


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def _resolve_repo_root() -> Path:
    here = Path(__file__).resolve()
    for candidate in (here.parent, *here.parents):
        if (candidate / "server.py").exists() or (candidate / "scripts" / "start-mcp.bat").exists():
            return candidate
    return here.parents[2] if len(here.parents) >= 3 else here.parent


BASE_DIR = Path(os.environ.get("BUILDER_MCP_DIR") or _resolve_repo_root()).resolve()
_load_dotenv(BASE_DIR / ".env")

HOST = (os.environ.get("BUILDER_MCP_HOST") or "127.0.0.1").strip()
PORT = int(os.environ.get("BUILDER_MCP_PORT") or "8000")
HEALTH_URL = f"http://{HOST}:{PORT}/healthz"

DB_RAW = os.environ.get("BUILDER_DB_PATH", str(BASE_DIR / "logs" / "builder_guard.db")).strip()
DB_PATH = Path(DB_RAW) if Path(DB_RAW).is_absolute() else (BASE_DIR / DB_RAW)
DB_PATH = DB_PATH.resolve()

WS_RAW = os.environ.get("BUILDER_WORKSPACE_ROOT", str(BASE_DIR / "workspaces")).strip()
WS_ROOT = Path(WS_RAW) if Path(WS_RAW).is_absolute() else (BASE_DIR / WS_RAW)
WS_ROOT = WS_ROOT.resolve()

LEGACY_JSON = Path(
    os.environ.get("BUILDER_APPROVALS_PATH", str(BASE_DIR / "logs" / "approved_workspaces.json"))
).resolve()


def _connect_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS workspace_approvals (
            approval_id   TEXT PRIMARY KEY,
            rel_path      TEXT NOT NULL,
            resolved_path TEXT NOT NULL,
            session_id    TEXT NOT NULL DEFAULT '',
            allow_write   INTEGER NOT NULL DEFAULT 0,
            created_at    INTEGER NOT NULL,
            expires_at    INTEGER NOT NULL,
            revoked       INTEGER NOT NULL DEFAULT 0,
            revoked_at    INTEGER
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          INTEGER NOT NULL,
            tool        TEXT NOT NULL,
            decision    TEXT NOT NULL,
            target_path TEXT NOT NULL,
            approval_id TEXT NOT NULL DEFAULT '',
            session_id  TEXT NOT NULL DEFAULT '',
            detail      TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS guard_settings (
            key        TEXT PRIMARY KEY,
            value      TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO guard_settings(key, value, updated_at) VALUES ('write_lock', '0', 0);
        """
    )
    return conn


def _make_icon_image(color: str) -> Image.Image:
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse((6, 6, 58, 58), fill=color, outline="#111827", width=3)
    draw.rectangle((22, 22, 42, 42), fill="#ffffff")
    return img


def _fmt_ts(ts: int | None) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S")


class GuardDashboardApp:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.root.title("Robist Remote Builder — Guard & Tray Dashboard")
        self.root.geometry("1040x640")
        self.root.protocol("WM_DELETE_WINDOW", self.hide_window)

        self._stop_event = threading.Event()
        self._tray: pystray.Icon | None = None
        self._icons = {
            "green": _make_icon_image("#16a34a"),
            "amber": _make_icon_image("#d97706"),
            "red": _make_icon_image("#dc2626"),
        }
        self._current_icon_state = "amber"
        self._write_lock = False
        fleet.ensure_local_node(DB_PATH, BASE_DIR)

        self._build_ui()
        self.hide_window()
        self._start_tray()
        self._poll_loop()

    def _build_ui(self) -> None:
        top = ttk.Frame(self.root, padding=8)
        top.pack(fill="x")

        self.status_lbl = ttk.Label(top, text="Server: checking...", font=("Segoe UI", 10, "bold"))
        self.status_lbl.pack(side="left")

        self.lock_btn = ttk.Button(top, text="Enable Write Lock", command=self.toggle_write_lock)
        self.lock_btn.pack(side="right", padx=4)

        ttk.Button(top, text="Revoke All Active", command=self.revoke_all_active).pack(side="right", padx=4)
        ttk.Button(top, text="Import Legacy JSON", command=self.import_legacy_json).pack(side="right", padx=4)
        ttk.Button(top, text="Refresh Now", command=self.refresh_all).pack(side="right", padx=4)

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        # The coordinator is the authoritative view of authenticated worker telemetry.
        tab_nodes = ttk.Frame(notebook, padding=8)
        notebook.add(tab_nodes, text="Nodes")
        ttk.Label(
            tab_nodes,
            text="Main PC coordinates the fleet. Secondary hardware metrics are worker-signed snapshots received over authenticated LAN or relay heartbeats.",
            wraplength=900,
        ).pack(fill="x", pady=(0, 8))
        node_cols = ("nickname", "hostname", "role", "status", "connection", "cpu", "memory", "gpu", "last_seen")
        self.nodes_tree = ttk.Treeview(tab_nodes, columns=node_cols, show="headings", height=12)
        for col, width in [
            ("nickname", 125), ("hostname", 145), ("role", 75), ("status", 85),
            ("connection", 85), ("cpu", 105), ("memory", 105), ("gpu", 150), ("last_seen", 145),
        ]:
            self.nodes_tree.heading(col, text=col.replace("_", " ").title())
            self.nodes_tree.column(col, width=width, anchor="w")
        self.nodes_tree.pack(fill="both", expand=True)
        self.node_detail_var = tk.StringVar(value="Select a node to inspect its identity and capabilities.")
        ttk.Label(tab_nodes, textvariable=self.node_detail_var, wraplength=900, justify="left").pack(fill="x", pady=8)
        node_actions = ttk.Frame(tab_nodes)
        node_actions.pack(fill="x")
        ttk.Button(node_actions, text="Refresh Nodes", command=self.refresh_nodes).pack(side="left", padx=4)
        ttk.Button(node_actions, text="Add Computer", command=self.create_node_invitation).pack(side="left", padx=4)
        ttk.Button(node_actions, text="Approve Selected", command=self.approve_selected_node).pack(side="left", padx=4)
        ttk.Button(node_actions, text="Reject / Revoke", command=self.reject_or_revoke_selected_node).pack(side="left", padx=4)
        ttk.Button(node_actions, text="Health Check Selected", command=self.check_selected_node).pack(side="left", padx=4)
        self.nodes_tree.bind("<<TreeviewSelect>>", self._show_selected_node)

        # Tab 1: Approvals
        tab_apr = ttk.Frame(notebook, padding=8)
        notebook.add(tab_apr, text="Approvals & Permissions")

        form = ttk.LabelFrame(tab_apr, text="Grant Workspace Approval", padding=8)
        form.pack(fill="x", pady=(0, 8))

        ttk.Label(form, text="Path:").grid(row=0, column=0, sticky="w")
        self.path_var = tk.StringVar(value=str(WS_ROOT))
        ttk.Entry(form, textvariable=self.path_var, width=54).grid(row=0, column=1, padx=4)
        ttk.Button(form, text="Browse", command=self.browse_folder).grid(row=0, column=2, padx=4)

        ttk.Label(form, text="Session ID:").grid(row=0, column=3, sticky="w", padx=(8, 0))
        self.session_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.session_var, width=22).grid(row=0, column=4, padx=4)

        self.write_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(form, text="Allow Write", variable=self.write_var).grid(row=0, column=5, padx=6)

        ttk.Label(form, text="TTL (sec):").grid(row=0, column=6, sticky="w")
        self.ttl_var = tk.StringVar(value="86400")
        ttk.Entry(form, textvariable=self.ttl_var, width=8).grid(row=0, column=7, padx=4)
        ttk.Button(form, text="Grant", command=self.grant_approval).grid(row=0, column=8, padx=4)

        cols_apr = ("approval_id", "session_id", "resolved_path", "write", "status", "expires")
        self.apr_tree = ttk.Treeview(tab_apr, columns=cols_apr, show="headings", height=16)
        for c, w in [
            ("approval_id", 190),
            ("session_id", 140),
            ("resolved_path", 360),
            ("write", 65),
            ("status", 95),
            ("expires", 150),
        ]:
            self.apr_tree.heading(c, text=c)
            self.apr_tree.column(c, width=w, anchor="w")
        self.apr_tree.pack(fill="both", expand=True)

        apr_actions = ttk.Frame(tab_apr, padding=(0, 6))
        apr_actions.pack(fill="x")
        ttk.Button(apr_actions, text="Revoke Selected", command=self.revoke_selected).pack(side="left", padx=4)
        ttk.Button(apr_actions, text="Toggle Write Selected", command=self.toggle_selected_write).pack(side="left", padx=4)
        ttk.Button(apr_actions, text="Purge Expired/Revoked", command=self.purge_inactive).pack(side="left", padx=4)

        # Tab 2: Audit Log
        tab_aud = ttk.Frame(notebook, padding=8)
        notebook.add(tab_aud, text="Live Audit Log")

        flt = ttk.Frame(tab_aud)
        flt.pack(fill="x", pady=(0, 6))
        ttk.Label(flt, text="Filter decision:").pack(side="left")
        self.filter_var = tk.StringVar(value="ALL")
        ttk.Combobox(
            flt,
            textvariable=self.filter_var,
            values=["ALL", "ALLOWED", "DENIED", "REVOKED", "GRANTED"],
            width=14,
            state="readonly",
        ).pack(side="left", padx=6)

        cols_aud = ("ts", "tool", "decision", "target_path", "session_id", "detail")
        self.aud_tree = ttk.Treeview(tab_aud, columns=cols_aud, show="headings", height=20)
        for c, w in [
            ("ts", 145),
            ("tool", 155),
            ("decision", 160),
            ("target_path", 300),
            ("session_id", 120),
            ("detail", 140),
        ]:
            self.aud_tree.heading(c, text=c)
            self.aud_tree.column(c, width=w, anchor="w")
        self.aud_tree.pack(fill="both", expand=True)

        # Tab 3: Workspaces
        tab_ws = ttk.Frame(notebook, padding=8)
        notebook.add(tab_ws, text="Workspaces")
        cols_ws = ("name", "path", "items")
        self.ws_tree = ttk.Treeview(tab_ws, columns=cols_ws, show="headings", height=18)
        for c, w in [("name", 240), ("path", 620), ("items", 100)]:
            self.ws_tree.heading(c, text=c)
            self.ws_tree.column(c, width=w, anchor="w")
        self.ws_tree.pack(fill="both", expand=True)

        ws_btn = ttk.Frame(tab_ws, padding=(0, 6))
        ws_btn.pack(fill="x")
        ttk.Button(ws_btn, text="Approve Selected (Read-Only)", command=lambda: self.approve_ws_row(False)).pack(side="left", padx=4)
        ttk.Button(ws_btn, text="Approve Selected (Read/Write)", command=lambda: self.approve_ws_row(True)).pack(side="left", padx=4)

    def refresh_nodes(self) -> None:
        try:
            fleet.ensure_local_node(DB_PATH, BASE_DIR)
            nodes = fleet.list_nodes(DB_PATH)
        except Exception as exc:
            self.node_detail_var.set(f"Fleet registry error: {exc}")
            return
        self.nodes_tree.delete(*self.nodes_tree.get_children())
        for node in nodes:
            telemetry = node.get("telemetry") or {}
            hardware = node.get("hardware") or {}
            cpu = telemetry.get("cpu") or {}
            memory = telemetry.get("memory") or {}
            gpus = telemetry.get("gpu") or hardware.get("gpu") or []
            cpu_label = (
                f"{cpu.get('utilization_percent')}%"
                if cpu.get("utilization_percent") is not None
                else f"{hardware.get('cpu_count', '?')} cores"
            )
            memory_label = (
                f"{memory.get('utilization_percent')}%"
                if memory.get("utilization_percent") is not None
                else (
                    f"{round(hardware.get('memory_total_bytes', 0) / (1024 ** 3), 1)} GiB"
                    if hardware.get("memory_total_bytes") else "-"
                )
            )
            gpu_label = ", ".join(str(item.get("name", "GPU"))[:24] for item in gpus) or "Not detected"
            self.nodes_tree.insert(
                "",
                "end",
                iid=node["node_id"],
                values=(
                    node["nickname"],
                    node["hostname"],
                    node["node_type"],
                    node["status"].upper(),
                    node["connection_path"] or "-",
                    cpu_label,
                    memory_label,
                    gpu_label,
                    _fmt_ts(node.get("telemetry_at") or node["last_seen_at"]),
                ),
            )

    def _selected_node(self) -> dict | None:
        selected = self.nodes_tree.selection()
        if not selected:
            return None
        try:
            return fleet.get_node(DB_PATH, selected[0])
        except Exception as exc:
            self.node_detail_var.set(f"Unable to load node: {exc}")
            return None

    def _show_selected_node(self, _event=None) -> None:
        node = self._selected_node()
        if not node:
            return
        hardware = node.get("hardware") or {}
        telemetry = node.get("telemetry") or {}
        cpu = telemetry.get("cpu") or {}
        memory = telemetry.get("memory") or {}
        gpus = telemetry.get("gpu") or hardware.get("gpu", [])
        gpu_text = ", ".join(
            f"{item.get('name', 'GPU')} ({item.get('memory_used_mib', '?')}/{item.get('memory_total_mib', '?')} MiB, "
            f"{item.get('utilization_gpu_percent', '?')}% load)" for item in gpus
        ) or "Not detected"
        telemetry_age = (
            f"{max(0, int(time.time()) - int(node['telemetry_at']))}s ago"
            if node.get("telemetry_at") else "not received"
        )
        credential = (
            fleet_security.get_node_credential_status(DB_PATH, node["node_id"])
            if node.get("node_type") == "worker" else {"status": "coordinator identity"}
        )
        credential_label = credential["status"].upper()
        if credential.get("days_remaining") is not None:
            credential_label += f" ({credential['days_remaining']} days remaining)"
        if credential.get("renewal_pending"):
            credential_label += " | replacement staged"
        self.node_detail_var.set(
            f"Node ID: {node['node_id']} | Trusted: {node['trusted']} | "
            f"Certificate: {credential_label} | "
            f"Telemetry: {telemetry_age} | CPU: {cpu.get('model') or hardware.get('cpu_count', 'unknown')} "
            f"({cpu.get('logical_cores', '?')} cores, {cpu.get('utilization_percent', '?')}%) | "
            f"RAM: {memory.get('used_bytes', '?')} / {memory.get('total_bytes', '?')} bytes "
            f"({memory.get('utilization_percent', '?')}%) | GPU: {gpu_text} | "
            f"Disks: {len(telemetry.get('disks') or [])} | Processes: {telemetry.get('process_count', '?')} | "
            f"Capabilities: {', '.join(node.get('capabilities') or [])}"
        )

    def check_selected_node(self) -> None:
        node = self._selected_node()
        if not node:
            messagebox.showinfo("Nodes", "Select a node first.")
            return
        if node["node_type"] != "main":
            snapshot = fleet.get_fleet_telemetry(DB_PATH, node["node_id"])["nodes"][0]
            telemetry = snapshot["telemetry"]
            cpu = telemetry.get("cpu") or {}
            memory = telemetry.get("memory") or {}
            gpu = telemetry.get("gpu") or []
            self.node_detail_var.set(
                f"Health: {'HEALTHY' if snapshot['fresh'] and node['status'] == 'online' else 'STALE / OFFLINE'} | "
                f"Node: {node['nickname']} ({node['hostname']}) | Path: {node['connection_path'] or '-'} | "
                f"CPU: {cpu.get('utilization_percent', '?')}% | RAM: {memory.get('utilization_percent', '?')}% | "
                f"GPU: {len(gpu)} device(s) | Telemetry age: {snapshot['telemetry_age_seconds']}s. "
                "This check reads the last worker-signed snapshot; it does not execute a remote command."
            )
            return
        result = fleet.local_health_check(DB_PATH, WS_ROOT)
        self.node_detail_var.set(
            f"Health: {'HEALTHY' if result['ok'] else 'DEGRADED'} | "
            f"Node: {result['nickname']} ({result['hostname']}) | "
            f"Checks: {json.dumps(result['checks'])} | {result['note']}"
        )

    def create_node_invitation(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Save Robist Node enrollment invitation",
            initialdir=str(BASE_DIR / "workspaces"),
            initialfile="robist-node-invitation.json",
            defaultextension=".json",
            filetypes=[("Robist enrollment invitation", "*.json")],
        )
        if not destination:
            return
        try:
            coordinator_url = (
                os.environ.get("BUILDER_FLEET_COORDINATOR_URL")
                or "https://builder-mcp.robist.com"
            ).strip().rstrip("/")
            invitation = fleet_security.create_invitation(
                DB_PATH,
                BASE_DIR / "logs" / "fleet_identity",
                ttl_seconds=600,
                coordinator_url=coordinator_url,
            )
            Path(destination).write_text(
                json.dumps(invitation, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            messagebox.showinfo(
                "Enrollment invitation created",
                "The one-time invitation was saved. Transfer it securely to the secondary PC.\n\n"
                f"Invitation: {invitation['invitation_id']}\n"
                f"Coordinator fingerprint (SHA-256): {invitation['coordinator_fingerprint_sha256']}\n"
                f"Expires: {_fmt_ts(invitation['expires_at'])}\n\n"
                "This invitation only permits an enrollment request. It does not approve the PC "
                "or grant execution access. Verify the coordinator fingerprint on the new PC.",
            )
        except Exception as exc:
            messagebox.showerror("Enrollment invitation failed", str(exc))

    def approve_selected_node(self) -> None:
        node = self._selected_node()
        if not node:
            messagebox.showinfo("Nodes", "Select a pending computer first.")
            return
        if node["node_type"] != "worker" or node["status"] != "pending":
            messagebox.showwarning("Nodes", "Only a pending secondary computer can be approved.")
            return
        nickname = simpledialog.askstring(
            "Approve computer",
            "Node nickname:",
            initialvalue=node["hostname"],
            parent=self.root,
        )
        if nickname is None:
            return
        try:
            result = fleet_security.approve_node(
                DB_PATH, BASE_DIR / "logs" / "fleet_identity", node["node_id"], nickname
            )
            self.node_detail_var.set(
                f"Approved: {result['node_id']} | Certificate issued | "
                "Waiting for authenticated agent connection. Remote execution remains disabled."
            )
            self.refresh_nodes()
            messagebox.showinfo(
                "Computer approved",
                "The coordinator issued a worker certificate. The node is approved but is not Online "
                "until the authenticated mTLS transport is established.",
            )
        except Exception as exc:
            messagebox.showerror("Approval failed", str(exc))

    def reject_or_revoke_selected_node(self) -> None:
        node = self._selected_node()
        if not node:
            messagebox.showinfo("Nodes", "Select a secondary computer first.")
            return
        if node["node_type"] != "worker":
            messagebox.showwarning("Nodes", "The main coordinator cannot be revoked here.")
            return
        if not messagebox.askyesno(
            "Confirm node access change",
            f"Reject or revoke {node['nickname']} ({node['hostname']})?",
            parent=self.root,
        ):
            return
        try:
            if node["status"] == "pending":
                result = fleet_security.reject_node(DB_PATH, node["node_id"])
            else:
                result = fleet_security.revoke_node(DB_PATH, node["node_id"])
            self.node_detail_var.set(
                f"Node {result['node_id']} is {result['status']}. Remote execution is disabled."
            )
            self.refresh_nodes()
        except Exception as exc:
            messagebox.showerror("Node access change failed", str(exc))

    def browse_folder(self) -> None:
        chosen = filedialog.askdirectory(initialdir=str(WS_ROOT))
        if chosen:
            self.path_var.set(chosen)

    def show_window(self) -> None:
        self.root.after(0, self._show_window_ui)

    def _show_window_ui(self) -> None:
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        self.refresh_all()

    def hide_window(self) -> None:
        self.root.withdraw()

    def _start_tray(self) -> None:
        menu = pystray.Menu(
            pystray.MenuItem("Open Dashboard", lambda icon, item: self.show_window(), default=True),
            pystray.MenuItem("Toggle Write Kill-Switch", lambda icon, item: self.root.after(0, self.toggle_write_lock)),
            pystray.MenuItem("Revoke All Active Approvals", lambda icon, item: self.root.after(0, self.revoke_all_active)),
            pystray.MenuItem("Quit", lambda icon, item: self.quit_app()),
        )
        self._tray = pystray.Icon("RobistGuard", self._icons["amber"], "Robist Remote Builder Guard", menu)
        threading.Thread(target=self._tray.run, daemon=True).start()

    def _set_tray_state(self, state: str, tooltip: str) -> None:
        if self._tray is None:
            return
        if state != self._current_icon_state:
            self._tray.icon = self._icons[state]
            self._current_icon_state = state
        self._tray.title = tooltip[:120]

    def _check_health(self) -> tuple[bool, dict]:
        try:
            with urllib.request.urlopen(HEALTH_URL, timeout=1.5) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                return resp.status == 200, data
        except (urllib.error.URLError, TimeoutError, ValueError):
            return False, {}

    def _poll_loop(self) -> None:
        if self._stop_event.is_set():
            return
        threading.Thread(target=self._poll_worker, daemon=True).start()
        self.root.after(3000, self._poll_loop)

    def _poll_worker(self) -> None:
        healthy, health = self._check_health()
        now = int(time.time())
        recent_denials = 0
        active_grants = 0
        write_lock = False
        try:
            with _connect_db() as conn:
                row = conn.execute("SELECT value FROM guard_settings WHERE key='write_lock'").fetchone()
                write_lock = bool(row and row["value"] == "1")
                active_grants = conn.execute(
                    "SELECT COUNT(*) AS c FROM workspace_approvals WHERE revoked=0 AND expires_at > ?",
                    (now,),
                ).fetchone()["c"]
                recent_denials = conn.execute(
                    "SELECT COUNT(*) AS c FROM audit_events WHERE ts >= ? AND decision LIKE 'denied_%'",
                    (now - 300,),
                ).fetchone()["c"]
        except Exception:
            pass

        if not healthy:
            state = "red"
            summary = f"Server: OFFLINE ({HOST}:{PORT}) | Active Grants: {active_grants} | Lock: {'ON' if write_lock else 'OFF'}"
        elif write_lock or recent_denials > 0:
            state = "amber"
            summary = f"Server: ONLINE | Active Grants: {active_grants} | Denials(5m): {recent_denials} | Lock: {'ON' if write_lock else 'OFF'}"
        else:
            state = "green"
            summary = f"Server: ONLINE | Active Grants: {active_grants} | Denials(5m): 0 | Lock: OFF"

        self.root.after(0, lambda: self._apply_status(state, summary, write_lock, health))

    def _apply_status(self, state: str, summary: str, write_lock: bool, health: dict) -> None:
        self._write_lock = write_lock
        self.status_lbl.config(text=summary)
        self.lock_btn.config(text="Disable Write Lock" if write_lock else "Enable Write Lock")
        self._set_tray_state(state, summary)
        if self.root.state() != "withdrawn":
            self.refresh_all()

    def refresh_all(self) -> None:
        now = int(time.time())
        try:
            with _connect_db() as conn:
                apr_rows = conn.execute(
                    "SELECT * FROM workspace_approvals ORDER BY created_at DESC LIMIT 300"
                ).fetchall()
                flt = self.filter_var.get()
                if flt == "ALL":
                    aud_rows = conn.execute(
                        "SELECT * FROM audit_events ORDER BY id DESC LIMIT 300"
                    ).fetchall()
                else:
                    aud_rows = conn.execute(
                        "SELECT * FROM audit_events WHERE UPPER(decision) LIKE ? ORDER BY id DESC LIMIT 300",
                        (f"%{flt.upper()}%",),
                    ).fetchall()
        except Exception as exc:
            self.status_lbl.config(text=f"DB Error: {exc}")
            return

        self.apr_tree.delete(*self.apr_tree.get_children())
        for r in apr_rows:
            if r["revoked"]:
                status = "REVOKED"
            elif int(r["expires_at"]) <= now:
                status = "EXPIRED"
            else:
                status = "ACTIVE"
            self.apr_tree.insert(
                "",
                "end",
                values=(
                    r["approval_id"],
                    r["session_id"],
                    r["resolved_path"],
                    "RW" if r["allow_write"] else "RO",
                    status,
                    _fmt_ts(r["expires_at"]),
                ),
            )

        self.aud_tree.delete(*self.aud_tree.get_children())
        for r in aud_rows:
            self.aud_tree.insert(
                "",
                "end",
                values=(
                    _fmt_ts(r["ts"]),
                    r["tool"],
                    r["decision"],
                    r["target_path"],
                    r["session_id"],
                    r["detail"],
                ),
            )

        self.ws_tree.delete(*self.ws_tree.get_children())
        if WS_ROOT.exists():
            for child in sorted(WS_ROOT.iterdir(), key=lambda p: p.name.lower()):
                if child.is_dir():
                    try:
                        cnt = sum(1 for _ in child.iterdir())
                    except OSError:
                        cnt = -1
                    self.ws_tree.insert("", "end", values=(child.name, str(child.resolve()), cnt))
        self.refresh_nodes()

    def grant_approval(self) -> None:
        raw_path = self.path_var.get().strip()
        if not raw_path:
            return
        resolved = str(Path(raw_path).resolve())
        sid = self.session_var.get().strip()
        allow_write = 1 if self.write_var.get() else 0
        try:
            ttl = max(60, min(int(self.ttl_var.get().strip() or "86400"), 604800))
        except ValueError:
            messagebox.showerror("Invalid TTL", "TTL must be an integer.")
            return
        now = int(time.time())
        aid = f"apr_{secrets.token_urlsafe(12)}"
        with _connect_db() as conn:
            conn.execute(
                """
                INSERT INTO workspace_approvals(
                    approval_id, rel_path, resolved_path, session_id,
                    allow_write, created_at, expires_at, revoked, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL)
                """,
                (aid, raw_path, resolved, sid, allow_write, now, now + ttl),
            )
            conn.execute(
                """
                INSERT INTO audit_events(ts, tool, decision, target_path, approval_id, session_id, detail)
                VALUES (?, 'tray_dashboard', 'granted', ?, ?, ?, 'manual_grant')
                """,
                (now, resolved, aid, sid),
            )
        self.refresh_all()

    def approve_ws_row(self, allow_write: bool) -> None:
        sel = self.ws_tree.selection()
        if not sel:
            return
        vals = self.ws_tree.item(sel[0], "values")
        self.path_var.set(vals[1])
        self.write_var.set(allow_write)
        self.grant_approval()

    def revoke_selected(self) -> None:
        sel = self.apr_tree.selection()
        if not sel:
            return
        now = int(time.time())
        with _connect_db() as conn:
            for item in sel:
                aid = self.apr_tree.item(item, "values")[0]
                conn.execute(
                    "UPDATE workspace_approvals SET revoked=1, revoked_at=? WHERE approval_id=?",
                    (now, aid),
                )
                conn.execute(
                    """
                    INSERT INTO audit_events(ts, tool, decision, target_path, approval_id, session_id, detail)
                    VALUES (?, 'tray_dashboard', 'revoked', '', ?, '', 'selected_revoke')
                    """,
                    (now, aid),
                )
        self.refresh_all()

    def revoke_all_active(self) -> None:
        now = int(time.time())
        with _connect_db() as conn:
            conn.execute(
                "UPDATE workspace_approvals SET revoked=1, revoked_at=? WHERE revoked=0 AND expires_at > ?",
                (now, now),
            )
            conn.execute(
                """
                INSERT INTO audit_events(ts, tool, decision, target_path, approval_id, session_id, detail)
                VALUES (?, 'tray_dashboard', 'revoked_all', '', '', '', 'kill_all_grants')
                """,
                (now,),
            )
        self.refresh_all()

    def toggle_selected_write(self) -> None:
        sel = self.apr_tree.selection()
        if not sel:
            return
        with _connect_db() as conn:
            for item in sel:
                aid, _, _, cur_mode, _, _ = self.apr_tree.item(item, "values")
                new_val = 0 if cur_mode == "RW" else 1
                conn.execute(
                    "UPDATE workspace_approvals SET allow_write=? WHERE approval_id=?",
                    (new_val, aid),
                )
        self.refresh_all()

    def purge_inactive(self) -> None:
        now = int(time.time())
        with _connect_db() as conn:
            conn.execute(
                "DELETE FROM workspace_approvals WHERE revoked=1 OR expires_at <= ?",
                (now,),
            )
        self.refresh_all()

    def toggle_write_lock(self) -> None:
        now = int(time.time())
        new_val = "0" if self._write_lock else "1"
        with _connect_db() as conn:
            conn.execute(
                """
                INSERT INTO guard_settings(key, value, updated_at) VALUES ('write_lock', ?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
                """,
                (new_val, now),
            )
            conn.execute(
                """
                INSERT INTO audit_events(ts, tool, decision, target_path, approval_id, session_id, detail)
                VALUES (?, 'tray_dashboard', ?, '', '', '', ?)
                """,
                (now, "write_lock_enabled" if new_val == "1" else "write_lock_disabled", f"write_lock={new_val}"),
            )
        self._poll_worker()

    def import_legacy_json(self) -> None:
        if not LEGACY_JSON.exists():
            messagebox.showinfo("Import", f"No legacy JSON found at {LEGACY_JSON}")
            return
        data = json.loads(LEGACY_JSON.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return
        imported = 0
        with _connect_db() as conn:
            for aid, g in data.items():
                if not isinstance(g, dict):
                    continue
                conn.execute(
                    """
                    INSERT OR IGNORE INTO workspace_approvals(
                        approval_id, rel_path, resolved_path, session_id,
                        allow_write, created_at, expires_at, revoked, revoked_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(g.get("approval_id") or aid),
                        str(g.get("rel_path") or ""),
                        str(g.get("resolved_path") or g.get("rel_path") or ""),
                        str(g.get("session_id") or ""),
                        1 if g.get("allow_write") else 0,
                        int(g.get("created_at") or time.time()),
                        int(g.get("expires_at") or time.time()),
                        1 if g.get("revoked") else 0,
                        g.get("revoked_at"),
                    ),
                )
                imported += 1
        messagebox.showinfo("Import", f"Imported {imported} approval record(s) into SQLite.")
        self.refresh_all()

    def quit_app(self) -> None:
        self._stop_event.set()
        if self._tray is not None:
            self._tray.stop()
        self.root.after(0, self.root.destroy)

    def run(self) -> None:
        self.root.mainloop()


if __name__ == "__main__":
    GuardDashboardApp().run()
