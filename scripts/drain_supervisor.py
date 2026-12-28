#!/usr/bin/env python3
"""Graceful reload and drain supervisor for remote-builder-mcp.

Starts Uvicorn on an internal backend port (default: 127.0.0.1:18765) and serves
the public MCP listener on HOST:PORT (default: 127.0.0.1:8765) with a thin
reverse-proxy drain controller:
- Tracks active in-flight requests.
- On reload/drain signal (or HTTP POST /_supervisor/reload), enters draining mode,
  stops routing new work to the retiring backend, waits for in-flight requests to
  finish (up to drain timeout), spawns a replacement Uvicorn process with pinned
  BUILDER_MCP_DIR and PYTHONPATH, polls /healthz, and swaps traffic.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


def _find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _wait_for_health(url: str, timeout_s: float = 20.0) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if 200 <= resp.status < 300:
                    raw = resp.read().decode("utf-8", errors="replace")
                    try:
                        return json.loads(raw)
                    except json.JSONDecodeError:
                        return {"status": "ok"}
        except Exception:
            time.sleep(0.25)
    return None


class SupervisorState:
    def __init__(
        self,
        repo_root: Path,
        python_exe: str,
        host: str,
        port: int,
        drain_timeout_s: float,
        reload_token: str,
    ) -> None:
        self.repo_root = repo_root
        self.python_exe = python_exe
        self.host = host
        self.port = port
        self.drain_timeout_s = drain_timeout_s
        self.reload_token = reload_token

        self.lock = threading.Lock()
        self.reload_lock = threading.Lock()
        self.in_flight = 0
        self.draining = False
        self.backend_host = "127.0.0.1"
        self.backend_port = 0
        self.backend_proc: subprocess.Popen[bytes] | None = None
        self.generation = 0
        self.last_schema_hash = ""
        self.last_reload_status = "starting"
        self.stopping = False

    def _backend_env(self) -> dict[str, str]:
        env = os.environ.copy()
        src_dir = str(self.repo_root / "src")
        existing_pp = env.get("PYTHONPATH", "")
        env["BUILDER_MCP_DIR"] = str(self.repo_root) + os.sep
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir
        return env

    def _spawn_backend(self, port: int) -> subprocess.Popen[bytes]:
        cmd = [
            self.python_exe,
            "-m",
            "uvicorn",
            "remote_builder_mcp.server:app",
            "--host",
            self.backend_host,
            "--port",
            str(port),
            "--log-level",
            os.environ.get("UVICORN_LOG_LEVEL", "info"),
        ]
        return subprocess.Popen(
            cmd,
            cwd=str(self.repo_root),
            env=self._backend_env(),
        )

    def start_initial(self) -> None:
        port = _find_free_port(self.backend_host)
        proc = self._spawn_backend(port)
        health = _wait_for_health(f"http://{self.backend_host}:{port}/healthz", timeout_s=25.0)
        with self.lock:
            self.backend_port = port
            self.backend_proc = proc
            self.generation = 1
            self.last_schema_hash = str((health or {}).get("schema_hash", ""))
            self.last_reload_status = "healthy" if health else "started_unverified"

    def trigger_reload(self, reason: str = "manual") -> dict[str, Any]:
        with self.reload_lock:
            with self.lock:
                if self.stopping:
                    return {"ok": False, "error": "supervisor_stopping"}
                self.draining = True
                self.last_reload_status = f"draining ({reason})"
                old_proc = self.backend_proc

            # Wait for in-flight requests to drain up to timeout.
            deadline = time.monotonic() + self.drain_timeout_s
            while time.monotonic() < deadline:
                with self.lock:
                    if self.in_flight <= 0:
                        break
                time.sleep(0.1)

            with self.lock:
                remaining = self.in_flight

            # Start replacement backend on a new ephemeral port.
            new_port = _find_free_port(self.backend_host)
            new_proc = self._spawn_backend(new_port)
            health = _wait_for_health(f"http://{self.backend_host}:{new_port}/healthz", timeout_s=25.0)

            if health is None:
                # Roll back: terminate failed candidate and resume old backend if alive.
                try:
                    new_proc.terminate()
                    new_proc.wait(timeout=5)
                except Exception:
                    pass
                with self.lock:
                    self.draining = False
                    self.last_reload_status = "reload_failed_rolled_back"
                return {
                    "ok": False,
                    "error": "new_backend_healthcheck_failed",
                    "drained_remaining_in_flight": remaining,
                }

            new_hash = str(health.get("schema_hash", ""))
            with self.lock:
                prev_hash = self.last_schema_hash
                self.backend_port = new_port
                self.backend_proc = new_proc
                self.generation += 1
                self.last_schema_hash = new_hash
                self.draining = False
                self.last_reload_status = "healthy"

            if old_proc is not None and old_proc.poll() is None:
                try:
                    old_proc.terminate()
                    old_proc.wait(timeout=8)
                except Exception:
                    try:
                        old_proc.kill()
                    except Exception:
                        pass

            return {
                "ok": True,
                "generation": self.generation,
                "backend_port": new_port,
                "drained_remaining_in_flight": remaining,
                "previous_schema_hash": prev_hash,
                "schema_hash": new_hash,
                "schema_changed": bool(prev_hash and new_hash and prev_hash != new_hash),
            }

    def stop_all(self) -> None:
        with self.lock:
            self.stopping = True
            self.draining = True
            proc = self.backend_proc
            self.backend_proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=8)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            alive = self.backend_proc is not None and self.backend_proc.poll() is None
            return {
                "status": "draining" if self.draining else ("ok" if alive else "degraded"),
                "generation": self.generation,
                "in_flight": self.in_flight,
                "draining": self.draining,
                "backend_port": self.backend_port,
                "backend_alive": alive,
                "schema_hash": self.last_schema_hash,
                "last_reload_status": self.last_reload_status,
                "drain_timeout_s": self.drain_timeout_s,
            }


def make_handler(state: SupervisorState):
    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep stdout clean; Uvicorn logs backend activity.
            return

        def _send_json(self, code: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _authorized_reload(self) -> bool:
            if not state.reload_token:
                return True
            auth = self.headers.get("Authorization", "")
            token = self.headers.get("X-Reload-Token", "")
            return auth == f"Bearer {state.reload_token}" or token == state.reload_token

        def do_GET(self) -> None:
            if self.path == "/_supervisor/status":
                self._send_json(200, state.snapshot())
                return
            self._proxy("GET")

        def do_POST(self) -> None:
            if self.path == "/_supervisor/reload":
                if not self._authorized_reload():
                    self._send_json(401, {"error": "unauthorized_reload"})
                    return
                result = state.trigger_reload(reason="http_reload")
                self._send_json(200 if result.get("ok") else 503, result)
                return
            self._proxy("POST")

        def do_PUT(self) -> None:
            self._proxy("PUT")

        def do_DELETE(self) -> None:
            self._proxy("DELETE")

        def do_PATCH(self) -> None:
            self._proxy("PATCH")

        def do_OPTIONS(self) -> None:
            self._proxy("OPTIONS")

        def _proxy(self, method: str) -> None:
            with state.lock:
                if state.stopping or state.draining:
                    self._send_json(
                        503,
                        {
                            "error": "server_draining",
                            "message": "Supervisor is draining in-flight requests for reload; retry shortly.",
                        },
                        {"Retry-After": "2"},
                    )
                    return
                backend_port = state.backend_port
                state.in_flight += 1

            try:
                content_len = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(content_len) if content_len > 0 else None

                url = f"http://{state.backend_host}:{backend_port}{self.path}"
                req = urllib.request.Request(url=url, data=body, method=method)
                for key, val in self.headers.items():
                    low = key.lower()
                    if low in ("host", "connection", "content-length", "transfer-encoding"):
                        continue
                    req.add_header(key, val)

                try:
                    with urllib.request.urlopen(req, timeout=120) as resp:
                        resp_body = resp.read()
                        self.send_response(resp.status)
                        for k, v in resp.headers.items():
                            low = k.lower()
                            if low in ("transfer-encoding", "connection"):
                                continue
                            self.send_header(k, v)
                        self.send_header("Content-Length", str(len(resp_body)))
                        self.end_headers()
                        self.wfile.write(resp_body)
                except urllib.error.HTTPError as e:
                    resp_body = e.read()
                    self.send_response(e.code)
                    for k, v in e.headers.items():
                        low = k.lower()
                        if low in ("transfer-encoding", "connection"):
                            continue
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.end_headers()
                    self.wfile.write(resp_body)
                except Exception as exc:
                    self._send_json(502, {"error": "backend_unavailable", "detail": str(exc)})
            finally:
                with state.lock:
                    state.in_flight = max(0, state.in_flight - 1)

    return ProxyHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Drain and reload supervisor for remote-builder-mcp")
    parser.add_argument("--host", default=os.environ.get("MCP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_PORT", "8765")))
    parser.add_argument("--drain-timeout", type=float, default=float(os.environ.get("MCP_DRAIN_TIMEOUT", "15.0")))
    parser.add_argument("--reload-token", default=os.environ.get("MCP_RELOAD_TOKEN", ""))
    parser.add_argument("--python", dest="python_exe", default=sys.executable)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    state = SupervisorState(
        repo_root=repo_root,
        python_exe=args.python_exe,
        host=args.host,
        port=args.port,
        drain_timeout_s=args.drain_timeout,
        reload_token=args.reload_token,
    )

    state.start_initial()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    server.daemon_threads = True

    def _handle_signal(signum: int, _frame: Any) -> None:
        if signum == getattr(signal, "SIGBREAK", None):
            threading.Thread(target=lambda: state.trigger_reload("sigbreak"), daemon=True).start()
            return
        threading.Thread(target=lambda: (state.stop_all(), server.shutdown()), daemon=True).start()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _handle_signal)

    print(f"[supervisor] listening on http://{args.host}:{args.port} (drain_timeout={args.drain_timeout}s)")
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        state.stop_all()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
