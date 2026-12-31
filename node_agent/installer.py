"""Elevated installer for the packaged Robist Node Agent."""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SERVICE_NAME = "RobistNodeAgent"


def _admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _protect_machine(raw: bytes) -> bytes:
    from node_agent.enroll import _blob
    import ctypes
    from ctypes import wintypes
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    source, keepalive = _blob(raw)
    target = type(source)()
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(type(source)), wintypes.LPCWSTR, ctypes.POINTER(type(source)),
        wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(type(source))
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    if not crypt32.CryptProtectData(ctypes.byref(source), "Robist Node Device Key", None, None, None, 0x4, ctypes.byref(target)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(target.pbData, target.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(target.pbData, wintypes.HLOCAL))


def _migrate_state() -> Path:
    local = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Robist" / "NodeAgent"
    program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Robist" / "NodeAgent"
    program_data.mkdir(parents=True, exist_ok=True)
    if local.exists():
        for item in local.iterdir():
            if item.name == "device-key.dpapi":
                from node_agent.enroll import _dpapi
                plain = _dpapi(item.read_bytes(), False)
                (program_data / item.name).write_bytes(_protect_machine(plain))
            elif item.is_file():
                shutil.copy2(item, program_data / item.name)
    key = program_data / "device-key.dpapi"
    if not key.exists():
        raise RuntimeError("No enrolled worker identity was found. Enroll this PC before installing the service.")
    return program_data


def _identity_status(path: Path) -> str:
    try:
        state = json.loads((path / "enrollment-state.json").read_text(encoding="utf-8"))
        return str(state.get("status", ""))
    except (OSError, ValueError, TypeError):
        return ""


def _remove_agent_state(path: Path) -> None:
    # DPAPI blobs are ciphertext; unlinking the complete private state directory
    # removes the app's remaining credential references without touching OS DPAPI.
    if path.exists():
        shutil.rmtree(path)


def _prepare_fresh_pairing(local: Path, machine: Path) -> bool:
    if _identity_status(local) != "revoked" and _identity_status(machine) != "revoked":
        return False
    _remove_agent_state(local)
    _remove_agent_state(machine)
    return True


def _ensure_enrolled() -> None:
    local = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Robist" / "NodeAgent"
    machine = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Robist" / "NodeAgent"
    _prepare_fresh_pairing(local, machine)
    if (local / "device-key.dpapi").exists() or (machine / "device-key.dpapi").exists():
        return
    import tkinter as tk
    from tkinter import filedialog, simpledialog
    from node_agent.enroll import enroll
    root = tk.Tk()
    root.withdraw()
    invitation = filedialog.askopenfilename(
        title="Select the one-time Robist invitation from your main PC",
        filetypes=[("Robist invitation", "*.json"), ("JSON files", "*.json")],
    )
    if not invitation:
        raise RuntimeError("Enrollment invitation was not selected.")
    fingerprint = simpledialog.askstring(
        "Verify main PC identity",
        "Enter the full SHA-256 coordinator fingerprint shown on the main PC dashboard:",
        parent=root,
    )
    if not fingerprint:
        raise RuntimeError("Coordinator fingerprint verification was cancelled.")
    progress = tk.Toplevel(root)
    progress.title("Robist Node Setup")
    progress.geometry("440x130")
    progress.resizable(False, False)
    label = tk.Label(
        progress,
        text="Contacting the main PC... Approve this computer in the main dashboard.",
        wraplength=400,
        justify="left",
        padx=18,
        pady=24,
    )
    label.pack(fill="both", expand=True)
    progress.update_idletasks()

    def update_status(message: str) -> None:
        label.config(text=message + "\nApprove this computer in the main PC's Nodes dashboard.")
        progress.update_idletasks()

    try:
        enroll(Path(invitation), fingerprint, on_status=update_status)
    finally:
        progress.destroy()
        root.destroy()


def install() -> int:
    if os.name != "nt":
        raise RuntimeError("Robist Node Agent installer requires Windows.")
    if not _admin():
        params = subprocess.list2cmdline(sys.argv[1:])
        result = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        if result <= 32:
            raise RuntimeError("Windows administrator elevation was cancelled or failed.")
        return 0
    _ensure_enrolled()
    root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Robist" / "NodeAgent"
    root.mkdir(parents=True, exist_ok=True)
    bundle_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    source = bundle_root / "RobistNodeAgent.exe"
    if not source.exists():
        source = Path(__file__).resolve().parent / "dist" / "RobistNodeAgent.exe"
    if not source.exists():
        raise RuntimeError("RobistNodeAgent.exe is missing from the installer bundle.")
    target = root / "RobistNodeAgent.exe"
    shutil.copy2(source, target)
    updater_candidates = [bundle_root / "apply_update.ps1", Path(__file__).resolve().with_name("apply_update.ps1")]
    updater_source = next((candidate for candidate in updater_candidates if candidate.is_file()), None)
    if updater_source is None:
        raise RuntimeError("apply_update.ps1 is missing from the installer bundle.")
    shutil.copy2(updater_source, root / "apply_update.ps1")
    uninstall_candidates = [bundle_root / "remote_uninstall.ps1", Path(__file__).resolve().with_name("remote_uninstall.ps1")]
    uninstall_source = next((candidate for candidate in uninstall_candidates if candidate.is_file()), None)
    if uninstall_source is None:
        raise RuntimeError("remote_uninstall.ps1 is missing from the installer bundle.")
    shutil.copy2(uninstall_source, root / "remote_uninstall.ps1")
    state = _migrate_state()
    version_file = state / "agent-version.txt"
    if not version_file.exists():
        version_file.write_text("0.0.0", encoding="ascii")
    subprocess.run(["icacls", str(state), "/inheritance:r", "/grant:r", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F"], check=True, capture_output=True)
    subprocess.run([str(target), "--startup", "auto", "install"], check=True)
    subprocess.run(
        ["sc.exe", "failure", SERVICE_NAME, "reset=", "86400",
         "actions=", "restart/5000/restart/15000/restart/60000"],
        check=True, capture_output=True,
    )
    subprocess.run(["sc.exe", "failureflag", SERVICE_NAME, "1"], check=True, capture_output=True)
    subprocess.run([str(target), "start"], check=True)
    return 0


def uninstall() -> int:
    if os.name != "nt" or not _admin():
        raise RuntimeError("Run the uninstaller as administrator.")
    root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Robist" / "NodeAgent"
    exe = root / "RobistNodeAgent.exe"
    if exe.exists():
        subprocess.run([str(exe), "stop"], check=False)
        subprocess.run([str(exe), "remove"], check=False)
    shutil.rmtree(root, ignore_errors=True)
    local = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Robist" / "NodeAgent"
    machine = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Robist" / "NodeAgent"
    _remove_agent_state(local)
    _remove_agent_state(machine)
    return 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("action", nargs="?", choices=["install", "uninstall"], default="install")
    action = parser.parse_args().action
    try:
        raise SystemExit(install() if action == "install" else uninstall())
    except Exception as exc:
        try:
            import tkinter.messagebox as messagebox
            messagebox.showerror("Robist Node Setup", str(exc))
        except Exception:
            print(f"Robist Node Setup failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
