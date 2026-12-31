"""Windows execution policy and AppContainer API helpers.

Actual process creation is implemented in appcontainer_runtime.py. Remote jobs
are read-only against the approved workspace; the AppContainer receives a
separate writable temp/profile directory and no network capabilities.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
from ctypes import wintypes
from pathlib import Path
from typing import Sequence

MAX_ARGUMENTS = 256
MAX_ARGUMENT_BYTES = 32768
MAX_OUTPUT_BYTES = 65536
MAX_TIMEOUT_SECONDS = 600
MAX_WORKSPACE_ENTRIES = 10000
_PROCESS_MEMORY_LIMIT = 1024 * 1024 * 1024
_JOB_MEMORY_LIMIT = 2 * 1024 * 1024 * 1024


class ExecutionError(RuntimeError):
    pass


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", ctypes.c_void_p),
        ("Capabilities", ctypes.c_void_p),
        ("CapabilityCount", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
    ]


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR), ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p), ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE),
    ]


class _STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", _STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_ulonglong) for name in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION), ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _has_reparse_component(path: Path) -> bool:
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except OSError:
            return True
        attrs = getattr(info, "st_file_attributes", 0)
        if current.is_symlink() or attrs & 0x400:
            return True
    return False


def validate_execution_request(
    executable: str, argv: Sequence[str], timeout_seconds: int
) -> tuple[Path, list[str], int]:
    if os.name != "nt":
        raise ExecutionError("Remote execution is supported only on Windows workers.")
    if not isinstance(executable, str) or "\x00" in executable or len(executable) > 1024:
        raise ExecutionError("An absolute executable path is required.")
    raw_exe = executable.strip()
    exe = Path(raw_exe)
    if raw_exe.startswith("\\\\") or any(part == ".." for part in exe.parts):
        raise ExecutionError("Executable path cannot be UNC or contain parent traversal.")
    if not exe.is_absolute() or exe.suffix.lower() != ".exe":
        raise ExecutionError("Only an absolute .exe executable path is accepted; shell commands are not accepted.")
    if _has_reparse_component(exe):
        raise ExecutionError("Executable path cannot contain symlinks or reparse points.")
    try:
        exe = exe.resolve(strict=True)
    except OSError as exc:
        raise ExecutionError("Executable does not exist on this worker.") from exc
    if not exe.is_file() or _has_reparse_component(exe):
        raise ExecutionError("Executable must be a regular file without reparse-point path components.")
    if exe.name.lower() in {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe",
    }:
        raise ExecutionError("Interactive shells and script-host executables are not permitted.")
    if not isinstance(argv, (list, tuple)) or len(argv) > MAX_ARGUMENTS:
        raise ExecutionError("Argument list is invalid or exceeds the argument count limit.")
    args: list[str] = []
    total = 0
    for item in argv:
        if not isinstance(item, str) or "\x00" in item or len(item) > 8192:
            raise ExecutionError("Every argument must be a bounded string without NUL bytes.")
        total += len(item.encode("utf-8"))
        args.append(item)
    if total > MAX_ARGUMENT_BYTES:
        raise ExecutionError("Argument list exceeds the size limit.")
    try:
        timeout = int(timeout_seconds)
    except (TypeError, ValueError) as exc:
        raise ExecutionError("Timeout must be an integer.") from exc
    if not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ExecutionError(f"Timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds.")
    return exe, args, timeout


def _workspace(root: str | Path) -> Path:
    raw = Path(root)
    if not raw.is_absolute() or str(raw).startswith("\\\\") or any(part == ".." for part in raw.parts):
        raise ExecutionError("Execution workspace must be an absolute local path without traversal.")
    if _has_reparse_component(raw):
        raise ExecutionError("Execution workspace cannot contain symlinks or reparse points.")
    try:
        base = raw.resolve(strict=True)
    except OSError as exc:
        raise ExecutionError("Execution workspace does not exist.") from exc
    if not base.is_dir() or base == Path(base.anchor) or _has_reparse_component(base):
        raise ExecutionError("Execution workspace must be a non-root directory without reparse points.")
    count = 0
    for current, dirs, files in os.walk(base, followlinks=False):
        for name in dirs + files:
            item = Path(current) / name
            try:
                attrs = getattr(item.lstat(), "st_file_attributes", 0)
            except OSError as exc:
                raise ExecutionError("Workspace changed during isolation checks.") from exc
            if item.is_symlink() or attrs & 0x400:
                raise ExecutionError("Reparse points and symlinks are not allowed in execution workspaces.")
            count += 1
            if count > MAX_WORKSPACE_ENTRIES:
                raise ExecutionError("Workspace contains too many entries for safe ACL isolation.")
    return base


def _win_error(label: str) -> ExecutionError:
    return ExecutionError(f"{label}: {ctypes.WinError(ctypes.get_last_error())}")


def _profile_sid(profile_name: str):
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    sid = ctypes.c_void_p()
    userenv.CreateAppContainerProfile.argtypes = [
        wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
    ]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long
    hr = userenv.CreateAppContainerProfile(
        profile_name, profile_name, "Robist isolated remote execution", None, 0, ctypes.byref(sid)
    )
    if hr & 0x80000000:
        userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
            wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)
        ]
        userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
        hr = userenv.DeriveAppContainerSidFromAppContainerName(profile_name, ctypes.byref(sid))
    if hr & 0x80000000:
        raise ExecutionError(f"Windows could not create an AppContainer profile (HRESULT {hr:#x}).")
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t)
    ]
    kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)
    ]
    kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel32.DeleteProcThreadAttributeList.restype = None
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = wintypes.BOOL
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    userenv.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
    userenv.DeleteAppContainerProfile.restype = ctypes.c_long
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    sid_text = wintypes.LPWSTR()
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(sid_text)):
        kernel32.LocalFree(sid)
        raise _win_error("Could not encode AppContainer SID")
    return sid, sid_text, userenv, kernel32


def _acl(root: Path, sid_text: str, grant: bool, allow_write: bool = False) -> None:
    action = "/grant:r" if grant else "/remove:g"
    access = "M" if allow_write else "RX"
    permission = f"*{sid_text}:(OI)(CI){access}" if grant else f"*{sid_text}"
    result = subprocess.run(
        ["icacls.exe", str(root), action, permission, "/T", "/C", "/Q"],
        capture_output=True, text=True, timeout=90, check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode != 0:
        raise ExecutionError("Could not apply or remove the temporary AppContainer workspace ACL.")
