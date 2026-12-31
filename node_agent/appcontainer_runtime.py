"""Bounded-output Windows AppContainer process runner.

The child has no network capabilities, receives only a minimal environment,
and can access only its granted workspace plus a private per-job profile.
Stdout/stderr are drained through pipes with a strict combined memory limit.
"""
from __future__ import annotations

import ctypes
import msvcrt
import os
import shutil
import subprocess
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import Sequence

from node_agent import execution as base

ExecutionError = base.ExecutionError
MAX_OUTPUT_BYTES = base.MAX_OUTPUT_BYTES
MAX_TIMEOUT_SECONDS = base.MAX_TIMEOUT_SECONDS
_PROCESS_MEMORY_LIMIT = base._PROCESS_MEMORY_LIMIT
_JOB_MEMORY_LIMIT = base._JOB_MEMORY_LIMIT


def run_isolated(
    workspace_root: str | Path,
    executable: str,
    argv: Sequence[str],
    *,
    timeout_seconds: int = 180,
    stop_event=None,
    allow_write: bool = False,
    state_dir: str | Path | None = None,
) -> dict:
    exe, args, timeout = base.validate_execution_request(executable, argv, timeout_seconds)
    if os.name != "nt":
        raise ExecutionError("AppContainer execution requires Windows.")
    if allow_write:
        raise ExecutionError("Writable remote execution is disabled until staged workspace writeback is implemented.")
    root = base._workspace(workspace_root)
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve()
    program_roots = [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")).resolve(),
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")).resolve(),
    ]
    executable_roots = [root, system_root, *program_roots]
    if not any(exe == allowed_root or allowed_root in exe.parents for allowed_root in executable_roots):
        raise ExecutionError("Executable must reside inside the approved workspace or a trusted Windows/Program Files directory.")
    if state_dir is None:
        raise ExecutionError("A protected service state directory is required.")
    state_raw = Path(state_dir)
    if not state_raw.is_absolute() or str(state_raw).startswith("\\\\") or base._has_reparse_component(state_raw.parent):
        raise ExecutionError("Execution state directory must be a local path without reparse points.")
    state_raw.mkdir(parents=True, exist_ok=True)
    if base._has_reparse_component(state_raw):
        raise ExecutionError("Execution state directory cannot contain reparse points.")
    state_root = state_raw.resolve(strict=True)
    if state_root == root or root in state_root.parents:
        raise ExecutionError("Execution state directory must be outside the granted workspace.")

    profile_name = "RobistExec-" + __import__("secrets").token_hex(16)
    sandbox_home = state_root / (".robist-profile-" + __import__("secrets").token_hex(8))
    temp_dir = sandbox_home / "Temp"
    roaming_dir = sandbox_home / "AppData" / "Roaming"
    local_dir = sandbox_home / "AppData" / "Local"
    for directory in (temp_dir, roaming_dir, local_dir):
        directory.mkdir(parents=True, exist_ok=True)

    sid = sid_text = None
    userenv = kernel32 = None
    acl_roots: list[Path] = []
    process_info = base._PROCESS_INFORMATION()
    process_assigned = False
    job = None
    stdout_read = stdout_write = stderr_read = stderr_write = stdin_handle = None
    reader_threads: list[threading.Thread] = []
    output_buffers = [bytearray(), bytearray()]
    output_total = [0]
    output_lock = threading.Lock()
    output_overflow = threading.Event()
    started = time.monotonic()

    try:
        sid, sid_text, userenv, kernel32 = base._profile_sid(profile_name)
        _acl = base._acl
        _acl(root, sid_text.value, True, allow_write=allow_write)
        acl_roots.append(root)
        _acl(sandbox_home, sid_text.value, True, allow_write=True)
        acl_roots.append(sandbox_home)

        security = base._SECURITY_ATTRIBUTES(ctypes.sizeof(base._SECURITY_ATTRIBUTES), None, True)
        kernel32.CreatePipe.argtypes = [
            ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE),
            ctypes.POINTER(base._SECURITY_ATTRIBUTES), wintypes.DWORD,
        ]
        kernel32.CreatePipe.restype = wintypes.BOOL
        kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
        kernel32.SetHandleInformation.restype = wintypes.BOOL
        stdout_read = wintypes.HANDLE()
        stdout_write = wintypes.HANDLE()
        stderr_read = wintypes.HANDLE()
        stderr_write = wintypes.HANDLE()
        if not kernel32.CreatePipe(ctypes.byref(stdout_read), ctypes.byref(stdout_write), ctypes.byref(security), 0):
            raise base._win_error("Could not create stdout pipe")
        if not kernel32.CreatePipe(ctypes.byref(stderr_read), ctypes.byref(stderr_write), ctypes.byref(security), 0):
            raise base._win_error("Could not create stderr pipe")
        if not kernel32.SetHandleInformation(stdout_read, 1, 0) or not kernel32.SetHandleInformation(stderr_read, 1, 0):
            raise base._win_error("Could not protect parent pipe handles from inheritance")

        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            ctypes.POINTER(base._SECURITY_ATTRIBUTES), wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        stdin_handle = kernel32.CreateFileW("NUL", 0x80000000, 0x3, ctypes.byref(security), 3, 0x80, None)
        invalid = ctypes.c_void_p(-1).value
        if stdin_handle in (None, invalid):
            raise base._win_error("Could not create isolated process stdin")

        needed = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(needed))
        attr_buffer = ctypes.create_string_buffer(needed.value)
        attrs = ctypes.cast(attr_buffer, ctypes.c_void_p)
        if not kernel32.InitializeProcThreadAttributeList(attrs, 2, 0, ctypes.byref(needed)):
            raise base._win_error("Could not initialize process attribute list")
        try:
            caps = base._SECURITY_CAPABILITIES(sid, None, 0, 0)
            if not kernel32.UpdateProcThreadAttribute(
                attrs, 0, 0x00020009, ctypes.byref(caps), ctypes.sizeof(caps), None, None
            ):
                raise base._win_error("Could not attach no-capability AppContainer identity")
            handles = (ctypes.c_void_p * 3)(
                stdout_write.value, stderr_write.value, ctypes.cast(stdin_handle, ctypes.c_void_p).value
            )
            if not kernel32.UpdateProcThreadAttribute(
                attrs, 0, 0x00020002, ctypes.byref(handles), ctypes.sizeof(handles), None, None
            ):
                raise base._win_error("Could not restrict inherited process handles")

            startup = base._STARTUPINFOEXW()
            startup.StartupInfo.cb = ctypes.sizeof(startup)
            startup.StartupInfo.dwFlags = 0x00000100
            startup.StartupInfo.wShowWindow = 0
            startup.StartupInfo.hStdInput = stdin_handle
            startup.StartupInfo.hStdOutput = stdout_write
            startup.StartupInfo.hStdError = stderr_write
            startup.lpAttributeList = attrs
            proc = base._PROCESS_INFORMATION()

            drive, home_relative = os.path.splitdrive(str(sandbox_home))
            system_root = os.environ.get("SystemRoot", r"C:\Windows")
            env = {
                "APPDATA": str(roaming_dir),
                "HOMEDRIVE": drive or "C:",
                "HOMEPATH": home_relative or "\\RobistSandbox",
                "LOCALAPPDATA": str(local_dir),
                "PATH": str(Path(system_root) / "System32") + ";" + str(exe.parent),
                "ProgramFiles": os.environ.get("ProgramFiles", r"C:\Program Files"),
                "SystemDrive": os.environ.get("SystemDrive", "C:"),
                "SystemRoot": system_root,
                "TEMP": str(temp_dir),
                "TMP": str(temp_dir),
                "USERPROFILE": str(sandbox_home),
                "WINDIR": os.environ.get("WINDIR", system_root),
            }
            env_block = ctypes.create_unicode_buffer(
                chr(0).join(f"{key}={value}" for key, value in sorted(env.items(), key=lambda item: item[0].upper())) + chr(0) * 2
            )
            command = ctypes.create_unicode_buffer(subprocess.list2cmdline([str(exe), *args]))
            kernel32.CreateProcessW.restype = wintypes.BOOL
            kernel32.CreateProcessW.argtypes = [
                wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
                ctypes.POINTER(base._STARTUPINFOEXW), ctypes.POINTER(base._PROCESS_INFORMATION),
            ]
            flags = 0x00080000 | 0x00000004 | 0x00000400 | 0x08000000
            if not kernel32.CreateProcessW(
                str(exe), command, None, None, True, flags, ctypes.cast(env_block, ctypes.c_void_p),
                str(root), ctypes.byref(startup), ctypes.byref(proc),
            ):
                raise base._win_error("AppContainer process creation failed")
            process_info = proc
            # Fail closed if Windows did not actually create an AppContainer token.
            advapi = ctypes.WinDLL("advapi32", use_last_error=True)
            advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
            advapi.OpenProcessToken.restype = wintypes.BOOL
            advapi.GetTokenInformation.argtypes = [
                wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
            ]
            advapi.GetTokenInformation.restype = wintypes.BOOL
            token = wintypes.HANDLE()
            if not advapi.OpenProcessToken(process_info.hProcess, 0x0008, ctypes.byref(token)):
                raise base._win_error("Could not inspect isolated process token")
            try:
                is_appcontainer = wintypes.DWORD()
                returned = wintypes.DWORD()
                if not advapi.GetTokenInformation(
                    token, 29, ctypes.byref(is_appcontainer), ctypes.sizeof(is_appcontainer), ctypes.byref(returned)
                ) or not is_appcontainer.value:
                    raise ExecutionError("Windows did not create an AppContainer token; refusing to execute.")
                capabilities = ctypes.create_string_buffer(4096)
                if not advapi.GetTokenInformation(token, 30, capabilities, len(capabilities), ctypes.byref(returned)):
                    raise base._win_error("Could not inspect AppContainer capabilities")
                if wintypes.DWORD.from_buffer(capabilities).value != 0:
                    raise ExecutionError("AppContainer unexpectedly has network or other capabilities; refusing to execute.")
                class _SID_AND_ATTRIBUTES(ctypes.Structure):
                    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]
                label_buffer = ctypes.create_string_buffer(1024)
                if not advapi.GetTokenInformation(token, 25, label_buffer, len(label_buffer), ctypes.byref(returned)):
                    raise base._win_error("Could not inspect AppContainer integrity level")
                label = ctypes.cast(label_buffer, ctypes.POINTER(_SID_AND_ATTRIBUTES)).contents
                advapi.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
                advapi.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
                advapi.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
                advapi.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
                sub_count_ptr = advapi.GetSidSubAuthorityCount(label.Sid)
                if not sub_count_ptr or not sub_count_ptr.contents.value:
                    raise ExecutionError("AppContainer integrity SID is malformed.")
                integrity_rid = advapi.GetSidSubAuthority(
                    label.Sid, sub_count_ptr.contents.value - 1
                ).contents.value
                if integrity_rid > 0x1000:
                    raise ExecutionError("AppContainer integrity is not Low; refusing to execute.")
            finally:
                kernel32.CloseHandle(token)
        finally:
            kernel32.DeleteProcThreadAttributeList(attrs)

        if stdout_write:
            kernel32.CloseHandle(stdout_write)
        if stderr_write:
            kernel32.CloseHandle(stderr_write)
        stdout_write = stderr_write = None

        def start_reader(handle, index: int):
            handle_value = handle.value
            fd = msvcrt.open_osfhandle(handle_value, os.O_RDONLY | os.O_BINARY)
            def drain():
                try:
                    with os.fdopen(fd, "rb", buffering=0) as stream:
                        while True:
                            chunk = stream.read(8192)
                            if not chunk:
                                break
                            with output_lock:
                                remaining = MAX_OUTPUT_BYTES - output_total[0]
                                if remaining > 0:
                                    output_buffers[index].extend(chunk[:remaining])
                                output_total[0] += len(chunk)
                                if output_total[0] > MAX_OUTPUT_BYTES:
                                    output_overflow.set()
                except OSError:
                    output_overflow.set()
            thread = threading.Thread(target=drain, name=f"RobistExecOutput{index}", daemon=True)
            thread.start()
            return thread

        reader_threads.append(start_reader(stdout_read, 0))
        stdout_read = None
        reader_threads.append(start_reader(stderr_read, 1))
        stderr_read = None

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            raise base._win_error("Could not create process containment job")
        limits = base._JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limits.BasicLimitInformation.LimitFlags = 0x00002000 | 0x00000008 | 0x00000002 | 0x00000100 | 0x00000200
        limits.BasicLimitInformation.ActiveProcessLimit = 32
        limits.BasicLimitInformation.PerProcessUserTimeLimit = timeout * 10_000_000
        limits.ProcessMemoryLimit = _PROCESS_MEMORY_LIMIT
        limits.JobMemoryLimit = _JOB_MEMORY_LIMIT
        if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise base._win_error("Could not set process-tree resource limits")
        if not kernel32.AssignProcessToJobObject(job, process_info.hProcess):
            raise base._win_error("Could not attach process to containment job")
        process_assigned = True
        if kernel32.ResumeThread(process_info.hThread) == 0xFFFFFFFF:
            raise base._win_error("Could not resume isolated process")

        deadline = time.monotonic() + timeout
        status = "completed"
        while True:
            # Cancellation is authoritative when requested before this poll,
            # even if a short process exits during the same scheduling interval.
            if stop_event is not None and stop_event.is_set():
                status = "cancelled"
                kernel32.TerminateJobObject(job, 1)
                kernel32.WaitForSingleObject(process_info.hProcess, 5000)
                break
            if output_overflow.is_set():
                status = "output_limit"
                kernel32.TerminateJobObject(job, 1)
                kernel32.WaitForSingleObject(process_info.hProcess, 5000)
                break
            wait = kernel32.WaitForSingleObject(process_info.hProcess, 100)
            if wait == 0:
                break
            if wait != 0x102:
                raise base._win_error("Process wait failed")
            if time.monotonic() >= deadline:
                status = "timeout"
                kernel32.TerminateJobObject(job, 1)
                kernel32.WaitForSingleObject(process_info.hProcess, 5000)
                break

        if job:
            kernel32.TerminateJobObject(job, 0)
            kernel32.CloseHandle(job)
            job = None
        for thread in reader_threads:
            thread.join(timeout=5)
            if thread.is_alive():
                raise ExecutionError("Execution output pipes did not close after process-tree termination.")
        if output_overflow.is_set():
            status = "output_limit"

        exit_code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(process_info.hProcess, ctypes.byref(exit_code)):
            raise base._win_error("Could not read isolated process exit code")
        return {
            "status": status, "exit_code": int(exit_code.value),
            "stdout": bytes(output_buffers[0]).decode("utf-8", errors="replace"),
            "stderr": bytes(output_buffers[1]).decode("utf-8", errors="replace"),
            "duration_seconds": round(time.monotonic() - started, 3),
        }
    finally:
        if kernel32:
            if process_info.hProcess and not process_assigned:
                kernel32.TerminateProcess(process_info.hProcess, 1)
                kernel32.WaitForSingleObject(process_info.hProcess, 5000)
            if job:
                kernel32.CloseHandle(job)
            for handle in (stdout_write, stderr_write, stdout_read, stderr_read, stdin_handle,
                           process_info.hThread, process_info.hProcess):
                if handle:
                    kernel32.CloseHandle(handle)
        for thread in reader_threads:
            if thread.is_alive():
                thread.join(timeout=1)
        cleanup_error = None
        if sid_text:
            for acl_root in reversed(acl_roots):
                try:
                    base._acl(acl_root, sid_text.value, False)
                except Exception as exc:
                    cleanup_error = exc
        shutil.rmtree(sandbox_home, ignore_errors=True)
        if sid_text and kernel32:
            kernel32.LocalFree(sid_text)
        if sid and kernel32:
            kernel32.LocalFree(sid)
        if userenv:
            try:
                result = userenv.DeleteAppContainerProfile(profile_name)
                if result & 0x80000000 and cleanup_error is None:
                    cleanup_error = base._win_error("Could not delete temporary AppContainer profile")
            except Exception as exc:
                if cleanup_error is None:
                    cleanup_error = exc
        if cleanup_error is not None:
            raise ExecutionError("Execution isolation cleanup failed; worker execution is disabled for safety.") from cleanup_error
