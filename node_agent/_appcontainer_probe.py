import ctypes, subprocess, os
from ctypes import wintypes

class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_=[("AppContainerSid",ctypes.c_void_p),("Capabilities",ctypes.c_void_p),("CapabilityCount",wintypes.DWORD),("Reserved",wintypes.DWORD)]
class STARTUPINFOW(ctypes.Structure):
    _fields_=[("cb",wintypes.DWORD),("lpReserved",wintypes.LPWSTR),("lpDesktop",wintypes.LPWSTR),("lpTitle",wintypes.LPWSTR),("dwX",wintypes.DWORD),("dwY",wintypes.DWORD),("dwXSize",wintypes.DWORD),("dwYSize",wintypes.DWORD),("dwXCountChars",wintypes.DWORD),("dwYCountChars",wintypes.DWORD),("dwFillAttribute",wintypes.DWORD),("dwFlags",wintypes.DWORD),("wShowWindow",wintypes.WORD),("cbReserved2",wintypes.WORD),("lpReserved2",ctypes.c_void_p),("hStdInput",wintypes.HANDLE),("hStdOutput",wintypes.HANDLE),("hStdError",wintypes.HANDLE)]
class STARTUPINFOEXW(ctypes.Structure):
    _fields_=[("StartupInfo",STARTUPINFOW),("lpAttributeList",ctypes.c_void_p)]
class PROCESS_INFORMATION(ctypes.Structure):
    _fields_=[("hProcess",wintypes.HANDLE),("hThread",wintypes.HANDLE),("dwProcessId",wintypes.DWORD),("dwThreadId",wintypes.DWORD)]

kernel32=ctypes.WinDLL("kernel32",use_last_error=True)
userenv=ctypes.WinDLL("userenv",use_last_error=True)
profile="RobistFleetExecutionProbe"
sid=ctypes.c_void_p()
hr=userenv.CreateAppContainerProfile(profile,profile,"Robist execution isolation probe",None,0,ctypes.byref(sid))
if hr & 0x80000000:
    derive=userenv.DeriveAppContainerSidFromAppContainerName
    derive.argtypes=[wintypes.LPCWSTR,ctypes.POINTER(ctypes.c_void_p)]
    derive.restype=ctypes.c_long
    hr=derive(profile,ctypes.byref(sid))
if hr & 0x80000000: raise OSError(f"AppContainer profile HRESULT {hr:#x}")
try:
    size=ctypes.c_size_t(0)
    kernel32.InitializeProcThreadAttributeList(None,1,0,ctypes.byref(size))
    buf=ctypes.create_string_buffer(size.value)
    attr=ctypes.cast(buf,ctypes.c_void_p)
    if not kernel32.InitializeProcThreadAttributeList(attr,1,0,ctypes.byref(size)): raise ctypes.WinError(ctypes.get_last_error())
    try:
        caps=SECURITY_CAPABILITIES(sid,None,0,0)
        if not kernel32.UpdateProcThreadAttribute(attr,0,0x00020009,ctypes.byref(caps),ctypes.sizeof(caps),None,None): raise ctypes.WinError(ctypes.get_last_error())
        si=STARTUPINFOEXW()
        si.StartupInfo.cb=ctypes.sizeof(si)
        si.StartupInfo.dwFlags=1
        si.StartupInfo.wShowWindow=0
        pi=PROCESS_INFORMATION()
        cmd=ctypes.create_unicode_buffer(r"C:\Windows\System32\cmd.exe /c exit 0")
        flags=0x00080000|0x00000004|0x08000000
        if not kernel32.CreateProcessW(None,cmd,None,None,False,flags,None,r"C:\Windows\System32",ctypes.byref(si),ctypes.byref(pi)):
            raise ctypes.WinError(ctypes.get_last_error())
        kernel32.ResumeThread(pi.hThread)
        wait=kernel32.WaitForSingleObject(pi.hProcess,10000)
        code=wintypes.DWORD()
        kernel32.GetExitCodeProcess(pi.hProcess,ctypes.byref(code))
        print("wait",wait,"exit",code.value,"pid",pi.dwProcessId)
        kernel32.CloseHandle(pi.hThread); kernel32.CloseHandle(pi.hProcess)
    finally: kernel32.DeleteProcThreadAttributeList(attr)
finally:
    kernel32.LocalFree(sid)
