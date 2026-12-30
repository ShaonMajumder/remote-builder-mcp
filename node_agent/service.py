"""Windows Service Control Manager entry point for the Robist Node Agent."""
from __future__ import annotations

import threading

import servicemanager
import win32event
import win32service
import win32serviceutil

from node_agent.agent import run_agent


class RobistNodeAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "RobistNodeAgent"
    _svc_display_name_ = "Robist Node Agent"
    _svc_description_ = "Securely connects this computer to its approved Robist main coordinator."

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = threading.Event()
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stop_event.set()
        win32event.SetEvent(self.hWaitStop)

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("Robist Node Agent service started")
        self.ReportServiceStatus(win32service.SERVICE_RUNNING)
        try:
            run_agent(self.stop_event)
        except Exception as exc:
            servicemanager.LogErrorMsg(f"Robist Node Agent stopped: {exc}")
            raise


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(RobistNodeAgentService)
