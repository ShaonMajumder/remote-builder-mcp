"""Bounded, privacy-conscious hardware and health telemetry for Robist workers."""
from __future__ import annotations

import csv
import io
import os
import platform
import subprocess
import time
from typing import Any


def collect_telemetry() -> dict[str, Any]:
    """Collect a small resource snapshot; never collect command lines or file contents."""
    now = int(time.time())
    cpu: dict[str, Any] = {
        "model": (platform.processor() or platform.machine() or "unknown")[:128],
        "logical_cores": os.cpu_count() or 0,
        "utilization_percent": None,
    }
    memory: dict[str, Any] = {
        "total_bytes": None, "available_bytes": None, "used_bytes": None, "utilization_percent": None,
    }
    disks: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    process_count = None
    try:
        import psutil  # type: ignore
        cpu["utilization_percent"] = round(float(psutil.cpu_percent(interval=0.1)), 1)
        vm = psutil.virtual_memory()
        memory = {
            "total_bytes": int(vm.total), "available_bytes": int(vm.available),
            "used_bytes": int(vm.used), "utilization_percent": round(float(vm.percent), 1),
        }
        for part in psutil.disk_partitions(all=False)[:8]:
            try:
                usage = psutil.disk_usage(part.mountpoint)
                disks.append({
                    "mount": str(part.mountpoint)[:96], "total_bytes": int(usage.total),
                    "used_bytes": int(usage.used), "free_bytes": int(usage.free),
                    "utilization_percent": round(float(usage.percent), 1),
                })
            except (OSError, PermissionError):
                continue
        process_count = len(psutil.pids())
        tracked = []
        for proc in psutil.process_iter(["pid", "name", "memory_percent"]):
            try:
                proc.cpu_percent(None)  # establish a short per-process sampling baseline
                tracked.append((proc, proc.info))
            except (psutil.Error, OSError, ValueError, TypeError):
                continue
        time.sleep(0.1)
        candidates = []
        for proc, info in tracked:
            try:
                candidates.append({
                    "pid": int(info.get("pid") or 0),
                    "name": str(info.get("name") or "unknown")[:96],
                    "cpu_percent": round(float(proc.cpu_percent(None)), 1),
                    "memory_percent": round(float(info.get("memory_percent") or 0.0), 2),
                })
            except (psutil.Error, OSError, ValueError, TypeError):
                continue
        processes = sorted(candidates, key=lambda item: item["cpu_percent"], reverse=True)[:10]
    except ImportError:
        pass

    gpu: list[dict[str, Any]] = []
    try:
        result = subprocess.run(
            ["nvidia-smi", "--query-gpu=index,name,memory.total,memory.used,utilization.gpu,utilization.memory,temperature.gpu",
             "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=3, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode == 0:
            for row in csv.reader(io.StringIO(result.stdout)):
                if len(row) < 7 or len(gpu) >= 8:
                    continue
                def number(value: str):
                    value = value.strip()
                    try:
                        return float(value) if value and value.lower() not in ("n/a", "[not supported]") else None
                    except ValueError:
                        return None
                gpu.append({
                    "index": int(number(row[0]) or 0), "name": row[1].strip()[:128],
                    "memory_total_mib": number(row[2]), "memory_used_mib": number(row[3]),
                    "utilization_gpu_percent": number(row[4]),
                    "utilization_memory_percent": number(row[5]), "temperature_c": number(row[6]),
                })
    except (OSError, subprocess.SubprocessError):
        pass

    return {
        "schema_version": 1,
        "collected_at": now,
        "cpu": cpu,
        "memory": memory,
        "disks": disks,
        "gpu": gpu,
        "process_count": process_count,
        "top_processes": processes,
    }
