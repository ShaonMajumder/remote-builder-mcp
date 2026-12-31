"""Capacity-aware GPU worker selection for the main fleet coordinator.

This module is deliberately read-only: it ranks fresh, online GPU telemetry.
It does not submit workloads or infer that a node is ready when telemetry is
missing or stale.
"""
from __future__ import annotations

import time
from typing import Any

from . import fleet


MAX_TELEMETRY_AGE_SECONDS = 60
MAX_GPU_COUNT = 8


class GpuSchedulingError(ValueError):
    pass


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _gpu_candidates(
    node: dict[str, Any],
    *,
    observed_at: int | None,
    now: int,
    min_free_vram_mib: float,
    gpu_name: str,
    max_utilization_percent: float,
    max_temperature_c: float,
) -> list[dict[str, Any]]:
    if node.get("status") != "online" or not node.get("trusted"):
        return []
    if not observed_at or now - int(observed_at) > MAX_TELEMETRY_AGE_SECONDS:
        return []

    telemetry = node.get("telemetry") or {}
    gpus = telemetry.get("gpu") if isinstance(telemetry, dict) else None
    if not isinstance(gpus, list):
        return []

    results: list[dict[str, Any]] = []
    for gpu in gpus[:MAX_GPU_COUNT]:
        if not isinstance(gpu, dict):
            continue
        name = str(gpu.get("name") or "Unknown GPU")[:128]
        if gpu_name and gpu_name.casefold() not in name.casefold():
            continue
        total = _number(gpu.get("memory_total_mib"))
        used = _number(gpu.get("memory_used_mib"))
        utilization = _number(gpu.get("utilization_gpu_percent"))
        temperature = _number(gpu.get("temperature_c"))
        if total is None or used is None or total <= 0 or used < 0 or used > total:
            continue
        free = max(0.0, total - used)
        if free < min_free_vram_mib:
            continue
        if utilization is not None and utilization > max_utilization_percent:
            continue
        if temperature is not None and temperature > max_temperature_c:
            continue
        # Unknown utilization/temperature are not treated as zero load. The
        # candidate remains eligible, but receives a conservative score.
        util_score = 100.0 - utilization if utilization is not None else 25.0
        temp_score = max(0.0, 100.0 - temperature) if temperature is not None else 25.0
        free_ratio = free / total
        score = free_ratio * 60.0 + util_score * 0.25 + temp_score * 0.15
        results.append({
            "node_id": node["node_id"],
            "nickname": node.get("nickname") or node.get("hostname") or node["node_id"],
            "hostname": node.get("hostname", ""),
            "connection_path": node.get("connection_path", ""),
            "gpu_index": int(gpu.get("index") or 0),
            "gpu_name": name,
            "memory_total_mib": round(total, 1),
            "memory_used_mib": round(used, 1),
            "memory_free_mib": round(free, 1),
            "utilization_gpu_percent": utilization,
            "temperature_c": temperature,
            "telemetry_at": int(observed_at),
            "telemetry_age_seconds": max(0, now - int(observed_at)),
            "score": round(score, 3),
        })
    return results


def select_gpu_node(
    db_path,
    *,
    min_free_vram_mib: float = 0,
    gpu_name: str = "",
    node_id: str = "",
    max_utilization_percent: float = 95,
    max_temperature_c: float = 85,
    now: int | None = None,
) -> dict[str, Any]:
    """Return the best eligible GPU device using only fresh trusted telemetry."""
    if isinstance(min_free_vram_mib, bool) or not isinstance(min_free_vram_mib, (int, float)) or not 0 <= min_free_vram_mib <= 2_000_000:
        raise GpuSchedulingError("min_free_vram_mib must be between 0 and 2,000,000.")
    if not 0 <= max_utilization_percent <= 100:
        raise GpuSchedulingError("max_utilization_percent must be between 0 and 100.")
    if not 0 <= max_temperature_c <= 120:
        raise GpuSchedulingError("max_temperature_c must be between 0 and 120.")
    if not isinstance(gpu_name, str) or len(gpu_name) > 128:
        raise GpuSchedulingError("gpu_name must be a string of at most 128 characters.")
    if not isinstance(node_id, str) or len(node_id) > 128:
        raise GpuSchedulingError("node_id must be a string of at most 128 characters.")

    current = int(now if now is not None else time.time())
    nodes = fleet.list_nodes(db_path)
    if node_id:
        nodes = [item for item in nodes if item.get("node_id") == node_id]
    candidates: list[dict[str, Any]] = []
    for node in nodes:
        if node.get("node_type") == "main":
            # Main-node telemetry is sampled on demand so the coordinator
            # remains eligible without waiting for a remote heartbeat.
            try:
                from node_agent.telemetry import collect_telemetry
                snapshot = collect_telemetry()
                observed_at = int(snapshot.get("collected_at") or current)
                node = {**node, "telemetry": snapshot}
            except Exception:
                observed_at = None
        else:
            observed_at = node.get("telemetry_at")
        candidates.extend(_gpu_candidates(
            node,
            observed_at=observed_at,
            now=current,
            min_free_vram_mib=float(min_free_vram_mib),
            gpu_name=gpu_name.strip(),
            max_utilization_percent=float(max_utilization_percent),
            max_temperature_c=float(max_temperature_c),
        ))

    candidates.sort(key=lambda item: (-item["score"], -item["memory_free_mib"], item["node_id"], item["gpu_index"]))
    return {
        "selected": candidates[0] if candidates else None,
        "candidates": candidates,
        "generated_at": current,
        "constraints": {
            "min_free_vram_mib": float(min_free_vram_mib),
            "gpu_name": gpu_name.strip(),
            "node_id": node_id.strip(),
            "max_utilization_percent": float(max_utilization_percent),
            "max_temperature_c": float(max_temperature_c),
            "max_telemetry_age_seconds": MAX_TELEMETRY_AGE_SECONDS,
        },
        "reason": (
            "Selected the highest-scoring online trusted GPU with fresh telemetry."
            if candidates else
            "No online trusted GPU matched the requirements with telemetry no older than 60 seconds."
        ),
    }
