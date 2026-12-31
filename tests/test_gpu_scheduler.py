from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from remote_builder_mcp import fleet, gpu_scheduler


class GpuSchedulerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "fleet.sqlite3"
        fleet.ensure_schema(self.db_path)
        self.now = int(time.time())

    def tearDown(self):
        self.temp_dir.cleanup()

    def add_node(
        self,
        node_id: str,
        *,
        status: str = "online",
        trusted: bool = True,
        telemetry_at: int | None = None,
        gpu: list[dict] | None = None,
    ):
        import json
        with fleet._db(self.db_path) as conn:
            conn.execute(
                """INSERT INTO fleet_nodes
                (node_id,nickname,hostname,node_type,status,trusted,created_at,last_seen_at,
                 telemetry_json,telemetry_at,connection_path)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    node_id, node_id, node_id.upper(), "worker", status, int(trusted),
                    self.now, self.now, json.dumps({"schema_version": 1, "gpu": gpu or []}),
                    telemetry_at if telemetry_at is not None else self.now, "lan",
                ),
            )

    @staticmethod
    def gpu(name: str, total: int, used: int, utilization: int = 20, temperature: int = 55):
        return {
            "index": 0, "name": name, "memory_total_mib": total,
            "memory_used_mib": used, "utilization_gpu_percent": utilization,
            "temperature_c": temperature,
        }

    def test_selects_best_fresh_online_trusted_gpu(self):
        self.add_node("gpu-a", gpu=[self.gpu("RTX 4090", 24000, 18000, 85, 75)])
        self.add_node("gpu-b", gpu=[self.gpu("RTX 4080", 16000, 2000, 15, 48)])
        result = gpu_scheduler.select_gpu_node(self.db_path, now=self.now)
        self.assertEqual(result["selected"]["node_id"], "gpu-b")
        self.assertEqual(result["selected"]["memory_free_mib"], 14000)
        self.assertEqual(len(result["candidates"]), 2)

    def test_rejects_stale_offline_and_untrusted_nodes(self):
        self.add_node("stale", telemetry_at=self.now - 61, gpu=[self.gpu("RTX", 24000, 0)])
        self.add_node("offline", status="offline", gpu=[self.gpu("RTX", 24000, 0)])
        self.add_node("untrusted", trusted=False, gpu=[self.gpu("RTX", 24000, 0)])
        result = gpu_scheduler.select_gpu_node(self.db_path, now=self.now)
        self.assertIsNone(result["selected"])
        self.assertEqual(result["candidates"], [])

    def test_applies_vram_model_and_load_constraints(self):
        self.add_node("small", gpu=[self.gpu("RTX 3060", 12000, 4000, 10, 50)])
        self.add_node("busy", gpu=[self.gpu("RTX 4090", 24000, 1000, 98, 50)])
        self.add_node("hot", gpu=[self.gpu("RTX 4090 Ti", 24000, 1000, 10, 92)])
        result = gpu_scheduler.select_gpu_node(
            self.db_path, min_free_vram_mib=10000, gpu_name="4090",
            max_utilization_percent=90, max_temperature_c=85, now=self.now,
        )
        self.assertIsNone(result["selected"])

    def test_invalid_requirements_are_rejected(self):
        with self.assertRaises(gpu_scheduler.GpuSchedulingError):
            gpu_scheduler.select_gpu_node(self.db_path, min_free_vram_mib=-1)
        with self.assertRaises(gpu_scheduler.GpuSchedulingError):
            gpu_scheduler.select_gpu_node(self.db_path, max_utilization_percent=101)

    def test_node_filter_is_exact(self):
        self.add_node("gpu-a", gpu=[self.gpu("RTX 4090", 24000, 1000)])
        self.add_node("gpu-b", gpu=[self.gpu("RTX 4090", 24000, 1000)])
        result = gpu_scheduler.select_gpu_node(self.db_path, node_id="gpu-b", now=self.now)
        self.assertEqual([item["node_id"] for item in result["candidates"]], ["gpu-b"])

    def test_reservation_reduces_capacity_for_next_request(self):
        self.add_node("gpu-a", gpu=[self.gpu("RTX 4090", 24000, 4000)])
        first = gpu_scheduler.reserve_gpu_node(
            self.db_path, session_id="session-a", requested_vram_mib=12000,
            node_id="gpu-a", now=self.now,
        )
        self.assertEqual(first["node_id"], "gpu-a")
        self.assertEqual(first["available_after_reservations_mib"], 8000)
        with self.assertRaises(gpu_scheduler.GpuSchedulingError):
            gpu_scheduler.reserve_gpu_node(
                self.db_path, session_id="session-b", requested_vram_mib=9000,
                node_id="gpu-a", now=self.now,
            )

    def test_reservation_expires_and_can_be_released_by_owner(self):
        self.add_node("gpu-a", gpu=[self.gpu("RTX 4090", 24000, 4000)])
        reservation = gpu_scheduler.reserve_gpu_node(
            self.db_path, session_id="session-a", requested_vram_mib=12000,
            node_id="gpu-a", ttl_seconds=30, now=self.now,
        )
        with self.assertRaises(gpu_scheduler.GpuSchedulingError):
            gpu_scheduler.release_gpu_reservation(self.db_path, reservation["reservation_id"], "other-session")
        released = gpu_scheduler.release_gpu_reservation(
            self.db_path, reservation["reservation_id"], "session-a",
        )
        self.assertTrue(released["released"])
        listed = gpu_scheduler.list_gpu_reservations(self.db_path, "session-a")
        self.assertFalse(listed[0]["active"])

    def test_expired_reservations_do_not_block_new_capacity(self):
        self.add_node("gpu-a", gpu=[self.gpu("RTX 4090", 24000, 4000)])
        gpu_scheduler.reserve_gpu_node(
            self.db_path, session_id="session-a", requested_vram_mib=12000,
            node_id="gpu-a", now=self.now,
        )
        with fleet._db(self.db_path) as conn:
            conn.execute("UPDATE fleet_nodes SET telemetry_at=? WHERE node_id='gpu-a'", (self.now + 901,))
        next_reservation = gpu_scheduler.reserve_gpu_node(
            self.db_path, session_id="session-b", requested_vram_mib=12000,
            node_id="gpu-a", now=self.now + 901,
        )
        self.assertEqual(next_reservation["node_id"], "gpu-a")


if __name__ == "__main__":
    unittest.main()
