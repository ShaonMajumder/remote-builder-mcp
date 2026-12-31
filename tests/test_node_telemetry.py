from __future__ import annotations

import json
import unittest

from node_agent.telemetry import collect_telemetry


class WorkerTelemetryCollectorTests(unittest.TestCase):
    def test_snapshot_is_bounded_and_json_serializable(self):
        snapshot = collect_telemetry()
        self.assertEqual(snapshot["schema_version"], 1)
        self.assertIsInstance(snapshot["collected_at"], int)
        self.assertLessEqual(len(snapshot["disks"]), 8)
        self.assertLessEqual(len(snapshot["gpu"]), 8)
        self.assertLessEqual(len(snapshot["top_processes"]), 10)
        self.assertIn("logical_cores", snapshot["cpu"])
        self.assertIn("total_bytes", snapshot["memory"])
        self.assertLessEqual(len(json.dumps(snapshot).encode("utf-8")), 8192)
        for process in snapshot["top_processes"]:
            self.assertEqual(set(process), {"pid", "name", "cpu_percent", "memory_percent"})
            self.assertNotIn("cmdline", process)


if __name__ == "__main__":
    unittest.main()
