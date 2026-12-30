import tempfile
import unittest
from pathlib import Path

from remote_builder_mcp import fleet


class FleetRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "fleet.sqlite3"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_main_node_identity_is_stable_and_online(self):
        first = fleet.ensure_local_node(self.db_path, Path(self.temp_dir.name))
        second = fleet.ensure_local_node(self.db_path, Path(self.temp_dir.name))
        self.assertEqual(first["node_id"], second["node_id"])
        self.assertEqual(second["node_type"], "main")
        self.assertEqual(second["status"], "online")
        self.assertTrue(second["trusted"])
        self.assertIn("command_execution", second["capabilities"])

    def test_list_and_get_node(self):
        node = fleet.ensure_local_node(self.db_path, Path(self.temp_dir.name))
        listed = fleet.list_nodes(self.db_path)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["node_id"], node["node_id"])
        self.assertEqual(fleet.get_node(self.db_path, node["node_id"])["nickname"], "main-node")

    def test_unknown_node_is_rejected(self):
        fleet.ensure_local_node(self.db_path, Path(self.temp_dir.name))
        with self.assertRaisesRegex(ValueError, "Unknown node_id"):
            fleet.get_node(self.db_path, "missing-node")

    def test_local_health_check_reports_transport_not_ready(self):
        fleet.ensure_local_node(self.db_path, Path(self.temp_dir.name))
        result = fleet.local_health_check(self.db_path, Path(self.temp_dir.name))
        self.assertTrue(result["healthy"])
        self.assertFalse(result["checks"]["remote_transport"])


if __name__ == "__main__":
    unittest.main()
