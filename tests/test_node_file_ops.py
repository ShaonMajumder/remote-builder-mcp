from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from node_agent.file_ops import (
    FileOperationError, diff_workspace_files, edit_workspace_file,
    list_tree, read_workspace_file, resolve_workspace_path,
    search_workspace, write_workspace_file,
)


class WorkerWorkspaceFileOperationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("alpha\nbeta\n", encoding="utf-8")
        (self.root / "README.md").write_text("Robist workspace\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_tree_search_read(self):
        tree = list_tree(self.root, ".", max_depth=3, max_entries=20)
        self.assertTrue(any(item["path"] == "src/app.py" for item in tree["entries"]))
        found = search_workspace(self.root, ".", "beta", mode="content")
        self.assertEqual(found["results"][0]["path"], "src/app.py")
        self.assertEqual(read_workspace_file(self.root, "src/app.py")["content"].replace("\r\n", "\n"), "alpha\nbeta\n")

    def test_write_and_edit_are_atomic_and_confined(self):
        result = write_workspace_file(self.root, "src/new.txt", "first")
        self.assertEqual(result["status"], "written")
        edit_workspace_file(self.root, "src/new.txt", "first", "second")
        self.assertEqual(read_workspace_file(self.root, "src/new.txt")["content"], "second")

    def test_diff_is_read_only(self):
        result = diff_workspace_files(self.root, "README.md", "changed\n")
        self.assertTrue(result["changed"])
        self.assertIn("-Robist workspace", result["diff"])
        self.assertEqual(read_workspace_file(self.root, "README.md")["content"].replace("\r\n", "\n"), "Robist workspace\n")

    def test_parent_traversal_and_absolute_paths_rejected(self):
        for value in ("../outside.txt", str(self.root / "README.md"), ".."):
            with self.assertRaises(FileOperationError):
                resolve_workspace_path(self.root, value)

    def test_symlink_is_rejected(self):
        outside = self.root.parent / (self.root.name + "-outside.txt")
        outside.write_text("outside", encoding="utf-8")
        link = self.root / "outside-link"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation is unavailable")
        try:
            with self.assertRaises(FileOperationError):
                read_workspace_file(self.root, "outside-link")
        finally:
            link.unlink(missing_ok=True)
            outside.unlink(missing_ok=True)

    def test_large_file_is_rejected(self):
        from node_agent.file_ops import MAX_READ_BYTES
        (self.root / "large.bin").write_bytes(b"x" * (MAX_READ_BYTES + 1))
        with self.assertRaises(FileOperationError):
            read_workspace_file(self.root, "large.bin")


if __name__ == "__main__":
    unittest.main()
