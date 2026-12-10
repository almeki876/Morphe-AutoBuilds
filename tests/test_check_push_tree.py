"""HQ-POL guard tests for ``scripts/check_push_tree.py``.

The guard was extended from a two-name forbidden list to a closed
top level: any unknown top-level entry fails, and any root-level
``cached-*`` entry (cache-restore byproducts such as
``cached-hqtest-v1.2.3.bin``) fails specifically.  All trees here are
built in temp directories -- the guard tests must not themselves
write into the real tree.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.check_push_tree import check_tree, main


class CheckPushTreeGuardTests(unittest.TestCase):
    def test_unknown_top_level_file_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "mystery-leftover.txt").write_text("stray", encoding="utf-8")
            self.assertIn("mystery-leftover.txt", check_tree(root))
            self.assertEqual(main(["--tree", str(root)]), 1)

    def test_known_tree_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("README.md", ".gitignore", "arch-config.json"):
                (root / name).write_text("x", encoding="utf-8")
            for name in ("src", "scripts", "tests", ".github"):
                (root / name).mkdir()
            self.assertEqual(check_tree(root), [])
            self.assertEqual(main(["--tree", str(root)]), 0)

    def test_cached_file_at_root_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "cached-hqtest-v1.2.3.bin").write_bytes(b"payload")
            (root / "cached-example-v1.2.3.apk").write_bytes(b"payload")
            found = check_tree(root)
            self.assertIn("cached-hqtest-v1.2.3.bin", found)
            self.assertIn("cached-example-v1.2.3.apk", found)
            self.assertEqual(main(["--tree", str(root)]), 1)

    def test_forbidden_paths_still_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "release-details").mkdir()
            self.assertIn("release-details", check_tree(root))
            self.assertEqual(main(["--tree", str(root)]), 1)


if __name__ == "__main__":
    unittest.main()
