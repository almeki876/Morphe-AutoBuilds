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

    def test_run_outcomes_history_is_known_state(self) -> None:
        # The persist job commits this file to main; flagging it
        # failed every Repository Validation run on main.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "run-outcomes-history.jsonl").write_text(
                "{}\n", encoding="utf-8"
            )
            self.assertEqual(check_tree(root), [])
            self.assertEqual(check_tree(root, allow_git=True), [])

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
            (root / "persist-inputs").mkdir()
            self.assertIn("persist-inputs", check_tree(root))
            self.assertEqual(main(["--tree", str(root)]), 1)

    def test_release_details_is_known_state(self) -> None:
        # The release pipeline commits the per-release archive to
        # main on every publish; flagging it failed every Repository
        # Validation run on main after the 2026.12.11.1108 publish
        # recreated it.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "release-details" / "2026.12.11.1108").mkdir(
                parents=True
            )
            self.assertEqual(check_tree(root), [])
            self.assertEqual(check_tree(root, allow_git=True), [])

    # Latent-1: .git is rejected in a staging tree (the CLI default)
    # but allowed when the checked tree is a real checkout, as in CI.
    def test_git_dir_flagged_in_staging_tree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".git").mkdir()
            self.assertIn(".git", check_tree(root))
            self.assertEqual(main(["--tree", str(root)]), 1)

    def test_git_allowed_in_real_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("x", encoding="utf-8")
            (root / ".git").mkdir()
            self.assertEqual(check_tree(root, allow_git=True), [])
            # Worktree/submodule checkouts carry .git as a file.
            (root / ".git").rmdir()
            (root / ".git").write_text(
                "gitdir: elsewhere\n", encoding="utf-8"
            )
            self.assertEqual(check_tree(root, allow_git=True), [])

    def test_byproducts_still_flagged_in_real_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".git").mkdir()
            (root / "cached-foo.bin").write_bytes(b"payload")
            (root / "base-apk-cache-out").mkdir()
            (root / "persist-inputs").mkdir()
            found = check_tree(root, allow_git=True)
            self.assertNotIn(".git", found)
            self.assertIn("cached-foo.bin", found)
            self.assertIn("base-apk-cache-out", found)
            self.assertIn("persist-inputs", found)


if __name__ == "__main__":
    unittest.main()
