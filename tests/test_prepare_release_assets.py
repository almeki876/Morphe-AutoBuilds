"""Tests for output_apks-based release asset collection.

The create-release job used to collect release APKs with a bare
``*.apk`` glob over the restored build tree, which also swept up
rejected intermediates and failed pairs' outputs.  Collection now
prefers the explicit ``output_apks`` recorded by successful builds.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts import prepare_release_assets


class RecordedOutputApksTests(unittest.TestCase):
    def test_reads_json_and_txt_records_from_successful_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a-x.json").write_text(
                json.dumps(
                    {"app_name": "a", "source": "x", "status": "success", "output_apks": ["A.apk"]}
                ),
                encoding="utf-8",
            )
            (root / "b-y-build.txt").write_text(
                "app=b\nsource=y\nstatus=success\napk=B.apk\n",
                encoding="utf-8",
            )
            self.assertEqual(
                prepare_release_assets.recorded_output_apks(root),
                {"A.apk", "B.apk"},
            )

    def test_ignores_failed_pairs_and_log_text_after_heredoc(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a-x.json").write_text(
                json.dumps(
                    {"status": "failure", "output_apks": ["C.apk"]}
                ),
                encoding="utf-8",
            )
            (root / "b-y-build.txt").write_text(
                "app=b\nsource=y\nstatus=failure\n"
                "traceback_or_error_tail<<EOF\napk=D.apk\nEOF\n",
                encoding="utf-8",
            )
            self.assertEqual(
                prepare_release_assets.recorded_output_apks(root), set()
            )

    def test_missing_report_root_yields_empty_set(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(
                prepare_release_assets.recorded_output_apks(
                    Path(directory) / "nope"
                ),
                set(),
            )


class CollectApksFilterTests(unittest.TestCase):
    def _tree(self, root: Path) -> Path:
        source = root / "all-apks"
        for sub, name in (
            ("apk-a-x", "A.apk"),
            ("apk-b-y", "B.apk"),
            ("apk-c-z", "C-patch-intermediate.apk"),
        ):
            folder = source / sub
            folder.mkdir(parents=True)
            (folder / name).write_bytes(b"x")
        return source

    def test_allowed_names_filter_strays(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._tree(root)
            collected = prepare_release_assets.collect_apks(
                source, root / "release-apks", {"A.apk", "B.apk"}
            )
            self.assertEqual(
                [path.name for path in collected], ["A.apk", "B.apk"]
            )
            self.assertFalse(
                (root / "release-apks" / "C-patch-intermediate.apk").exists()
            )

    def test_no_allowed_names_keeps_legacy_glob_behaviour(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._tree(root)
            collected = prepare_release_assets.collect_apks(
                source, root / "release-apks"
            )
            self.assertEqual(len(collected), 3)

    def test_duplicate_quarantine_applies_to_collected_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "all-apks"
            for sub in ("one", "two"):
                folder = source / sub
                folder.mkdir(parents=True)
                (folder / "Same.apk").write_bytes(b"x")
            collected = prepare_release_assets.collect_apks(
                source, root / "release-apks", {"Same.apk"}
            )
            self.assertEqual(collected, [])


if __name__ == "__main__":
    unittest.main()
