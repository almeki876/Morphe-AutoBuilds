"""Tests for the R2-D remediation batch.

- R2-D-2: the ambient CI/workflow environment is pinned for the
  unittest gate by ``tests/__init__.py`` (the conftest equivalent).
- W2-31/W3-08: release pages state the final-APK VirusTotal
  coverage instead of implying it via "Included".
- W3-13: the per-app status pages render from last-tags.json and
  the release-details archive.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from scripts import generate_app_status_md as status
from scripts import generate_release_details as details


class EnvPinningTests(unittest.TestCase):
    def test_ambient_ci_vars_are_pinned(self) -> None:
        # tests/__init__.py (unittest) and tests/conftest.py (pytest)
        # clear these before any test module loads; a test that needs
        # one sets it explicitly with mock.patch.dict.
        for name in (
            "GITHUB_ACTIONS",
            "GITHUB_REPOSITORY",
            "EXPECTED_MATRIX",
            "FINAL_VT_SCAN",
            "RELEASE_TAG",
            "RESOLVED_SOURCES",
            "SOURCE_TAGS_JSON",
        ):
            self.assertNotIn(name, os.environ)


class FinalScanCoverageTests(unittest.TestCase):
    def _write_report(self, root: Path, payload: object) -> Path:
        path = root / "virustotal_final_results.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_missing_report_is_not_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "virustotal_final_results.json"
            self.assertEqual(
                details._final_scan_coverage(missing, "2026.01.01.0000"),
                "not-scanned",
            )

    def test_report_with_matching_provenance_is_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_report(
                Path(directory),
                {
                    "results": [],
                    "failures": [],
                    "provenance": {"release_tag": "2026.01.01.0000"},
                },
            )
            self.assertEqual(
                details._final_scan_coverage(path, "2026.01.01.0000"),
                "scanned",
            )

    def test_report_for_another_release_is_not_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_report(
                Path(directory),
                {
                    "results": [],
                    "failures": [],
                    "provenance": {"release_tag": "2025.12.31.2359"},
                },
            )
            self.assertEqual(
                details._final_scan_coverage(path, "2026.01.01.0000"),
                "not-scanned",
            )

    def test_coverage_lines_never_imply_unscanned_coverage(self) -> None:
        scanned = "\n".join(details._coverage_notes_lines("scanned"))
        self.assertIn("were also scanned", scanned)
        not_scanned = "\n".join(details._coverage_notes_lines("not-scanned"))
        self.assertIn("were **not** scanned", not_scanned)
        self.assertIn("does not mean the patched APK itself was scanned", not_scanned)


class AppStatusTests(unittest.TestCase):
    def test_last_successful_releases_picks_newest_tag_per_app(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for tag, apps in (
                ("2026.01.01.0000", ("youtube", "discord")),
                ("2026.02.01.0000", ("youtube",)),
                ("not-a-tag", ("discord",)),
            ):
                for app in apps:
                    (root / tag / "apps" / app).mkdir(parents=True)
            releases = status.last_successful_releases(root)
        self.assertEqual(releases["youtube"], "2026.02.01.0000")
        self.assertEqual(releases["discord"], "2026.01.01.0000")

    def test_render_shows_version_source_and_date(self) -> None:
        rendered = status.render(
            {"apk_youtube": "21.49.127"},
            [("youtube", "morphe"), ("discord", "semicoloncolonel")],
            {"youtube": "2026.02.01.1200"},
            "en",
        )
        self.assertIn("| YouTube | Morphe | `21.49.127` | 2026-02-01 12:00 |", rendered)
        self.assertIn("| Discord | semicoloncolonel | — | — |", rendered)

    def test_render_japanese_header(self) -> None:
        rendered = status.render({}, [], {}, "ja")
        self.assertIn("# アプリの状態", rendered)
        self.assertIn("| アプリ | パッチソース |", rendered)


if __name__ == "__main__":
    unittest.main()
