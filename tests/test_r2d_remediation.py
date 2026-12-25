"""Tests for the R2-D remediation batch.

- R2-D-2: the ambient CI/workflow environment is pinned for the
  unittest gate by ``tests/__init__.py`` (the conftest equivalent).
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


class EnvPinningTests(unittest.TestCase):
    def test_ambient_ci_vars_are_pinned(self) -> None:
        # tests/__init__.py (unittest) and tests/conftest.py (pytest)
        # clear these before any test module loads; a test that needs
        # one sets it explicitly with mock.patch.dict.
        for name in (
            "GITHUB_ACTIONS",
            "GITHUB_REPOSITORY",
            "EXPECTED_MATRIX",
            "RELEASE_TAG",
            "RESOLVED_SOURCES",
            "SOURCE_TAGS_JSON",
        ):
            self.assertNotIn(name, os.environ)



class AppStatusTests(unittest.TestCase):
    def test_last_successful_releases_picks_newest_tag_per_leg(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for tag, legs in (
                ("2026.01.01.0000",
                 (("youtube", "morphe"), ("discord", "dyno"))),
                ("2026.02.01.0000", (("youtube", "morphe"),)),
                ("not-a-tag", (("discord", "dyno"),)),
            ):
                for app, source in legs:
                    (root / tag / "apps" / app / "variants"
                     / source).mkdir(parents=True)
            releases = status.last_successful_releases(root)
        self.assertEqual(releases[("youtube", "morphe")],
                         "2026.02.01.0000")
        self.assertEqual(releases[("discord", "dyno")],
                         "2026.01.01.0000")

    def test_render_shows_version_source_and_date(self) -> None:
        # The version cell is the published leg version, never the
        # apk_<app> latest-resolvable anchor (2026-12-25).
        rendered = status.render(
            {"apk_youtube": "21.49.127"},
            [("youtube", "morphe"), ("discord", "semicoloncolonel")],
            {("youtube", "morphe"): "2026.02.01.1200"},
            "en",
            published={("youtube", "morphe"): "21.23.492"},
        )
        self.assertIn("| YouTube | Morphe | `21.23.492` | 2026-02-01 12:00 |", rendered)
        self.assertNotIn("21.49.127", rendered)
        self.assertIn("| Discord | semicoloncolonel | — | — |", rendered)

    def test_render_japanese_header(self) -> None:
        rendered = status.render({}, [], {}, "ja")
        self.assertIn("# アプリの状態", rendered)
        self.assertIn("| アプリ | パッチソース |", rendered)


if __name__ == "__main__":
    unittest.main()
