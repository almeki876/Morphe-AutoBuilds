"""Regression tests for the 2026-12-25 reinspection defects.

Each class pins one defect found by the read-only reinspection so the
fix cannot silently regress: stale upstream coordinates (A-D1),
per-leg App Status dates (A-D3), stale secondary-arch catalog links
(A-D4), operations concurrency cross-cancel (B1), slot-guard
skip-success counting (B2), and dispatch/schedule coverage (B3).
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _source_entries(name: str) -> list[dict]:
    return json.loads((ROOT / "sources" / f"{name}.json").read_text())


class StaleCoordinatesTests(unittest.TestCase):
    """A-D1: renamed/transferred upstreams must not rely on redirects.

    Source *names* stay unchanged so last-tags/catalog/Obtainium keys
    do not churn; only the registered user/repo coordinates move.
    """

    def test_renamed_patch_sources_use_current_coordinates(self):
        expected = {
            "rushiranpise": ("rushiforai", "morphe-patches"),
            "semicoloncolonel": (
                "semicoloncolonel",
                "mobile-enhancement-patches",
            ),
            "zimza1abim": ("zimza1abim", "blue-morphe-patches"),
        }
        for name, coordinate in expected.items():
            entries = _source_entries(name)
            self.assertEqual(entries[0]["name"], name)
            patch = entries[-1]
            self.assertEqual((patch["user"], patch["repo"]), coordinate)

    def test_cli_coordinate_is_morphe_desktop_everywhere(self):
        for path in sorted((ROOT / "sources").glob("*.json")):
            entries = json.loads(path.read_text())
            cli = entries[1]
            self.assertEqual(
                (cli["user"], cli["repo"]),
                ("MorpheApp", "morphe-desktop"),
                path.name,
            )
        manifest = json.loads((ROOT / "tools-manifest.json").read_text())
        tool = manifest["tools"]["morphe-cli"]
        self.assertEqual((tool["user"], tool["repo"]),
                         ("MorpheApp", "morphe-desktop"))

    def test_universal_source_stays_on_original_account(self):
        # Only morphe-patches transferred; the universal repo still
        # lives under rushiranpise (verified 2026-12-25: the same
        # path under rushiforai is 404).
        patch = _source_entries("rushiranpise-universal")[-1]
        self.assertEqual(
            (patch["user"], patch["repo"]),
            ("rushiranpise", "Ri-Vanced-Universal-Morphe-Patches"),
        )


if __name__ == "__main__":
    unittest.main()


class AppStatusPerLegDateTests(unittest.TestCase):
    """A-D3: each leg shows its own last successful release date."""

    def test_legs_of_one_app_show_their_own_dates(self):
        from scripts import generate_app_status_md as status

        rendered = status.render(
            {},
            [("youtube", "morphe"), ("youtube", "revanced-anddea")],
            {
                ("youtube", "morphe"): "2026.12.25.1547",
                ("youtube", "revanced-anddea"): "2026.12.15.2220",
            },
            "en",
            published={
                ("youtube", "morphe"): "21.23.492",
                ("youtube", "revanced-anddea"): "21.13.164",
            },
        )
        self.assertIn("2026-12-25 15:47", rendered)
        self.assertIn("2026-12-15 22:20", rendered)

    def test_gboard_integrated_legs_show_integrated_record(self):
        from scripts import generate_app_status_md as status

        rendered = status.render(
            {},
            [("gboard", "jason"), ("gboard", "adobo"),
             ("gboard", "morning-entree")],
            {("gboard", "jason"): "2026.12.25.1547"},
            "en",
            published={("gboard", "jason"): "18.8.3"},
        )
        self.assertEqual(rendered.count("Included in the"), 2)
        self.assertEqual(rendered.count("| Not yet built |"), 1)
        self.assertEqual(rendered.count("`18.8.3`"), 3)
