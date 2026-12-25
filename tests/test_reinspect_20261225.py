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


class StaleArchCatalogTests(unittest.TestCase):
    """A-D4: stale secondary-arch links are labelled, gboard's go."""

    def _render(self, releases, targets):
        import tempfile

        from scripts.generate_direct_download_md import render

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "my-patch-config.json"
            config.write_text(json.dumps({"patch_list": [
                {"app_name": app, "source": source}
                for app, source in targets
            ]}))
            return render(releases, source_root=root, config_path=config)

    def test_old_arch_link_carries_version_date_and_old_marker(self):
        output = self._render(
            [
                {"tag_name": "2026.12.25.1547",
                 "published_at": "2026-12-25T06:47:00Z",
                 "assets": [{
                     "name": "photomath-arm64-v8a-rushiranpise-v8.48.0.apk",
                     "browser_download_url": "https://example.invalid/new.apk",
                 }]},
                {"tag_name": "2026.07.23.0000",
                 "published_at": "2026-07-23T00:00:00Z",
                 "assets": [{
                     "name": "photomath-universal-rushiranpise-v8.47.1.apk",
                     "browser_download_url": "https://example.invalid/old.apk",
                 }]},
            ],
            [("photomath", "rushiranpise")],
        )
        self.assertIn("v8.48.0 · 2026-12-25]", output)
        self.assertIn("v8.47.1 · 2026-07-23 · old]", output)

    def test_gboard_superseded_legs_leave_the_catalog(self):
        output = self._render(
            [
                {"tag_name": "2026.12.25.1547",
                 "published_at": "2026-12-25T06:47:00Z",
                 "assets": [{
                     "name": "gboard-arm64-v8a-jason-v18.8.3.apk",
                     "browser_download_url": "https://example.invalid/j.apk",
                 }]},
                {"tag_name": "2026.08.20.0000",
                 "published_at": "2026-08-20T00:00:00Z",
                 "assets": [
                     {"name": "gboard-arm64-v8a-adobo-v18.0.3.apk",
                      "browser_download_url": "https://example.invalid/a.apk"},
                     {"name": "gboard-arm64-v8a-morning-entree-v18.0.3.apk",
                      "browser_download_url": "https://example.invalid/m.apk"},
                 ]},
            ],
            [("gboard", "jason"), ("gboard", "adobo"),
             ("gboard", "morning-entree")],
        )
        self.assertIn("example.invalid/j.apk", output)
        self.assertNotIn("example.invalid/a.apk", output)
        self.assertNotIn("example.invalid/m.apk", output)


class OperationsWorkflowTests(unittest.TestCase):
    """B1/B3: per-cron concurrency and dispatch/schedule coverage."""

    @classmethod
    def setUpClass(cls):
        cls.operations = (
            ROOT / ".github/workflows/operations.yml").read_text()
        cls.configuration = (
            ROOT / ".github/workflows/configuration-check.yml").read_text()

    def test_scheduled_concurrency_is_per_cron(self):
        self.assertIn("operations-scheduled-{0}", self.operations)
        self.assertIn("github.event.schedule", self.operations)
        self.assertNotIn("'operations-scheduled' ||", self.operations)

    def test_tool_manifest_is_dispatchable_alone(self):
        self.assertIn("- tool-manifest", self.operations)
        self.assertIn("inputs.task == 'tool-manifest'", self.operations)

    def test_configuration_check_is_dispatchable(self):
        self.assertIn("workflow_dispatch:", self.configuration)

    def test_refresh_job_installs_dependencies_for_status_pages(self):
        start = self.operations.index("  refresh-download-links:")
        end = self.operations.index("  verify-download-links:")
        self.assertIn("install-dependencies: 'true'",
                      self.operations[start:end])

    def test_provider_health_runs_weekly(self):
        self.assertIn("- cron: '17 16 * * 0'", self.operations)
        self.assertIn(
            "github.event.schedule == '17 16 * * 0'", self.operations)


class SlotGuardSkipSuccessTests(unittest.TestCase):
    """B2: a guard-skipped success must not count as slot success."""

    def _claimant(self, run_id, created, conclusion, check=None):
        run = {
            "databaseId": run_id,
            "createdAt": created,
            "event": "schedule",
            "status": "completed",
            "conclusion": conclusion,
            "displayTitle": (
                "Repository Operations [schedule=0 14 * * *] [slot=]"),
        }
        if check is not None:
            run["check_upstream_conclusion"] = check
        return run

    def test_skip_success_then_failure_lets_next_claimant_proceed(self):
        from datetime import datetime

        from scripts import check_slot_guard as guard

        # X ran the check and failed; A waited on X, timed out and
        # guard-skipped (run success, check job skipped); C arrives
        # later and must proceed as the backup, not skip on A.
        runs = [
            self._claimant(100, "2026-12-22T14:00:00Z", "failure",
                           check="failure"),
            self._claimant(200, "2026-12-22T15:00:00Z", "success",
                           check="skipped"),
            self._claimant(300, "2026-12-22T21:53:00Z", "in_progress"),
        ]
        runs[2]["status"] = "in_progress"
        runs[2]["conclusion"] = None
        decision = guard.decide(
            runs, 300, datetime.fromisoformat("2026-12-22T21:53:00+00:00"))
        self.assertTrue(decision["proceed"])

    def test_real_check_success_still_skips_duplicate(self):
        from datetime import datetime

        from scripts import check_slot_guard as guard

        runs = [
            self._claimant(100, "2026-12-22T14:00:00Z", "success",
                           check="success"),
            self._claimant(300, "2026-12-22T21:53:00Z", "in_progress"),
        ]
        runs[1]["status"] = "in_progress"
        runs[1]["conclusion"] = None
        decision = guard.decide(
            runs, 300, datetime.fromisoformat("2026-12-22T21:53:00+00:00"))
        self.assertFalse(decision["proceed"])
        self.assertEqual(decision["action"], "skip-duplicate")

    def test_wait_bound_covers_the_heavy_chain(self):
        from scripts import check_slot_guard as guard

        # tool-manifest 30m + check-upstream 45m sequential worst
        # case must fit inside the wait bound.
        self.assertGreaterEqual(guard.DEFAULT_MAX_WAIT_SECONDS, 90 * 60)
        operations = (
            ROOT / ".github/workflows/operations.yml").read_text()
        self.assertIn("timeout-minutes: 115", operations)


class WithheldStatusTests(unittest.TestCase):
    """D-02/D-03: withheld legs show withheld; failures fail closed."""

    def _archive(self, root: Path) -> Path:
        details = root / "release-details"
        published = (details / "2026.12.15.2220" / "apps"
                     / "prime-video-android-tv" / "variants" / "ajstrick81")
        published.mkdir(parents=True)
        withheld = details / "2026.12.25.1630"
        withheld.mkdir(parents=True)
        (withheld / "virustotal-exclusions.json").write_text(json.dumps({
            "version": 1, "release_tag": "2026.12.25.1630",
            "exclusions": [{"app_name": "prime-video-android-tv",
                            "source": "ajstrick81", "sha256": []}],
        }))
        return details

    def test_archive_exclusion_newer_than_publish_is_withheld(self):
        import tempfile

        from scripts.generate_app_status_md import load_exclusions

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pairs = load_exclusions(root / "missing.json",
                                    self._archive(root))
        self.assertEqual(pairs, {("prime-video-android-tv", "ajstrick81")})

    def test_later_clean_publish_clears_withheld(self):
        import tempfile

        from scripts.generate_app_status_md import load_exclusions

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            details = self._archive(root)
            later = (details / "2026.12.26.0100" / "apps"
                     / "prime-video-android-tv" / "variants" / "ajstrick81")
            later.mkdir(parents=True)
            pairs = load_exclusions(root / "missing.json", details)
        self.assertEqual(pairs, set())

    def test_corrupt_exclusions_file_raises_not_fail_open(self):
        import tempfile

        from scripts.generate_app_status_md import load_exclusions
        from scripts.generate_direct_download_md import load_exclusion_pairs

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corrupt = root / "virustotal_exclusions.json"
            corrupt.write_text("{not json")
            with self.assertRaises(Exception):
                load_exclusions(corrupt, root / "no-details")
            with self.assertRaises(Exception):
                load_exclusion_pairs(corrupt)

    def test_provider_error_is_rendered_not_swallowed(self):
        from scripts import generate_app_status_md as status

        rendered = status.render(
            {}, [("youtube", "morphe")], {}, "en",
            provider_error="health state corrupt")
        self.assertIn("Provider order unavailable: health state corrupt",
                      rendered)
