"""Efficiency audit 2027-01-02: all 7 improvements, machine-checked.

Each test fails if its improvement is reverted (negative proof):
1 tripwire small-build early exit, 2 schedule Validation skip,
3 base cache keep=3, 4 archive prune paginated listing,
5 check-upstream timing, 6 provider-health failed-only rerun input,
7 search-site cancel-in-progress.
"""

import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    archive_job_logs,
    draft_release,
    tripwire_monitor,
    update_base_apk_cache,
    validation_schedule_guard,
)

ROOT = Path(__file__).resolve().parent.parent


def _job(name, status="completed"):
    return {"name": name, "status": status, "conclusion": "success"}


class TripwireSmallBuildTests(unittest.TestCase):
    def test_small_matrix_cannot_trip(self):
        jobs = [_job("Prepare Build Matrix")] + [
            _job(f"Download app{i} with src", "in_progress")
            for i in range(4)
        ]
        self.assertTrue(tripwire_monitor.small_build_cannot_trip(jobs))

    def test_full_matrix_still_monitored(self):
        jobs = [_job("Prepare Build Matrix")] + [
            _job(f"Download app{i} with src", "in_progress")
            for i in range(8)
        ]
        self.assertFalse(tripwire_monitor.small_build_cannot_trip(jobs))

    def test_matrix_not_final_yet(self):
        jobs = [_job("Prepare Build Matrix", "in_progress")] + [
            _job("Download app0 with src", "queued")
        ]
        self.assertFalse(tripwire_monitor.small_build_cannot_trip(jobs))

    def test_monitor_exits_early_on_small_build(self):
        # Two consecutive polls with the same small leg count.
        jobs = [_job("Prepare Build Matrix")] + [
            _job(f"Download app{i} with src", "in_progress")
            for i in range(2)
        ]
        payload = {"status": "in_progress", "jobs": jobs}
        with mock.patch.object(
            tripwire_monitor, "fetch_run", return_value=payload
        ) as fetch:
            code = tripwire_monitor.monitor(
                "1", "o/r", sleep_fn=lambda s: None, log=lambda m: None
            )
        self.assertEqual(code, tripwire_monitor.EXIT_CLEAN)
        self.assertEqual(fetch.call_count, 2)

    def test_growing_matrix_does_not_exit_early(self):
        small = {"status": "in_progress", "jobs": [
            _job("Prepare Build Matrix"),
            _job("Download app0 with src", "in_progress"),
        ]}
        large = {"status": "completed", "jobs": [
            _job("Prepare Build Matrix"),
        ] + [_job(f"Download app{i} with src") for i in range(20)]}
        with mock.patch.object(
            tripwire_monitor, "fetch_run", side_effect=[small, large]
        ) as fetch:
            code = tripwire_monitor.monitor(
                "1", "o/r", sleep_fn=lambda s: None, log=lambda m: None
            )
        self.assertEqual(code, tripwire_monitor.EXIT_CLEAN)
        self.assertEqual(fetch.call_count, 2)


class ScheduleValidationGuardTests(unittest.TestCase):
    def test_schedule_ordinary_head_skips(self):
        self.assertTrue(
            validation_schedule_guard.should_skip("schedule", "fix: x")
        )

    def test_schedule_skip_ci_head_validates(self):
        self.assertFalse(
            validation_schedule_guard.should_skip(
                "schedule", "chore: regenerate search site [skip ci]"
            )
        )

    def test_skip_marker_variants_and_body(self):
        for marker in ("[ci skip]", "[no ci]", "[skip actions]"):
            self.assertFalse(
                validation_schedule_guard.should_skip(
                    "schedule", f"chore: x\n\n{marker}"
                ),
                marker,
            )

    def test_push_never_skips_and_unknown_head_validates(self):
        self.assertFalse(
            validation_schedule_guard.should_skip("push", "fix: x")
        )
        self.assertFalse(
            validation_schedule_guard.should_skip("schedule", None)
        )

    def test_workflow_wires_guard(self):
        text = (
            ROOT / ".github/workflows/configuration-check.yml"
        ).read_text()
        self.assertIn("validation_schedule_guard.py", text)
        self.assertIn("needs.schedule-guard.outputs.skip != 'true'", text)


class BaseCacheKeepTests(unittest.TestCase):
    def test_default_keep_is_three_everywhere(self):
        # Judicial D1: the workflow env wins in production, so all
        # layers must agree or the improvement is inert.
        self.assertEqual(update_base_apk_cache.KEEP_PER_PACKAGE, 3)
        build = (ROOT / ".github/workflows/build.yml").read_text()
        self.assertIn("BASE_APK_CACHE_KEEP: '3'", build)
        policy = (ROOT / "src/cache_policy.py").read_text()
        self.assertIn("default_keep_versions=3,", policy)
        self.assertIn(
            "Newest 3 versions", (ROOT / "SETUP.md").read_text()
        )


class ArchivePrunePaginationTests(unittest.TestCase):
    def test_prune_uses_paginated_listing_not_release_info(self):
        assets = [
            {
                "name": f"job-logs-{i:04d}.tar.gz",
                "size": 1,
                "createdAt": "2027-01-01T00:00:00Z",
            }
            for i in range(801)
        ]
        with mock.patch.dict(
            "os.environ", {"GITHUB_REPOSITORY": "o/r"}
        ), mock.patch.object(
            draft_release,
            "list_release_asset_records",
            return_value=assets,
        ) as listing, mock.patch.object(
            draft_release, "release_info"
        ) as info, mock.patch.object(
            draft_release, "delete_assets"
        ) as delete:
            archive_job_logs.prune_archive()
        listing.assert_called_once()
        info.assert_not_called()
        # 801 over the 800 cap: exactly the excess is pruned.
        self.assertEqual(len(delete.call_args[0][2]), 1)


class CheckUpstreamTimingTests(unittest.TestCase):
    def test_timing_summary_wired(self):
        text = (ROOT / "scripts/check_upstream_sources.py").read_text()
        self.assertIn("TIMING: check-upstream total", text)
        self.assertIn("GITHUB_STEP_SUMMARY", text)


class ProviderHealthRerunTests(unittest.TestCase):
    def test_failed_only_input_wired(self):
        text = (ROOT / ".github/workflows/operations.yml").read_text()
        self.assertIn("provider_health_apps:", text)
        self.assertIn('--apps "$PROVIDER_HEALTH_APPS"', text)
        self.assertIn("tr -d '[]\" '", text)
        # Judicial D2: a partial recheck must not auto-close.
        self.assertIn(
            "inputs.provider_health_apps == ''", text
        )


class SearchSiteBundleTests(unittest.TestCase):
    def test_cancel_in_progress(self):
        text = (ROOT / ".github/workflows/search-site.yml").read_text()
        self.assertIn("cancel-in-progress: true", text)
        self.assertNotIn("cancel-in-progress: false", text)


class TripwireConsecutivePollTests(unittest.TestCase):
    """Judicial D3 counterexamples, fixed as regressions."""

    def _payload(self, legs, status="in_progress"):
        return {"status": status, "jobs": [
            _job("Prepare Build Matrix"),
        ] + [
            _job(f"Download app{i} with src", "in_progress")
            for i in range(legs)
        ]}

    def test_small_large_small_does_not_exit(self):
        seq = [self._payload(2), self._payload(20),
               self._payload(2), self._payload(2, "completed")]
        with mock.patch.object(
            tripwire_monitor, "fetch_run", side_effect=seq
        ) as fetch:
            code = tripwire_monitor.monitor(
                "1", "o/r", sleep_fn=lambda s: None, log=lambda m: None
            )
        self.assertEqual(code, tripwire_monitor.EXIT_CLEAN)
        self.assertEqual(fetch.call_count, 4)

    def test_small_error_small_does_not_exit(self):
        seq = [self._payload(2), RuntimeError("boom"),
               self._payload(2), self._payload(2, "completed")]
        with mock.patch.object(
            tripwire_monitor, "fetch_run", side_effect=seq
        ) as fetch:
            code = tripwire_monitor.monitor(
                "1", "o/r", sleep_fn=lambda s: None, log=lambda m: None
            )
        self.assertEqual(code, tripwire_monitor.EXIT_CLEAN)
        self.assertEqual(fetch.call_count, 4)

    def test_oscillating_count_still_times_out(self):
        clock = [0.0]
        seq = [self._payload(2), self._payload(3)] * 10
        def fake_sleep(seconds):
            clock[0] += 1000.0
        with mock.patch.object(
            tripwire_monitor, "fetch_run", side_effect=seq
        ) as fetch:
            code = tripwire_monitor.monitor(
                "1", "o/r", sleep_fn=fake_sleep, log=lambda m: None,
                clock_fn=lambda: clock[0], max_seconds=10.0,
                poll_seconds=1.0,
            )
        self.assertEqual(code, tripwire_monitor.EXIT_GAVE_UP)
        # A reintroduced continue would busy-poll past the timeout
        # check and call fetch many more times (judicial D3).
        self.assertEqual(fetch.call_count, 2)


class WorkflowStructureTests(unittest.TestCase):
    """Judicial D5: parse YAML, assert job/step conditions exactly."""

    def _yaml(self, name):
        import yaml
        return yaml.safe_load(
            (ROOT / ".github/workflows" / name).read_text()
        )

    def test_validate_condition_exact(self):
        jobs = self._yaml("configuration-check.yml")["jobs"]
        self.assertEqual(jobs["validate"]["needs"], "schedule-guard")
        self.assertEqual(
            jobs["validate"]["if"],
            "${{ !cancelled() && "
            "needs.schedule-guard.outputs.skip != 'true' }}",
        )
        self.assertEqual(
            jobs["schedule-guard"]["if"],
            "github.event_name == 'schedule'",
        )

    def test_close_step_condition_exact(self):
        jobs = self._yaml("operations.yml")["jobs"]
        steps = jobs["provider-health"]["steps"]
        close = [s for s in steps
                 if s.get("name") == "Close Recovered Health Issue"]
        self.assertEqual(len(close), 1)
        self.assertEqual(
            close[0]["if"],
            "${{ steps.tools.outcome == 'success' && "
            "steps.providers.outcome == 'success' && "
            "inputs.provider_health_apps == '' }}",
        )

    def test_guard_reads_full_message(self):
        result = mock.Mock(stdout="chore: x\n\n[skip ci]\n")
        with mock.patch.object(
            validation_schedule_guard.subprocess, "run",
            return_value=result,
        ) as run:
            validation_schedule_guard.head_subject()
        self.assertIn("--format=%B", run.call_args[0][0])


    def test_guard_main_writes_skip_output(self):
        import os
        import tempfile
        for subject, expected in (
            ("fix: x", "skip=true"),
            ("chore: x [skip ci]", "skip=false"),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "out.txt"
                with mock.patch.dict(os.environ, {
                    "GITHUB_EVENT_NAME": "schedule",
                    "GITHUB_OUTPUT": str(out),
                }), mock.patch.object(
                    validation_schedule_guard, "head_subject",
                    return_value=subject,
                ):
                    self.assertEqual(
                        validation_schedule_guard.main(), 0
                    )
                self.assertEqual(
                    out.read_text().strip(), expected
                )

    def test_setup_ja_keep_three(self):
        self.assertIn(
            "最新3版", (ROOT / "SETUP.ja.md").read_text()
        )


if __name__ == "__main__":
    unittest.main()
