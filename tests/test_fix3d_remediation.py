"""FIX-3D remediation tests: ops/load/observability minimums.

Covers W2-43 (dispatch coalescing for full builds), W2-40 (paced
publish-time deletions), W2-42 (workflow-lock hole), W2-64/W2-72
(run summary + mass-failure incident), W2-65 (structured error
codes), W2-66/W2-67/W2-71 (log evidence retention), and E-02
(SETUP schedule claims).
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import (  # noqa: E402
    archive_job_logs,
    draft_release,
    record_build_status,
    record_download_status,
    report_build_failure,
    summarize_run_outcomes,
)

ROOT = Path(__file__).resolve().parent.parent


def _load_dispatch_coverage():
    path = ROOT / ".github" / "scripts" / "dispatch_coverage.py"
    spec = importlib.util.spec_from_file_location("dispatch_coverage_fix3d", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_title(all_flag: bool) -> str:
    return f"Build [sources= apps= apks=[] all={'true' if all_flag else 'false'}]"


class DeleteAssetsTests(unittest.TestCase):
    def test_bulk_delete_attempts_every_name_and_dedupes(self) -> None:
        deleted: list[str] = []
        with mock.patch.object(
            draft_release, "_paginated_asset_table",
            side_effect=draft_release.ReleaseInfoError("no listing"),
        ), mock.patch.object(
            draft_release, "delete_asset", side_effect=lambda t, r, n: deleted.append(n)
        ):
            result = draft_release.delete_assets(
                "tag", "owner/repo", ["b.apk", "a.apk", "a.apk"],
                min_interval=0, chunk_pause=0,
            )
        self.assertEqual(result, ["a.apk", "b.apk"])
        self.assertEqual(sorted(deleted), ["a.apk", "b.apk"])

    def test_bulk_delete_raises_after_attempting_all(self) -> None:
        attempted: list[str] = []

        def fake(_tag, _repo, name):
            attempted.append(name)
            if name == "bad.apk":
                raise RuntimeError("nope")

        with mock.patch.object(
            draft_release, "_paginated_asset_table",
            side_effect=draft_release.ReleaseInfoError("no listing"),
        ), mock.patch.object(draft_release, "delete_asset", side_effect=fake):
            with self.assertRaisesRegex(RuntimeError, "bad.apk"):
                draft_release.delete_assets(
                    "tag", "owner/repo", ["bad.apk", "good.apk"],
                    min_interval=0, chunk_pause=0,
                )
        self.assertEqual(sorted(attempted), ["bad.apk", "good.apk"])

    def test_remove_transfer_assets_uses_bulk_path(self) -> None:
        with mock.patch.object(
            draft_release, "list_asset_names",
            return_value=["ci-transfer-build-status--a--s--x.txt", "app.apk"],
        ), mock.patch.object(
            draft_release, "delete_assets", return_value=["ci-transfer-build-status--a--s--x.txt"]
        ) as bulk:
            removed = draft_release.remove_transfer_assets("tag", "owner/repo")
        bulk.assert_called_once_with(
            "tag", "owner/repo", ["ci-transfer-build-status--a--s--x.txt"]
        )
        self.assertEqual(removed, ["ci-transfer-build-status--a--s--x.txt"])

    def test_rate_limit_failure_backs_off_far_longer(self) -> None:
        error = subprocess.CalledProcessError(
            1, ["gh"], stderr="You have exceeded a secondary rate limit"
        )
        ok = mock.Mock(returncode=0, stdout="", stderr="")
        sleeps: list[float] = []
        with mock.patch.object(
            draft_release, "run", side_effect=[error, ok]
        ), mock.patch.object(draft_release.time, "sleep", side_effect=sleeps.append):
            draft_release.delete_asset("tag", "owner/repo", "a.apk")
        self.assertEqual(len(sleeps), 1)
        self.assertGreaterEqual(sleeps[0], 60.0)

    def test_retry_after_header_value_is_honored(self) -> None:
        delay = draft_release._delete_retry_delay(
            subprocess.CalledProcessError(1, ["gh"], stderr="Retry-After: 120")
        )
        self.assertEqual(delay, 120.0)
        plain = draft_release._delete_retry_delay(
            subprocess.CalledProcessError(1, ["gh"], stderr="boom")
        )
        self.assertEqual(plain, 5.0)


class DispatchCoverageAllTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.coverage = _load_dispatch_coverage()

    def _runs_file(self, directory: str, runs: list[dict]) -> str:
        path = Path(directory) / "runs.json"
        path.write_text(json.dumps(runs), encoding="utf-8")
        return str(path)

    def test_full_request_covered_only_by_full_run(self) -> None:
        narrow = {"databaseId": 1, "status": "in_progress",
                  "displayTitle": _run_title(False)}
        full = {"databaseId": 2, "status": "queued",
                "displayTitle": _run_title(True)}
        requested = {"sources": set(), "apps": set(), "apks": set(), "all": True}
        self.assertIsNone(self.coverage.find_covering_run([narrow], requested))
        self.assertEqual(
            self.coverage.find_covering_run([narrow, full], requested), full
        )

    def test_cli_all_flag_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runs = self._runs_file(directory, [
                {"databaseId": 7, "status": "pending",
                 "displayTitle": _run_title(True)},
            ])
            self.assertEqual(self.coverage.main(["--runs", runs, "--all"]), 0)
            narrow = self._runs_file(directory, [
                {"databaseId": 8, "status": "in_progress",
                 "displayTitle": _run_title(False)},
            ])
            self.assertEqual(self.coverage.main(["--runs", narrow, "--all"]), 1)


class SummarizeRunOutcomesTests(unittest.TestCase):
    def _status(self, **overrides) -> dict:
        base = {"app": "app", "source": "src", "phase": "Patch",
                "status": "success"}
        base.update(overrides)
        return base

    def test_counts_and_category_aggregation(self) -> None:
        statuses = [
            self._status(),
            self._status(status="failure", category="APK_DOWNLOAD_FAILED"),
            self._status(status="failure", category="PATCH_APPLY_FAILED",
                         phase="Download"),
            self._status(status="cancelled"),
            self._status(status="failure"),  # no code -> UNKNOWN
        ]
        summary = summarize_run_outcomes.summarize(statuses)
        self.assertEqual(summary["attempted"], 5)
        self.assertEqual(summary["success"], 1)
        self.assertEqual(summary["failure"], 3)
        self.assertEqual(summary["cancelled"], 1)
        self.assertEqual(
            summary["by_category"],
            {"APK_DOWNLOAD_FAILED": 1, "PATCH_APPLY_FAILED": 1, "UNKNOWN": 1},
        )
        self.assertFalse(summary["mass_failure"])

    def test_mass_failure_by_absolute_count(self) -> None:
        statuses = [self._status(status="failure") for _ in range(10)]
        self.assertTrue(summarize_run_outcomes.summarize(statuses)["mass_failure"])

    def test_mass_failure_by_ratio(self) -> None:
        statuses = [self._status(status="failure") for _ in range(3)]
        statuses += [self._status() for _ in range(7)]
        self.assertTrue(summarize_run_outcomes.summarize(statuses)["mass_failure"])

    def test_mass_cancellation_is_an_incident(self) -> None:
        statuses = [self._status(status="cancelled") for _ in range(10)]
        self.assertTrue(summarize_run_outcomes.summarize(statuses)["mass_failure"])

    def test_markdown_carries_codes_and_cancelled_count(self) -> None:
        summary = summarize_run_outcomes.summarize([
            self._status(status="failure", category="APK_TOO_LARGE"),
            self._status(status="cancelled"),
        ])
        markdown = summarize_run_outcomes.render_markdown(summary, "http://run")
        self.assertIn("APK_TOO_LARGE", markdown)
        self.assertIn("**Cancelled:** 1", markdown)


class ArchiveJobLogsTests(unittest.TestCase):
    def test_prune_only_expired_known_age_assets(self) -> None:
        now = datetime(2026, 12, 9, tzinfo=timezone.utc)
        assets = [
            {"name": "old.tar.gz",
             "createdAt": (now - timedelta(days=50)).isoformat()},
            {"name": "fresh.tar.gz",
             "createdAt": (now - timedelta(days=2)).isoformat()},
            {"name": "unknown.tar.gz"},  # no timestamp: never pruned
            {"name": "kept.tar.gz",
             "createdAt": (now - timedelta(days=30)).isoformat()},
        ]
        doomed = archive_job_logs.assets_to_prune(
            assets, now=now, keep={"kept.tar.gz"}
        )
        self.assertEqual(doomed, ["old.tar.gz"])

    def test_collect_log_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build.log").write_text("x", encoding="utf-8")
            (root / "build-status").mkdir()
            (root / "build-status" / "a-s-build.txt").write_text(
                "x", encoding="utf-8"
            )
            names = {p.name for p in archive_job_logs.collect_log_files(root)}
        self.assertEqual(names, {"build.log", "a-s-build.txt"})


class RecordStatusCategoryTests(unittest.TestCase):
    def _run_main(self, module, env: dict) -> None:
        with mock.patch.dict(os.environ, env, clear=False):
            for key in ("GITHUB_STEP_SUMMARY",):
                os.environ.pop(key, None)
            self.assertEqual(module.main(), 0)

    def test_build_status_records_category_from_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cwd = os.getcwd()
            os.chdir(directory)
            try:
                Path("build.log").write_text("boom\n", encoding="utf-8")
                Path("build-metadata").mkdir()
                Path("build-metadata/build-report.json").write_text(
                    json.dumps({
                        "app_name": "myapp", "source": "mysrc",
                        "status": "failure",
                        "error_category": "PATCH_APPLY_FAILED",
                    }),
                    encoding="utf-8",
                )
                self._run_main(record_build_status, {
                    "APP_NAME": "myapp", "SOURCE": "mysrc",
                    "SOURCE_NAME": "My Src", "BUILD_STATUS": "failure",
                    "RUN_URL": "http://run",
                })
                text = Path("build-status/myapp-mysrc-build.txt").read_text(
                    encoding="utf-8"
                )
            finally:
                os.chdir(cwd)
        self.assertIn("category=PATCH_APPLY_FAILED", text)

    def test_download_status_records_download_code_only_on_failure(self) -> None:
        for status, expected in (("failure", True), ("success", False)):
            with tempfile.TemporaryDirectory() as directory:
                cwd = os.getcwd()
                os.chdir(directory)
                try:
                    Path("download.log").write_text("boom\n", encoding="utf-8")
                    self._run_main(record_download_status, {
                        "APP_NAME": "myapp", "SOURCE": "mysrc",
                        "SOURCE_NAME": "My Src", "DOWNLOAD_STATUS": status,
                        "RUN_URL": "http://run",
                    })
                    text = Path(
                        "download-status/myapp-mysrc-download.txt"
                    ).read_text(encoding="utf-8")
                finally:
                    os.chdir(cwd)
            self.assertEqual("category=APK_DOWNLOAD_FAILED" in text, expected)


class ErrorCodeSurfaceTests(unittest.TestCase):
    def test_error_code_resolution_order(self) -> None:
        self.assertEqual(
            report_build_failure._error_code(
                {"category": "APK_TOO_LARGE"}, {"error_category": "PATCH_APPLY_FAILED"}
            ),
            "APK_TOO_LARGE",
        )
        self.assertEqual(
            report_build_failure._error_code({}, {"error_category": "BOGUS"}),
            "UNKNOWN",
        )
        self.assertEqual(report_build_failure._error_code({}, {}), "UNKNOWN")

    def test_body_carries_error_code(self) -> None:
        status = {
            "app": "adguard", "source": "github", "phase": "Patch",
            "status": "failure", "category": "APK_VALIDATION_FAILED",
            "log": "some failure", "run": "http://run",
        }
        body = report_build_failure._body(status, Path("build-results"))
        self.assertIn("- **Error code:** `APK_VALIDATION_FAILED`", body)


class WorkflowShapeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.build = yaml.safe_load(
            (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        )
        cls.build_text = (ROOT / ".github/workflows/build.yml").read_text(
            encoding="utf-8"
        )
        cls.build_all_text = (
            ROOT / ".github/workflows/build-all-apps.yml"
        ).read_text(encoding="utf-8")

    def test_only_persist_keeps_a_job_level_group(self) -> None:
        # E3-02 extends the deliberate exception to the provider-
        # health fallback job: it pushes the same state file to main
        # and must serialize against persist (and operations.yml)
        # through the same cross-workflow group -- any OTHER job
        # gaining a job-level group still fails here.
        # E7-O3 extends it once more to report-run-summary, which
        # pushes run-outcomes-history.jsonl to main and must
        # serialize against the same group.
        main_push_jobs = {
            "persist-successful-state",
            "persist-provider-health",
            "report-run-summary",
        }
        for name, job in self.build["jobs"].items():
            group = (job.get("concurrency") or {}).get("group")
            if name in main_push_jobs:
                self.assertEqual(group, "main-branch-push")
            else:
                self.assertIsNone(group, name)

    def test_run_summary_job_shape(self) -> None:
        job = self.build["jobs"]["report-run-summary"]
        self.assertIn("timeout-minutes", job)
        self.assertIn("always()", job["if"])
        self.assertEqual(job["permissions"]["issues"], "write")

    def test_build_apps_archives_logs_with_always(self) -> None:
        # RC4-01 moved the build legs' log archive into the
        # upload-build-outputs job (the build leg no longer holds a
        # token to archive with); it keeps the always() semantics,
        # gated on the handover artifact having arrived.
        steps = self.build["jobs"]["upload-build-outputs"]["steps"]
        archive = [s for s in steps if s.get("name") == "Archive Job Logs"]
        self.assertEqual(len(archive), 1)
        self.assertIn("always()", archive[0]["if"])
        self.assertIn(".pristine/scripts/archive_job_logs.py", archive[0]["run"])
        build_steps = self.build["jobs"]["build-apps"]["steps"]
        self.assertEqual(
            [s for s in build_steps if s.get("name") == "Archive Job Logs"], []
        )

    def test_build_all_apps_coalesces(self) -> None:
        job = yaml.safe_load(self.build_all_text)["jobs"]["trigger-build-all"]
        self.assertEqual(job["concurrency"]["group"], "build-all-apps")
        self.assertIn("dispatch_coverage.py", self.build_all_text)
        self.assertIn("--all", self.build_all_text)

    def test_setup_schedule_claims_fixed(self) -> None:
        setup = (ROOT / "SETUP.md").read_text(encoding="utf-8")
        self.assertNotIn("Only `check-upstream` runs on a schedule", setup)
        self.assertIn("update-tool-manifest", setup)
        self.assertIn("verify-download-links", setup)


if __name__ == "__main__":
    unittest.main()
