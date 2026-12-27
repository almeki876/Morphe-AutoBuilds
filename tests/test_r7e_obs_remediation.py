"""R7E-OBS remediation tests (Auditor E round 7, Observability O1-O5).

Covers the tiered archive retention + report bundles (O1), the
structured failure-issue fields (O2), the persisted outcome
history (O3), the build-failure annotation step (O4), and the
decoupled reporter gates (O5).
"""

from __future__ import annotations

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

from scripts import archive_job_logs, persist_run_outcomes
from scripts import report_build_failure
from scripts import summarize_run_outcomes

ROOT = Path(__file__).resolve().parents[1]
BUILD_YML = ROOT / ".github" / "workflows" / "build.yml"


def _asset(name: str, days_old: int | None, now: datetime) -> dict:
    asset: dict = {"name": name}
    if days_old is not None:
        asset["createdAt"] = (now - timedelta(days=days_old)).isoformat()
    return asset


class ArchiveTieringTests(unittest.TestCase):
    def test_retention_constants(self) -> None:
        self.assertEqual(archive_job_logs.RETENTION_DAYS, 45)
        self.assertEqual(archive_job_logs.REPORT_RETENTION_DAYS, 60)

    def test_tiered_pruning(self) -> None:
        now = datetime(2026, 12, 10, tzinfo=timezone.utc)
        assets = [
            _asset("job-logs-old.tar.gz", 46, now),
            _asset("job-logs-fresh.tar.gz", 44, now),
            _asset("job-reports-mid.tar.gz", 50, now),
            _asset("job-reports-old.tar.gz", 61, now),
            _asset("job-logs-unknown.tar.gz", None, now),
            _asset("job-reports-unknown.tar.gz", None, now),
        ]
        doomed = archive_job_logs.assets_to_prune(assets, now=now)
        self.assertEqual(
            doomed, ["job-logs-old.tar.gz", "job-reports-old.tar.gz"]
        )

    def test_tiered_pruning_boundary(self) -> None:
        # Exactly at the cutoff is not older than the window.
        now = datetime(2026, 12, 10, tzinfo=timezone.utc)
        assets = [
            _asset("job-logs-edge.tar.gz", 45, now),
            _asset("job-reports-edge.tar.gz", 60, now),
        ]
        self.assertEqual(archive_job_logs.assets_to_prune(assets, now=now), [])

    def test_collect_report_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build.log").write_text("x", encoding="utf-8")
            (root / "build-metadata").mkdir()
            (root / "build-metadata" / "build-report.json").write_text(
                "{}", encoding="utf-8"
            )
            (root / "build-handover.txt").write_text("x", encoding="utf-8")
            (root / "build-results").mkdir()
            (root / "build-results" / "a-b.json").write_text("{}", encoding="utf-8")
            (root / "build-results" / "notes.txt").write_text("x", encoding="utf-8")
            (root / "build-status").mkdir()
            (root / "build-status" / "a-b-build.txt").write_text("x", encoding="utf-8")
            reports = {p.name for p in archive_job_logs.collect_report_files(root)}
            logs = {p.name for p in archive_job_logs.collect_log_files(root)}
        self.assertEqual(
            reports, {"build-report.json", "build-handover.txt", "a-b.json"}
        )
        # The build-status payloads stay in the log bundle only.
        self.assertEqual(logs, {"build.log", "a-b-build.txt"})

    def test_collect_report_files_empty_when_absent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build.log").write_text("x", encoding="utf-8")
            self.assertEqual(archive_job_logs.collect_report_files(root), [])


class ProvidersTriedTests(unittest.TestCase):
    def test_parses_provider_and_identity_markers(self) -> None:
        status = {
            "error_summary": (
                "all APK fallbacks failed for discord: Provider errors: "
                "apkmirror: 404; apkpure: no download link. "
                "Identity errors: uptodown: signer mismatch"
            ),
            "log": "",
        }
        self.assertEqual(
            report_build_failure._providers_tried(status, {}),
            "apkmirror, apkpure, uptodown",
        )

    def test_dedupes_and_ignores_malformed_entries(self) -> None:
        status = {
            "error_summary": "Provider errors: apkmirror: x; apkmirror: y",
            "log": "Provider errors: bad name!: z; aptoide: ok",
        }
        self.assertEqual(
            report_build_failure._providers_tried(status, {}),
            "apkmirror, aptoide",
        )

    def test_not_recorded_without_marker(self) -> None:
        status = {"error_summary": "boom", "log": "nothing useful"}
        self.assertEqual(
            report_build_failure._providers_tried(status, {}), "not recorded"
        )


class JobUrlTests(unittest.TestCase):
    def setUp(self) -> None:
        report_build_failure._JOBS_CACHE.clear()
        self.addCleanup(report_build_failure._JOBS_CACHE.clear)

    def _jobs_run(self, stdout: str):
        run = mock.Mock(
            return_value=subprocess.CompletedProcess(
                ["gh", "api"], 0, stdout=stdout, stderr=""
            )
        )
        return run

    def test_matches_download_job_name(self) -> None:
        status = {
            "app": "discord",
            "run": "https://github.com/o/r/actions/runs/123",
        }
        jobs = (
            "Download discord with venus\thttps://github.com/o/r/actions/runs/123/jobs/456\n"
            "Build discord with venus\thttps://github.com/o/r/actions/runs/123/jobs/789\n"
        )
        with (
            mock.patch.dict(
                os.environ,
                {"GITHUB_REPOSITORY": "o/r"},
                clear=False,
            ),
            mock.patch.object(
                report_build_failure.subprocess,
                "run",
                self._jobs_run(jobs),
            ) as run,
        ):
            url = report_build_failure._resolve_job_url(status, "Download", "venus")
        self.assertEqual(
            url, "https://github.com/o/r/actions/runs/123/jobs/456"
        )
        argv = run.call_args.args[0]
        self.assertEqual(argv[0:2], ["gh", "api"])
        self.assertIn("repos/o/r/actions/runs/123/jobs", argv[3])

    def test_patch_phase_matches_build_job_name(self) -> None:
        status = {
            "app": "discord",
            "run": "https://github.com/o/r/actions/runs/123",
        }
        jobs = (
            "Build discord with venus\thttps://github.com/o/r/actions/runs/123/jobs/789\n"
        )
        with (
            mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r"}),
            mock.patch.object(
                report_build_failure.subprocess,
                "run",
                self._jobs_run(jobs),
            ),
        ):
            url = report_build_failure._resolve_job_url(status, "Patch", "venus")
        self.assertEqual(
            url, "https://github.com/o/r/actions/runs/123/jobs/789"
        )

    def test_falls_back_to_run_url_on_gh_failure(self) -> None:
        status = {
            "app": "discord",
            "run": "https://github.com/o/r/actions/runs/123",
        }
        with (
            mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r"}),
            mock.patch.object(
                report_build_failure.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(
                    1, ["gh", "api"], stderr="api down"
                ),
            ),
        ):
            url = report_build_failure._resolve_job_url(status, "Download", "venus")
        self.assertEqual(url, "https://github.com/o/r/actions/runs/123")

    def test_falls_back_to_run_url_when_no_job_matches(self) -> None:
        status = {
            "app": "discord",
            "run": "https://github.com/o/r/actions/runs/123",
        }
        jobs = "Build other with venus\thttps://github.com/o/r/actions/runs/123/jobs/1\n"
        with (
            mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r"}),
            mock.patch.object(
                report_build_failure.subprocess,
                "run",
                self._jobs_run(jobs),
            ),
        ):
            url = report_build_failure._resolve_job_url(status, "Download", "venus")
        self.assertEqual(url, "https://github.com/o/r/actions/runs/123")

    def test_jobs_list_cached_per_run(self) -> None:
        status = {
            "app": "discord",
            "run": "https://github.com/o/r/actions/runs/123",
        }
        jobs = "Download discord with venus\thttps://example.invalid/jobs/1\n"
        run = self._jobs_run(jobs)
        with (
            mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r"}),
            mock.patch.object(report_build_failure.subprocess, "run", run),
        ):
            report_build_failure._resolve_job_url(status, "Download", "venus")
            report_build_failure._resolve_job_url(status, "Download", "venus")
        self.assertEqual(run.call_count, 1)


class FailureBodyFieldsTests(unittest.TestCase):
    def setUp(self) -> None:
        report_build_failure._JOBS_CACHE.clear()
        self.addCleanup(report_build_failure._JOBS_CACHE.clear)

    def _body(self, **overrides) -> str:
        status = {
            "app": "discord",
            "source": "venus",
            "source_name": "venus",
            "phase": "Download",
            "version": "1.0",
            "error_summary": (
                "all fallbacks failed: Provider errors: apkmirror: 404; "
                "apkpure: no link"
            ),
            "log": "ERROR all fallbacks failed",
            "run": "https://github.com/o/r/actions/runs/123",
        }
        status.update(overrides)
        jobs = (
            "Download discord with venus\thttps://github.com/o/r/actions/runs/123/jobs/456\n"
        )
        with (
            mock.patch.dict(
                os.environ,
                {"GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "deadbeef"},
            ),
            mock.patch.object(
                report_build_failure, "_configured_package",
                return_value="com.discord",
            ),
            mock.patch.object(
                report_build_failure.subprocess,
                "run",
                mock.Mock(
                    return_value=subprocess.CompletedProcess(
                        ["gh", "api"], 0, stdout=jobs, stderr=""
                    )
                ),
            ),
            tempfile.TemporaryDirectory() as directory,
        ):
            return report_build_failure._body(status, Path(directory))

    def test_body_carries_providers_job_and_commit(self) -> None:
        body = self._body()
        self.assertIn("- **Providers tried:** apkmirror, apkpure", body)
        self.assertIn(
            "- **Job:** https://github.com/o/r/actions/runs/123/jobs/456", body
        )
        self.assertIn("- **Commit:** `deadbeef`", body)

    def test_body_providers_not_applicable_for_build_phase(self) -> None:
        body = self._body(phase="Patch")
        self.assertIn("- **Providers tried:** not applicable", body)

    def test_body_commit_unknown_without_sha(self) -> None:
        status_env = {"GITHUB_REPOSITORY": "o/r"}
        status = {
            "app": "discord",
            "source": "venus",
            "source_name": "venus",
            "phase": "Download",
            "version": "1.0",
            "error_summary": "boom",
            "log": "ERROR boom",
            "run": "https://github.com/o/r/actions/runs/123",
        }
        with (
            mock.patch.dict(os.environ, status_env, clear=True),
            mock.patch.object(
                report_build_failure, "_configured_package",
                return_value="com.discord",
            ),
            mock.patch.object(
                report_build_failure.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(1, ["gh", "api"]),
            ),
            tempfile.TemporaryDirectory() as directory,
        ):
            body = report_build_failure._body(status, Path(directory))
        self.assertIn("- **Providers tried:** not recorded", body)
        self.assertIn(
            "- **Job:** https://github.com/o/r/actions/runs/123", body
        )
        self.assertIn("- **Commit:** `unknown`", body)

    def test_body_prefers_explicit_commit_sha(self) -> None:
        status = {
            "app": "discord",
            "source": "venus",
            "source_name": "venus",
            "phase": "Download",
            "version": "1.0",
            "error_summary": "boom",
            "log": "ERROR boom",
            "run": "https://github.com/o/r/actions/runs/123",
        }
        with (
            mock.patch.dict(
                os.environ, {"GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "envsha"}
            ),
            mock.patch.object(
                report_build_failure, "_configured_package",
                return_value="com.discord",
            ),
            mock.patch.object(
                report_build_failure.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(1, ["gh", "api"]),
            ),
            tempfile.TemporaryDirectory() as directory,
        ):
            body = report_build_failure._body(
                status, Path(directory), commit_sha="argsha"
            )
        self.assertIn("- **Commit:** `argsha`", body)

    def test_empty_directory_reporter_exits_zero(self) -> None:
        # O5a: the reporter handles an empty results directory.
        with tempfile.TemporaryDirectory() as directory:
            cwd = os.getcwd()
            os.chdir(directory)
            try:
                with mock.patch.object(
                    sys, "argv",
                    ["report_build_failure.py", "--directory",
                     "failure-results", "--dry-run"],
                ):
                    self.assertEqual(report_build_failure.main(), 0)
            finally:
                os.chdir(cwd)
                report_build_failure.DRY_RUN = False


class SummarizeLegsTests(unittest.TestCase):
    def _status(self, app: str, source: str = "src", **overrides) -> dict:
        base = {
            "app": app,
            "source": source,
            "source_name": "src-label",
            "phase": "Patch",
            "status": "success",
            "version": "1.2.3",
        }
        base.update(overrides)
        return base

    def test_legs_cover_recorded_and_unrecorded(self) -> None:
        summary = summarize_run_outcomes.summarize(
            [
                self._status("app0"),
                self._status("app1", status="failure", category="PATCH_APPLY_FAILED"),
            ],
            [("app0", "src"), ("app1", "src"), ("app2", "src")],
        )
        legs = {(leg["app"], leg["status"]) for leg in summary["legs"]}
        self.assertEqual(
            legs,
            {("app0", "success"), ("app1", "failure"), ("app2", "unrecorded")},
        )
        by_app = {leg["app"]: leg for leg in summary["legs"]}
        self.assertEqual(by_app["app0"]["source_name"], "src-label")
        self.assertEqual(by_app["app0"]["version"], "1.2.3")
        self.assertEqual(by_app["app1"]["category"], "PATCH_APPLY_FAILED")
        self.assertIsNone(by_app["app2"]["phase"])
        self.assertIsNone(by_app["app2"]["category"])

    def test_matrix_unavailable_line_in_markdown(self) -> None:
        summary = summarize_run_outcomes.summarize([self._status("app0")])
        markdown = summarize_run_outcomes.render_markdown(summary)
        self.assertIn("Expected matrix unavailable", markdown)
        self.assertIn("unrecorded legs cannot be reconciled", markdown)

    def test_matrix_present_line_absent(self) -> None:
        summary = summarize_run_outcomes.summarize(
            [self._status("app0")], [("app0", "src")]
        )
        markdown = summarize_run_outcomes.render_markdown(summary)
        self.assertNotIn("Expected matrix unavailable", markdown)
        self.assertIn("- **Expected legs:** 1", markdown)


class PersistRunOutcomesTests(unittest.TestCase):
    def _summary(self) -> dict:
        statuses = [
            {"app": "app0", "source": "src", "source_name": "lbl",
             "phase": "Patch", "status": "success", "version": "1.0"},
            {"app": "app1", "source": "src", "source_name": "lbl",
             "phase": "Download", "status": "failure",
             "category": "APK_DOWNLOAD_FAILED", "version": "2.0"},
        ]
        return summarize_run_outcomes.summarize(statuses)

    def test_append_shape_and_dedupe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            history = Path(directory) / "run-outcomes-history.jsonl"
            record = persist_run_outcomes.build_record(
                self._summary(), 123, "https://example.invalid/runs/123", "full"
            )
            self.assertEqual(
                persist_run_outcomes.append_record(record, history), "appended"
            )
            self.assertEqual(
                persist_run_outcomes.append_record(record, history), "duplicate"
            )
            lines = history.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            stored = json.loads(lines[0])
            self.assertEqual(stored["run_id"], 123)
            self.assertEqual(stored["run_url"], "https://example.invalid/runs/123")
            self.assertEqual(stored["verify_mode"], "full")
            self.assertTrue(stored["created_at"].endswith("+00:00"))
            self.assertEqual(
                stored["summary"],
                # PDCA P-52: collect/unrecorded counts ride along.
                # 2026-12-28: expected_legs (matrix size, None when
                # the matrix is unavailable) rides along too, as the
                # mass-failure auto-close guard judges run scale.
                {"attempted": 2, "success": 1, "failure": 1,
                 "cancelled": 0, "unrecorded_legs": 0,
                 "expected_legs": None,
                 "collect_failed": False, "mass_failure": False},
            )
            self.assertEqual(
                [(leg["app"], leg["status"]) for leg in stored["legs"]],
                [("app0", "success"), ("app1", "failure")],
            )
            self.assertEqual(
                set(stored["legs"][0]),
                {"app", "source", "source_name", "phase", "status",
                 "category", "version"},
            )

    def test_prune_keeps_newest_200(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            history = Path(directory) / "run-outcomes-history.jsonl"
            for run_id in range(1, 201):
                record = persist_run_outcomes.build_record(
                    self._summary(), run_id, f"https://example.invalid/{run_id}",
                    "full",
                )
                persist_run_outcomes.append_record(record, history)
            record = persist_run_outcomes.build_record(
                self._summary(), 201, "https://example.invalid/201", "full"
            )
            self.assertEqual(
                persist_run_outcomes.append_record(record, history), "pruned"
            )
            stored = [
                json.loads(line)
                for line in history.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(stored), 200)
            self.assertEqual(stored[0]["run_id"], 2)
            self.assertEqual(stored[-1]["run_id"], 201)

    def test_legs_fallback_from_failures(self) -> None:
        summary = {
            "attempted": 1, "success": 0, "failure": 1, "cancelled": 0,
            "mass_failure": False,
            "failures": [
                {"app": "old", "source": "s", "phase": "Download",
                 "category": "APK_DOWNLOAD_FAILED"}
            ],
        }
        record = persist_run_outcomes.build_record(
            summary, 9, "https://example.invalid/9", "default"
        )
        self.assertEqual(len(record["legs"]), 1)
        self.assertEqual(record["legs"][0]["status"], "failure")
        self.assertIsNone(record["legs"][0]["version"])

    def test_main_missing_summary_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            history = Path(directory) / "history.jsonl"
            self.assertEqual(
                persist_run_outcomes.main(
                    ["--summary-json", str(Path(directory) / "nope.json"),
                     "--run-id", "5", "--history", str(history)]
                ),
                # PDCA P-52: a missing summary is a lost history
                # record and must surface, not exit green.
                1,
            )
            self.assertFalse(history.exists())

    def test_main_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary_path = root / "run-outcomes.json"
            summary_path.write_text(
                json.dumps(self._summary()), encoding="utf-8"
            )
            history = root / "run-outcomes-history.jsonl"
            self.assertEqual(
                persist_run_outcomes.main(
                    ["--summary-json", str(summary_path),
                     "--run-id", "42",
                     "--run-url", "https://example.invalid/runs/42",
                     "--verify-mode", "full",
                     "--history", str(history)]
                ),
                0,
            )
            stored = json.loads(history.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(stored["run_id"], 42)
            self.assertEqual(stored["verify_mode"], "full")
            self.assertEqual(len(stored["legs"]), 2)


class WorkflowStructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = yaml.safe_load(BUILD_YML.read_text(encoding="utf-8"))
        cls.text = BUILD_YML.read_text(encoding="utf-8")

    def _steps(self, job: str):
        return self.workflow["jobs"][job]["steps"]

    def test_annotate_build_failure_step(self) -> None:
        steps = self._steps("build-apps")
        names = [s.get("name") for s in steps]
        self.assertIn("Annotate Build Failure", names)
        self.assertLess(
            names.index("Build APK"), names.index("Annotate Build Failure")
        )
        step = next(s for s in steps if s.get("name") == "Annotate Build Failure")
        self.assertIn("failure()", step["if"])
        # RC4-01: no token env, no workspace script — inline python only.
        env = step.get("env") or {}
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertIn("::error::", step["run"])
        self.assertIn("build-report.json", step["run"])
        self.assertIn("build.log", step["run"])
        self.assertNotIn("scripts/", step["run"])

    def test_reporter_jobs_decoupled_from_prepare_matrix(self) -> None:
        for job in ("report-build-failures", "report-run-summary"):
            condition = self.workflow["jobs"][job]["if"]
            self.assertIn("always()", condition, job)
            self.assertNotIn("needs.prepare-matrix.result", condition, job)
            self.assertIn("verify_mode != 'download-probe'", condition, job)

    def test_report_build_failures_passes_commit_sha(self) -> None:
        steps = self._steps("report-build-failures")
        step = next(s for s in steps if s.get("name") == "Create or Update App Issues")
        self.assertEqual(
            (step.get("env") or {}).get("GITHUB_SHA"), "${{ github.sha }}"
        )

    def test_run_summary_persists_outcomes(self) -> None:
        job = self.workflow["jobs"]["report-run-summary"]
        self.assertEqual(job["permissions"]["contents"], "write")
        self.assertEqual(job["permissions"]["issues"], "write")
        self.assertEqual(
            (job.get("concurrency") or {}).get("group"), "main-branch-push"
        )
        steps = job["steps"]
        summarize = next(
            s for s in steps
            if s.get("name") == "Summarize Run Outcomes and Report Mass Failures"
        )
        self.assertIn("--output-json run-outcomes.json", summarize["run"])
        persist = next(
            s for s in steps if s.get("name") == "Persist Run Outcomes History"
        )
        self.assertTrue(persist.get("continue-on-error"))
        self.assertIn("persist_run_outcomes.py", persist["run"])
        commit = next(
            s for s in steps if s.get("name") == "Commit Run Outcomes History"
        )
        self.assertTrue(commit.get("continue-on-error"))
        self.assertIn("run-outcomes-history.jsonl", commit["run"])
        self.assertIn("credential.helper", commit["run"])

    def test_handle_build_failure_covers_cancelled_matrix(self) -> None:
        # Cancelled coverage is the contains() form over every
        # needed job; prepare-matrix must be in needs for its
        # cancellation to be covered by it.
        job = self.workflow["jobs"]["handle-build-failure"]
        self.assertIn("contains(needs.*.result, 'cancelled')", job["if"])
        self.assertIn("prepare-matrix", job["needs"])

    def test_close_resolved_issues_unchanged(self) -> None:
        # O5 is out of scope for close-resolved-issues: its gating
        # keeps the prepare-matrix success requirement and gains no
        # cancelled clause.
        condition = self.workflow["jobs"]["close-resolved-issues"]["if"]
        self.assertIn("needs.prepare-matrix.result == 'success'", condition)
        self.assertNotIn("== 'cancelled'", condition)


if __name__ == "__main__":
    unittest.main()
