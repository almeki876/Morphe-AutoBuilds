"""PDCA batch 4, child 2: P-12 / P-50 reporter fixes.

P-12: the failure reporter must not succeed empty or with failed
issue filing, and must output collected/published counts.
P-50 (reporter part): a failed open-issue listing must not file
duplicates, reruns must not repeat the recurrence comment, and
per-app issues are capped with the overflow aggregated.
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from scripts import report_build_failure as reporter


class FakeGh:
    """Stand-in for subprocess.run handling the gh calls used here."""

    def __init__(self, open_issues=None, list_error=None, create_error=None):
        self.calls = []
        self.open_issues = open_issues or []
        self.list_error = list_error
        self.create_error = create_error
        self.next_number = 100

    def __call__(self, args, **_kwargs):
        self.calls.append(list(args))
        if args[:3] == ["gh", "issue", "list"]:
            if self.list_error:
                raise subprocess.CalledProcessError(
                    1, args, stderr=self.list_error
                )
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps(self.open_issues), stderr=""
            )
        if args[:3] == ["gh", "issue", "create"]:
            if self.create_error:
                raise subprocess.CalledProcessError(
                    1, args, stderr=self.create_error
                )
            self.next_number += 1
            return subprocess.CompletedProcess(
                args,
                0,
                stdout=f"https://example.invalid/issues/{self.next_number}\n",
                stderr="",
            )
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    def verbs(self):
        return [call[2] for call in self.calls if call[:2] == ["gh", "issue"]]

    def created_titles(self):
        titles = []
        for call in self.calls:
            if call[:3] == ["gh", "issue", "create"]:
                titles.append(call[call.index("--title") + 1])
        return titles


class ReporterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self._cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, self._cwd)
        self._previous = (
            reporter._OPEN_ISSUES_CACHE,
            reporter._OPEN_ISSUES_ERROR,
            reporter.DRY_RUN,
        )
        reporter._OPEN_ISSUES_CACHE = None
        reporter._OPEN_ISSUES_ERROR = None
        reporter.DRY_RUN = False
        self.addCleanup(self._restore_globals)
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        for key in ("EXPECTED_MATRIX", "GITHUB_OUTPUT", "GITHUB_RUN_ID"):
            os.environ.pop(key, None)

    def _restore_globals(self) -> None:
        (
            reporter._OPEN_ISSUES_CACHE,
            reporter._OPEN_ISSUES_ERROR,
            reporter.DRY_RUN,
        ) = self._previous

    def write_status(self, app, status="failure", phase="Build", name=None):
        path = self.root / (name or f"{app}-src-{phase.lower()}.txt")
        path.write_text(
            f"app={app}\nsource=src\nsource_name=src\nphase={phase}\n"
            f"status={status}\nrun=https://example.invalid/run\n",
            encoding="utf-8",
        )
        return path

    def run_main(self, fake, *extra_args):
        argv = [
            "report_build_failure.py",
            "--directory", str(self.root),
            "--report-root", str(self.root),
            *extra_args,
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(reporter.subprocess, "run", fake),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = reporter.main()
        return rc, stdout.getvalue(), stderr.getvalue()


class PublishFailureTests(ReporterTestCase):
    def test_publish_failure_returns_nonzero_with_counts(self) -> None:
        # P-12 reversal: this used to return 0 with nothing filed.
        self.write_status("appa")
        output = self.root / "outputs.txt"
        os.environ["GITHUB_OUTPUT"] = str(output)
        os.environ["EXPECTED_MATRIX"] = '[{"app": "appa"}]'
        fake = FakeGh(create_error="rate limited")

        rc, stdout, _ = self.run_main(fake)

        self.assertEqual(rc, 1)
        written = output.read_text(encoding="utf-8")
        self.assertIn("collected_statuses=1", written)
        self.assertIn("failure_statuses=1", written)
        self.assertIn("published_issues=0", written)
        self.assertIn("publish_failures=1", written)
        self.assertIn("expected_legs=1", written)
        self.assertIn("unreported_failures=true", written)
        self.assertIn("reporter_summary", stdout)

    def test_successful_publish_returns_zero(self) -> None:
        self.write_status("appa")
        fake = FakeGh()
        rc, stdout, _ = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertEqual(len(fake.created_titles()), 1)
        self.assertIn("published_issues=1", stdout)
        self.assertIn("unreported_failures=false", stdout)

    def test_one_publish_failure_does_not_stop_the_rest(self) -> None:
        self.write_status("appa")
        self.write_status("appb")
        fake = FakeGh()
        real_call = fake.__call__
        state = {"failed": False}

        def flaky(args, **kwargs):
            if args[:3] == ["gh", "issue", "create"] and not state["failed"]:
                state["failed"] = True
                fake.calls.append(list(args))
                raise subprocess.CalledProcessError(1, args, stderr="boom")
            return real_call(args, **kwargs)

        rc, stdout, _ = self.run_main(flaky)
        self.assertEqual(rc, 1)
        self.assertIn("published_issues=1", stdout)
        self.assertIn("publish_failures=1", stdout)


class EmptyCollectionTests(ReporterTestCase):
    def test_empty_collection_against_matrix_returns_nonzero(self) -> None:
        # P-12 reversal: collect lost every status, reporter was green.
        os.environ["EXPECTED_MATRIX"] = '[{"app": "appa"}, {"app": "appb"}]'
        rc, stdout, stderr = self.run_main(FakeGh())
        self.assertEqual(rc, 1)
        self.assertIn("collected_statuses=0", stdout)
        self.assertIn("expected_legs=2", stdout)
        self.assertIn("unreported_failures=true", stdout)
        self.assertIn("collected 0 statuses", stderr)

    def test_empty_collection_without_matrix_stays_zero(self) -> None:
        # No matrix knowledge (e.g. prepare-matrix itself failed):
        # empty alone is not proof, counts are output for the caller.
        rc, stdout, _ = self.run_main(FakeGh())
        self.assertEqual(rc, 0)
        self.assertIn("collected_statuses=0", stdout)
        self.assertIn("expected_legs= ", stdout)

    def test_empty_matrix_and_empty_collection_is_zero(self) -> None:
        os.environ["EXPECTED_MATRIX"] = "[]"
        rc, _, _ = self.run_main(FakeGh())
        self.assertEqual(rc, 0)

    def test_expected_legs_argument(self) -> None:
        rc, stdout, _ = self.run_main(FakeGh(), "--expected-legs", "3")
        self.assertEqual(rc, 1)
        self.assertIn("expected_legs=3", stdout)

    def test_invalid_expected_matrix_returns_nonzero(self) -> None:
        os.environ["EXPECTED_MATRIX"] = "not json"
        rc, _, stderr = self.run_main(FakeGh())
        self.assertEqual(rc, 1)
        self.assertIn("EXPECTED_MATRIX is not valid JSON", stderr)

    def test_success_statuses_against_matrix_is_zero(self) -> None:
        self.write_status("appa", status="success")
        os.environ["EXPECTED_MATRIX"] = '[{"app": "appa"}]'
        rc, stdout, _ = self.run_main(FakeGh())
        self.assertEqual(rc, 0)
        self.assertIn("failure_statuses=0", stdout)


class SnapshotFailureTests(ReporterTestCase):
    def test_snapshot_failure_files_nothing_and_returns_nonzero(self) -> None:
        # P-50 reversal: this used to create the issue anyway,
        # duplicating any already-open one.
        self.write_status("appa")
        fake = FakeGh(list_error="api down")
        rc, stdout, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertEqual(fake.verbs(), ["list"])
        self.assertIn("published_issues=0", stdout)
        self.assertIn("publish_failures=1", stdout)

    def test_publish_raises_on_snapshot_failure(self) -> None:
        fake = FakeGh(list_error="api down")
        with mock.patch.object(reporter.subprocess, "run", fake):
            with self.assertRaises(reporter.OpenIssueSnapshotError):
                reporter._publish("Some title", "body")
        self.assertEqual(fake.verbs(), ["list"])

    def test_close_snapshot_failure_surfaces_as_nonzero(self) -> None:
        self.write_status("appa", status="success")
        (self.root / "appa-src.json").write_text(
            json.dumps({
                "app_name": "appa",
                "source": "src",
                "source_name": "src",
                "status": "success",
                "fully_applied": True,
                "failed_patches": [],
                "feature_failures": [],
            }),
            encoding="utf-8",
        )
        fake = FakeGh(list_error="api down")
        rc, stdout, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertNotIn("close", fake.verbs())
        self.assertNotIn("create", fake.verbs())
        self.assertIn("publish_failures=2", stdout)


class CapAndAggregateTests(ReporterTestCase):
    def test_failures_past_cap_go_to_one_aggregate_issue(self) -> None:
        for app in ("appa", "appb", "appc", "appd", "appe"):
            self.write_status(app)
        fake = FakeGh()
        rc, stdout, _ = self.run_main(fake, "--max-app-issues", "2")
        self.assertEqual(rc, 0)
        titles = fake.created_titles()
        self.assertEqual(len(titles), 3)
        self.assertIn(reporter.AGGREGATE_BUILD_FAILURE_TITLE, titles)
        self.assertIn("published_issues=3", stdout)
        self.assertIn("aggregated_failures=3", stdout)
        body = (self.root / "build-failure-issue.md").read_text(
            encoding="utf-8"
        )
        # The aggregate is filed last; its body names the capped apps.
        for app in ("appc", "appd", "appe"):
            self.assertIn(app, body)

    def test_aggregate_publish_failure_returns_nonzero(self) -> None:
        for app in ("appa", "appb", "appc"):
            self.write_status(app)
        fake = FakeGh()
        real_call = fake.__call__

        def fail_aggregate(args, **kwargs):
            if (
                args[:3] == ["gh", "issue", "create"]
                and reporter.AGGREGATE_BUILD_FAILURE_TITLE in args
            ):
                fake.calls.append(list(args))
                raise subprocess.CalledProcessError(1, args, stderr="boom")
            return real_call(args, **kwargs)

        rc, stdout, _ = self.run_main(
            fail_aggregate, "--max-app-issues", "1"
        )
        self.assertEqual(rc, 1)
        self.assertIn("publish_failures=1", stdout)
        self.assertIn("aggregated_failures=2", stdout)

    def test_stale_aggregate_closed_when_within_cap(self) -> None:
        self.write_status("appa")
        fake = FakeGh(open_issues=[{
            "number": 55,
            "title": reporter.AGGREGATE_BUILD_FAILURE_TITLE,
            "body": "old overflow",
        }])
        rc, _, _ = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertIn("close", fake.verbs())
        self.assertEqual(len(fake.created_titles()), 1)

    def test_duplicate_status_target_files_once(self) -> None:
        self.write_status("appa", name="appa-one.txt")
        self.write_status("appa", name="appa-two.txt")
        fake = FakeGh()
        rc, stdout, _ = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertEqual(len(fake.created_titles()), 1)
        self.assertIn("failure_statuses=1", stdout)

    def test_partial_only_publish_failure_and_cap(self) -> None:
        for app in ("appa", "appb", "appc"):
            (self.root / f"{app}-src.json").write_text(
                json.dumps({
                    "app_name": app,
                    "source": "src",
                    "source_name": "src",
                    "status": "success",
                    "failed_patches": ["Some patch"],
                }),
                encoding="utf-8",
            )
        fake = FakeGh()
        rc, stdout, _ = self.run_main(
            fake, "--partial-only", "--max-app-issues", "1"
        )
        self.assertEqual(rc, 0)
        titles = fake.created_titles()
        self.assertEqual(len(titles), 2)
        self.assertIn(reporter.AGGREGATE_PARTIAL_FAILURE_TITLE, titles)
        self.assertIn("aggregated_failures=2", stdout)

        reporter._OPEN_ISSUES_CACHE = None
        reporter._OPEN_ISSUES_ERROR = None
        failing = FakeGh(create_error="rate limited")
        rc, stdout, _ = self.run_main(failing, "--partial-only")
        self.assertEqual(rc, 1)
        self.assertIn("publish_failures=3", stdout)


class RecurrenceCommentTests(ReporterTestCase):
    def _existing(self, run_id):
        return [{
            "number": 42,
            "title": "[Build Failure] appa - src - Build - v1 - boom",
            "body": (
                "- **App:** `appa`\n- **Patch source:** `src`\n"
                "- **Phase:** `Build`\n\n"
                f"<!-- morphe-report-run: {run_id} -->\n"
            ),
        }]

    def test_rerun_of_same_run_adds_no_second_comment(self) -> None:
        self.write_status("appa")
        os.environ["GITHUB_RUN_ID"] = "777"
        fake = FakeGh(open_issues=self._existing("777"))
        rc, _, _ = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertIn("edit", fake.verbs())
        self.assertNotIn("comment", fake.verbs())
        self.assertNotIn("create", fake.verbs())

    def test_new_run_recurrence_still_comments(self) -> None:
        self.write_status("appa")
        os.environ["GITHUB_RUN_ID"] = "888"
        fake = FakeGh(open_issues=self._existing("777"))
        rc, _, _ = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertIn("edit", fake.verbs())
        self.assertIn("comment", fake.verbs())

    def test_feature_publish_failure_returns_nonzero(self) -> None:
        self.write_status("appa", status="success")
        (self.root / "appa-src.json").write_text(
            json.dumps({
                "app_name": "appa",
                "source": "src",
                "source_name": "src",
                "status": "success",
                "feature_failures": [
                    {"name": "Cool patch", "reason": "fingerprint"}
                ],
            }),
            encoding="utf-8",
        )
        fake = FakeGh(create_error="rate limited")
        rc, stdout, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("publish_failures=1", stdout)


if __name__ == "__main__":
    unittest.main()
