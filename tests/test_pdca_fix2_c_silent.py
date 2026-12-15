"""PDCA round-2 fix C: silent-failure / watch residuals.

P-14: the 23:00 JST operations slot's failure/absence was masked
by the 00:37 JST slot of the same workflow (auto-close matched
only the workflow name; liveness only asked whether any recent
scheduled run existed).
P-11 residual: check_upstream_sources crashing before writing
outputs vanished behind continue-on-error plus the sync step's
non-empty-health condition.
Reporter partial loss: collecting some but not all leg statuses
succeeded with unreported_failures=false, suppressing the
fallback issue; Patch-phase statuses also never reached the
reporter's failure-results directory via the artifact collect.

All gh calls are injected fakes; no test spawns a real gh.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from scripts import check_upstream_sources as upstream
from scripts import collect_leg_artifacts
from scripts import report_build_failure as reporter
from scripts import scheduled_run_watch as watch

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 16, 16, 30, tzinfo=timezone.utc)


def _ops_event(conclusion="failure", run_id=111,
               created_at="2026-12-16T14:05:00Z", display_title=""):
    return {"workflow_run": {
        "id": run_id, "name": "Repository Operations",
        "event": "schedule", "conclusion": conclusion,
        "html_url": f"https://example.invalid/runs/{run_id}",
        "actor": {"login": "github-actions[bot]"},
        "display_title": display_title,
        "created_at": created_at,
    }}


class FakeGh:
    def __init__(self, issues=(), ops_runs=()):
        self.calls = []
        self.issues = list(issues)
        self.ops_runs = list(ops_runs)

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[:2] == ["issue", "list"]:
            return json.dumps(self.issues)
        if argv[:2] == ["run", "list"]:
            return json.dumps(self.ops_runs)
        if argv[:2] == ["issue", "create"]:
            return "https://example.invalid/issues/9\n"
        if argv[:2] == ["issue", "close"]:
            return ""
        raise AssertionError(f"unexpected gh call {argv}")

    def creates(self):
        return [c for c in self.calls if c[:2] == ["issue", "create"]]

    def closes(self):
        return [c for c in self.calls if c[:2] == ["issue", "close"]]

    def created_titles(self):
        return [
            c[c.index("--title") + 1] for c in self.creates()
        ]


class SlotIdentityTests(unittest.TestCase):
    def test_marker_beats_delayed_creation_time(self):
        # A 23:00 JST run delayed past the housekeeping slot is
        # still the check slot, by its run-name marker.
        run = {
            "display_title": "Repository Operations [schedule=0 14 * * *]",
            "created_at": "2026-12-16T16:10:00Z",
        }
        self.assertEqual(watch.operations_slot(run)["id"], "check")

    def test_creation_window_fallback(self):
        self.assertEqual(
            watch.operations_slot(
                {"created_at": "2026-12-16T14:05:00Z"})["label"],
            "23:00 JST",
        )
        self.assertEqual(
            watch.operations_slot(
                {"createdAt": "2026-12-16T15:40:00Z"})["label"],
            "00:37 JST",
        )
        self.assertIsNone(
            watch.operations_slot({"created_at": "2026-12-16T03:00:00Z"})
        )

    def test_failure_title_is_slot_tagged(self):
        decision = watch.decide(_ops_event())
        self.assertTrue(decision["alert"])
        self.assertIn("[slot 23:00 JST]", decision["title"])
        self.assertEqual(decision["slot"], "23:00 JST")


class SlotMaskingTests(unittest.TestCase):
    ISSUES = [
        {"number": 1, "title": "[scheduled-run-watch] Repository "
                               "Operations [slot 23:00 JST] run 111 "
                               "concluded failure"},
        {"number": 2, "title": "[scheduled-run-watch] Repository "
                               "Operations [slot 00:37 JST] run 222 "
                               "concluded failure"},
    ]

    def test_housekeeping_success_does_not_close_check_failure(self):
        # The audit reproduction: run 111 (23:00 slot) failed,
        # run 222 (00:37 slot) succeeded and closed its issue.
        gh = FakeGh(issues=self.ISSUES)
        result = watch.ensure_alert(
            _ops_event(conclusion="success", run_id=333,
                       created_at="2026-12-16T15:40:00Z"),
            gh_call=gh, repo="owner/repo")
        self.assertEqual(result["closed_issues"], [2])

    def test_check_success_closes_check_failure(self):
        gh = FakeGh(issues=self.ISSUES)
        result = watch.ensure_alert(
            _ops_event(conclusion="success", run_id=333,
                       created_at="2026-12-17T14:02:00Z"),
            gh_call=gh, repo="owner/repo")
        self.assertEqual(result["closed_issues"], [1])

    def test_unknown_slot_success_closes_only_unknown(self):
        issues = self.ISSUES + [
            {"number": 3, "title": "[scheduled-run-watch] Repository "
                                   "Operations [slot unknown] run 444 "
                                   "concluded failure"},
        ]
        gh = FakeGh(issues=issues)
        result = watch.ensure_alert(
            _ops_event(conclusion="success", run_id=555,
                       created_at="2026-12-16T03:00:00Z"),
            gh_call=gh, repo="owner/repo")
        self.assertEqual(result["closed_issues"], [3])

    def test_operations_run_name_carries_schedule_marker(self):
        text = (ROOT / ".github/workflows/operations.yml").read_text(
            encoding="utf-8")
        self.assertIn(
            "run-name: Repository Operations "
            "[schedule=${{ github.event.schedule }}]",
            text,
        )


class SlotAbsenceTests(unittest.TestCase):
    def _run(self, run_id, created, title=""):
        return {
            "databaseId": run_id, "createdAt": created,
            "status": "completed", "conclusion": "success",
            "displayTitle": title,
        }

    def test_check_slot_missing_despite_housekeeping_present(self):
        # The audit reproduction: only the 00:37 slot ran.
        gh = FakeGh(ops_runs=[self._run(222, "2026-12-16T15:40:00Z")])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["action"], "created")
        self.assertEqual(result["missing_slots"], ["23:00 JST"])
        self.assertEqual(len(gh.creates()), 1)
        self.assertIn("[slot 23:00 JST]", gh.created_titles()[0])

    def test_housekeeping_missing_despite_check_present(self):
        gh = FakeGh(ops_runs=[self._run(111, "2026-12-16T14:01:00Z")])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["missing_slots"], ["00:37 JST"])
        self.assertIn("[slot 00:37 JST]", gh.created_titles()[0])

    def test_both_missing_files_one_issue_per_slot(self):
        gh = FakeGh(ops_runs=[])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(
            result["missing_slots"], ["23:00 JST", "00:37 JST"])
        self.assertEqual(len(gh.creates()), 2)

    def test_marker_run_satisfies_its_slot_when_delayed(self):
        gh = FakeGh(ops_runs=[
            self._run(111, "2026-12-16T16:10:00Z",
                      "Repository Operations [schedule=0 14 * * *]"),
            self._run(222, "2026-12-16T15:40:00Z",
                      "Repository Operations [schedule=37 15 * * *]"),
        ])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["action"], "ok")
        self.assertEqual(gh.creates(), [])

    def test_yesterdays_run_does_not_satisfy_today(self):
        gh = FakeGh(ops_runs=[
            self._run(111, "2026-12-15T14:01:00Z"),
            self._run(222, "2026-12-16T15:40:00Z"),
        ])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["missing_slots"], ["23:00 JST"])

    def test_present_slot_closes_only_its_missing_issue(self):
        issues = [
            {"number": 7, "title": "[scheduled-run-watch] Repository "
                                   "Operations [slot 23:00 JST] no "
                                   "scheduled run detected 2026-12-15"},
            {"number": 8, "title": "[scheduled-run-watch] Repository "
                                   "Operations [slot 00:37 JST] no "
                                   "scheduled run detected 2026-12-15"},
        ]
        gh = FakeGh(
            issues=issues,
            ops_runs=[self._run(222, "2026-12-16T15:40:00Z")])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["closed_issues"], [8])
        self.assertEqual(result["missing_slots"], ["23:00 JST"])
        # The still-missing slot's issue already exists: no dup.
        self.assertEqual(gh.creates(), [])


class UpstreamCrashTests(unittest.TestCase):
    def _run_crash(self, state_text):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "last-tags.json"
            state.write_text(state_text, encoding="utf-8")
            output = root / "out.txt"
            health = root / "health.md"
            env = {
                "GITHUB_OUTPUT": str(output),
                "UPSTREAM_SOURCE_HEALTH_FILE": str(health),
            }
            with (
                mock.patch.object(upstream, "STATE_FILE", state),
                mock.patch.dict(os.environ, env),
                redirect_stdout(io.StringIO()),
            ):
                with self.assertRaises(SystemExit):
                    upstream.main()
            outputs = {}
            if output.exists():
                for line in output.read_text(
                        encoding="utf-8").splitlines():
                    key, _, value = line.partition("=")
                    outputs[key] = value
            return outputs, (
                health.read_text(encoding="utf-8")
                if health.exists() else ""
            )

    def test_corrupt_state_writes_failure_health_outputs(self):
        # Before: SystemExit with no outputs; the sync step was
        # skipped and the job stayed green.
        outputs, health = self._run_crash("{corrupt")
        self.assertEqual(outputs.get("source_health_ok"), "false")
        self.assertEqual(outputs.get("any_updated"), "false")
        failures = json.loads(outputs["source_failures"])
        self.assertIn("crashed before writing outputs",
                      failures[0]["reason"])
        self.assertIn("last-tags.json is corrupt", failures[0]["reason"])
        self.assertIn("(source check)", health)

    def test_non_object_state_writes_failure_health_outputs(self):
        outputs, _health = self._run_crash("[]")
        self.assertEqual(outputs.get("source_health_ok"), "false")

    def test_unexpected_exception_writes_failure_health_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "out.txt"
            env = {
                "GITHUB_OUTPUT": str(output),
                "UPSTREAM_SOURCE_HEALTH_FILE": str(root / "h.md"),
            }
            with (
                mock.patch.object(
                    upstream, "_run",
                    side_effect=RuntimeError("boom")),
                mock.patch.dict(os.environ, env),
                redirect_stdout(io.StringIO()),
            ):
                with self.assertRaises(RuntimeError):
                    upstream.main()
            self.assertIn(
                "source_health_ok=false",
                output.read_text(encoding="utf-8"),
            )

    def test_stage_gate_consumes_all_sources_outcome(self):
        text = (ROOT / ".github/workflows/operations.yml").read_text(
            encoding="utf-8")
        self.assertIn(
            "ALL_SOURCES_OUTCOME: ${{ steps.all_sources.outcome }}",
            text,
        )
        self.assertIn(
            "ALL_SOURCES_HEALTH: "
            "${{ steps.all_sources.outputs.source_health_ok }}",
            text,
        )
        self.assertIn("patch-source-check(crashed-before-output", text)


class ReporterPartialLossTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self._previous = (
            reporter._OPEN_ISSUES_CACHE,
            reporter._OPEN_ISSUES_ERROR,
            reporter.DRY_RUN,
        )
        reporter._OPEN_ISSUES_CACHE = None
        reporter._OPEN_ISSUES_ERROR = None
        reporter.DRY_RUN = False
        self.addCleanup(self._restore)
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        for key in ("EXPECTED_MATRIX", "GITHUB_OUTPUT"):
            os.environ.pop(key, None)

    def _restore(self):
        (
            reporter._OPEN_ISSUES_CACHE,
            reporter._OPEN_ISSUES_ERROR,
            reporter.DRY_RUN,
        ) = self._previous

    def write_status(self, app, status="success", phase="Patch",
                     source="src"):
        path = self.root / f"{app}-{source}-{phase.lower()}.txt"
        path.write_text(
            f"app={app}\nsource={source}\nsource_name={source}\n"
            f"phase={phase}\nstatus={status}\n"
            "run=https://example.invalid/run\n",
            encoding="utf-8",
        )
        return path

    def run_main(self, *extra_args):
        argv = [
            "report_build_failure.py",
            "--directory", str(self.root),
            "--report-root", str(self.root),
            *extra_args,
        ]

        def fake_run(args, **_kwargs):
            return subprocess.CompletedProcess(
                args, 0, stdout="[]", stderr="")

        stdout, stderr = io.StringIO(), io.StringIO()
        previous_cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous_cwd)
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(reporter.subprocess, "run", fake_run),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = reporter.main()
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_one_of_92_legs_is_unreported(self):
        # The audit probe: EXPECTED_MATRIX 92, one success status
        # collected, rc was 0 with unreported_failures=false.
        self.write_status("appa")
        matrix = [{"app_name": "appa", "source": "src"}] + [
            {"app_name": f"app{i}", "source": "src"}
            for i in range(1, 92)
        ]
        os.environ["EXPECTED_MATRIX"] = json.dumps(matrix)
        rc, stdout, stderr = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("missing_legs=91", stdout)
        self.assertIn("unreported_failures=true", stdout)
        self.assertIn("no complete status", stderr)

    def test_download_success_without_patch_status_is_unreported(self):
        # The Patch status was lost; the Download success must not
        # mask a possible Patch failure.
        self.write_status("appa", phase="Download")
        os.environ["EXPECTED_MATRIX"] = json.dumps(
            [{"app_name": "appa", "source": "src"}])
        rc, stdout, _stderr = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("missing_legs=1", stdout)
        self.assertIn("unreported_failures=true", stdout)

    def test_download_failure_needs_no_patch_status(self):
        self.write_status("appa", status="failure", phase="Download")
        os.environ["EXPECTED_MATRIX"] = json.dumps(
            [{"app_name": "appa", "source": "src"}])
        rc, stdout, _stderr = self.run_main()
        self.assertEqual(rc, 0)
        self.assertIn("missing_legs=0", stdout)
        self.assertIn("unreported_failures=false", stdout)

    def test_complete_legs_stay_green(self):
        self.write_status("appa", phase="Download")
        self.write_status("appa", phase="Patch")
        self.write_status("appb", phase="Download")
        self.write_status("appb", phase="Patch")
        os.environ["EXPECTED_MATRIX"] = json.dumps([
            {"app_name": "appa", "source": "src"},
            {"app_name": "appb", "source": "src"},
        ])
        rc, stdout, _stderr = self.run_main()
        self.assertEqual(rc, 0)
        self.assertIn("missing_legs=0", stdout)
        self.assertIn("unreported_failures=false", stdout)

    def test_count_only_shortfall_is_unreported(self):
        self.write_status("appa")
        rc, stdout, _stderr = self.run_main("--expected-legs", "3")
        self.assertEqual(rc, 1)
        self.assertIn("missing_legs=2", stdout)
        self.assertIn("unreported_failures=true", stdout)

    def test_collect_mirrors_patch_status_into_failure_results(self):
        # Without the mirror, the reporter (failure-results) never
        # saw Patch statuses collected from leg-status artifacts.
        with tempfile.TemporaryDirectory() as tmp:
            base, root = Path(tmp) / "leg-artifacts", Path(tmp) / "root"
            leg = base / "leg-status-appa-src"
            (leg / "build-status").mkdir(parents=True)
            (leg / "leg-manifest.txt").write_text("app=appa\nsource=src\n")
            (leg / "build-status" / "appa-src-build.txt").write_text(
                "app=appa\nsource=src\nphase=Patch\nstatus=failure\n")
            counts = collect_leg_artifacts.collect(base, root)
            self.assertEqual(counts["legs"], 1)
            self.assertTrue(
                (root / "build-results" / "appa-src-build.txt").is_file())
            self.assertTrue(
                (root / "failure-results"
                 / "appa-src-build.txt").is_file())


if __name__ == "__main__":
    unittest.main()
