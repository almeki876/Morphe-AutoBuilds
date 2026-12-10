"""HQ-E2: tripwire log archiving before cancellation.

Standing rule (2026-12-10 15:28): once the tripwire trips, the run
cancels itself AND the logs are left behind for diagnosis.  These
tests pin the missing half of HQ-E: on a trip the monitor archives
every completed job's log into tripwire-logs/ BEFORE the cancel
POST, a partial archive failure never blocks the cancel, the index
carries the threshold evidence, and build.yml preserves the archive
as an artifact (and best-effort on the dated draft release).

All gh interaction is injected through the same ``run_gh`` seam as
tests/test_hq_e_tripwire.py; no test spawns the real ``gh`` binary.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import yaml

from scripts import tripwire_monitor as tw
from tests.test_hq_e_tripwire import REPO, RUN_ID, FAIL, OK, _job, _legs, _payload

ROOT = Path(__file__).resolve().parents[1]


class ArchiveFakeGh:
    """Fake gh: job payloads, per-job logs, alert issue, cancel."""

    def __init__(self, payloads, failing_log_ids=(), fail_alert=False,
                 cancel_failures=0):
        self.payloads = list(payloads)
        self.failing_log_ids = set(failing_log_ids)
        self.fail_alert = fail_alert
        self.cancel_failures = cancel_failures
        self.cancel_attempts = 0
        self.calls: list[list[str]] = []
        self.issue_bodies: list[str] = []

    def __call__(self, argv):
        argv = list(argv)
        self.calls.append(argv)
        if any(part.endswith("/cancel") for part in argv):
            self.cancel_attempts += 1
            if self.cancel_attempts <= self.cancel_failures:
                raise OSError("cancel POST failed")
        if self.fail_alert and argv[:2] in (
            ["issue", "create"], ["issue", "comment"],
        ):
            raise OSError("issue write failed")
        if argv[:2] == ["run", "view"]:
            return self.payloads.pop(0) if len(self.payloads) > 1 else self.payloads[0]
        if argv[:2] == ["issue", "list"]:
            return "[]"
        if argv[:2] in (["issue", "create"], ["issue", "comment"]):
            self.issue_bodies.append(argv[argv.index("--body") + 1])
            return ""
        if argv[:1] == ["api"] and len(argv) == 2 and argv[1].endswith("/logs"):
            job_id = int(argv[1].split("/")[-2])
            if job_id in self.failing_log_ids:
                raise OSError(f"logs unavailable for job {job_id}")
            return f"log text for job {job_id}\nsecond line\n"
        return ""  # the cancel POST and anything else

    def indices(self, predicate):
        return [i for i, call in enumerate(self.calls) if predicate(call)]

    def log_calls(self):
        return self.indices(
            lambda c: c[:1] == ["api"] and len(c) == 2 and c[1].endswith("/logs")
        )

    def cancel_calls(self):
        return self.indices(lambda c: any(part.endswith("/cancel") for part in c))


def _tripped_payload(extra_jobs=()):
    return _payload(_legs([FAIL] * 6 + [OK] * 2) + list(extra_jobs))


class ArchiveOnTripTests(unittest.TestCase):
    def _run(self, gh, archive_dir, github_output=None):
        return tw.monitor(
            RUN_ID,
            REPO,
            gh_call=gh,
            poll_seconds=0.0,
            max_seconds=10_000.0,
            sleep_fn=lambda _s: None,
            clock_fn=lambda: 0.0,
            log=lambda *_a: None,
            cancel_backoff_seconds=0.0,
            archive_dir=archive_dir,
            github_output=github_output,
        )

    def test_logs_archived_before_alert_and_cancel(self):
        build = _job("Build app with Source", "success", index=60)
        running = _job(
            "Download late with Source", None, index=61, status="in_progress"
        )
        gh = ArchiveFakeGh([_tripped_payload([build, running])])
        with tempfile.TemporaryDirectory() as tmp:
            archive_dir = Path(tmp) / "tripwire-logs"
            code = self._run(gh, archive_dir)
            self.assertEqual(code, tw.EXIT_TRIPPED)
            # 8 download legs + 1 completed build job archived; the
            # still-running leg is not fetched.
            self.assertEqual(len(gh.log_calls()), 9)
            logs = sorted(p.name for p in archive_dir.glob("*.log"))
            self.assertEqual(len(logs), 9)
            self.assertTrue(
                (archive_dir / "Download-app0-with-Source.log").exists()
            )
            # Order: first log fetch < alert issue < cancel POST.
            issue_at = gh.indices(lambda c: c[:2] == ["issue", "create"])
            self.assertEqual(len(issue_at), 1)
            self.assertEqual(len(gh.cancel_calls()), 1)
            self.assertLess(min(gh.log_calls()), issue_at[0])
            self.assertLess(max(gh.log_calls()), issue_at[0])
            self.assertLess(issue_at[0], gh.cancel_calls()[0])

    def test_partial_log_failure_still_cancels(self):
        gh = ArchiveFakeGh([_tripped_payload()], failing_log_ids={1002})
        with tempfile.TemporaryDirectory() as tmp:
            archive_dir = Path(tmp) / "tripwire-logs"
            code = self._run(gh, archive_dir)
            self.assertEqual(code, tw.EXIT_TRIPPED)
            self.assertEqual(len(gh.cancel_calls()), 1)
            index = json.loads(
                (archive_dir / "index.json").read_text(encoding="utf-8")
            )
            self.assertEqual(index["archived"], 7)
            self.assertEqual(index["failed"], 1)
            failed = [e for e in index["jobs"] if e["status"] == "failed"]
            self.assertEqual(len(failed), 1)
            self.assertEqual(failed[0]["job_id"], 1002)
            self.assertIn("logs unavailable", failed[0]["error"])

    def test_archive_failure_never_blocks_cancel(self):
        gh = ArchiveFakeGh([_tripped_payload()])
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("not a directory", encoding="utf-8")
            code = self._run(gh, blocker / "tripwire-logs")
            self.assertEqual(code, tw.EXIT_TRIPPED)
            self.assertEqual(len(gh.cancel_calls()), 1)

    def test_index_contents_and_trip_signals(self):
        running = _job(
            "Download late with Source", None, index=61, status="in_progress"
        )
        gh = ArchiveFakeGh([_tripped_payload([running])])
        with tempfile.TemporaryDirectory() as tmp:
            archive_dir = Path(tmp) / "tripwire-logs"
            output_file = Path(tmp) / "github_output.txt"
            code = self._run(gh, archive_dir, github_output=str(output_file))
            self.assertEqual(code, tw.EXIT_TRIPPED)
            index = json.loads(
                (archive_dir / "index.json").read_text(encoding="utf-8")
            )
            self.assertEqual(index["run_id"], RUN_ID)
            self.assertEqual(index["tripped_signature"], "LANGUAGE_GATE_REJECTED")
            evidence = index["threshold_evidence"]
            self.assertEqual(evidence["count"], 6)
            self.assertEqual(evidence["window"], 8)
            self.assertEqual(evidence["threshold"], tw.TRIP_THRESHOLD)
            self.assertEqual(len(evidence["legs"]), 8)
            self.assertEqual(index["archived"], 8)
            self.assertEqual(index["not_completed"], 1)
            not_done = [e for e in index["jobs"] if e["status"] == "not_completed"]
            self.assertEqual(not_done[0]["job"], "Download late with Source")
            marker = (archive_dir / "TRIPPED").read_text(encoding="utf-8")
            self.assertIn(f"run_id={RUN_ID}", marker)
            outputs = output_file.read_text(encoding="utf-8")
            self.assertIn("tripped=true", outputs)
            self.assertIn(f"archive_dir={archive_dir}", outputs)

    def test_alert_issue_mentions_the_archive(self):
        gh = ArchiveFakeGh([_tripped_payload()])
        with tempfile.TemporaryDirectory() as tmp:
            code = self._run(gh, Path(tmp) / "tripwire-logs")
            self.assertEqual(code, tw.EXIT_TRIPPED)
            self.assertEqual(len(gh.issue_bodies), 1)
            body = gh.issue_bodies[0]
            self.assertIn("tripwire-logs", body)
            self.assertIn(f"tripwire-logs-{RUN_ID}", body)
            self.assertIn("index.json", body)

    def test_cancel_attempted_after_archive_and_alert_failures(self):
        # E-F-03: archive target unwritable AND alert write fails --
        # the cancel attempt must still happen (and succeed here).
        gh = ArchiveFakeGh([_tripped_payload()], fail_alert=True)
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("not a directory", encoding="utf-8")
            code = self._run(gh, blocker / "tripwire-logs")
            self.assertEqual(code, tw.EXIT_TRIPPED)
            self.assertEqual(gh.cancel_attempts, 1)

    def test_cancel_retry_then_success_with_archive(self):
        gh = ArchiveFakeGh([_tripped_payload()], cancel_failures=2)
        with tempfile.TemporaryDirectory() as tmp:
            code = self._run(gh, Path(tmp) / "tripwire-logs")
            self.assertEqual(code, tw.EXIT_TRIPPED)
            self.assertEqual(gh.cancel_attempts, 3)

    def test_cancel_ultimate_failure_exit_4_and_loud_markers(self):
        gh = ArchiveFakeGh([_tripped_payload()], cancel_failures=99)
        with tempfile.TemporaryDirectory() as tmp:
            archive_dir = Path(tmp) / "tripwire-logs"
            output_file = Path(tmp) / "github_output.txt"
            code = self._run(
                gh, archive_dir, github_output=str(output_file)
            )
            self.assertEqual(code, tw.EXIT_TRIPPED_CANCEL_FAILED)
            self.assertEqual(gh.cancel_attempts, tw.CANCEL_ATTEMPTS)
            self.assertTrue((archive_dir / "CANCEL_FAILED").exists())
            marker = (archive_dir / "TRIPPED").read_text(encoding="utf-8")
            self.assertIn("cancel_failed=true", marker)
            self.assertIn(
                "cancel_failed=true",
                output_file.read_text(encoding="utf-8"),
            )
            # The alert issue was updated with the cancel failure.
            self.assertTrue(
                any("CANCEL FAILED" in b for b in gh.issue_bodies),
                gh.issue_bodies,
            )

    def test_clean_run_archives_nothing(self):
        done = _legs([OK] * 8)
        gh = ArchiveFakeGh([_payload(done)])
        with tempfile.TemporaryDirectory() as tmp:
            archive_dir = Path(tmp) / "tripwire-logs"
            code = self._run(gh, archive_dir)
            self.assertEqual(code, tw.EXIT_CLEAN)
            self.assertFalse(archive_dir.exists())
            self.assertEqual(gh.log_calls(), [])
            self.assertEqual(gh.cancel_calls(), [])


class ArchiveWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        )
        cls.steps = workflow["jobs"]["tripwire"]["steps"]
        cls.by_name = {step.get("name"): step for step in cls.steps}

    def test_monitor_step_exposes_outputs(self):
        monitor = self.by_name["Monitor Run for Mass Download Failure"]
        self.assertEqual(monitor.get("id"), "monitor")

    def test_conditional_artifact_upload_step(self):
        step = self.by_name["Upload Tripwire Log Archive (Artifact)"]
        self.assertTrue(step["uses"].startswith("actions/upload-artifact@"))
        self.assertIn("always()", step["if"])
        self.assertIn("steps.monitor.outputs.tripped", step["if"])
        self.assertEqual(
            step["with"]["name"], "tripwire-logs-${{ github.run_id }}"
        )
        self.assertEqual(step["with"]["path"], "tripwire-logs/")
        self.assertEqual(step["with"]["retention-days"], 14)

    def test_archive_job_logs_steps_are_time_boxed(self):
        # 2026-12-11 front run 48649207823: Archive Job Logs waited
        # out the installation rate limit for the full 30-minute job
        # timeout, so upload legs whose APK/result had already
        # uploaded still ended cancelled (and two APK uploads were
        # starved outright).  Best-effort evidence collection must
        # be time-boxed and must never fail/cancel its leg.
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        )
        found = []
        for job in workflow["jobs"].values():
            for step in job.get("steps") or []:
                if step.get("name") == "Archive Job Logs":
                    found.append(step)
        self.assertEqual(len(found), 2)
        for step in found:
            self.assertEqual(step.get("timeout-minutes"), 5)
            self.assertTrue(step.get("continue-on-error"))

    def test_draft_release_upload_is_best_effort(self):
        step = self.by_name["Attach Tripwire Log Archive to Draft Release"]
        self.assertIn("always()", step["if"])
        self.assertTrue(step.get("continue-on-error"))
        self.assertIn("gh release upload", step["run"])
        self.assertIn("::warning::", step["run"])


if __name__ == "__main__":
    unittest.main()
