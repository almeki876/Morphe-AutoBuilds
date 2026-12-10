"""HQ-C-02 / INC-E-02: tripwire monitor decision logic + wiring.

The decision logic is exercised against recorded-style
``gh run view --json jobs`` payloads (JSON text, parsed exactly as
the monitor parses live output).  All gh interaction is injected:
no test spawns the real ``gh`` binary.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import yaml

from scripts import tripwire_monitor as tw

ROOT = Path(__file__).resolve().parents[1]
REPO = "almeki876/Morphe-AutoBuilds"
RUN_ID = "48451339435"


def _job(name, conclusion, *, code=None, failed_step=None, index=0, status="completed"):
    steps = []
    if failed_step is not None:
        steps.append(
            {"name": failed_step, "status": "completed",
             "conclusion": "failure", "number": 7}
        )
    job = {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "databaseId": 1000 + index,
        "startedAt": f"2026-12-10T10:{48 + index:02d}:00Z",
        "steps": steps,
    }
    if code is not None:
        # E-F-04: the code arrives via the merged outcome artifact
        # record -- real job payloads have no top-level field.
        job["outcome"] = {"download_error_code": code}
    return job


def _payload(jobs, status="in_progress") -> str:
    return json.dumps({"jobs": jobs, "status": status, "conclusion": None})


def _legs(specs):
    """specs: list of (conclusion, code) tuples for Download legs."""
    jobs = []
    for index, (conclusion, code) in enumerate(specs):
        jobs.append(
            _job(
                f"Download app{index} with Source",
                conclusion,
                code=code,
                failed_step="Download Base APK (Primary)" if conclusion == "failure" else None,
                index=index,
            )
        )
    return jobs


FAIL = ("failure", "LANGUAGE_GATE_REJECTED")
OK = ("success", None)


class EvaluateTests(unittest.TestCase):
    def test_five_of_eight_same_signature_does_not_trip(self):
        jobs = _legs([FAIL] * 5 + [OK] * 3)
        self.assertIsNone(tw.evaluate(jobs))

    def test_six_of_eight_same_signature_trips(self):
        verdict = tw.evaluate(_legs([FAIL] * 6 + [OK] * 2))
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict["signature"], "LANGUAGE_GATE_REJECTED")
        self.assertEqual(verdict["count"], 6)
        self.assertEqual(verdict["window"], 8)

    def test_mixed_signatures_do_not_trip(self):
        specs = (
            [("failure", "CODE_A")] * 3
            + [("failure", "CODE_B")] * 3
            + [("failure", "CODE_C")] * 2
        )
        self.assertIsNone(tw.evaluate(_legs(specs)))

    def test_no_window_reaches_threshold(self):
        # Every window of 8 holds only 5 of the signature.
        jobs = _legs([FAIL] * 5 + [OK] * 3 + [FAIL])
        self.assertIsNone(tw.evaluate(jobs))

    def test_rolling_window_trips_at_legs_40_to_47(self):
        # E-F-05: mass failure starting late -- legs 1-39 alternate
        # so no early window trips; legs 40-47 all share the sig.
        specs = [FAIL, OK] * 19 + [OK] + [FAIL] * 8
        self.assertEqual(len(specs), 47)
        # No window inside the first 39 legs trips on its own...
        self.assertIsNone(tw.evaluate(_legs(specs[:39])))
        # ...but the rolling window over legs 40-47 does.
        verdict = tw.evaluate(_legs(specs))
        self.assertIsNotNone(verdict)
        self.assertGreaterEqual(verdict["count"], tw.TRIP_THRESHOLD)
        self.assertGreater(verdict["window_offset"], 0)
        last_index = int(verdict["legs"][-1].split("app")[1].split(" ")[0])
        self.assertGreaterEqual(last_index, 40)

    def test_fewer_than_eight_completed_legs_never_trips(self):
        self.assertIsNone(tw.evaluate(_legs([FAIL] * 7)))

    def test_cancelled_legs_do_not_count_as_failures(self):
        specs = [FAIL] * 5 + [("cancelled", None)] * 3
        self.assertIsNone(tw.evaluate(_legs(specs)))

    def test_cancelled_legs_are_excluded_from_the_window(self):
        specs = (
            [("cancelled", None)] * 2 + [FAIL] * 6 + [OK] * 2
        )
        verdict = tw.evaluate(_legs(specs))
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict["count"], 6)

    def test_signature_falls_back_to_failed_step_name(self):
        specs = [("failure", None)] * 6 + [OK] * 2
        verdict = tw.evaluate(_legs(specs))
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict["signature"], "Download Base APK (Primary)")

    def test_outcome_code_beats_failed_step_name(self):
        job = _legs([FAIL])[0]
        self.assertEqual(tw.leg_signature(job), "LANGUAGE_GATE_REJECTED")

    def test_nested_outcome_code_is_used(self):
        job = _job(
            "Download x with Source", "failure",
            failed_step="Download Base APK (Primary)",
        )
        job["outcome"] = {"download_error_code": "APK_SIGNATURE_MISMATCH",
                          "deterministic_rejection": True}
        self.assertEqual(tw.leg_signature(job), "APK_SIGNATURE_MISMATCH")

    def test_top_level_download_error_code_field_is_ignored(self):
        # E-F-04: real payloads carry no such field; a stray one must
        # not become the signature -- the failed step name rules.
        job = _legs([("failure", None)])[0]
        job["download_error_code"] = "LANGUAGE_GATE_REJECTED"
        self.assertEqual(
            tw.leg_signature(job), "Download Base APK (Primary)"
        )

    def test_error_code_extracted_from_log_text(self):
        job = _legs([("failure", None)])[0]
        detail = tw.leg_signature_detail(
            job, log_text="noise download_error_code=NETWORK_TIMEOUT more"
        )
        self.assertEqual(detail["error_code"], "NETWORK_TIMEOUT")
        self.assertEqual(detail["signature"], "NETWORK_TIMEOUT")
        self.assertEqual(detail["step"], "Download Base APK (Primary)")
        self.assertTrue(detail["leg"].startswith("Download app0"))

    def test_non_download_failures_are_ignored(self):
        jobs = _legs([OK] * 8) + [
            _job("Build app with Source", "failure", code="LANGUAGE_GATE_REJECTED",
                 failed_step="Build APK", index=50)
        ]
        self.assertIsNone(tw.evaluate(jobs))


class FakeGh:
    """Injectable gh_call: serves queued job payloads, records calls."""

    def __init__(self, payloads, existing_issue=None, fail_alert=False,
                 cancel_failures=0):
        self.payloads = list(payloads)
        self.existing_issue = existing_issue
        self.fail_alert = fail_alert
        self.cancel_failures = cancel_failures
        self.cancel_attempts = 0
        self.calls: list[list[str]] = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        if any(part.endswith("/cancel") for part in argv):
            self.cancel_attempts += 1
            if self.cancel_attempts <= self.cancel_failures:
                raise OSError("cancel POST failed")
        if self.fail_alert and argv[:1] == ["issue"] and argv[1:2] in (
            ["create"], ["comment"],
        ):
            raise OSError("issue write failed")
        if argv[:2] == ["run", "view"]:
            payload = self.payloads.pop(0) if len(self.payloads) > 1 else self.payloads[0]
            return payload
        if argv[:2] == ["issue", "list"]:
            return json.dumps(
                [{"number": 42, "title": tw.ALERT_TITLE}]
                if self.existing_issue
                else []
            )
        return ""

    def called(self, *prefix):
        return [c for c in self.calls if c[: len(prefix)] == list(prefix)]


class MonitorLoopTests(unittest.TestCase):
    def _run(self, gh, **overrides):
        now = [0.0]
        kwargs = dict(
            gh_call=gh, poll_seconds=0.0, max_seconds=10_000.0,
            sleep_fn=lambda _s: now.__setitem__(0, now[0] + 1.0),
            clock_fn=lambda: now[0], log=lambda *_a: None,
            cancel_backoff_seconds=0.0,
        )
        kwargs.update(overrides)
        return tw.monitor(RUN_ID, REPO, **kwargs)

    def test_trip_cancels_run_and_creates_alert_issue(self):
        pending = [
            _job(f"Download pending{i} with Source", None, index=20 + i,
                 status="in_progress")
            for i in range(3)
        ]
        building = _payload(_legs([FAIL] * 5) + pending)
        tripped = _payload(_legs([FAIL] * 6 + [OK] * 2))
        gh = FakeGh([building, tripped])
        self.assertEqual(self._run(gh), tw.EXIT_TRIPPED)
        cancel = gh.called("api")
        self.assertEqual(len(cancel), 1)
        self.assertIn(
            f"repos/{REPO}/actions/runs/{RUN_ID}/cancel", cancel[0]
        )
        self.assertEqual(len(gh.called("issue", "create")), 1)
        self.assertEqual(gh.called("issue", "comment"), [])

    def test_trip_updates_existing_alert_issue_instead_of_duplicating(self):
        gh = FakeGh([_payload(_legs([FAIL] * 6 + [OK] * 2))], existing_issue=True)
        self.assertEqual(self._run(gh), tw.EXIT_TRIPPED)
        self.assertEqual(len(gh.called("issue", "comment")), 1)
        self.assertEqual(gh.called("issue", "create"), [])
        self.assertEqual(len(gh.called("api")), 1)

    def test_alert_failure_never_prevents_cancel(self):
        # E-F-03: alert blows up, the cancel attempt still happens.
        gh = FakeGh([_payload(_legs([FAIL] * 6 + [OK] * 2))], fail_alert=True)
        self.assertEqual(self._run(gh), tw.EXIT_TRIPPED)
        self.assertEqual(gh.cancel_attempts, 1)

    def test_cancel_retry_then_success(self):
        gh = FakeGh(
            [_payload(_legs([FAIL] * 6 + [OK] * 2))], cancel_failures=2
        )
        self.assertEqual(self._run(gh), tw.EXIT_TRIPPED)
        self.assertEqual(gh.cancel_attempts, 3)

    def test_cancel_ultimate_failure_exits_4(self):
        gh = FakeGh(
            [_payload(_legs([FAIL] * 6 + [OK] * 2))], cancel_failures=99
        )
        self.assertEqual(self._run(gh), tw.EXIT_TRIPPED_CANCEL_FAILED)
        self.assertEqual(tw.EXIT_TRIPPED_CANCEL_FAILED, 4)
        self.assertEqual(gh.cancel_attempts, tw.CANCEL_ATTEMPTS)

    def test_monitor_stops_when_run_completes(self):
        # E-F-05: in_progress first, completed next -> clean stop
        # even though no download leg ever completed.
        running = [_job("Download app0 with Source", None, status="in_progress")]
        gh = FakeGh([_payload(running), _payload(running, status="completed")])
        self.assertEqual(self._run(gh), tw.EXIT_CLEAN)
        self.assertEqual(gh.called("api"), [])

    def test_default_cap_is_six_hours(self):
        self.assertEqual(tw.DEFAULT_MAX_SECONDS, 21600.0)

    def test_clean_run_exits_zero_without_cancel(self):
        done = _legs([OK] * 8) + [
            _job("Build app with Source", "success", index=60),
            _job("Tripwire (mass-failure monitor)", None, index=61,
                 status="in_progress"),
        ]
        gh = FakeGh([_payload(done)])
        self.assertEqual(self._run(gh), tw.EXIT_CLEAN)
        self.assertEqual(gh.called("api"), [])
        self.assertEqual(gh.called("issue", "create"), [])

    def test_monitor_gives_up_after_time_budget(self):
        running = [_job("Download app0 with Source", None, status="in_progress")]
        gh = FakeGh([_payload(running)])  # legs still running forever
        now = [0.0]

        def sleep(_s):
            now[0] += 600.0

        code = tw.monitor(
            RUN_ID, REPO, gh_call=gh, poll_seconds=0.0, max_seconds=1000.0,
            sleep_fn=sleep, clock_fn=lambda: now[0], log=lambda *_a: None,
        )
        self.assertEqual(code, tw.EXIT_GAVE_UP)
        self.assertEqual(gh.called("api"), [])

    def test_monitor_gives_up_after_repeated_poll_errors(self):
        # Gives up only once poll errors span the full tolerance
        # window (rate-limit windows last up to an hour).
        def boom(_argv):
            raise OSError("gh missing")

        now = [0.0]

        def sleep(seconds):
            now[0] += max(seconds, 600.0)

        code = tw.monitor(
            RUN_ID, REPO, gh_call=boom, poll_seconds=120.0,
            max_seconds=100_000.0, sleep_fn=sleep,
            clock_fn=lambda: now[0], log=lambda *_a: None,
        )
        self.assertEqual(code, tw.EXIT_GAVE_UP)
        self.assertGreaterEqual(now[0], tw.MAX_POLL_ERROR_SECONDS)

    def test_monitor_survives_transient_poll_errors(self):
        # Overnight 2026-12-10: 5 poll failures in ~8 minutes (API
        # rate limit) killed the monitor.  More than
        # MAX_CONSECUTIVE_POLL_ERRORS failures inside the tolerance
        # window must NOT give up; a later success resumes polling.
        running = [_job("Download app0 with Source", None, status="in_progress")]
        done = _payload(running, status="completed")
        calls = [0]

        def flaky(argv):
            calls[0] += 1
            if calls[0] <= tw.MAX_CONSECUTIVE_POLL_ERRORS + 3:
                raise OSError("API rate limit exceeded for installation")
            # The poll must name the repo explicitly.
            self.assertIn("--repo", argv)
            self.assertIn(REPO, argv)
            return done

        now = [0.0]
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            now[0] += seconds

        code = tw.monitor(
            RUN_ID, REPO, gh_call=flaky, poll_seconds=120.0,
            max_seconds=100_000.0, sleep_fn=sleep,
            clock_fn=lambda: now[0], log=lambda *_a: None,
        )
        self.assertEqual(code, tw.EXIT_CLEAN)
        # Backoff while failing: sleeps grow past the poll cadence.
        self.assertGreater(max(sleeps), 120.0)

    def test_run_gh_failure_carries_stderr(self):
        # The root-cause line from gh must reach the log, not just
        # "returned non-zero exit status 1".
        import subprocess
        from unittest import mock

        error = subprocess.CalledProcessError(
            1, ["gh", "run", "view"], stderr="API rate limit exceeded\n"
        )
        with mock.patch.object(tw.subprocess, "run", side_effect=error):
            with self.assertRaises(RuntimeError) as caught:
                tw.run_gh(["run", "view", RUN_ID])
        self.assertIn("API rate limit exceeded", str(caught.exception))


class RealFixtureTests(unittest.TestCase):
    """E-F-04: the redesigned detector on the REAL 2026-12-10 payload."""

    @classmethod
    def setUpClass(cls):
        raw = json.loads(
            (ROOT / "tests/fixtures/gh_run_48451339435_jobs.json").read_text(
                encoding="utf-8"
            )
        )
        cls.jobs = raw["jobs"]

    def test_real_payload_has_no_download_error_code_field(self):
        self.assertTrue(self.jobs)
        for job in self.jobs:
            self.assertNotIn("download_error_code", job)

    def test_real_fixture_signature_extraction(self):
        verdict = tw.evaluate(self.jobs)
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict["signature"], "Resolve Download Result")
        self.assertGreaterEqual(verdict["count"], tw.TRIP_THRESHOLD)
        self.assertTrue(verdict["details"])
        self.assertTrue(
            all(d["step"] == "Resolve Download Result" for d in verdict["details"])
        )

    def test_real_mass_failure_is_dominant_failed_step(self):
        from collections import Counter

        steps = Counter()
        for job in self.jobs:
            detail = tw.leg_signature_detail(job)
            if detail is not None:
                steps[detail["step"]] += 1
        self.assertEqual(steps.most_common(1)[0], ("Resolve Download Result", 45))


class TripwireWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = yaml.safe_load(
            (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        )
        cls.jobs = cls.workflow["jobs"]

    def test_tripwire_job_exists_without_needs(self):
        self.assertIn("tripwire", self.jobs)
        self.assertNotIn("needs", self.jobs["tripwire"])

    def test_no_existing_job_needs_the_tripwire(self):
        for name, job in self.jobs.items():
            if name == "tripwire":
                continue
            needs = job.get("needs") or []
            if isinstance(needs, str):
                needs = [needs]
            self.assertNotIn("tripwire", needs, f"{name} must not need tripwire")

    def test_tripwire_permissions_are_minimal(self):
        # HQ-E2: contents rose to write solely so the post-trip step
        # can attach the archived logs to the run's draft release;
        # nothing else was added.
        self.assertEqual(
            self.jobs["tripwire"]["permissions"],
            {"actions": "write", "issues": "write", "contents": "write"},
        )

    def test_tripwire_runs_monitor_against_current_run(self):
        steps = self.jobs["tripwire"]["steps"]
        run_text = "\n".join(step.get("run", "") for step in steps)
        self.assertIn("scripts/tripwire_monitor.py", run_text)
        self.assertIn("${{ github.run_id }}", run_text)


if __name__ == "__main__":
    unittest.main()
