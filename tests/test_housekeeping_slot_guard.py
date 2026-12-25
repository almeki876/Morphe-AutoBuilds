"""External-cron housekeeping-slot duplicate guard and watch.

The 00:37 JST housekeeping slot has two claimants: the external
cron dispatch (task=housekeeping, slot=external-0037-jst) and the
delayed GitHub schedule kept as backup.  These tests pin the
contract mirroring the 23:00 JST check slot: one heavy run per
slot, no duplicate backup even when another housekeeping job
failed, the backup still runs when the external run fails or is
absent, manual dispatches are untouched, and the scheduled-run
watch counts the external dispatch for the housekeeping slot.
All gh calls are injected fakes.
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

import yaml

from scripts import housekeeping_slot_guard as guard
from scripts import scheduled_run_watch as watch

ROOT = Path(__file__).resolve().parents[1]
# 2026-12-26 00:37 JST == 2026-12-25 15:37 UTC.
SLOT = "2026-12-25T15:37:00Z"
ALL_SUCCESS = {
    "tool_manifest": "success",
    "verify_download_links": "success",
    "backup": "success",
}


def _run(run_id, created, event="workflow_dispatch", status="completed",
         conclusion="success", title=None, jobs=None):
    if title is None:
        if event == "schedule":
            title = ("Repository Operations [schedule=37 15 * * *] "
                     "[slot=manual]")
        else:
            title = ("Repository Operations [schedule=] "
                     "[slot=external-0037-jst]")
    run = {
        "databaseId": run_id,
        "createdAt": created,
        "event": event,
        "status": status,
        "conclusion": conclusion,
        "displayTitle": title,
        "updatedAt": created,
    }
    if jobs is not None:
        run["housekeeping_job_conclusions"] = jobs
    return run


def _at(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


class SlotOccurrenceTests(unittest.TestCase):
    def test_on_time_and_delayed_map_to_same_slot(self):
        self.assertEqual(guard.slot_occurrence(_at(SLOT)), _at(SLOT))
        # Delayed schedule starting 05:49 JST (the 2026-12-25
        # housekeeping run was ~5h12m late).
        self.assertEqual(
            guard.slot_occurrence(_at("2026-12-25T20:49:00Z")),
            _at(SLOT))

    def test_early_trigger_and_previous_slot_boundary(self):
        self.assertEqual(
            guard.slot_occurrence(_at("2026-12-25T15:20:00Z")),
            _at(SLOT))
        self.assertEqual(
            guard.slot_occurrence(_at("2026-12-25T15:06:00Z")),
            _at("2026-12-24T15:37:00Z"))


class DecideTests(unittest.TestCase):
    def test_delayed_schedule_skips_after_external_success(self):
        runs = [_run(100, SLOT, jobs=ALL_SUCCESS),
                _run(200, "2026-12-25T20:49:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-25T20:49:00Z"))
        self.assertFalse(decision["proceed"])
        self.assertFalse(decision["proceed_backup"])
        self.assertEqual(decision["action"], "skip-duplicate")
        self.assertEqual(decision["claimant_id"], 100)

    def test_schedule_proceeds_when_external_absent(self):
        runs = [_run(200, "2026-12-25T20:49:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-25T20:49:00Z"))
        self.assertTrue(decision["proceed"])
        self.assertTrue(decision["proceed_backup"])
        self.assertTrue(decision["proceed_verify_download_links"])
        self.assertTrue(decision["proceed_tool_manifest"])

    def test_schedule_proceeds_after_external_failure(self):
        failed = {key: "failure" for key in ALL_SUCCESS}
        runs = [_run(100, SLOT, conclusion="failure", jobs=failed),
                _run(200, "2026-12-25T20:49:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-25T20:49:00Z"))
        self.assertTrue(decision["proceed_backup"])
        self.assertIn("backup", decision["reason"])

    def test_no_duplicate_backup_when_only_verify_failed(self):
        jobs = dict(ALL_SUCCESS, verify_download_links="failure")
        runs = [_run(100, SLOT, conclusion="failure", jobs=jobs),
                _run(200, "2026-12-25T20:49:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-25T20:49:00Z"))
        self.assertEqual(decision["action"], "proceed-partial")
        self.assertFalse(decision["proceed_backup"])
        self.assertFalse(decision["proceed_tool_manifest"])
        self.assertTrue(decision["proceed_verify_download_links"])

    def test_guard_skipped_success_does_not_block_backup(self):
        # A claimant that itself skipped concludes success with
        # every heavy job skipped; that must not count as the
        # slot having run (mirrors check-slot B2).
        skipped = {key: "skipped" for key in ALL_SUCCESS}
        runs = [_run(100, SLOT, conclusion="failure",
                     jobs={key: "failure" for key in ALL_SUCCESS}),
                _run(150, "2026-12-25T16:00:00Z", jobs=skipped),
                _run(200, "2026-12-25T20:49:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-25T20:49:00Z"))
        self.assertTrue(decision["proceed_backup"])

    def test_manual_and_check_slot_runs_never_claim(self):
        manual = _run(
            100, SLOT,
            title="Repository Operations [schedule=] [slot=manual]",
            jobs=ALL_SUCCESS)
        check = _run(
            110, "2026-12-25T14:00:00Z",
            title=("Repository Operations [schedule=] "
                   "[slot=external-2300-jst]"),
            jobs=ALL_SUCCESS)
        runs = [manual, check,
                _run(200, "2026-12-25T20:49:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-25T20:49:00Z"))
        self.assertTrue(decision["proceed_backup"])
        self.assertFalse(watch.is_housekeeping_slot_claimant(manual))
        self.assertFalse(watch.is_housekeeping_slot_claimant(check))

    def test_previous_day_success_does_not_skip(self):
        runs = [_run(100, "2026-12-24T15:37:00Z", jobs=ALL_SUCCESS),
                _run(200, SLOT, status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at(SLOT))
        self.assertTrue(decision["proceed_backup"])

    def test_waits_for_active_claimant_then_skips(self):
        states = [
            [_run(100, SLOT, status="in_progress", conclusion=None),
             _run(200, "2026-12-25T20:49:00Z", event="schedule",
                  status="in_progress", conclusion=None)],
            [_run(100, SLOT, jobs=ALL_SUCCESS),
             _run(200, "2026-12-25T20:49:00Z", event="schedule",
                  status="in_progress", conclusion=None)],
        ]
        decision = guard.run_guard(
            lambda: states.pop(0), self_id=200,
            sleep=lambda _s: None, poll_seconds=60,
            max_wait_seconds=3600)
        self.assertEqual(decision["action"], "skip-duplicate")
        self.assertEqual(decision["waited_seconds"], 60)

    def test_wait_timeout_skips_instead_of_duplicating(self):
        runs = [_run(100, SLOT, status="in_progress", conclusion=None),
                _run(200, "2026-12-25T20:49:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.run_guard(
            lambda: runs, self_id=200, sleep=lambda _s: None,
            poll_seconds=60, max_wait_seconds=120)
        self.assertEqual(decision["action"], "skip-wait-timeout")
        self.assertFalse(decision["proceed_backup"])


class WatchTests(unittest.TestCase):
    def test_external_housekeeping_counts_for_housekeeping_slot(self):
        run = _run(100, SLOT)
        self.assertTrue(watch.is_external_housekeeping_run(run))
        self.assertTrue(watch.is_housekeeping_slot_claimant(run))
        self.assertEqual(watch.operations_slot(run)["id"],
                         "housekeeping")
        self.assertFalse(watch.is_check_slot_claimant(run))
        self.assertEqual(watch.scheduled_origin(run),
                         "external cron slot dispatch")

    def test_missing_check_counts_external_housekeeping(self):
        runs = [
            {"databaseId": 100, "createdAt": SLOT,
             "status": "completed", "conclusion": "success",
             "event": "workflow_dispatch",
             "displayTitle": ("Repository Operations [schedule=] "
                              "[slot=external-0037-jst]")},
            {"databaseId": 90, "createdAt": "2026-12-25T14:00:00Z",
             "status": "completed", "conclusion": "success",
             "event": "workflow_dispatch",
             "displayTitle": ("Repository Operations [schedule=] "
                              "[slot=external-2300-jst]")},
        ]

        def gh_call(argv):
            if argv[:2] == ["run", "list"]:
                return json.dumps(runs)
            if argv[:2] == ["issue", "list"]:
                return "[]"
            raise AssertionError(argv)

        result = watch.check_missing(
            _at("2026-12-25T16:30:00Z"), gh_call=gh_call)
        self.assertTrue(result["slots"]["housekeeping"]["present"])
        self.assertTrue(result["slots"]["check"]["present"])
        self.assertEqual(result["action"], "ok")

    def test_external_housekeeping_failure_alerts_with_slot_tag(self):
        event = {"workflow_run": {
            "id": 100, "name": ("Repository Operations [schedule=] "
                                "[slot=external-0037-jst]"),
            "display_title": ("Repository Operations [schedule=] "
                              "[slot=external-0037-jst]"),
            "conclusion": "failure", "event": "workflow_dispatch",
            "html_url": "https://example.test/runs/100",
        }}
        decision = watch.decide(event)
        self.assertTrue(decision["alert"])
        self.assertEqual(decision["slot"], "00:37 JST")
        self.assertIn("[slot 00:37 JST]", decision["title"])


class WorkflowShapeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / ".github/workflows/operations.yml").read_text(
            encoding="utf-8")
        cls.doc = yaml.safe_load(cls.text)

    def test_task_and_slot_options(self):
        self.assertIn("- housekeeping", self.text)
        self.assertIn("- external-0037-jst", self.text)
        self.assertIn("housekeeping-slot-guard:", self.text)
        self.assertIn("scripts/housekeeping_slot_guard.py", self.text)

    def test_housekeeping_jobs_gated_by_guard_outputs(self):
        jobs = self.doc["jobs"]
        self.assertIn(
            "needs.housekeeping-slot-guard.outputs."
            "proceed_tool_manifest == 'true'",
            jobs["update-tool-manifest"]["if"])
        self.assertIn(
            "needs.housekeeping-slot-guard.outputs."
            "proceed_verify_download_links == 'true'",
            jobs["verify-download-links"]["if"])
        self.assertIn(
            "needs.housekeeping-slot-guard.outputs."
            "proceed_backup == 'true'",
            jobs["backup-repository"]["if"])
        for name in ("verify-download-links", "backup-repository"):
            self.assertEqual(jobs[name]["needs"],
                             "housekeeping-slot-guard")
        self.assertIn("housekeeping-slot-guard",
                      jobs["update-tool-manifest"]["needs"])
        # An unbalanced job `if:` makes the whole workflow file
        # invalid on GitHub (run named by its path, no jobs);
        # pin parenthesis balance for every job gate.
        for name, job in jobs.items():
            expr = str(job.get("if") or "")
            self.assertEqual(expr.count("("), expr.count(")"), name)

    def test_manual_housekeeping_runs_unguarded(self):
        jobs = self.doc["jobs"]
        for name in ("update-tool-manifest", "verify-download-links",
                     "backup-repository"):
            self.assertIn(
                "inputs.task == 'housekeeping' && "
                "inputs.slot == 'manual'",
                jobs[name]["if"], name)


if __name__ == "__main__":
    unittest.main()
