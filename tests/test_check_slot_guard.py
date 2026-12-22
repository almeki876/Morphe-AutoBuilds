"""External-cron check-slot duplicate guard and watch coverage.

The 23:00 JST slot has two claimants: the external cron dispatch
(slot=external-2300-jst) and the delayed GitHub schedule kept as
backup.  These tests pin the contract: one heavy run per slot,
the backup still runs when the external run fails or is absent,
manual dispatches are untouched, and the scheduled-run watch
counts the external dispatch for the slot without false alerts.
All gh calls are injected fakes.
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from scripts import check_slot_guard as guard
from scripts import scheduled_run_watch as watch

ROOT = Path(__file__).resolve().parents[1]
# 2026-12-22 23:00 JST == 14:00 UTC.
SLOT = "2026-12-22T14:00:00Z"


def _run(run_id, created, event="workflow_dispatch", status="completed",
         conclusion="success", title=None):
    if title is None:
        if event == "schedule":
            title = ("Repository Operations [schedule=0 14 * * *] "
                     "[slot=]")
        else:
            title = ("Repository Operations [schedule=] "
                     "[slot=external-2300-jst]")
    return {
        "databaseId": run_id,
        "createdAt": created,
        "event": event,
        "status": status,
        "conclusion": conclusion,
        "displayTitle": title,
        "updatedAt": created,
    }


def _manual(run_id, created, **kwargs):
    return _run(
        run_id, created,
        title="Repository Operations [schedule=] [slot=manual]",
        **kwargs)


def _housekeeping(run_id, created, **kwargs):
    return _run(
        run_id, created, event="schedule",
        title=("Repository Operations [schedule=37 15 * * *] "
               "[slot=]"),
        **kwargs)


def _at(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


class SlotOccurrenceTests(unittest.TestCase):
    def test_on_time_and_delayed_map_to_same_slot(self):
        self.assertEqual(guard.slot_occurrence(_at(SLOT)),
                         _at(SLOT))
        # Delayed schedule starting 06:53 JST next day.
        self.assertEqual(
            guard.slot_occurrence(_at("2026-12-22T21:53:00Z")),
            _at(SLOT))
        # External retry after midnight JST (01:00 JST = 16:00 UTC).
        self.assertEqual(
            guard.slot_occurrence(_at("2026-12-22T16:00:00Z")),
            _at(SLOT))

    def test_early_trigger_and_utc_midnight_boundary(self):
        # 15 minutes early still claims today's slot.
        self.assertEqual(
            guard.slot_occurrence(_at("2026-12-22T13:45:00Z")),
            _at(SLOT))
        # Delay past UTC midnight still claims yesterday's slot.
        self.assertEqual(
            guard.slot_occurrence(_at("2026-12-23T00:30:00Z")),
            _at(SLOT))
        # Before the early tolerance, the most recent slot is
        # yesterday's.
        self.assertEqual(
            guard.slot_occurrence(_at("2026-12-22T13:29:00Z")),
            _at("2026-12-21T14:00:00Z"))


class DecideTests(unittest.TestCase):
    def test_delayed_schedule_skips_after_external_success(self):
        runs = [_run(100, SLOT),
                _run(200, "2026-12-22T21:53:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-22T21:53:00Z"))
        self.assertFalse(decision["proceed"])
        self.assertEqual(decision["action"], "skip-duplicate")
        self.assertEqual(decision["claimant_id"], 100)

    def test_schedule_proceeds_when_external_absent(self):
        runs = [_run(200, "2026-12-22T21:53:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-22T21:53:00Z"))
        self.assertTrue(decision["proceed"])

    def test_schedule_proceeds_after_external_failure(self):
        runs = [_run(100, SLOT, conclusion="failure"),
                _run(200, "2026-12-22T21:53:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-22T21:53:00Z"))
        self.assertTrue(decision["proceed"])
        self.assertIn("backup", decision["reason"])

    def test_external_skips_after_early_schedule_success(self):
        runs = [_run(100, "2026-12-22T13:58:00Z", event="schedule"),
                _run(200, SLOT, status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at(SLOT))
        self.assertFalse(decision["proceed"])
        self.assertEqual(decision["claimant_id"], 100)

    def test_manual_and_housekeeping_never_block(self):
        runs = [_manual(90, SLOT),
                _housekeeping(95, "2026-12-22T15:37:00Z"),
                _run(200, "2026-12-22T21:53:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-22T21:53:00Z"))
        self.assertTrue(decision["proceed"])

    def test_previous_day_success_does_not_block(self):
        runs = [_run(100, "2026-12-21T14:00:00Z"),
                _run(200, SLOT, status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at(SLOT))
        self.assertTrue(decision["proceed"])

    def test_queued_earlier_claimant_does_not_block(self):
        # A merely queued run has not claimed the slot; its own
        # guard decides after this one.
        runs = [_run(100, SLOT, event="schedule", status="queued",
                     conclusion=None),
                _run(200, "2026-12-22T14:01:00Z",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-22T14:01:00Z"))
        self.assertTrue(decision["proceed"])

    def test_active_earlier_claimant_waits(self):
        runs = [_run(100, SLOT, status="in_progress", conclusion=None),
                _run(200, "2026-12-22T14:20:00Z", event="schedule",
                     status="in_progress", conclusion=None)]
        decision = guard.decide(runs, 200, _at("2026-12-22T14:20:00Z"))
        self.assertEqual(decision["action"], "wait")
        self.assertEqual(decision["claimant_id"], 100)


class WaitLoopTests(unittest.TestCase):
    def _sequence(self, snapshots):
        calls = {"count": 0}

        def fetch():
            index = min(calls["count"], len(snapshots) - 1)
            calls["count"] += 1
            return snapshots[index]

        return fetch

    def test_wait_then_skip_on_external_success(self):
        active = [_run(100, SLOT, status="in_progress",
                       conclusion=None),
                  _run(200, "2026-12-22T14:20:00Z", event="schedule",
                       status="in_progress", conclusion=None)]
        done = [_run(100, SLOT), active[1]]
        decision = guard.run_guard(
            self._sequence([active, done]), self_id=200,
            sleep=lambda _s: None, poll_seconds=60,
            max_wait_seconds=3600)
        self.assertEqual(decision["action"], "skip-duplicate")
        self.assertEqual(decision["waited_seconds"], 60)

    def test_wait_then_proceed_on_external_failure(self):
        active = [_run(100, SLOT, status="in_progress",
                       conclusion=None),
                  _run(200, "2026-12-22T14:20:00Z", event="schedule",
                       status="in_progress", conclusion=None)]
        done = [_run(100, SLOT, conclusion="cancelled"), active[1]]
        decision = guard.run_guard(
            self._sequence([active, done]), self_id=200,
            sleep=lambda _s: None, poll_seconds=60,
            max_wait_seconds=3600)
        self.assertTrue(decision["proceed"])

    def test_wait_timeout_skips_with_reason(self):
        active = [_run(100, SLOT, status="in_progress",
                       conclusion=None),
                  _run(200, "2026-12-22T14:20:00Z", event="schedule",
                       status="in_progress", conclusion=None)]
        decision = guard.run_guard(
            self._sequence([active]), self_id=200,
            sleep=lambda _s: None, poll_seconds=60,
            max_wait_seconds=120)
        self.assertEqual(decision["action"], "skip-wait-timeout")
        self.assertFalse(decision["proceed"])
        self.assertEqual(decision["waited_seconds"], 120)


def _event(trigger="workflow_dispatch", conclusion="failure",
           run_id=4242, title=("Repository Operations [schedule=] "
                               "[slot=external-2300-jst]"),
           name="Repository Operations", actor="almeki876",
           created_at=SLOT):
    return {"workflow_run": {
        "id": run_id, "name": name, "event": trigger,
        "conclusion": conclusion,
        "html_url": f"https://example.invalid/runs/{run_id}",
        "actor": {"login": actor},
        "display_title": title,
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


class WatchExternalSlotTests(unittest.TestCase):
    def test_external_failure_alerts_with_slot_tag(self):
        decision = watch.decide(_event())
        self.assertTrue(decision["alert"])
        self.assertIn("[slot 23:00 JST]", decision["title"])
        self.assertIn("external cron", decision["body"])

    def test_manual_dispatch_failure_never_alerts(self):
        decision = watch.decide(_event(
            title="Repository Operations [schedule=] [slot=manual]"))
        self.assertFalse(decision["alert"])

    def test_external_success_closes_check_slot_issues_only(self):
        issues = [
            {"number": 1, "title": "[scheduled-run-watch] Repository "
                                   "Operations [slot 23:00 JST] run 111 "
                                   "concluded failure"},
            {"number": 2, "title": "[scheduled-run-watch] Repository "
                                   "Operations [slot 00:37 JST] run 333 "
                                   "concluded failure"},
        ]
        gh = FakeGh(issues=issues)
        result = watch.ensure_alert(
            _event(conclusion="success", run_id=555),
            gh_call=gh, repo="owner/repo")
        self.assertEqual(result["closed_issues"], [1])

    def test_external_run_satisfies_liveness_check_slot(self):
        # 01:30 JST next day: housekeeping present via schedule,
        # check slot present via the external dispatch alone.
        now = datetime(2026, 12, 22, 16, 30, tzinfo=timezone.utc)
        gh = FakeGh(ops_runs=[
            _run(100, SLOT),
            _housekeeping(101, "2026-12-22T15:40:00Z"),
        ])
        result = watch.check_missing(now, gh_call=gh,
                                     repo="owner/repo")
        self.assertEqual(result["action"], "ok")
        self.assertEqual(result["missing_slots"], [])

    def test_both_triggers_absent_still_alerts(self):
        now = datetime(2026, 12, 22, 16, 30, tzinfo=timezone.utc)
        gh = FakeGh(ops_runs=[
            _housekeeping(101, "2026-12-22T15:40:00Z"),
            _manual(102, SLOT),
        ])
        result = watch.check_missing(now, gh_call=gh,
                                     repo="owner/repo")
        self.assertEqual(result["missing_slots"], ["23:00 JST"])
        self.assertEqual(len(gh.creates()), 1)

    def test_build_correlates_with_external_slot_run(self):
        ops = _run(100, SLOT, status="completed")
        ops["updatedAt"] = "2026-12-22T14:40:00Z"
        gh = FakeGh(ops_runs=[ops])
        build = _event(
            name="Build and Release APKs", actor="github-actions[bot]",
            title="Build and Release APKs [scheduled-origin=]",
            created_at="2026-12-22T14:30:00Z")
        result = watch.ensure_alert(build, gh_call=gh,
                                    repo="owner/repo")
        self.assertEqual(result["action"], "created")

    def test_build_does_not_correlate_with_manual_run(self):
        ops = _manual(100, SLOT)
        ops["updatedAt"] = "2026-12-22T14:40:00Z"
        gh = FakeGh(ops_runs=[ops])
        build = _event(
            name="Build and Release APKs", actor="github-actions[bot]",
            title="Build and Release APKs [scheduled-origin=]",
            created_at="2026-12-22T14:30:00Z")
        result = watch.ensure_alert(build, gh_call=gh,
                                    repo="owner/repo")
        self.assertEqual(result["action"], "skipped")
        self.assertEqual(gh.creates(), [])


class WorkflowShapeTests(unittest.TestCase):
    def test_operations_workflow_wiring(self):
        text = (ROOT / ".github/workflows/operations.yml").read_text(
            encoding="utf-8")
        self.assertIn("[slot=${{ inputs.slot }}]", text)
        self.assertIn("- external-2300-jst", text)
        self.assertIn("default: manual", text)
        self.assertIn("check-slot-guard:", text)
        self.assertIn("scripts/check_slot_guard.py", text)
        self.assertIn(
            "needs.check-slot-guard.outputs.proceed == 'true'", text)
        self.assertIn("inputs.slot != 'external-2300-jst'", text)
        self.assertIn(
            "inputs.slot == 'external-2300-jst') && github.run_id",
            text)
        # The GitHub schedule stays as backup, both slots.
        self.assertIn("- cron: '0 14 * * *'", text)
        self.assertIn("- cron: '37 15 * * *'", text)


if __name__ == "__main__":
    unittest.main()
