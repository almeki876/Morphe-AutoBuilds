"""P-14: scheduled-run watch covers dispatch builds, cancelled
runs, absence, and auto-close.  All gh calls are injected fakes.

Each test is a reversal of the old behaviour: dispatch builds and
cancelled runs were ignored, a missing schedule was invisible, and
watch issues never closed on their own.
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from scripts import scheduled_run_watch as watch

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 16, 16, 30, tzinfo=timezone.utc)


def _event(name="Repository Operations", trigger="schedule",
           conclusion="failure", run_id=4242, actor="github-actions[bot]",
           display_title="", created_at="2026-12-16T14:05:00Z"):
    return {"workflow_run": {
        "id": run_id, "name": name, "event": trigger,
        "conclusion": conclusion,
        "html_url": f"https://example.invalid/runs/{run_id}",
        "actor": {"login": actor},
        "display_title": display_title,
        "created_at": created_at,
    }}


def _build_event(**kwargs):
    kwargs.setdefault("name", "Build and Release APKs")
    kwargs.setdefault("trigger", "workflow_dispatch")
    return _event(**kwargs)


class FakeGh:
    """Routes gh argv to canned replies and records every call."""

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


OPS_WINDOW = [{
    "databaseId": 100,
    "createdAt": "2026-12-16T14:00:00Z",
    "updatedAt": "2026-12-16T14:40:00Z",
}]


class CancelledAndMarkerTests(unittest.TestCase):
    def test_scheduled_cancelled_alerts(self):
        # Old: cancelled never alerted (I-15).
        decision = watch.decide(_event(conclusion="cancelled"))
        self.assertTrue(decision["alert"])
        self.assertIn("cancelled", decision["title"])

    def test_marker_dispatch_build_failure_alerts(self):
        # Old: every workflow_dispatch run was ignored (A-H2).
        event = _build_event(
            display_title="Build and Release APKs [sources=x apps= "
                          "apks=[] all=false] [scheduled-origin=100]")
        decision = watch.decide(event)
        self.assertTrue(decision["alert"])
        self.assertIn("operations run 100", decision["body"])

    def test_marker_dispatch_build_cancelled_alerts(self):
        event = _build_event(
            conclusion="cancelled",
            display_title="x [scheduled-origin=100]")
        self.assertTrue(watch.decide(event)["alert"])

    def test_empty_marker_does_not_alert_by_itself(self):
        event = _build_event(
            actor="someone",
            display_title="x [scheduled-origin=]")
        self.assertFalse(watch.decide(event)["alert"])


class CorrelationTests(unittest.TestCase):
    def test_bot_dispatch_inside_scheduled_window_alerts(self):
        # No marker yet: correlation with the scheduled operations
        # run that dispatched the build proves origin.
        gh = FakeGh(ops_runs=OPS_WINDOW)
        result = watch.ensure_alert(_build_event(), gh_call=gh,
                                    repo="owner/repo")
        self.assertEqual(result["action"], "created")
        self.assertEqual(len(gh.creates()), 1)

    def test_bot_dispatch_outside_window_stays_quiet(self):
        # Manual operations dispatch: no scheduled run overlaps.
        gh = FakeGh(ops_runs=[{
            "databaseId": 99,
            "createdAt": "2026-12-15T14:00:00Z",
            "updatedAt": "2026-12-15T14:40:00Z",
        }])
        result = watch.ensure_alert(_build_event(), gh_call=gh,
                                    repo="owner/repo")
        self.assertEqual(result["action"], "skipped")
        self.assertEqual(gh.creates(), [])

    def test_manual_dispatch_never_alerts_or_calls_gh(self):
        def no_gh(argv):  # pragma: no cover - must not be called
            raise AssertionError(f"unexpected gh call {argv}")

        for conclusion in ("failure", "cancelled", "success"):
            with self.subTest(conclusion=conclusion):
                result = watch.ensure_alert(
                    _build_event(actor="someone", conclusion=conclusion),
                    gh_call=no_gh, repo="owner/repo")
                self.assertEqual(result["action"], "skipped")


class AutoCloseTests(unittest.TestCase):
    ISSUES = [
        {"number": 1, "title": "[scheduled-run-watch] Repository "
                               "Operations [slot 23:00 JST] run 111 "
                               "concluded failure"},
        {"number": 2, "title": "[scheduled-run-watch] Repository "
                               "Operations [slot 23:00 JST] no "
                               "scheduled run detected 2026-12-15"},
        {"number": 3, "title": "[scheduled-run-watch] Build and "
                               "Release APKs run 222 concluded failure"},
        {"number": 4, "title": "unrelated issue"},
        {"number": 5, "title": "[scheduled-run-watch] Repository "
                               "Operations [slot 00:37 JST] run 333 "
                               "concluded failure"},
        {"number": 6, "title": "[scheduled-run-watch] Repository "
                               "Operations run 444 concluded failure"},
    ]

    def test_scheduled_success_closes_own_slot_issues_only(self):
        # P-14: the 23:00 JST slot succeeding closes its own
        # slot's issues, never the 00:37 slot's or legacy
        # untagged ones.
        gh = FakeGh(issues=self.ISSUES)
        result = watch.ensure_alert(
            _event(conclusion="success", run_id=555),
            gh_call=gh, repo="owner/repo")
        self.assertEqual(result["action"], "closed")
        self.assertEqual(sorted(result["closed_issues"]), [1, 2])
        self.assertEqual(len(gh.closes()), 2)

    def test_marker_build_success_closes_build_issues_only(self):
        gh = FakeGh(issues=self.ISSUES)
        result = watch.ensure_alert(
            _build_event(conclusion="success", run_id=666,
                         display_title="x [scheduled-origin=100]"),
            gh_call=gh, repo="owner/repo")
        self.assertEqual(result["closed_issues"], [3])

    def test_correlated_build_success_closes_build_issues(self):
        gh = FakeGh(issues=self.ISSUES, ops_runs=OPS_WINDOW)
        result = watch.ensure_alert(
            _build_event(conclusion="success", run_id=666),
            gh_call=gh, repo="owner/repo")
        self.assertEqual(result["closed_issues"], [3])


class MissingRunTests(unittest.TestCase):
    def test_stale_latest_run_files_missing_issue(self):
        # Old: a schedule that never fired was invisible (F-M2).
        gh = FakeGh(ops_runs=[{
            "databaseId": 90, "createdAt": "2026-12-15T15:00:00Z",
            "status": "completed", "conclusion": "success",
        }])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["action"], "created")
        title = gh.creates()[0][gh.creates()[0].index("--title") + 1]
        self.assertIn("no scheduled run detected", title)

    def test_no_scheduled_run_at_all_files_missing_issue(self):
        gh = FakeGh(ops_runs=[])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["action"], "created")

    def test_missing_issue_is_not_duplicated(self):
        gh = FakeGh(
            issues=[
                {"number": 7, "title": "[scheduled-run-watch] "
                         "Repository Operations [slot 23:00 JST] no "
                         "scheduled run detected 2026-12-15"},
                {"number": 8, "title": "[scheduled-run-watch] "
                         "Repository Operations [slot 00:37 JST] no "
                         "scheduled run detected 2026-12-15"},
            ],
            ops_runs=[])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["action"], "duplicate")
        self.assertEqual(gh.creates(), [])

    def test_both_slots_present_closes_missing_issues(self):
        gh = FakeGh(
            issues=[{"number": 7, "title": "[scheduled-run-watch] "
                     "Repository Operations no scheduled run "
                     "detected 2026-12-15"}],
            ops_runs=[
                {
                    "databaseId": 100,
                    "createdAt": "2026-12-16T14:01:00Z",
                    "status": "completed", "conclusion": "success",
                },
                {
                    "databaseId": 101,
                    "createdAt": "2026-12-16T15:40:00Z",
                    "status": "in_progress", "conclusion": None,
                },
            ])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["action"], "closed")
        self.assertEqual(result["closed_issues"], [7])
        self.assertEqual(gh.creates(), [])

    def test_both_slots_present_without_issue_is_ok(self):
        gh = FakeGh(ops_runs=[
            {
                "databaseId": 100, "createdAt": "2026-12-16T14:01:00Z",
                "status": "completed", "conclusion": "success",
            },
            {
                "databaseId": 101, "createdAt": "2026-12-16T15:40:00Z",
                "status": "completed", "conclusion": "success",
            },
        ])
        result = watch.check_missing(NOW, gh_call=gh, repo="owner/repo")
        self.assertEqual(result["action"], "ok")
        self.assertEqual(result["missing_slots"], [])
        self.assertEqual(gh.creates(), [])


class WorkflowShapeTests(unittest.TestCase):
    def test_workflow_has_event_watch_and_daily_liveness(self):
        text = (ROOT / ".github/workflows/scheduled-run-watch.yml"
                ).read_text(encoding="utf-8")
        self.assertIn("workflow_run:", text)
        self.assertIn("- completed", text)
        self.assertIn("schedule:", text)
        self.assertIn("cron: '30 16 * * *'", text)
        self.assertIn("--check-missing", text)
        self.assertIn("issues: write", text)
        self.assertIn("actions: read", text)
        self.assertNotIn("contents: write", text)

    def test_workflow_curl_fetches_retry_transient_errors(self):
        # Run 51655000960 (2026-12-25): raw.githubusercontent
        # answered 429, the single-shot curl exited 22, and the
        # scheduled-failure alert was lost with no issue filed.
        # Every curl fetch in every workflow must retry transient
        # errors so a rate-limit blip cannot silently drop an
        # alert (or a pinned-tool download).
        # D-07: any curl/wget invocation (any flag order, continued
        # lines joined) must carry retry flags; comments mentioning
        # curl_cffi are not invocations.
        import re

        workflows = ROOT / ".github" / "workflows"
        offenders = []
        for path in sorted(workflows.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            text = text.replace("\\\n", " ")
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if re.search(r"(?<![\w-])curl(?![\w-])", line) and \
                        "--retry" not in line:
                    offenders.append(f"{path.name}: {stripped}")
                if re.search(r"(?<![\w-])wget(?![\w-])", line) and \
                        "--tries" not in line:
                    offenders.append(f"{path.name}: {stripped}")
        self.assertEqual(offenders, [])



class RealPayloadNameTests(unittest.TestCase):
    """Real workflow_run payloads carry the run name in ``name``."""

    def test_external_failure_title_carries_slot_tag(self):
        decision = watch.decide(_event(
            name="Repository Operations [schedule=] "
                 "[slot=external-2300-jst]",
            trigger="workflow_dispatch", conclusion="failure",
            run_id=51350419651,
            display_title="Repository Operations [schedule=] "
                          "[slot=external-2300-jst]"))
        self.assertTrue(decision["alert"])
        self.assertEqual(decision["slot"], "23:00 JST")
        self.assertIn("[slot 23:00 JST]", decision["title"])

    def test_external_success_closes_legacy_marker_titles(self):
        # #1705/#1706 shape: untagged titles embedding run markers.
        issues = [
            {"number": 1705, "title": "[scheduled-run-watch] Repository "
             "Operations [schedule=] [slot=external-2300-jst] "
             "run 51350419651 concluded failure"},
            {"number": 1706, "title": "[scheduled-run-watch] Repository "
             "Operations [schedule=0 14 * * *] [slot=] "
             "run 51422157021 concluded failure"},
            {"number": 7, "title": "[scheduled-run-watch] Repository "
             "Operations [schedule=37 15 * * *] [slot=] "
             "run 999 concluded failure"},
        ]
        gh = FakeGh(issues=issues)
        result = watch.ensure_alert(
            _event(name="Repository Operations [schedule=] "
                        "[slot=external-2300-jst]",
                   trigger="workflow_dispatch", conclusion="success",
                   run_id=600,
                   display_title="Repository Operations [schedule=] "
                                 "[slot=external-2300-jst]"),
            gh_call=gh, repo="owner/repo")
        self.assertEqual(sorted(result["closed_issues"]), [1705, 1706])

if __name__ == "__main__":
    unittest.main()
