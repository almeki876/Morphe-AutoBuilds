"""Efficiency audit #2 code-side orders (2026-12-12).

1. Scheduled-run failure detection <=15min, event-driven
   (workflow_run + scripts/scheduled_run_watch.py, deduped issues).
2. Tripwire firing proof (--self-test through the real detector,
   wired into Repository Validation).
3. Tail-stage short proof gate (scripts/tail_proof_gate.py).
4. Integration backlog visibility (scripts/integration_backlog.py).
5. API counting labelled partial + call-site inventory
   reconciliation (scripts/api_count_report.py).

All gh calls are injected fakes; no test spawns a real gh.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from scripts import (
    api_count_report,
    integration_backlog,
    scheduled_run_watch,
    tail_proof_gate,
    tripwire_monitor,
)

ROOT = Path(__file__).resolve().parents[1]


def _event(trigger="schedule", conclusion="failure", run_id=4242):
    return {
        "workflow_run": {
            "id": run_id,
            "name": "Repository Operations",
            "event": trigger,
            "conclusion": conclusion,
            "html_url": f"https://example.invalid/runs/{run_id}",
        },
        "repository": {"full_name": "owner/repo"},
    }


class ScheduledRunWatchDecisionTests(unittest.TestCase):
    def test_scheduled_failure_alerts_with_run_id_title(self) -> None:
        decision = scheduled_run_watch.decide(_event())
        self.assertTrue(decision["alert"])
        self.assertIn("4242", decision["title"])
        self.assertIn("Repository Operations", decision["title"])

    def test_timed_out_and_startup_failure_alert(self) -> None:
        for conclusion in ("timed_out", "startup_failure"):
            with self.subTest(conclusion=conclusion):
                self.assertTrue(
                    scheduled_run_watch.decide(
                        _event(conclusion=conclusion)
                    )["alert"]
                )

    def test_non_schedule_trigger_never_alerts(self) -> None:
        for trigger in ("workflow_dispatch", "push", "pull_request"):
            with self.subTest(trigger=trigger):
                self.assertFalse(
                    scheduled_run_watch.decide(_event(trigger=trigger))[
                        "alert"
                    ]
                )

    def test_success_and_skipped_never_alert(self) -> None:
        # P-14: cancelled alerts now; success auto-closes instead.
        for conclusion in ("success", "skipped", ""):
            with self.subTest(conclusion=conclusion):
                self.assertFalse(
                    scheduled_run_watch.decide(
                        _event(conclusion=conclusion)
                    )["alert"]
                )


class ScheduledRunWatchIssueTests(unittest.TestCase):
    def test_creates_one_issue_when_none_exists(self) -> None:
        calls = []

        def fake_gh(argv):
            calls.append(argv)
            if argv[:2] == ["issue", "list"]:
                return "[]"
            return "https://example.invalid/issues/7\n"

        result = scheduled_run_watch.ensure_alert(
            _event(), gh_call=fake_gh, repo="owner/repo"
        )
        self.assertEqual(result["action"], "created")
        creates = [c for c in calls if c[:2] == ["issue", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertIn("4242", " ".join(creates[0]))

    def test_existing_open_issue_with_run_id_dedupes(self) -> None:
        calls = []

        def fake_gh(argv):
            calls.append(argv)
            return json.dumps(
                [{"number": 7, "title": "[scheduled-run-watch] x run 4242 y"}]
            )

        result = scheduled_run_watch.ensure_alert(
            _event(), gh_call=fake_gh, repo="owner/repo"
        )
        self.assertEqual(result["action"], "duplicate")
        self.assertEqual(result["issue_number"], 7)
        self.assertFalse(
            any(c[:2] == ["issue", "create"] for c in calls)
        )

    def test_success_auto_closes_open_watch_issues(self) -> None:
        # P-14/P-50: success closes stale watch issues (none here).
        def fake_gh(argv):
            self.assertEqual(argv[:2], ["issue", "list"])
            return "[]"

        result = scheduled_run_watch.ensure_alert(
            _event(conclusion="success"),
            gh_call=fake_gh,
            repo="owner/repo",
        )
        self.assertEqual(result["action"], "closed")
        self.assertEqual(result["closed_issues"], [])

    def test_workflow_is_event_driven_least_privilege(self) -> None:
        text = (
            ROOT / ".github/workflows/scheduled-run-watch.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("workflow_run:", text)
        self.assertIn("- completed", text)
        for name in (
            "Repository Operations",
            "Build and Release APKs",
            "Build All Apps",
        ):
            self.assertIn(name, text)
        # P-14: one daily liveness cron; issues:write plus
        # actions:read (run listing) are the only grants.
        self.assertIn("cron: '30 16 * * *'", text)
        permissions = text.split("permissions:", 1)[1].split(
            "\n\n", 1
        )[0]
        self.assertEqual(
            permissions.strip(), "issues: write\n  actions: read"
        )


class TripwireSelfTestTests(unittest.TestCase):
    def test_self_test_trips_with_expected_signature(self) -> None:
        verdict = tripwire_monitor.self_test()
        self.assertEqual(
            verdict["signature"], tripwire_monitor.SELF_TEST_SIGNATURE
        )
        self.assertEqual(verdict["count"], tripwire_monitor.TRIP_THRESHOLD)

    def test_self_test_main_prints_proof_and_exits_zero(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = tripwire_monitor.main(["--self-test"])
        self.assertEqual(code, 0)
        self.assertIn("tripwire self-test proof: tripped", stdout.getvalue())

    def test_below_threshold_payload_does_not_trip(self) -> None:
        jobs = tripwire_monitor.synthetic_mass_failure_jobs()
        # Flip failures to successes until below threshold.
        flipped = 0
        for job in jobs:
            if job["conclusion"] == "failure" and flipped < 2:
                job["conclusion"] = "success"
                job["steps"][0]["conclusion"] = "success"
                flipped += 1
        self.assertIsNone(tripwire_monitor.evaluate(jobs))

    def test_proofs_wired_into_repository_validation(self) -> None:
        text = (
            ROOT / ".github/workflows/configuration-check.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("tripwire_monitor.py --self-test", text)
        self.assertIn("tail_proof_gate.py --self-check", text)


class TailProofGateTests(unittest.TestCase):
    CHANGE = "2026-12-12T10:00:00Z"

    def _payload(self, runs):
        return {"last_tail_change_at": self.CHANGE, "runs": runs}

    def test_no_proof_blocks_full_run(self) -> None:
        verdict = tail_proof_gate.decide(self._payload([]))
        self.assertFalse(verdict["allowed"])
        self.assertEqual(
            verdict["reason"], "no-tail-proof-after-last-tail-change"
        )

    def test_stale_proof_before_tail_change_blocks(self) -> None:
        verdict = tail_proof_gate.decide(
            self._payload(
                [
                    {
                        "id": 1, "kind": "tail_proof",
                        "conclusion": "success",
                        "finished_at": "2026-12-12T09:59:00Z",
                    }
                ]
            )
        )
        self.assertFalse(verdict["allowed"])

    def test_fresh_proof_allows_full_run(self) -> None:
        verdict = tail_proof_gate.decide(
            self._payload(
                [
                    {
                        "id": 2, "kind": "targeted",
                        "conclusion": "success",
                        "finished_at": "2026-12-12T10:20:00Z",
                    }
                ]
            )
        )
        self.assertTrue(verdict["allowed"])
        self.assertEqual(verdict["proof_run_id"], 2)

    def test_same_shape_failure_twice_requires_order_change(self) -> None:
        runs = [
            {
                "id": 3, "kind": "tail_proof", "conclusion": "success",
                "finished_at": "2026-12-12T10:20:00Z",
            },
            {
                "id": 4, "kind": "full", "conclusion": "failure",
                "finished_at": "2026-12-12T11:00:00Z",
                "failure_shape": "draft-collect-404",
            },
            {
                "id": 5, "kind": "full", "conclusion": "failure",
                "finished_at": "2026-12-12T12:00:00Z",
                "failure_shape": "draft-collect-404",
            },
        ]
        verdict = tail_proof_gate.decide(self._payload(runs))
        self.assertFalse(verdict["allowed"])
        self.assertEqual(verdict["reason"], "same-shape-failure-twice")

    def test_different_shapes_do_not_trigger_order_change(self) -> None:
        runs = [
            {
                "id": 3, "kind": "tail_proof", "conclusion": "success",
                "finished_at": "2026-12-12T10:20:00Z",
            },
            {
                "id": 4, "kind": "full", "conclusion": "failure",
                "finished_at": "2026-12-12T11:00:00Z",
                "failure_shape": "shape-a",
            },
            {
                "id": 5, "kind": "full", "conclusion": "failure",
                "finished_at": "2026-12-12T12:00:00Z",
                "failure_shape": "shape-b",
            },
        ]
        self.assertTrue(
            tail_proof_gate.decide(self._payload(runs))["allowed"]
        )

    def test_self_check_and_cli_exit_codes(self) -> None:
        self.assertEqual(len(tail_proof_gate.self_check()), 4)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runs.json"
            path.write_text(
                json.dumps(self._payload([])), encoding="utf-8"
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = tail_proof_gate.main([str(path)])
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(stdout.getvalue())["allowed"])


class IntegrationBacklogTests(unittest.TestCase):
    def test_parse_worktree_list(self) -> None:
        text = (
            "worktree /repo/main\nHEAD abc\nbranch refs/heads/main\n\n"
            "worktree /repo/wt-a\nHEAD def\ndetached\n"
        )
        self.assertEqual(
            integration_backlog.parse_worktree_list(text),
            ["/repo/main", "/repo/wt-a"],
        )

    def test_parse_status_paths_rename_and_quoted(self) -> None:
        text = ' M src/a.py\nR  old.py -> new.py\n?? "spaced name.py"\n'
        self.assertEqual(
            integration_backlog.parse_status_paths(text),
            ["src/a.py", "new.py", "spaced name.py"],
        )

    def test_old_uncommitted_change_warns_over_20_minutes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text("x", encoding="utf-8")
            (root / "b.py").write_text("y", encoding="utf-8")
            now = time.time()
            old = now - 31 * 60
            os.utime(root / "a.py", (old, old))
            report = integration_backlog.scan_worktrees(
                [root], now=now,
                status_fn=lambda _d: ["a.py", "b.py"],
            )
        self.assertEqual(report["total_uncommitted"], 2)
        self.assertGreater(report["oldest_age_seconds"], 20 * 60)
        self.assertTrue(report["warn"])
        self.assertIn("WARNING", integration_backlog.render(report))

    def test_fresh_or_clean_backlog_does_not_warn(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text("x", encoding="utf-8")
            fresh = integration_backlog.scan_worktrees(
                [root], status_fn=lambda _d: ["a.py"]
            )
            clean = integration_backlog.scan_worktrees(
                [root], status_fn=lambda _d: []
            )
        self.assertFalse(fresh["warn"])
        self.assertEqual(clean["total_uncommitted"], 0)
        self.assertFalse(clean["warn"])

    def test_scan_real_git_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(
                ["git", "init", "-q", str(root)],
                check=True, capture_output=True, timeout=60,
            )
            (root / "pending.py").write_text("x", encoding="utf-8")
            report = integration_backlog.scan_worktrees([root])
        self.assertEqual(report["total_uncommitted"], 1)
        self.assertEqual(
            report["worktrees"][0]["oldest_file"], "pending.py"
        )


class ApiPartialCountTests(unittest.TestCase):
    SUMMARY = {
        "total_calls": 10,
        "records": 4,
        "files_read": 2,
        "by_job": {"create-release": 10},
        "by_op": {"release upload": 10},
        "by_site": {},
    }

    def test_render_labels_partial_count_and_no_headroom_claim(self) -> None:
        markdown = api_count_report.render_markdown(
            self.SUMMARY,
            [
                {
                    "label": "run-end", "remaining": 4000,
                    "limit": 5000, "reset": 123,
                }
            ],
        )
        self.assertIn("partial count", markdown)
        self.assertIn("Only the draft_release gh surface", markdown)
        self.assertIn(
            "Do not infer remaining headroom from this partial count",
            markdown,
        )
        self.assertNotIn("(measured)", markdown)

    def test_inventory_finds_known_sites(self) -> None:
        sites = api_count_report.scan_call_sites(ROOT)
        paths = {site["path"] for site in sites}
        self.assertIn("scripts/draft_release.py", paths)
        self.assertIn("scripts/tripwire_monitor.py", paths)
        self.assertIn(".github/workflows/configuration-check.yml", paths)

    def test_counted_surface_is_subset_of_inventory(self) -> None:
        inventory = api_count_report.inventory_summary(
            api_count_report.scan_call_sites(ROOT)
        )
        self.assertTrue(
            set(inventory["counted_surface"])
            <= set(inventory["counted_files_found"])
        )
        self.assertIn(
            "scripts/tripwire_monitor.py", inventory["uncounted_files"]
        )
        self.assertNotIn(
            "scripts/draft_release.py", inventory["uncounted_files"]
        )

    def test_render_with_inventory_lists_uncounted_files(self) -> None:
        inventory = api_count_report.inventory_summary(
            api_count_report.scan_call_sites(ROOT)
        )
        markdown = api_count_report.render_markdown(
            self.SUMMARY, [], inventory
        )
        self.assertIn("Call-site inventory", markdown)
        self.assertIn("`scripts/tripwire_monitor.py`", markdown)

    def test_scan_call_sites_on_synthetic_tree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            (root / "scripts" / "x.py").write_text(
                'cmd = ["gh", "api", "rate_limit"]\n'
                'url = "https://api.github.com/repos/a/b"\n',
                encoding="utf-8",
            )
            sites = api_count_report.scan_call_sites(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual(
            {site["kind"] for site in sites},
            {"gh-subprocess", "api.github.com"},
        )
        self.assertTrue(all(not site["counted"] for site in sites))


if __name__ == "__main__":
    unittest.main()
