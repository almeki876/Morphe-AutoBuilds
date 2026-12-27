"""PDCA batch 4 child 5: workflow schedule / notification wiring.

Covers the daily 23:00 JST check + 00:xx JST repository checks
(owner decision 2026-12-15), P-13/P-23/P-31/P-50/P-60/P-61, and the
VT-usage / signer-observations / excluded-pairs handovers. Issue
filing is exercised only against a fake ``gh`` on PATH.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_workflow(name: str) -> dict:
    return yaml.safe_load(
        (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
    )


def on_block(doc: dict) -> dict:
    return doc.get("on", doc.get(True, {}))


def step_by_name(job: dict, name: str) -> dict:
    for step in job["steps"]:
        if step.get("name") == name:
            return step
    raise AssertionError(f"step not found: {name}")


class ScheduleTests(unittest.TestCase):
    def test_operations_daily_schedule_and_gates(self) -> None:
        doc = load_workflow("operations.yml")
        crons = [e["cron"] for e in on_block(doc)["schedule"]]
        self.assertEqual(crons, ["0 14 * * *", "37 15 * * *", "17 16 * * 0"])  # 23:00 / 00:37 JST
        gates = {
            "check-upstream": "0 14 * * *",
            "update-tool-manifest": "37 15 * * *",
            "verify-download-links": "37 15 * * *",
            "backup-repository": "37 15 * * *",
        }
        for job_name, cron in gates.items():
            self.assertIn(
                f"github.event.schedule == '{cron}'", doc["jobs"][job_name]["if"]
            )

    def test_configuration_check_runs_in_midnight_hour_jst(self) -> None:
        doc = load_workflow("configuration-check.yml")
        crons = [e["cron"] for e in on_block(doc)["schedule"]]
        self.assertEqual(crons, ["17 15 * * *"])  # 00:17 JST daily
        # Scheduled validation must not cancel push validation.
        self.assertIn("github.event_name", doc["concurrency"]["group"])

    def test_apk_check_runs_every_time_no_parity(self) -> None:
        doc = load_workflow("operations.yml")
        depth = step_by_name(doc["jobs"]["check-upstream"], "Decide Check Depth")
        self.assertIn('echo "heavy=true"', depth["run"])
        self.assertNotIn("GITHUB_RUN_NUMBER", depth["run"])
        self.assertNotIn("heavy=false", depth["run"])


class HandleBuildFailureTests(unittest.TestCase):
    """P-13: every job's failure/cancelled reaches the fallback issue."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = load_workflow("build.yml")
        cls.job = cls.doc["jobs"]["handle-build-failure"]

    def test_needs_cover_all_jobs_except_self_and_tripwire(self) -> None:
        expected = set(self.doc["jobs"]) - {"handle-build-failure", "tripwire"}
        self.assertEqual(set(self.job["needs"]), expected)

    def test_condition_covers_cancelled_and_resume(self) -> None:
        cond = self.job["if"]
        self.assertIn("contains(needs.*.result, 'cancelled')", cond)
        self.assertIn("needs.create-release.result == 'failure'", cond)
        self.assertIn("needs.resume-draft-release.result == 'failure'", cond)
        # The old resume exclusion (resume failure filed nothing) is gone.
        self.assertNotIn("resume_draft_tag == ''", cond)

    def test_reporter_outputs_wired(self) -> None:
        reporter = self.doc["jobs"]["report-build-failures"]
        self.assertIn("unreported_failures", reporter["outputs"])
        step = step_by_name(reporter, "Create or Update App Issues")
        self.assertEqual(step.get("id"), "reporter")
        self.assertIn("EXPECTED_MATRIX", step["env"])
        self.assertIn(
            "needs.report-build-failures.outputs.unreported_failures != 'false'",
            self.job["if"],
        )

    def test_reporter_success_alone_does_not_suppress(self) -> None:
        cond = self.job["if"]
        # Non-per-app failures are unconditional branches; only the
        # per-app legs are gated on the reporter not succeeding.
        reporter_gate = cond.index("needs.report-build-failures.result != 'success'")
        self.assertLess(cond.index("needs.create-release.result == 'failure'"), reporter_gate)
        self.assertLess(reporter_gate, cond.index("needs.build-apps.result == 'failure'"))


class OperationsNotificationTests(unittest.TestCase):
    """P-31 / P-60 / P-61 in operations.yml."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = load_workflow("operations.yml")
        cls.check = cls.doc["jobs"]["check-upstream"]

    def test_close_and_issue_steps_cannot_suppress_dispatch(self) -> None:
        names = [s.get("name") for s in self.check["steps"]]
        for name in (
            "Close Recovered Upstream Check Issues",
            "Open or Update Japan Egress Degraded Issue",
            "Open or Update Upstream Check Degradation Issue",
            "Open or Close Quota Deferral Issue",
        ):
            self.assertTrue(step_by_name(self.check, name).get("continue-on-error"), name)
        # Surface step runs after dispatch and fails loudly.
        self.assertLess(
            names.index("Start Build for Detected Updates"),
            names.index("Surface Notification Failures"),
        )
        surface = step_by_name(self.check, "Surface Notification Failures")
        self.assertIn("steps.close-recovered.outcome == 'failure'", surface["if"])
        self.assertIn("exit 1", surface["run"])

    def test_stage_gate_consumes_silent_degradations(self) -> None:
        gate = step_by_name(self.check, "Fail if Any Check Stage Failed")
        self.assertIn("steps.dispenser.outcome", str(gate["env"]))
        self.assertIn("steps.pinned.outputs.lookup_failed_apps", str(gate["env"]))
        self.assertIn("new-target-check", gate["run"])
        self.assertIn("check_degraded=true", gate["run"])
        dispenser = step_by_name(self.check, "Prepare Local Google Play Dispenser")
        self.assertEqual(dispenser.get("id"), "dispenser")
        apkver = step_by_name(self.check, "Check APK Versions")
        self.assertIn("tee apk-version-check.log", apkver["run"])
        self.assertIn("PIPESTATUS", apkver["run"])

    def test_quota_deferral_files_issue(self) -> None:
        step = step_by_name(self.check, "Open or Close Quota Deferral Issue")
        self.assertIn("dispatch_deferred", str(step["env"]))
        self.assertIn("Build dispatch deferred", step["run"])

    def test_verify_download_links_code_and_commit_gate(self) -> None:
        job = self.doc["jobs"]["verify-download-links"]
        for name in (
            "Open or Update Issue for Unrepairable Problems",
            "Fail When Problems Remain",
        ):
            cond = step_by_name(job, name)["if"]
            self.assertIn("steps.verify.outputs.code != '0'", cond, name)
            self.assertIn("steps.commit.outcome == 'failure'", cond, name)
            self.assertNotIn("code == '2'", cond, name)


FAKE_GH = """#!/bin/sh
echo "$@" >> "$FAKE_GH_LOG"
case "$1 $2" in
  "issue list") cat "$FAKE_GH_ISSUES" ;;
  "run list") cat "$FAKE_GH_RUNS" ;;
  *) echo "https://example.invalid/issues/1" ;;
esac
"""


class FakeGhStepTests(unittest.TestCase):
    def run_step(self, script: str, env: dict, issues: str, runs: str = "[]"):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gh = tmp_path / "gh"
            gh.write_text(FAKE_GH, encoding="utf-8")
            gh.chmod(0o755)
            (tmp_path / "issues.json").write_text(issues, encoding="utf-8")
            (tmp_path / "runs.json").write_text(runs, encoding="utf-8")
            log = tmp_path / "gh.log"
            full_env = {
                **os.environ,
                **env,
                "PATH": f"{tmp}:{os.environ['PATH']}",
                "FAKE_GH_LOG": str(log),
                "FAKE_GH_ISSUES": str(tmp_path / "issues.json"),
                "FAKE_GH_RUNS": str(tmp_path / "runs.json"),
            }
            proc = subprocess.run(
                ["bash", "-e", "-c", script],
                cwd=tmp,
                env=full_env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            calls = log.read_text(encoding="utf-8") if log.exists() else ""
            return proc, calls

    def test_excluded_legs_issue_dedup(self) -> None:
        """P-50: rerun comments on the existing issue, never duplicates."""
        doc = load_workflow("build.yml")
        step = step_by_name(doc["jobs"]["create-release"], "Open Issue for Excluded Legs")
        env = {
            "GH_REPO": "owner/repo",
            "PAIRS": "app-a/source",
            "RELEASE_TAG": "2026.12.15.2300",
            "RUN_URL": "https://example.invalid/run/1",
        }
        proc, calls = self.run_step(step["run"], env, issues="42\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("issue comment 42", calls)
        self.assertNotIn("issue create", calls)

        proc, calls = self.run_step(step["run"], env, issues="")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("issue create", calls)
        self.assertNotIn("issue comment", calls)

    def test_resume_retry_guard_caps_repeated_failures(self) -> None:
        """P-23: 3 failed resumes in 24h stops the next attempt + issue."""
        doc = load_workflow("build.yml")
        step = step_by_name(
            doc["jobs"]["resume-draft-release"], "Guard Against Repeated Resume Retries"
        )
        now = datetime.now(timezone.utc)
        runs = [
            {
                "databaseId": 100 + i,
                "displayTitle": "Build [resume=2026.12.14.2222]",
                "conclusion": "failure",
                "createdAt": (now - timedelta(hours=2 + i)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            }
            for i in range(3)
        ]
        env = {
            "GH_REPO": "owner/repo",
            "RESUME_DRAFT_TAG": "2026.12.14.2222",
            "RUN_ID": "999",
            "RUN_URL": "https://example.invalid/run/999",
        }
        proc, calls = self.run_step(step["run"], env, issues="", runs=json.dumps(runs))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("issue create", calls)
        self.assertIn("Repeated resume failures", calls)

        # One old failure does not block a retry.
        proc, calls = self.run_step(
            step["run"], env, issues="", runs=json.dumps(runs[:1])
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("issue create", calls)


class HandoverWiringTests(unittest.TestCase):
    def test_vt_usage_path_on_scan_and_both_recovery_steps(self) -> None:
        text = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        self.assertEqual(text.count("VT_API_USAGE_PATH: virustotal-api-usage.json"), 3)

    def test_state_commit_includes_signer_and_vt_ledger(self) -> None:
        doc = load_workflow("build.yml")
        persist = doc["jobs"]["persist-successful-state"]
        commit = step_by_name(persist, "Commit State When Changed")
        self.assertIn("signer-observations.json", commit["run"])
        self.assertIn("virustotal-api-usage.json", commit["run"])
        self.assertIn("git status --porcelain", commit["run"])  # untracked-aware

    def test_push_tree_allowlist_and_gitignore(self) -> None:
        from scripts.check_push_tree import KNOWN_TOP_LEVEL

        self.assertIn("signer-observations.json", KNOWN_TOP_LEVEL)
        self.assertIn("virustotal-api-usage.json", KNOWN_TOP_LEVEL)
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("\nexcluded-pairs.json\n", gitignore)

    def test_scan_records_usage_into_shared_ledger(self) -> None:
        # Real-ledger integration (2026-12-27 audit100 B4): the
        # previous mock asserted a str path was passed and thereby
        # pinned the type mismatch that killed scan-side recording
        # ('str' object has no attribute 'is_file').  Record into a
        # real ledger file through the env-var str path instead.
        from scripts import scan_virustotal

        with tempfile.TemporaryDirectory() as directory:
            ledger = Path(directory) / "ledger.json"
            env = {"VT_API_USAGE_PATH": str(ledger)}
            env.pop("VT_USAGE_DELTA_PATH", None)
            with mock.patch.dict(os.environ, env):
                os.environ.pop("VT_USAGE_DELTA_PATH", None)
                scan_virustotal.record_scan_vt_usage(7)
                scan_virustotal.record_scan_vt_usage(0)
            payload = json.loads(ledger.read_text(encoding="utf-8"))
        days = payload["days"]
        self.assertEqual(len(days), 1)
        entry = next(iter(days.values()))
        self.assertEqual(entry["total"], 7)
        self.assertEqual(entry["by_source"], {"scan": 7})

    def test_record_vt_api_usage_accepts_str_and_path(self) -> None:
        from scripts.virustotal_report import record_vt_api_usage

        with tempfile.TemporaryDirectory() as directory:
            ledger = Path(directory) / "ledger.json"
            first = record_vt_api_usage(str(ledger), 3, source="scan")
            second = record_vt_api_usage(ledger, 4, source="recovery")
            payload = json.loads(ledger.read_text(encoding="utf-8"))
        self.assertEqual(first["total"], 3)
        self.assertEqual(second["total"], 7)
        entry = next(iter(payload["days"].values()))
        self.assertEqual(entry["by_source"], {"scan": 3, "recovery": 4})

    def test_record_vt_api_usage_rejects_empty_or_wrong_type_path(self) -> None:
        from scripts.virustotal_report import record_vt_api_usage

        for bad in ("", "   "):
            with self.assertRaises(ValueError):
                record_vt_api_usage(bad, 1, source="scan")
        for bad in (None, 123):
            with self.assertRaises(TypeError):
                record_vt_api_usage(bad, 1, source="scan")

    def test_scan_usage_recording_survives_missing_ledger_fn(self) -> None:
        from scripts import scan_virustotal

        fake_report = types.ModuleType("scripts.virustotal_report")  # no fn yet
        with mock.patch.dict(sys.modules, {"scripts.virustotal_report": fake_report}):
            with mock.patch.dict(os.environ, {"VT_API_USAGE_PATH": "ledger.json"}):
                scan_virustotal.record_scan_vt_usage(3)  # must not raise


class HandoverChild13Tests(unittest.TestCase):
    def test_scheduled_origin_marker(self) -> None:
        build = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        self.assertIn("[scheduled-origin=${{ inputs.scheduled_origin }}]", build)
        self.assertIn("scheduled_origin:", build)
        ops = load_workflow("operations.yml")
        dispatch = step_by_name(
            ops["jobs"]["check-upstream"], "Start Build for Detected Updates"
        )
        self.assertIn("github.event_name == 'schedule'", dispatch["env"]["SCHEDULED_ORIGIN"])
        self.assertIn('-f scheduled_origin="$SCHEDULED_ORIGIN"', dispatch["run"])

    def test_source_health_sync_after_dispatch(self) -> None:
        ops = load_workflow("operations.yml")
        check = ops["jobs"]["check-upstream"]
        names = [s.get("name") for s in check["steps"]]
        all_sources = step_by_name(check, "Check Patch Source Updates")
        self.assertTrue(all_sources.get("continue-on-error"))
        sync = step_by_name(check, "Sync Patch Source Health Issue")
        self.assertIn("--sync-source-health", sync["run"])
        self.assertIn("source_health_ok", sync["if"])
        self.assertLess(
            names.index("Start Build for Detected Updates"),
            names.index("Sync Patch Source Health Issue"),
        )


if __name__ == "__main__":
    unittest.main()
