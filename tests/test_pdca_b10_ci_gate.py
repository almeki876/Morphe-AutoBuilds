"""PDCA batch-10: test gate / CI wiring (P-18, P-29, P-43..P-47,
P-72, P-81).

Pins the fast gate inside the build run, the tail-proof and
backlog wiring, the mechanically re-pinnable test-count floor
(including its negative case), ShellCheck over inline workflow
shell, report-only coverage, the curl_cffi network guard, gh
response contract fixtures, and the rerun-proof environment pin.
"""

from __future__ import annotations

import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import yaml

from scripts import check_test_count, ci_coverage, ci_fast_gate
from scripts import ci_shellcheck, draft_release

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def _workflow(name: str) -> dict:
    return yaml.safe_load(
        (ROOT / ".github" / "workflows" / name).read_text(
            encoding="utf-8"
        )
    )


class FastGateWiringTests(unittest.TestCase):
    def test_build_run_gates_on_fast_tests_before_download(self) -> None:
        jobs = _workflow("build.yml")["jobs"]
        self.assertIn("test-gate", jobs)
        gate_steps = jobs["test-gate"]["steps"]
        runs = " ".join(str(step.get("run") or "") for step in gate_steps)
        self.assertIn("scripts/ci_fast_gate.py", runs)
        self.assertIn(
            "test-gate", jobs["download-tools"].get("needs") or []
        )
        self.assertIn(
            "test-gate", jobs["resume-draft-release"].get("needs") or []
        )

    def test_full_build_gate_enforces_tail_proof(self) -> None:
        jobs = _workflow("build.yml")["jobs"]
        runs = " ".join(
            str(step.get("run") or "")
            for step in jobs["test-gate"]["steps"]
        )
        self.assertIn("--full-build", runs)
        env = " ".join(
            str(value)
            for step in jobs["test-gate"]["steps"]
            for value in (step.get("env") or {}).values()
        )
        self.assertIn("build_all_sources", env)

    def test_fast_gate_modules_exist_and_cover_publish_seams(self) -> None:
        for name in ci_fast_gate.FAST_GATE_MODULES:
            module_path = ROOT / (name.replace(".", "/") + ".py")
            self.assertTrue(module_path.is_file(), name)
        joined = " ".join(ci_fast_gate.FAST_GATE_MODULES)
        for seam in ("virustotal_gate", "draft_release",
                     "version_code_floor", "patch_result_gating"):
            self.assertIn(seam, joined)

    def test_history_mapping_skips_empty_and_classifies(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            history = Path(tmp) / "history.jsonl"
            history.write_text(
                "\n".join(
                    json.dumps(record)
                    for record in (
                        {"run_id": 1, "created_at": "2026-01-01T00:00:00Z",
                         "summary": {"attempted": 0, "success": 0,
                                     "failure": 0, "mass_failure": True}},
                        {"run_id": 2, "created_at": "2026-01-02T00:00:00Z",
                         "summary": {"attempted": 2, "success": 2,
                                     "failure": 0, "mass_failure": False}},
                        {"run_id": 3, "created_at": "2026-01-03T00:00:00Z",
                         "summary": {"attempted": 92, "success": 90,
                                     "failure": 2, "mass_failure": False}},
                    )
                ),
                encoding="utf-8",
            )
            runs = ci_fast_gate.history_runs(history)
        self.assertEqual([run["id"] for run in runs], [2, 3])
        self.assertEqual(runs[0]["kind"], "targeted")
        self.assertEqual(runs[0]["conclusion"], "success")
        self.assertEqual(runs[1]["kind"], "full")
        self.assertEqual(runs[1]["conclusion"], "failure")


class ValidationWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = _workflow("configuration-check.yml")
        # YAML 1.1 parses the bare key `on` as boolean True.
        cls.triggers = cls.workflow.get(True) or cls.workflow.get("on")
        cls.steps = cls.workflow["jobs"]["validate"]["steps"]
        cls.runs = "\n".join(
            str(step.get("run") or "") for step in cls.steps
        )

    def test_scheduled_validation_covers_skip_ci_bot_commits(self) -> None:
        schedule = self.triggers.get("schedule") or []
        self.assertTrue(schedule, "no schedule trigger")
        # 00:17 JST daily (15:17 UTC): repository checks run in the
        # small hours Japan time (owner decision 2026-12-15).
        self.assertIn("17 15 * * *", [entry["cron"] for entry in schedule])

    def test_compileall_covers_tests_and_github_scripts(self) -> None:
        self.assertIn(
            "compileall -q src scripts tests .github/scripts",
            self.runs,
        )

    def test_shellcheck_and_coverage_steps_wired(self) -> None:
        self.assertIn("scripts/ci_shellcheck.py", self.runs)
        self.assertIn("scripts/ci_coverage.py", self.runs)
        self.assertIn("integration_backlog.py", self.runs)

    def test_no_network_step_wired(self) -> None:
        self.assertIn("sudo unshare -n", self.runs)

    def test_health_summary_failure_is_visible(self) -> None:
        for step in self.steps:
            if "Summarize Recent Workflow Health" in str(
                step.get("name") or ""
            ):
                self.assertNotEqual(step.get("continue-on-error"), True)
                self.assertIn("::warning::", str(step.get("run") or ""))
                return
        self.fail("health summary step not found")


class TestCountFloorTests(unittest.TestCase):
    def test_below_floor_fails(self) -> None:
        code, message = check_test_count.evaluate(100, floor=200)
        self.assertEqual(code, 1)
        self.assertIn("dropped below the floor", message)

    def test_exact_match_passes(self) -> None:
        code, _message = check_test_count.evaluate(
            200, floor=200, exact=True
        )
        self.assertEqual(code, 0)

    def test_stale_floor_warns_and_exact_fails(self) -> None:
        code, message = check_test_count.evaluate(217, floor=200)
        self.assertEqual(code, 0)
        self.assertIn("MINIMUM_DISCOVERED_TESTS = 217", message)
        code, _message = check_test_count.evaluate(
            217, floor=200, exact=True
        )
        self.assertEqual(code, 1)


class ShellcheckExtractionTests(unittest.TestCase):
    def test_extracts_blocks_and_substitutes_expressions(self) -> None:
        blocks = ci_shellcheck.extract_blocks()
        self.assertGreaterEqual(len(blocks), 70)
        for _label, script in blocks:
            self.assertNotIn("${{", script)

    def test_missing_shellcheck_is_hard_failure(self) -> None:
        with mock.patch.object(
            ci_shellcheck.shutil, "which", return_value=None
        ):
            self.assertEqual(ci_shellcheck.main([]), 2)


class CoverageMeasurementTests(unittest.TestCase):
    def test_statement_lines_and_render(self) -> None:
        lines = ci_coverage.statement_lines(
            ROOT / "scripts" / "check_test_count.py"
        )
        self.assertGreater(len(lines), 10)
        text = ci_coverage.render(
            {ROOT / "scripts" / "check_test_count.py": (5, 10)}
        )
        self.assertIn("5/10", text)
        self.assertIn("lower bound", text)


class NetworkGuardTests(unittest.TestCase):
    def test_curl_cffi_non_loopback_is_blocked(self) -> None:
        from curl_cffi import requests

        with self.assertRaises(__import__("tests").NetworkGuardError):
            requests.Session().get("https://example.invalid/x")

    def test_ambient_run_attempt_is_cleared(self) -> None:
        # tests/__init__.py cleared it at package import (P-72), so
        # a CI rerun cannot change fixture outcomes.
        self.assertNotIn("GITHUB_RUN_ATTEMPT", os.environ)


class GhContractFixtureTests(unittest.TestCase):
    """P-47: gh response shapes the publish path depends on."""

    def _completed(self, payload: str) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(
            args=["gh"], returncode=0, stdout=payload, stderr=""
        )

    def test_release_view_fixture_parses(self) -> None:
        payload = (FIXTURES / "gh_release_view.json").read_text(
            encoding="utf-8"
        )
        fake = mock.create_autospec(draft_release.run_readonly)
        fake.return_value = self._completed(payload)
        with mock.patch.object(draft_release, "run_readonly", fake):
            info = draft_release.release_info(
                "2026.01.01.0000", "owner/repo"
            )
        self.assertTrue(info["isDraft"])
        self.assertEqual(info["tagName"], "2026.01.01.0000")
        self.assertEqual(
            [asset["name"] for asset in info["assets"]],
            ["youtube-morphe-arm64-v8a.apk", "build-status.tar"],
        )
        # autospec: a renamed/extra argument would raise here.
        fake.assert_called_once()

    def test_release_by_id_fixture_maps_asset_fields(self) -> None:
        payload = (FIXTURES / "gh_release_by_id.json").read_text(
            encoding="utf-8"
        )
        fake = mock.create_autospec(draft_release.run_readonly)
        fake.return_value = self._completed(payload)
        with mock.patch.object(draft_release, "run_readonly", fake):
            info = draft_release._release_info_by_id(
                "2026.01.01.0000", "owner/repo", "424242"
            )
        self.assertTrue(info["isDraft"])
        first = info["assets"][0]
        self.assertEqual(first["size"], 123456)
        self.assertEqual(first["state"], "uploaded")
        self.assertEqual(first["createdAt"], "2026-01-01T00:00:00Z")

    def test_autospec_rejects_wrong_signature(self) -> None:
        fake = mock.create_autospec(draft_release.run_readonly)
        with self.assertRaises(TypeError):
            fake(["gh"], no_such_kwarg=True)


if __name__ == "__main__":
    unittest.main()
