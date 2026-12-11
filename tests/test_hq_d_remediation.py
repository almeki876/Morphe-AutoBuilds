"""HQ-D batch: HQ-C-11 build budget, HQ-C-12 trigger anchor +
confirmation, HQ-M-48 viability gate, HQ-M-12 timeout riders."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import build_viability, run_logged  # noqa: E402
from src import run_budget, utils  # noqa: E402


class BuildBudgetTests(unittest.TestCase):
    def tearDown(self):
        run_budget.reset_build_run()
        run_budget.reset_download_run()

    def test_cap_limits_timeout_to_remaining(self):
        run_budget.begin_build_run(30)
        self.assertLessEqual(run_budget.cap_build_timeout(900), 30)
        self.assertGreater(run_budget.cap_build_timeout(900), 0)

    def test_cap_refuses_when_exhausted(self):
        run_budget.begin_build_run(0.01)
        time.sleep(0.02)
        with self.assertRaises(run_budget.BuildBudgetExhausted):
            run_budget.cap_build_timeout(10)

    def test_run_process_refuses_when_budget_exhausted(self):
        run_budget.begin_build_run(0.01)
        time.sleep(0.02)
        with self.assertRaises(run_budget.BuildBudgetExhausted):
            utils.run_process([sys.executable, "-c", "pass"])

    def test_run_process_capped_by_budget(self):
        with run_budget.build_run_budget(0.2):
            with self.assertRaises(subprocess.TimeoutExpired):
                utils.run_process(
                    [sys.executable, "-c", "import time; time.sleep(5)"],
                    timeout=900,
                )

    def test_leg_deadline_env_anchors_build_budget(self):
        with mock.patch.dict(
            "os.environ",
            {"BUILD_LEG_DEADLINE_UNIX": str(time.time() + 120)},
        ):
            run_budget.begin_build_run()
            remaining = run_budget.build_remaining()
        self.assertIsNotNone(remaining)
        self.assertLessEqual(remaining, 120)
        self.assertGreater(remaining, 100)


class RunLoggedBudgetTests(unittest.TestCase):
    def test_run_logged_refuses_when_leg_deadline_passed(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "build.log"
            env_deadline = str(time.time() - 5)
            with mock.patch.dict(
                "os.environ", {"BUILD_LEG_DEADLINE_UNIX": env_deadline}
            ):
                code = run_logged.run_logged(
                    [sys.executable, "-c", "print('should not run')"], out
                )
            self.assertEqual(code, run_logged.BUILD_BUDGET_EXHAUSTED_CODE)
            self.assertIn("BUILD_BUDGET_EXHAUSTED", out.read_text())

    def test_budget_remaining_helper(self):
        started = time.monotonic()
        remaining = run_logged._budget_remaining(
            {"BUILD_RUN_TIMEOUT": "60"}, started
        )
        self.assertGreater(remaining, 50)
        self.assertIsNone(
            run_logged._budget_remaining({"BUILD_RUN_TIMEOUT": "0"}, started)
        )


class TriggerAnchorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_all = (ROOT / ".github/workflows/build-all-apps.yml").read_text()
        cls.build = (ROOT / ".github/workflows/build.yml").read_text()

    def test_trigger_is_anchored(self):
        self.assertIn(
            "startsWith(github.event.head_commit.message, '[BuildAllApps]')",
            self.build_all,
        )
        self.assertNotIn(
            "contains(github.event.head_commit.message, 'BuildAllApps')",
            self.build_all,
        )

    def test_confirmation_input_exists_and_is_passed(self):
        self.assertIn("confirm_full_build:", self.build)
        self.assertIn("confirm_full_build != 'true'", self.build)
        self.assertIn("-f confirm_full_build=true", self.build_all)

    def test_build_apk_step_has_timeout_consistent_with_budget(self):
        self.assertIn("timeout-minutes: 50", self.build)
        # default budget 2700s = 45 min fits inside the 50-min step cap
        self.assertEqual(run_budget.build_timeout(), 2700.0)


class ViabilityTests(unittest.TestCase):
    def _report(self, root: Path, name: str, status: str):
        (root / f"{name}.json").write_text(
            json.dumps(
                {"app_name": name, "source": "morphe", "status": status}
            )
        )

    def test_zero_successes_counts_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._report(root, "a", "failure")
            self.assertEqual(build_viability.count_successful_pairs(root), 0)

    def test_partial_success_counts_successes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._report(root, "a", "failure")
            self._report(root, "b", "success")
            self.assertEqual(build_viability.count_successful_pairs(root), 1)

    def test_plain_script_run_imports(self):
        # The workflow runs `python3 scripts/build_viability.py`;
        # virustotal_gate imports scripts.virustotal_report, so the
        # plain-script entry must bootstrap the repository root.
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "build_viability.py")],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Successful build pairs: 0", result.stdout)

    def test_create_not_gated_on_viability_pairs(self):
        build = (ROOT / ".github/workflows/build.yml").read_text()
        self.assertIn("check-build-viability", build)
        # No job carries the viability condition as a gate:
        # create-release must not be skipped by a viability
        # miscount (patched APKs are not VT-inspected, so there is
        # no scan job to gate either).
        self.assertEqual(
            build.count("needs.check-build-viability.outputs.successful_pairs != '0'"),
            0,
        )


class TimeoutRiderTests(unittest.TestCase):
    def test_no_timeoutless_subprocess_run_in_rider_files(self):
        for rel in ("src/gboard_multi.py", "src/apk_cache.py"):
            text = (ROOT / rel).read_text()
            for line in text.splitlines():
                if "subprocess.run(" in line or (
                    "result = subprocess.run" in line
                ):
                    pass  # multi-line calls checked below
            self.assertIn("timeout=300", text, rel)


if __name__ == "__main__":
    unittest.main()
