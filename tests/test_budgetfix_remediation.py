"""Budget-stall fix: download-budget caps on subprocesses, dedicated
list-versions timeout + visible output, per-stage minimum shares,
budget consumption ledger, and 403 rate-limit classification.

Regression target: run 48503848673, where a silent CLI list-versions
call burned ~900 s of the shared download budget and the Japan /
rescue stages then died instantly with "download budget exhausted".
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import download_apks  # noqa: E402
from src import run_budget, utils  # noqa: E402


class CapDownloadTimeoutTests(unittest.TestCase):
    def tearDown(self):
        run_budget.reset_download_run()

    def test_cap_limits_timeout_to_remaining(self):
        run_budget.begin_download_run(30)
        capped = run_budget.cap_download_timeout(900)
        self.assertLessEqual(capped, 30)
        self.assertGreater(capped, 0)

    def test_cap_passes_through_without_budget(self):
        self.assertEqual(run_budget.cap_download_timeout(900), 900)
        self.assertIsNone(run_budget.cap_download_timeout(None))

    def test_cap_refuses_when_exhausted(self):
        run_budget.begin_download_run(0.01)
        time.sleep(0.02)
        with self.assertRaises(run_budget.DownloadBudgetExhausted):
            run_budget.cap_download_timeout(10)

    def test_stalled_subprocess_cannot_outlive_budget(self):
        # A process that would sleep 30 s must be killed at the
        # download budget (~1 s), not at its requested 900 s timeout.
        started = time.monotonic()
        with run_budget.download_run_budget(1.0):
            with self.assertRaises(subprocess.TimeoutExpired):
                utils.run_process(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    timeout=900,
                )
        self.assertLess(time.monotonic() - started, 10)

    def test_run_process_refuses_when_download_budget_exhausted(self):
        run_budget.begin_download_run(0.01)
        time.sleep(0.02)
        with self.assertRaises(run_budget.DownloadBudgetExhausted):
            utils.run_process([sys.executable, "-c", "pass"])


class ListVersionsTimeoutTests(unittest.TestCase):
    def tearDown(self):
        run_budget.reset_download_run()

    def test_default_is_120_seconds(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLI_LIST_VERSIONS_TIMEOUT", None)
            self.assertEqual(utils.list_versions_timeout(), 120.0)

    def test_env_override(self):
        with mock.patch.dict(os.environ, {"CLI_LIST_VERSIONS_TIMEOUT": "45"}):
            self.assertEqual(utils.list_versions_timeout(), 45.0)

    def test_candidates_call_uses_dedicated_cap_and_visible_output(self):
        captured = {}

        def fake_run_process(cmd, **kwargs):
            captured.update(kwargs)
            return "1.2.3\n2.0.0"

        with mock.patch.object(utils, "run_process", side_effect=fake_run_process):
            candidates = utils.get_supported_version_candidates(
                "com.example.app", "morphe-cli.jar", "patches.mpp"
            )
        self.assertEqual(captured.get("timeout"), 120.0)
        self.assertIsNotNone(captured.get("on_output"))
        self.assertEqual([c.name for c in candidates], ["2.0.0", "1.2.3"])


class StageShareTests(unittest.TestCase):
    def tearDown(self):
        run_budget.reset_download_run()

    def test_primary_stage_capped_at_its_share(self):
        with mock.patch.dict(os.environ, {"DOWNLOAD_STAGE": "primary"}):
            run_budget.begin_download_run(100)
            remaining = run_budget.run_remaining()
        self.assertIsNotNone(remaining)
        self.assertLessEqual(remaining, 50.5)
        self.assertGreater(remaining, 40)

    def test_no_stage_means_no_share_cap(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DOWNLOAD_STAGE", None)
            run_budget.begin_download_run(100)
            remaining = run_budget.run_remaining()
        self.assertGreater(remaining, 90)

    def _anchor_leg(self, directory: str, total: float = 1000.0) -> None:
        now = time.time()
        Path(directory, run_budget.LEG_DEADLINE_FILENAME).write_text(
            json.dumps(
                {
                    "deadline_unix": now + total,
                    "budget_seconds": total,
                    "started_unix": now,
                }
            )
            + "\n",
            encoding="utf-8",
        )

    def test_japan_stage_keeps_its_share_of_the_leg(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            try:
                self._anchor_leg(directory)
                env = {"GITHUB_RUN_ID": "123", "DOWNLOAD_STAGE": "japan"}
                with mock.patch.dict(os.environ, env):
                    run_budget.begin_download_run()
                    remaining = run_budget.run_remaining()
            finally:
                os.chdir(previous)
        # Japan's cumulative share is 80% of the 1000 s leg.
        self.assertLessEqual(remaining, 800.5)
        self.assertGreater(remaining, 700)

    def test_rescue_stage_keeps_the_full_leg_remainder(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            try:
                self._anchor_leg(directory)
                env = {"GITHUB_RUN_ID": "123", "DOWNLOAD_STAGE": "rescue"}
                with mock.patch.dict(os.environ, env):
                    run_budget.begin_download_run()
                    remaining = run_budget.run_remaining()
            finally:
                os.chdir(previous)
        self.assertGreater(remaining, 900)


class BudgetLedgerTests(unittest.TestCase):
    def tearDown(self):
        run_budget.reset_download_run()

    def test_ledger_records_checkpoints(self):
        run_budget.begin_download_run(60)
        run_budget.record_consumption("cli_list_versions")
        ledger = run_budget.budget_ledger()
        self.assertTrue(ledger["budget_active"])
        self.assertEqual(ledger["budget_seconds"], 60)
        labels = [entry["label"] for entry in ledger["entries"]]
        self.assertIn("begin", labels)
        self.assertIn("cli_list_versions", labels)

    def test_leg_outcome_file_contains_budget_ledger(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            try:
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("GITHUB_OUTPUT", None)
                    run_budget.begin_download_run(60)
                    download_apks._write_leg_outcome(None)
                recorded = json.loads(
                    Path("download-leg-outcome.json").read_text(encoding="utf-8")
                )
            finally:
                os.chdir(previous)
        self.assertIn("budget", recorded)
        self.assertTrue(recorded["budget"]["budget_active"])
        labels = [e["label"] for e in recorded["budget"]["entries"]]
        self.assertIn("leg_outcome", labels)


class _FakeResponse:
    def __init__(self, status_code, headers=None, content=b"", url="https://api.github.com/x"):
        self.status_code = status_code
        self.headers = headers or {}
        self.content = content
        self.url = url
        self.closed = False

    def close(self):
        self.closed = True


class _FakeSession:
    def __init__(self, response):
        self._response = response
        self.calls = 0

    def get(self, url, **kwargs):
        self.calls += 1
        return self._response


class RateLimitClassificationTests(unittest.TestCase):
    def _run_get(self, response):
        import src

        session = _FakeSession(response)
        with mock.patch.object(src, "session", session), mock.patch.object(
            src, "reset_http_session", return_value=session
        ):
            return session, utils.cf_aware_get("https://api.github.com/x")

    def test_403_with_retry_after_is_rate_limit_and_fails_fast(self):
        response = _FakeResponse(
            403, headers={"Retry-After": "30"}, content=b"rate limit exceeded"
        )
        session = _FakeSession(response)
        import src

        with mock.patch.object(src, "session", session), mock.patch.object(
            src, "reset_http_session", return_value=session
        ):
            with self.assertRaises(utils.RateLimitError) as caught:
                utils.cf_aware_get("https://api.github.com/x")
        self.assertEqual(session.calls, 1)  # no budget-burning retries
        self.assertEqual(caught.exception.retry_after, 30.0)
        # Still a BotProtectionError for existing provider failover.
        self.assertIsInstance(caught.exception, utils.BotProtectionError)

    def test_403_with_exhausted_rate_budget_is_rate_limit(self):
        response = _FakeResponse(403, headers={"X-RateLimit-Remaining": "0"})
        session = _FakeSession(response)
        import src

        with mock.patch.object(src, "session", session), mock.patch.object(
            src, "reset_http_session", return_value=session
        ):
            with self.assertRaises(utils.RateLimitError):
                utils.cf_aware_get("https://api.github.com/x")
        self.assertEqual(session.calls, 1)

    def test_plain_403_stays_bot_protection(self):
        response = _FakeResponse(403, headers={}, content=b"forbidden")
        session = _FakeSession(response)
        import src

        with mock.patch.object(src, "session", session), mock.patch.object(
            src, "reset_http_session", return_value=session
        ):
            with self.assertRaises(utils.BotProtectionError) as caught:
                utils.cf_aware_get("https://api.github.com/x")
        self.assertNotIsInstance(caught.exception, utils.RateLimitError)

    def test_detect_github_release_does_not_retry_rate_limits(self):
        class RateLimitExceededException(Exception):
            pass

        calls = {"count": 0}

        def fake_once(*args, **kwargs):
            calls["count"] += 1
            raise RateLimitExceededException("API rate limit exceeded")

        with mock.patch.object(
            utils, "_detect_github_release_once", side_effect=fake_once
        ), mock.patch("time.sleep") as sleep:
            with self.assertRaises(RateLimitExceededException):
                utils.detect_github_release("user", "repo", "latest")
        self.assertEqual(calls["count"], 1)
        sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
