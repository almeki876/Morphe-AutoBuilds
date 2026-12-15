"""Error-mechanism tests: errors must surface where they happen.

Background (run 48503848673 and the tripwire's own silent deaths):
provider failures used to be converted into warnings / bare return
values along the chain and were only recorded as failures at the
very last step ("Resolve Download Result"), whose own output was a
generic sentence with none of the root reasons in it; and the
tripwire monitor swallowed its own GitHub API errors, dying five
polls in a row with no reason in the log, no alert and no abort.

These tests exercise the REAL mechanisms -- ``download_platform``'s
candidate walk, ``download_with_fallback_chain``'s aggregation,
``resolve_download_result.main`` (the step whose exit code fails the
job) and ``tripwire_monitor.monitor``.  The only doubles are the
leaf boundaries the existing suites also double: the provider
module itself (the external actor whose failure is being tested),
the raw file fetch, and the gh callable injected into the monitor.
Nothing that records, aggregates or surfaces errors is replaced.

Discrimination: on the pre-fix tree the resolve-step and tripwire
surfacing tests fail (generic final output / silent discard); the
point-of-failure tests pin behaviour that must not regress.
"""

from __future__ import annotations

import io
import logging
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

import yaml

from scripts import resolve_download_result
from scripts import tripwire_monitor as tw
from src import downloader
from src.versioning import VersionCandidate

ROOT = Path(__file__).resolve().parents[1]
PROVIDER_ROOT_TEXT = "ROOTCAUSE-PROVIDER-7f3a connection reset by peer"
API_ROOT_TEXT = "ROOTCAUSE-GHAPI-9c1e gh api returned 502"


def _failing_provider_module():
    module = mock.Mock()

    def resolver(candidate, app_name, config):
        raise ConnectionError(PROVIDER_ROOT_TEXT)

    module.get_download_link_for_candidate = resolver
    return module


def _run_failing_platform():
    """Run the real download_platform against one failing provider."""
    config = {"name": "err-app", "package": "com.example.err", "cache": False}
    patches = (
        mock.patch(
            "src.downloader.providers.load_config", return_value=config
        ),
        mock.patch.dict(
            "src.downloader.providers.MODULES",
            {"errprov": _failing_provider_module()},
        ),
        mock.patch("src.downloader.apk_cache.is_valid_apk_archive", return_value=True),
        mock.patch("src.downloader.apk_identity.validate_identity"),
        mock.patch(
            "src.downloader.apk_validation.validate_required_abi",
            return_value=frozenset(),
        ),
        mock.patch("src.downloader.provenance.record"),
    )
    for patcher in patches:
        patcher.start()
    try:
        with unittest.TestCase().assertLogs(level="WARNING") as captured:
            result = downloader.download_platform(
                "err-app",
                "errprov",
                "cli.jar",
                "patches.rvp",
                "arm64-v8a",
                version_candidates=[VersionCandidate(name="1.0")],
            )
    finally:
        for patcher in reversed(patches):
            patcher.stop()
    return result, [record.getMessage() for record in captured.records]


class ProviderPointOfFailureTests(unittest.TestCase):
    """(a) A provider error is recorded, with its reason, at the
    point where it fails -- not invented later by a final step."""

    def test_provider_error_logged_at_failure_point_with_reason(self) -> None:
        result, messages = _run_failing_platform()
        self.assertIsNone(result.filepath)
        # The failure-point log record names the provider, the
        # exception type and the root reason text.
        self.assertTrue(
            any(
                "errprov" in message
                and "ConnectionError" in message
                and PROVIDER_ROOT_TEXT in message
                for message in messages
            ),
            f"no failure-point record carried the root reason: {messages}",
        )

    def test_provider_reason_carried_on_result_not_bare_none(self) -> None:
        result, _messages = _run_failing_platform()
        # (c) at this layer: the structured result keeps the root
        # exception type + text, so downstream steps never have to
        # guess why the provider produced nothing.
        self.assertIsNotNone(result.reason)
        self.assertIn("ConnectionError", result.reason)
        self.assertIn(PROVIDER_ROOT_TEXT, result.reason)
        self.assertEqual(result.code, "APK_DOWNLOAD_FAILED")

    def test_reason_reaches_job_failure_output(self) -> None:
        # Chain the real mechanisms: the lines download_platform
        # logged at the failure point are what run_logged persists
        # into download-primary.log; the final "Resolve Download
        # Result" step (the step whose exit code fails the job) must
        # surface that root reason in its own failure output.
        _result, messages = _run_failing_platform()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            primary_log = "\n".join(messages) + (
                "\n❌ download_error_code=APK_DOWNLOAD_FAILED\n"
            )
            (root / "download-primary.log").write_text(
                primary_log, encoding="utf-8"
            )
            stderr = io.StringIO()
            previous = os.getcwd()
            os.chdir(root)
            try:
                with mock.patch.dict(
                    os.environ,
                    {
                        "PRIMARY_OUTCOME": "failure",
                        "JAPAN_OUTCOME": "failure",
                        "PROVIDER_RESCUE_OUTCOME": "failure",
                    },
                ), redirect_stderr(stderr):
                    exit_code = resolve_download_result.main()
            finally:
                os.chdir(previous)
        self.assertEqual(exit_code, 1)
        self.assertIn(PROVIDER_ROOT_TEXT, stderr.getvalue())
        self.assertIn(
            "download_error_code=APK_DOWNLOAD_FAILED", stderr.getvalue()
        )


class TripwireSurfacingTests(unittest.TestCase):
    """(b) The tripwire must not silently discard its own API
    errors; a gave-up verdict surfaces loudly (warning, reaudit2)
    with its root cause, without failing the watched build."""

    def test_poll_errors_surface_root_cause_and_give_up_loudly(self) -> None:
        def boom(_argv):
            raise RuntimeError(API_ROOT_TEXT)

        logs: list[str] = []
        # Poll errors now give up only after spanning
        # MAX_POLL_ERROR_SECONDS (rate-limit window), so the fake
        # clock must advance; a frozen clock would loop forever.
        now = [0.0]

        def advance(_seconds: float) -> None:
            now[0] += 1000.0

        code = tw.monitor(
            "123",
            "owner/repo",
            gh_call=boom,
            poll_seconds=0.0,
            max_seconds=10_000.0,
            sleep_fn=advance,
            clock_fn=lambda: now[0],
            log=logs.append,
        )
        # monitor() still distinguishes gave-up from clean;
        # main() maps it to a warning exit so the build result is
        # unaffected (reaudit2, covered in test_reaudit2_fix_b).
        self.assertEqual(code, tw.EXIT_GAVE_UP)
        self.assertNotEqual(code, 0)
        # Every poll failure kept its root reason...
        self.assertTrue(
            all(API_ROOT_TEXT in line for line in logs if "poll failed" in line),
            f"poll lines lost the root cause: {logs}",
        )
        # ...and the FINAL verdict line itself carries the root
        # cause as a workflow-visible warning annotation, so the
        # reason survives in the run's annotations, not only
        # mid-log -- without failing the watched build.
        self.assertIn(API_ROOT_TEXT, logs[-1])
        self.assertTrue(
            any(
                line.startswith("::warning::") and API_ROOT_TEXT in line
                for line in logs
            ),
            f"no ::warning:: line carried the root cause: {logs}",
        )

    def test_signal_trip_write_failure_is_not_silent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            # A directory as $GITHUB_OUTPUT: opening it for append
            # raises OSError, which used to be swallowed whole.
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                tw.signal_trip(directory, directory, "123")
        self.assertIn("tripwire", stderr.getvalue())
        self.assertIn("GITHUB_OUTPUT", stderr.getvalue())

    def test_mark_cancel_failed_write_failure_is_not_silent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            blocker = Path(directory) / "blocker"
            blocker.write_text("not a directory", encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                tw.mark_cancel_failed(str(blocker), "123", "SIG")
        self.assertIn("tripwire", stderr.getvalue())
        self.assertIn("cancel", stderr.getvalue())

    def test_workflow_tripwire_step_is_not_continue_on_error(self) -> None:
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        )
        steps = workflow["jobs"]["tripwire"]["steps"]
        monitor_steps = [
            step
            for step in steps
            if "tripwire_monitor.py" in str(step.get("run") or "")
        ]
        self.assertEqual(len(monitor_steps), 1)
        # If this step were continue-on-error, a gave-up monitor
        # (exit 3) would still leave the job green -- the failure
        # would not be reported as a failure.
        self.assertNotEqual(monitor_steps[0].get("continue-on-error"), True)


class RootExceptionTextTests(unittest.TestCase):
    """(c) A failed step's output contains the root exception text."""

    def test_fallback_chain_aggregates_every_root_exception(self) -> None:
        with mock.patch.object(
            downloader,
            "download_with_justapk",
            side_effect=ValueError("ROOTCAUSE-JUSTAPK-1a"),
        ), mock.patch.object(
            downloader,
            "download_with_apkeep",
            side_effect=RuntimeError("ROOTCAUSE-APKEEP-2b"),
        ), mock.patch.object(
            downloader,
            "download_from_fdroid_archive",
            side_effect=OSError("ROOTCAUSE-FDROID-3c"),
        ):
            with self.assertRaises(RuntimeError) as raised:
                downloader.download_with_fallback_chain(
                    "com.example.err", "1.0", Path(".")
                )
        text = str(raised.exception)
        self.assertIn("ValueError: ROOTCAUSE-JUSTAPK-1a", text)
        self.assertIn("RuntimeError: ROOTCAUSE-APKEEP-2b", text)
        self.assertIn("OSError: ROOTCAUSE-FDROID-3c", text)

    def test_resolve_step_failure_output_contains_root_exception(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "download-provider-rescue.log").write_text(
                "Traceback (most recent call last):\n"
                '  File "scripts/download_apks.py", line 1, in <module>\n'
                "ValueError: ROOTCAUSE-RESCUE-5d apk manifest unreadable\n",
                encoding="utf-8",
            )
            stderr = io.StringIO()
            previous = os.getcwd()
            os.chdir(root)
            try:
                with mock.patch.dict(
                    os.environ,
                    {
                        "PRIMARY_OUTCOME": "failure",
                        "JAPAN_OUTCOME": "failure",
                        "PROVIDER_RESCUE_OUTCOME": "failure",
                    },
                ), redirect_stderr(stderr):
                    exit_code = resolve_download_result.main()
            finally:
                os.chdir(previous)
        self.assertEqual(exit_code, 1)
        self.assertIn("ROOTCAUSE-RESCUE-5d", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
