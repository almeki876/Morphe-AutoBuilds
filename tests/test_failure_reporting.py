import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts.report_build_failure import (
    _close_related,
    _feature_failures,
    _hypothesis,
    _issue_number,
    _open_issues,
)


class FailureReportingTests(unittest.TestCase):
    def setUp(self) -> None:
        cache = patch("scripts.report_build_failure._OPEN_ISSUES_CACHE", None)
        cache.start()
        self.addCleanup(cache.stop)

    @patch("scripts.report_build_failure.subprocess.run")
    def test_issue_lookup_reuses_a_single_open_issue_snapshot(self, run) -> None:
        run.return_value.stdout = json.dumps(
            [{"number": 123, "title": "[Build Failure] app", "body": "details"}]
        )
        self.assertEqual(len(_open_issues()), 1)
        self.assertEqual(_issue_number("[Build Failure] app"), "123")
        run.assert_called_once()
        self.assertEqual(
            run.call_args.args[0],
            [
                "gh", "issue", "list", "--state", "open", "--limit", "5000",
                "--json", "number,title,body",
            ],
        )

    @patch("scripts.report_build_failure.subprocess.run")
    def test_issue_list_failure_does_not_fail_build_reporting(self, run) -> None:
        run.side_effect = subprocess.CalledProcessError(
            1,
            ["gh", "issue", "list"],
            stderr="GitHub API temporarily unavailable",
        )
        output = io.StringIO()

        with redirect_stderr(output):
            _close_related(
                "[Feature Failure]",
                "youtube",
                "morphe",
                "Resolved by a successful build.",
            )

        # _open_issues degrades to an empty snapshot with a warning, so
        # reporting continues instead of failing every app at once.
        self.assertIn("could not list open issues", output.getvalue())
        self.assertIn("GitHub API temporarily unavailable", output.getvalue())
        self.assertEqual(_open_issues(), [])
        run.assert_called_once()

    @patch("scripts.report_build_failure.subprocess.run")
    def test_related_issue_closure_uses_cached_body_without_extra_view(self, run) -> None:
        issues = [
            {
                "number": number,
                "title": f"[Feature Failure] youtube - source - v1 - Patch {number}",
                "body": "- **App:** `youtube`\n- **Patch source:** `source`\n",
            }
            for number in (123, 124)
        ]
        run.side_effect = [
            subprocess.CompletedProcess(
                ["gh", "issue", "list"], 0, stdout=json.dumps(issues), stderr=""
            ),
            subprocess.CompletedProcess(
                ["gh", "issue", "close"], 0, stdout="", stderr=""
            ),
            subprocess.CompletedProcess(
                ["gh", "issue", "close"], 0, stdout="", stderr=""
            ),
        ]

        _close_related(
            "[Feature Failure]", "youtube", "source", "Resolved by a successful build."
        )

        self.assertEqual(run.call_count, 3)
        self.assertEqual(
            [call.args[0][3] for call in run.call_args_list[1:]],
            ["123", "124"],
        )

    def test_failure_summary_reads_colonless_error_line(self) -> None:
        from scripts.report_build_failure import _failure_summary

        log = "INFO trying things\nERROR could not download or validate APK for x"
        self.assertEqual(
            _failure_summary(log), "could not download or validate APK for x"
        )

    def test_failure_summary_reads_severe_line(self) -> None:
        from scripts.report_build_failure import _failure_summary

        log = "INFO starting\nSEVERE: PatchException: boom happened"
        self.assertEqual(_failure_summary(log), "PatchException: boom happened")

    def test_failure_title_prefers_recorded_status_fields(self) -> None:
        from scripts.report_build_failure import _failure_title

        status = {
            "app": "discord",
            "source": "venus",
            "phase": "Download",
            "version": "351.11 - Stable",
            "error_summary": "provider returned no download link",
            "log": "ERROR something else entirely",
        }
        with patch("scripts.report_build_failure._report", return_value={}):
            title = _failure_title(status, Path("."))
        self.assertIn("v351.11 - Stable", title)
        self.assertIn("provider returned no download link", title)

    def test_error_lines_keep_head_and_tail(self) -> None:
        from scripts import record_download_status

        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "download.log"
            lines = [f"ERROR failure number {index}" for index in range(100)]
            log.write_text("\n".join(lines), encoding="utf-8")
            found = record_download_status.error_lines(log, limit=10)
        self.assertEqual(len(found), 11)  # 5 head + marker + 5 tail
        self.assertIn("number 0", found[0])
        self.assertIn("omitted", found[5])
        self.assertIn("number 99", found[-1])

    def test_failure_fields_extracted_from_download_log(self) -> None:
        from scripts import record_download_status

        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "download.log"
            log.write_text(
                "INFO 🔍 apkpure: trying compatible version 4.3.2360 for windscribe-vpn\n"
                "ERROR ❌ apkpure: exhausted candidates\n"
                "ERROR could not download or validate APK for windscribe-vpn from any provider\n",
                encoding="utf-8",
            )
            fields = record_download_status.failure_fields(log)
        self.assertEqual(fields["version"], "4.3.2360")
        self.assertEqual(
            fields["error_summary"],
            "could not download or validate APK for windscribe-vpn from any provider",
        )

    def test_main_counts_cancelled_phases(self) -> None:
        import sys
        from scripts import report_build_failure

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app-src-download.txt").write_text(
                "app=app\nsource=src\nsource_name=src\nphase=Download\n"
                "status=failure\nrun=https://example.invalid/run\n",
                encoding="utf-8",
            )
            (root / "app2-src-build.txt").write_text(
                "app=app2\nsource=src\nphase=Build\nstatus=cancelled\n",
                encoding="utf-8",
            )
            output = io.StringIO()
            argv = [
                "report_build_failure.py",
                "--directory", str(root),
                "--report-root", str(root),
                "--dry-run",
            ]
            with (
                patch.object(sys, "argv", argv),
                patch.object(report_build_failure, "DRY_RUN", False),
                # D-1: main() lists open issues via the real `gh`;
                # mock it like the snapshot test above (an empty
                # issue list — the same state the old code degraded
                # to when `gh` failed).
                patch(
                    "scripts.report_build_failure.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        [], 0, stdout="[]", stderr=""
                    ),
                ),
                redirect_stdout(output),
            ):
                report_build_failure.main()
        text = output.getvalue()
        self.assertIn("Processed 1 failed app phase(s)", text)
        self.assertIn("1 cancelled phase(s) were not reported", text)

    def test_fingerprint_failure_lists_preparation_alternatives(self) -> None:
        message = _hypothesis(
            "SEVERE: FAILED: Proton VPN Premium\n"
            "PatchException: Failed to match the fingerprint",
            "Patch",
        )
        self.assertIn("wrong APK variant", message)
        self.assertIn("incomplete split bundle", message)
        self.assertNotIn("likely does not match", message)

    def test_missing_native_library_reports_the_actual_input_problem(self) -> None:
        message = _hypothesis(
            "No lib/<abi>/libisvideoengine.so found in the APK.",
            "Patch",
        )
        self.assertIn("required native library is absent", message)
        self.assertIn("merged universal APK", message)

    def test_youtube_aggregate_branding_result_satisfies_formal_option_patches(self) -> None:
        report = {
            "app_name": "youtube",
            "source": "revanced-anddea",
            "applied_patches": ["Custom branding for YouTube"],
            "feature_failures": [
                {"name": "Custom branding icon for YouTube"},
                {"name": "Custom branding name for YouTube"},
                {"name": "Custom header for YouTube"},
            ],
        }
        self.assertEqual(_feature_failures(report), [])

    def test_youtube_music_aggregate_results_satisfy_observed_aliases(self) -> None:
        report = {
            "app_name": "youtube-music",
            "source": "revanced-anddea",
            "applied_patches": ["Custom branding for YouTube Music", "Theme"],
            "feature_failures": [
                {"name": "Custom branding icon for YouTube Music"},
                {"name": "Custom branding name for YouTube Music"},
                {"name": "Custom header for YouTube Music"},
                {"name": "Dark theme"},
            ],
        }
        self.assertEqual(_feature_failures(report), [])

    def test_aggregate_aliases_are_not_applied_to_unrelated_sources(self) -> None:
        failure = {"name": "Custom branding icon for YouTube"}
        report = {
            "app_name": "youtube",
            "source": "another-source",
            "applied_patches": ["Custom branding for YouTube"],
            "feature_failures": [failure],
        }
        self.assertEqual(_feature_failures(report), [failure])

    def test_alias_requires_the_aggregate_patch_to_be_actually_applied(self) -> None:
        failure = {"name": "Dark theme"}
        report = {
            "app_name": "youtube-music",
            "source": "revanced-anddea",
            "applied_patches": [],
            "feature_failures": [failure],
        }
        self.assertEqual(_feature_failures(report), [failure])

    def test_runtime_skipped_outcomes_are_report_only_for_issue_lifecycle(self) -> None:
        report = {
            "app_name": "duolingo",
            "source": "hoo-dles",
            "feature_failures": [
                {"name": "Enable debug mode", "reason": "[runtime-skipped-default] default"},
                {"name": "GmsCore support", "reason": "[runtime-skipped] MicroG"},
            ],
        }
        self.assertEqual(_feature_failures(report), [])

    def test_unsupported_and_failed_outcomes_remain_actionable(self) -> None:
        unsupported = {
            "name": "Example unsupported patch",
            "reason": "[unsupported] not supported in this APK version",
        }
        failed = {
            "name": "Example failed patch",
            "reason": "[failed] CLI reported patch application failure",
        }
        runtime = {
            "name": "Default-only patch",
            "reason": "[runtime-skipped-default] default",
        }
        report = {
            "app_name": "example",
            "source": "example-source",
            "feature_failures": [runtime, unsupported, failed],
        }
        self.assertEqual(_feature_failures(report), [unsupported, failed])


    def test_recommended_unsupported_patch_is_not_actionable(self) -> None:
        recommended = {
            "name": "Recommended upstream patch",
            "reason": "[unsupported] not supported in this APK version",
        }
        explicit = {
            "name": "Explicit patch",
            "reason": "[unsupported] not supported in this APK version",
        }
        report = {
            "app_name": "example",
            "source": "example-source",
            "requested_patches": ["Explicit patch"],
            "feature_failures": [recommended, explicit],
        }
        self.assertEqual(_feature_failures(report), [explicit])

    def test_required_patch_remains_actionable(self) -> None:
        required = {
            "name": "Required patch",
            "reason": "[unsupported] not supported in this APK version",
        }
        report = {
            "app_name": "example",
            "source": "example-source",
            "requested_patches": [],
            "required_patches": ["Required patch"],
            "feature_failures": [required],
        }
        self.assertEqual(_feature_failures(report), [required])


if __name__ == "__main__":
    unittest.main()
