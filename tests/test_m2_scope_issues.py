"""M2-C remediation tests: AO2-WF-01 JSON scope parsing, AO2-WF-02 scan-failure issue."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts import report_build_failure, update_patch_bundle_cache


class SplitEnvListTests(unittest.TestCase):
    def test_json_array_single_app(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list('["duolingo"]'),
            ["duolingo"],
        )

    def test_json_array_two_apps(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list('["duolingo", "github"]'),
            ["duolingo", "github"],
        )

    def test_json_empty_array_means_no_scope(self) -> None:
        self.assertEqual(update_patch_bundle_cache._split_env_list("[]"), [])

    def test_json_array_with_spaces(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list('["duolingo" , "github" ]'),
            ["duolingo", "github"],
        )

    def test_comma_form_still_works(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list("a, b"),
            ["a", "b"],
        )
        self.assertEqual(
            update_patch_bundle_cache._split_env_list("duolingo,github"),
            ["duolingo", "github"],
        )

    def test_bare_app_name_is_a_single_item(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list("duolingo"),
            ["duolingo"],
        )

    def test_invalid_json_falls_back_to_comma_split_without_crashing(self) -> None:
        # Unterminated JSON array: never a crash, comma-split fallback.
        self.assertEqual(
            update_patch_bundle_cache._split_env_list('["duolingo"'),
            ['["duolingo"'],
        )
        self.assertEqual(
            update_patch_bundle_cache._split_env_list("[duolingo"),
            ["[duolingo"],
        )

    def test_empty_and_blank_values(self) -> None:
        self.assertEqual(update_patch_bundle_cache._split_env_list(""), [])
        self.assertEqual(update_patch_bundle_cache._split_env_list("   "), [])


class DetermineRequiredSourcesJsonScopeTests(unittest.TestCase):
    def _write_patch_config(self, directory: Path) -> Path:
        config = {
            "patch_list": [
                {"app_name": "duolingo", "source": "hoo-dles", "enabled": True},
                {"app_name": "twitch-android-tv", "source": "ajstrick81", "enabled": True},
                {"app_name": "some-app", "source": "morphe", "enabled": True},
            ]
        }
        path = directory / "my-patch-config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return path

    def test_json_apk_scope_resolves_to_the_apps_source(self) -> None:
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, apps = update_patch_bundle_cache.determine_required_sources(
                    configured, {"APK_UPDATED_APPS": '["duolingo"]'}
                )
        self.assertEqual(required, ["hoo-dles"])
        self.assertEqual(apps, {"hoo-dles": ["duolingo"]})

    def test_json_apk_scope_with_two_apps(self) -> None:
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, _ = update_patch_bundle_cache.determine_required_sources(
                    configured,
                    {"APK_UPDATED_APPS": '["duolingo", "twitch-android-tv"]'},
                )
        self.assertEqual(required, ["ajstrick81", "hoo-dles"])

    def test_empty_json_apk_scope_alone_keeps_all_configured(self) -> None:
        # '[]' means "no APK scope", NOT an error: with no other scope
        # set, the historical all-configured behaviour stands.
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, _ = update_patch_bundle_cache.determine_required_sources(
                    configured, {"APK_UPDATED_APPS": "[]"}
                )
        self.assertEqual(required, configured)

    def test_empty_json_apk_scope_plus_comma_app_scope(self) -> None:
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, _ = update_patch_bundle_cache.determine_required_sources(
                    configured,
                    {
                        "APK_UPDATED_APPS": "[]",
                        "UPDATED_APPS": "twitch-android-tv",
                    },
                )
        self.assertEqual(required, ["ajstrick81"])

    def test_json_apk_scope_combines_with_direct_source_scope(self) -> None:
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, _ = update_patch_bundle_cache.determine_required_sources(
                    configured,
                    {
                        "APK_UPDATED_APPS": '["duolingo"]',
                        "UPDATED_SOURCES": "ajstrick81",
                    },
                )
        self.assertEqual(required, ["ajstrick81", "hoo-dles"])


class ScanFailureModeTests(unittest.TestCase):
    RUN_URL = "https://github.com/o/r/actions/runs/123"

    def setUp(self) -> None:
        cache = patch("scripts.report_build_failure._OPEN_ISSUES_CACHE", None)
        cache.start()
        self.addCleanup(cache.stop)
        self._old_cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        os.chdir(self._tmp.name)
        self.addCleanup(os.chdir, self._old_cwd)

    def _gh_list(self, issues: list[dict]) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(
            ["gh", "issue", "list"], 0, stdout=json.dumps(issues), stderr=""
        )

    def _run_main(self, argv: list[str], env: dict[str, str] | None = None):
        output = io.StringIO()
        errors = io.StringIO()
        with (
            patch.object(sys, "argv", ["report_build_failure.py", *argv]),
            patch.dict(os.environ, env or {}, clear=False),
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            code = report_build_failure.main()
        return code, output.getvalue(), errors.getvalue()

    @patch("scripts.report_build_failure.subprocess.run")
    def test_scan_failed_files_generic_issue(self, run) -> None:
        run.side_effect = [
            self._gh_list([]),
            subprocess.CompletedProcess(["gh", "label", "create"], 0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                ["gh", "issue", "create"], 0,
                stdout="https://github.com/o/r/issues/42\n", stderr="",
            ),
        ]
        code, text, _ = self._run_main(
            [
                "--scan-result", "failure",
                "--run-url", self.RUN_URL,
                "--directory", ".",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(run.call_count, 3)
        create = run.call_args_list[2].args[0]
        self.assertEqual(create[1], "issue")
        self.assertEqual(create[2], "create")
        self.assertIn("Automated APK build workflow failed", create)
        self.assertIn("bug", create)
        body = Path("build-failure-issue.md").read_text(encoding="utf-8")
        self.assertIn("scan-final-apks", body)
        self.assertIn(self.RUN_URL, body)
        self.assertIn("no per-app build failure was recorded", body)
        self.assertIn("Created issue", text)

    @patch("scripts.report_build_failure.subprocess.run")
    def test_scan_success_is_noop(self, run) -> None:
        code, text, _ = self._run_main(
            ["--scan-result", "success", "--run-url", self.RUN_URL, "--directory", "."]
        )
        self.assertEqual(code, 0)
        run.assert_not_called()
        self.assertIn("no scan-failure issue to file", text)
        self.assertFalse(Path("build-failure-issue.md").exists())

    @patch("scripts.report_build_failure.subprocess.run")
    def test_scan_skipped_is_noop(self, run) -> None:
        code, text, _ = self._run_main(
            ["--scan-result", "skipped", "--run-url", self.RUN_URL, "--directory", "."]
        )
        self.assertEqual(code, 0)
        run.assert_not_called()
        self.assertIn("no scan-failure issue to file", text)

    @patch("scripts.report_build_failure.subprocess.run")
    def test_scan_cancelled_is_noop(self, run) -> None:
        code, _, _ = self._run_main(
            ["--scan-result", "cancelled", "--run-url", self.RUN_URL, "--directory", "."]
        )
        self.assertEqual(code, 0)
        run.assert_not_called()

    @patch("scripts.report_build_failure.subprocess.run")
    def test_scan_failure_dedup_comments_existing_issue(self, run) -> None:
        # W2-69/C9-07 F1 contract: a recurrence now refreshes the
        # existing issue's title/body (gh issue edit) and then
        # comments; comment-only updates kept the first occurrence's
        # facts forever.
        existing = [
            {
                "number": 7,
                "title": "Automated APK build workflow failed",
                "body": "# Automated APK Build Failure Report",
            }
        ]
        run.side_effect = [
            self._gh_list(existing),
            subprocess.CompletedProcess(["gh", "issue", "edit"], 0, stdout="", stderr=""),
            subprocess.CompletedProcess(["gh", "issue", "comment"], 0, stdout="", stderr=""),
        ]
        code, text, _ = self._run_main(
            ["--scan-result", "failure", "--run-url", self.RUN_URL, "--directory", "."]
        )
        self.assertEqual(code, 0)
        self.assertEqual(run.call_count, 3)
        edit = run.call_args_list[1].args[0]
        self.assertEqual(edit[:3], ["gh", "issue", "edit"])
        self.assertEqual(edit[3], "7")
        comment = run.call_args_list[2].args[0]
        self.assertEqual(comment[:3], ["gh", "issue", "comment"])
        self.assertEqual(comment[3], "7")
        self.assertIn("Updated existing issue #7", text)

    @patch("scripts.report_build_failure.subprocess.run")
    def test_scan_result_read_from_env(self, run) -> None:
        run.side_effect = [
            self._gh_list([]),
            subprocess.CompletedProcess(["gh", "label", "create"], 0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                ["gh", "issue", "create"], 0,
                stdout="https://github.com/o/r/issues/42\n", stderr="",
            ),
        ]
        code, _, _ = self._run_main(
            ["--directory", "."],
            env={"FINAL_VT_RESULT": "failure", "RUN_URL": self.RUN_URL},
        )
        self.assertEqual(code, 0)
        self.assertEqual(run.call_count, 3)
        body = Path("build-failure-issue.md").read_text(encoding="utf-8")
        self.assertIn(self.RUN_URL, body)

    @patch("scripts.report_build_failure.subprocess.run")
    def test_scan_failure_gh_error_warns_and_exits_zero(self, run) -> None:
        run.side_effect = [
            self._gh_list([]),
            subprocess.CompletedProcess(["gh", "label", "create"], 0, stdout="", stderr=""),
            subprocess.CalledProcessError(1, ["gh", "issue", "create"], stderr="API down"),
            subprocess.CalledProcessError(1, ["gh", "issue", "create"], stderr="API down"),
        ]
        code, _, errors = self._run_main(
            ["--scan-result", "failure", "--run-url", self.RUN_URL, "--directory", "."]
        )
        self.assertEqual(code, 0)
        self.assertIn("could not file the scan-failure issue", errors)


if __name__ == "__main__":
    unittest.main()
