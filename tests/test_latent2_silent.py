"""Latent problem #2: 種別3/4 semantic review regression tests.

Pins the sites where the warning lost the exception reason, where a
debug-level log hid it under the INFO default, or where an empty
return silently changed the downstream outcome (duplicate issue
filing when the issue list could not be read).
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from scripts import merge_virustotal_reports
from scripts import persist_run_outcomes
from scripts import report_tool_download_failures
from scripts import summarize_run_outcomes
from src import aurora_play
from src import cache_policy


class ReasonInWarningTests(unittest.TestCase):
    def test_env_seconds_warning_includes_reason(self) -> None:
        with mock.patch.dict(os.environ, {"LATENT2_SECONDS": "abc"}):
            with self.assertLogs(level="WARNING") as captured:
                self.assertEqual(aurora_play._env_seconds("LATENT2_SECONDS", 5.0), 5.0)
        self.assertIn("could not convert", "\n".join(captured.output))

    def test_cache_policy_warning_includes_reason(self) -> None:
        draft = cache_policy.CacheDraft(
            key="k", tag="t", env_prefix="LATENT2", default_keep_versions=3
        )
        with mock.patch.dict(os.environ, {"LATENT2_KEEP_VERSIONS": "many"}):
            with self.assertLogs(level="WARNING") as captured:
                self.assertEqual(draft.keep_versions(), 3)
        self.assertIn("invalid literal", "\n".join(captured.output))

    def test_corrupt_history_line_warning_includes_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "history.jsonl"
            path.write_text('{"run_id": 1}\nnot json\n', encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                records = persist_run_outcomes._read_history(path)
        self.assertEqual(records, [{"run_id": 1}])
        self.assertIn("Expecting value", stderr.getvalue())

    def test_expected_legs_corrupt_matrix_warns(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertIsNone(summarize_run_outcomes._expected_legs("{broken"))
        self.assertIn("reconciliation is skipped", stderr.getvalue())

    def test_non_object_vt_chunk_warns(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "chunk.json").write_text("[1, 2]", encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                results, failures, _cache = (
                    merge_virustotal_reports.load_chunk_results(root)
                )
        # HQ2 #4: the broken chunk is recorded as a failure, not
        # silently dropped.
        self.assertEqual(results, [])
        self.assertEqual(len(failures), 1)
        self.assertIn("not a JSON object", failures[0])
        self.assertIn("expected a JSON object", stdout.getvalue())


class EmptyReturnOutcomeTests(unittest.TestCase):
    def test_issue_listing_failure_is_not_empty_list(self) -> None:
        failure = subprocess.CalledProcessError(1, ["gh"], stderr="boom")
        with (
            mock.patch.dict(os.environ, {"GITHUB_TOKEN": "token"}),
            mock.patch("subprocess.run", side_effect=failure),
        ):
            self.assertIsNone(report_tool_download_failures._get_issues())

    def test_main_files_nothing_when_listing_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            failures_file = root / "failures.json"
            failures_file.write_text(
                json.dumps({"broken": {"reasons": ["403"]}}), encoding="utf-8"
            )
            status_file = root / "status.json"
            status_file.write_text(json.dumps({"succeeded": {}}), encoding="utf-8")
            calls: list[list[str]] = []

            def fake_run(cmd, **_kwargs):
                calls.append(cmd)
                raise subprocess.CalledProcessError(1, cmd, stderr="boom")

            with (
                mock.patch.object(
                    report_tool_download_failures, "FAILURES_FILE", failures_file
                ),
                mock.patch.object(
                    report_tool_download_failures, "STATUS_FILE", status_file
                ),
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "token"}),
                mock.patch("subprocess.run", side_effect=fake_run),
            ):
                self.assertEqual(report_tool_download_failures.main(), 0)
        # Only the failed listing ran; no duplicate issue was created.
        self.assertEqual(len(calls), 1)
        self.assertIn("list", calls[0])

    def test_unreadable_issue_texts_skip_duplicate_comment(self) -> None:
        failure = subprocess.CalledProcessError(1, ["gh"], stderr="boom")
        with mock.patch("subprocess.run", side_effect=failure):
            self.assertIsNone(report_tool_download_failures._get_issue_texts("7"))
            self.assertTrue(
                report_tool_download_failures._already_reported("7", "body")
            )


if __name__ == "__main__":
    unittest.main()
