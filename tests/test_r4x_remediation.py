"""Tests for the round-4 audit remediation (R4-X).

E4-01 (E): details-layout collect restores only origin/manifest
files from base-input assets, not the base APK bytes.
E4-03 (E): summarize_run_outcomes reconciles expected matrix legs
against recorded statuses; unrecorded legs feed the incident
thresholds.
W2-36 (C5-14): VirusTotal exclusion issues auto-close when the
pair is absent from the latest exclusions file.
W2-69 (C9-07 F1/F2): recurrence refreshes issue title/body;
feature issues dedup on body identity, not the versioned title.
W2-70 (C9-08 A1/A2): closing is cause-aware — no close on an
older version's success; feature issues close only when the
feature is positively accounted for.
W2-26 (C3-S8): base-APK cache orphan sidecars are pruned and
unparseable assets are accounted.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    close_resolved_build_issues as cleanup,
    draft_release,
    report_build_failure,
    summarize_run_outcomes,
    update_base_apk_cache,
)


class DetailsBaseInputFilterTests(unittest.TestCase):
    """E4-01: the details collect must not download base APK bytes."""

    def _collect(self, layout: str) -> dict:
        names = [
            draft_release.transfer_asset_name(
                draft_release.KIND_BASE_INPUT, "appx", "srcx", "base.apk"
            ),
            draft_release.transfer_asset_name(
                draft_release.KIND_BASE_INPUT, "appx", "srcx", "origin.json"
            ),
            draft_release.transfer_asset_name(
                draft_release.KIND_BASE_INPUT, "appx", "srcx", "manifest.json"
            ),
        ]
        downloaded: list[str] = []

        def fake_download(_tag, _repo, name, destination):
            downloaded.append(name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text("{}", encoding="utf-8")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                mock.patch.object(
                    draft_release, "list_asset_names", return_value=names
                ),
                mock.patch.object(
                    draft_release, "download_asset", side_effect=fake_download
                ),
                mock.patch.object(
                    draft_release,
                    "release_info",
                    return_value={"isDraft": True},
                ),
            ):
                collected = draft_release.collect_assets(
                    "2026.12.09.0000",
                    "owner/repo",
                    root,
                    only={"base-inputs"},
                    layout=layout,
                )
        return {"collected": collected, "downloaded": downloaded}

    def test_details_layout_skips_base_apk_bytes(self) -> None:
        result = self._collect("details")
        self.assertEqual(len(result["downloaded"]), 2)
        self.assertFalse(
            any(name.endswith("base.apk") for name in result["downloaded"])
        )
        self.assertEqual(len(result["collected"]["base-inputs"]), 2)

    def test_build_layout_still_restores_base_apk(self) -> None:
        result = self._collect("build")
        self.assertTrue(
            any(name.endswith("base.apk") for name in result["downloaded"])
        )


class UnrecordedLegsTests(unittest.TestCase):
    """E4-03: legs with no status record are reconciled + counted."""

    def _status(self, app: str, source: str = "src", **overrides) -> dict:
        base = {"app": app, "source": source, "phase": "Patch", "status": "success"}
        base.update(overrides)
        return base

    def test_unrecorded_legs_reported(self) -> None:
        expected = [(f"app{i}", "src") for i in range(4)]
        summary = summarize_run_outcomes.summarize(
            [self._status("app0")], expected
        )
        self.assertEqual(summary["expected_legs"], 4)
        self.assertEqual(summary["unrecorded_legs"], 3)
        self.assertEqual(
            {item["app"] for item in summary["unrecorded"]},
            {"app1", "app2", "app3"},
        )
        markdown = summarize_run_outcomes.render_markdown(summary)
        self.assertIn("Unrecorded legs", markdown)
        self.assertIn("app1", markdown)

    def test_unrecorded_legs_feed_cancellation_threshold(self) -> None:
        # No recorded failures or cancellations at all, but 10 of
        # 11 legs never uploaded a status: the run must still trip
        # the mass-cancellation incident.
        expected = [(f"app{i}", "src") for i in range(11)]
        summary = summarize_run_outcomes.summarize(
            [self._status("app0")], expected
        )
        self.assertTrue(summary["mass_failure"])

    def test_no_matrix_means_no_reconciliation(self) -> None:
        summary = summarize_run_outcomes.summarize([self._status("app0")])
        self.assertIsNone(summary["expected_legs"])
        self.assertEqual(summary["unrecorded_legs"], 0)

    def test_expected_legs_parser(self) -> None:
        matrix = json.dumps(
            [
                {"app_name": "a", "source": "s1"},
                {"app_name": "b", "source": "s2"},
                {"app_name": "", "source": "s3"},
                "junk",
            ]
        )
        self.assertEqual(
            summarize_run_outcomes._expected_legs(matrix),
            [("a", "s1"), ("b", "s2")],
        )
        self.assertIsNone(summarize_run_outcomes._expected_legs(""))
        self.assertIsNone(summarize_run_outcomes._expected_legs("not json"))


def _success_report(**overrides) -> dict:
    report = {
        "app_name": "appx",
        "source": "srcx",
        "source_name": "srcx",
        "status": "success",
        "version": "2.0.0",
        "failed_patches": [],
        "required_failures": [],
        "required_patches_satisfied": True,
    }
    report.update(overrides)
    return report


class VirusTotalExclusionCleanupTests(unittest.TestCase):
    """W2-36: exclusion issues close when the pair ships clean."""

    ISSUE = {
        "number": 55,
        "title": "[VirusTotal Exclusion] appx (srcx) - VirusTotal判定によりリリースから除外",
        "body": "※このIssueは自動的に作成されました。",
        "author": {"login": "github-actions[bot]"},
    }

    def test_matches_by_title_identity(self) -> None:
        self.assertTrue(cleanup._matches(self.ISSUE, _success_report()))
        self.assertFalse(
            cleanup._matches(self.ISSUE, _success_report(app_name="other"))
        )

    def test_resolved_only_when_absent_from_exclusions(self) -> None:
        self.assertTrue(
            cleanup._issue_resolved(
                self.ISSUE, _success_report(), exclusions=[], published=True
            )
        )
        self.assertFalse(
            cleanup._issue_resolved(
                self.ISSUE,
                _success_report(),
                exclusions=[{"app_name": "appx", "source": "srcx"}],
            )
        )

    def test_no_exclusions_file_means_no_close(self) -> None:
        self.assertFalse(
            cleanup._issue_resolved(
                self.ISSUE, _success_report(), exclusions=None
            )
        )

    def test_close_for_reports_uses_shipped_clean_comment(self) -> None:
        commands: list[list[str]] = []

        def fake_run(args, **_kwargs):
            commands.append(list(args))
            return subprocess.CompletedProcess(args, 0)

        with (
            mock.patch.object(
                cleanup, "_open_auto_issues", return_value=[self.ISSUE]
            ),
            mock.patch.object(cleanup.subprocess, "run", fake_run),
        ):
            closed = cleanup._close_for_reports(
                [_success_report()],
                "",
                exclusions=[],
                release_tag="2026.12.10.0000",
                published=True,
            )
        self.assertEqual(closed, 1)
        close_cmd = next(c for c in commands if c[:3] == ["gh", "issue", "close"])
        self.assertIn("shipped clean", close_cmd[-1])
        self.assertIn("2026.12.10.0000", close_cmd[-1])


class CauseAwareCloseTests(unittest.TestCase):
    """W2-70 A1/A2: closing must be cause-aware."""

    def test_build_failure_not_closed_by_older_version_success(self) -> None:
        issue = {
            "title": "[Build Failure] appx - srcx - Patch - v2.0.0 - boom",
            "body": (
                "- **App:** `appx`\n- **Patch source:** `srcx`\n"
                "- **Phase:** `Patch`\n"
                "- **Attempted APK version:** `2.0.0`\n"
            ),
        }
        self.assertFalse(
            cleanup._issue_resolved(issue, _success_report(version="1.0.0"))
        )
        self.assertTrue(
            cleanup._issue_resolved(issue, _success_report(version="2.1.0"))
        )

    def test_feature_not_closed_when_dropped_upstream(self) -> None:
        issue = {
            "title": "[Feature Failure] appx - srcx - Gone feature",
            "body": "- **Failed patch feature:** `Gone feature`\n",
        }
        report = _success_report(
            applied_patches=["Some other patch"],
            requested_patches=["Some other patch"],
            feature_failures=[],
        )
        self.assertFalse(cleanup._issue_resolved(issue, report))

    def test_feature_closed_when_applied(self) -> None:
        issue = {
            "title": "[Feature Failure] appx - srcx - Good feature",
            "body": "- **Failed patch feature:** `Good feature`\n",
        }
        report = _success_report(
            applied_patches=["Good feature"], feature_failures=[]
        )
        self.assertTrue(cleanup._issue_resolved(issue, report))

    def test_feature_closed_when_report_only_outcome(self) -> None:
        issue = {
            "title": "[Feature Failure] appx - srcx - Skip feature",
            "body": "- **Failed patch feature:** `Skip feature`\n",
        }
        report = _success_report(
            applied_patches=[],
            feature_failures=[
                {"name": "Skip feature", "reason": "[runtime-skipped] n/a"}
            ],
        )
        self.assertTrue(cleanup._issue_resolved(issue, report))

    def test_legacy_report_keeps_absence_rule(self) -> None:
        issue = {
            "title": "[Feature Failure] appx - srcx - Old feature",
            "body": "- **Failed patch feature:** `Old feature`\n",
        }
        self.assertTrue(cleanup._issue_resolved(issue, _success_report()))


class RecurrenceRefreshTests(unittest.TestCase):
    """W2-69 F1/F2: recurrence edits in place; feature dedup by body."""

    def setUp(self) -> None:
        self._previous_cache = report_build_failure._OPEN_ISSUES_CACHE
        self._previous_dry_run = report_build_failure.DRY_RUN
        report_build_failure.DRY_RUN = False
        self._cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)

    def tearDown(self) -> None:
        report_build_failure._OPEN_ISSUES_CACHE = self._previous_cache
        report_build_failure.DRY_RUN = self._previous_dry_run
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def test_publish_recurrence_edits_title_and_body(self) -> None:
        report_build_failure._OPEN_ISSUES_CACHE = [
            {"number": 9, "title": "Some failure", "body": "old body"}
        ]
        commands: list[list[str]] = []

        def fake_run(args, **_kwargs):
            commands.append(list(args))
            return subprocess.CompletedProcess(args, 0)

        with mock.patch.object(report_build_failure.subprocess, "run", fake_run):
            report_build_failure._publish("Some failure", "fresh body")
        verbs = [cmd[2] for cmd in commands]
        self.assertEqual(verbs, ["edit", "comment"])
        self.assertEqual(commands[0][3], "9")
        self.assertIn("fresh body", Path("build-failure-issue.md").read_text())

    def test_find_feature_issue_adopts_legacy_versioned_title(self) -> None:
        report_build_failure._OPEN_ISSUES_CACHE = [
            {
                "number": 12,
                "title": "[Feature Failure] appx - srcx - v1.2.3 - Cool feature",
                "body": (
                    "- **App:** `appx`\n- **Patch source:** `srcx`\n"
                    "- **Failed patch feature:** `Cool feature`\n"
                ),
            },
            {
                "number": 13,
                "title": "[Feature Failure] appx - srcx - v1.2.3 - Other feature",
                "body": (
                    "- **App:** `appx`\n- **Patch source:** `srcx`\n"
                    "- **Failed patch feature:** `Other feature`\n"
                ),
            },
        ]
        self.assertEqual(
            report_build_failure._find_feature_issue("appx", "srcx", "Cool feature"),
            "12",
        )
        self.assertIsNone(
            report_build_failure._find_feature_issue("appx", "srcx", "Missing")
        )


class DeconfiguredSweepTests(unittest.TestCase):
    """W2-69 F12: issues for de-configured apps close as not planned."""

    def test_issue_app_parsing(self) -> None:
        self.assertEqual(
            cleanup._issue_app(
                {"title": "[Build Failure] appx - srcx - x", "body": ""}
            ),
            "appx",
        )
        self.assertEqual(
            cleanup._issue_app(
                {
                    "title": "[VirusTotal Exclusion] appx (srcx) - x",
                    "body": "",
                }
            ),
            "appx",
        )
        self.assertEqual(
            cleanup._issue_app(
                {"title": "anything", "body": "- **App:** `bodyapp`\n"}
            ),
            "bodyapp",
        )


class CacheAccountingTests(unittest.TestCase):
    """W2-26: orphan sidecars and unaccounted cache assets."""

    def test_orphan_sidecars(self) -> None:
        names = {
            "pkg_1.0.apk",
            "pkg_1.0.apk.origin.json",
            "gone_2.0.apk.origin.json",
        }
        self.assertEqual(
            update_base_apk_cache.orphan_sidecars(names),
            ["gone_2.0.apk.origin.json"],
        )

    def test_unaccounted_assets(self) -> None:
        class Asset:
            def __init__(self, name, size):
                self.name = name
                self.size = size

        with mock.patch.object(
            update_base_apk_cache,
            "parse_asset_name",
            side_effect=lambda name: ("pkg", "1.0") if name.startswith("pkg_") else None,
        ):
            result = update_base_apk_cache.unaccounted_assets(
                [
                    Asset("pkg_1.0.apk", 10),
                    Asset("pkg_1.0.apk.origin.json", 1),
                    Asset("mystery.bin", 42),
                ]
            )
        self.assertEqual(result, [("mystery.bin", 42)])


if __name__ == "__main__":
    unittest.main()
