import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import close_resolved_build_issues as cleanup


class SourceMigrationIssueCleanupTests(unittest.TestCase):
    def test_migrated_universal_source_matches_existing_yuucho_issue(self):
        report = {
            "app_name": "yuucho-tsucho",
            "source": "rushiranpise-universal",
            "source_name": "rushiranpise-universal",
        }
        issue = {
            "title": (
                "[Feature Failure] yuucho-tsucho - rushiranpise - "
                "v21.0.0 - Hide ADB status"
            ),
            "body": "",
        }

        self.assertTrue(cleanup._matches(issue, report))


class BodyPrimaryMatchingTests(unittest.TestCase):
    def test_body_fields_match_even_when_title_summary_differs(self):
        # The title embeds a free-form summary whose wording shifts; the
        # structured body fields are the stable primary key.
        report = {
            "app_name": "windscribe-vpn",
            "source": "rushiranpise",
            "source_name": "rushiranpise",
        }
        issue = {
            "title": "[Build Failure] windscribe-vpn - rushiranpise - Download - vunknown - unspecified error",
            "body": (
                "# Build failure report\n\n"
                "- **App:** `windscribe-vpn`\n"
                "- **Patch source:** `rushiranpise`\n"
                "- **Phase:** `Download`\n"
            ),
        }
        self.assertTrue(cleanup._matches(issue, report))

    def test_body_fields_for_another_app_do_not_match(self):
        report = {
            "app_name": "windscribe-vpn",
            "source": "rushiranpise",
            "source_name": "rushiranpise",
        }
        issue = {
            "title": "[Build Failure] other - rushiranpise - Download - v1 - x",
            "body": "- **App:** `other`\n- **Patch source:** `rushiranpise`\n",
        }
        self.assertFalse(cleanup._matches(issue, report))


class ProbeRunCleanupTests(unittest.TestCase):
    def test_probe_reports_only_successful_jobs(self):
        matrix = json.dumps([
            {"app_name": "netflix", "source": "ajstrick81", "source_label": "ajstrick81"},
            {"app_name": "viber", "source": "rookie", "source_label": "rookie"},
        ])
        jobs = [
            {"name": "Build netflix with ajstrick81", "conclusion": "success"},
            {"name": "Build viber with rookie", "conclusion": "failure"},
        ]
        with mock.patch.object(cleanup, "_run_jobs", return_value=jobs):
            reports = cleanup._probe_reports(matrix, "o/r", "123")
        self.assertEqual([r["app_name"] for r in reports], ["netflix"])

    def test_probe_closes_only_download_phase_build_failures(self):
        report = {
            "app_name": "netflix",
            "source": "ajstrick81",
            "source_name": "ajstrick81",
            "status": "success",
        }
        issues = [
            {
                "number": 41,
                "title": "[Build Failure] netflix - ajstrick81 - Download - v13.0.1 - no link",
                "body": "- **App:** `netflix`\n- **Patch source:** `ajstrick81`\n",
            },
            {
                "number": 42,
                "title": "[Build Failure] netflix - ajstrick81 - Patch - v13.0.1 - boom",
                "body": "- **App:** `netflix`\n- **Patch source:** `ajstrick81`\n",
            },
        ]
        commands = []

        def fake_run(args, **_kwargs):
            commands.append(list(args))
            return subprocess.CompletedProcess(args, 0)

        with (
            mock.patch.object(cleanup, "_open_auto_issues", return_value=issues),
            mock.patch.object(cleanup.subprocess, "run", fake_run),
        ):
            closed = cleanup._close_for_reports([report], "", download_only=True)
        self.assertEqual(closed, 1)
        self.assertEqual(
            [cmd[3] for cmd in commands if cmd[:3] == ["gh", "issue", "close"]],
            ["41"],
        )


# The two classes below were module-level plain functions using
# pytest's `monkeypatch`/`tmp_path` fixtures; converted to TestCase
# methods (D-2/C8-03) so unittest discovery — the CI gate — collects
# them. Assertions are unchanged; fixtures are replaced by the
# equivalent mock.patch / TemporaryDirectory.
class OpenAutoIssuesLoginVariantTests(unittest.TestCase):
    def test_open_auto_issues_accepts_actions_bot_login_variants(self):
        issues = [
            {
                "number": 1314,
                "title": "[Feature Failure] youtube-music - revanced-anddea - v9.15.51 - Spoof signature",
                "body": "",
                "author": {"login": "app/github-actions"},
            },
            {
                "number": 1319,
                "title": "[Feature Failure] youtube-music - revanced-anddea - v9.15.51 - Spoof app version",
                "body": "",
                "author": {"login": "github-actions[bot]"},
            },
            {
                "number": 1300,
                "title": "[Feature Failure] youtube-music - revanced-anddea - v9.15.51 - Legacy bot form",
                "body": "",
                "author": {"login": "github-actions"},
            },
            {
                "number": 9999,
                "title": "[Feature Failure] youtube-music - revanced-anddea - v9.15.51 - Human report",
                "body": "",
                "author": {"login": "someone-else"},
            },
        ]

        def fake_run(args, **_kwargs):
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(issues), stderr="")

        with mock.patch.object(cleanup.subprocess, "run", fake_run):
            assert [issue["number"] for issue in cleanup._open_auto_issues()] == [1314, 1319, 1300]


class ReportOnlyFeatureCleanupTests(unittest.TestCase):
    def test_report_only_feature_closes_while_unsupported_stays_open(self):
        report = {
            "app_name": "youtube-music",
            "source": "revanced-anddea",
            "source_name": "revanced-anddea",
            "status": "success",
            "failed_patches": [],
            "required_failures": [],
            "required_patches_satisfied": True,
            "feature_failures": [
                {"name": "Spoof signature", "reason": "[runtime-skipped-default] default"},
                {"name": "Spoof app version", "reason": "[unsupported] not supported"},
            ],
        }
        issues = [
            {
                "number": 1314,
                "title": "[Feature Failure] youtube-music - revanced-anddea - v9.15.51 - Spoof signature",
                "body": "- **Failed patch feature:** `Spoof signature`\n",
            },
            {
                "number": 1319,
                "title": "[Feature Failure] youtube-music - revanced-anddea - v9.15.51 - Spoof app version",
                "body": "- **Failed patch feature:** `Spoof app version`\n",
            },
        ]
        commands = []

        def fake_run(args, **_kwargs):
            commands.append(list(args))
            return subprocess.CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            with (
                mock.patch.object(cleanup, "_load_reports", lambda _root: [report]),
                mock.patch.object(cleanup, "_open_auto_issues", lambda: issues),
                mock.patch.object(cleanup.subprocess, "run", fake_run),
            ):
                assert cleanup.close_resolved(tmp_path, "") == 1
                assert [cmd[3] for cmd in commands if cmd[:3] == ["gh", "issue", "close"]] == ["1314"]


class ScanFailureCloseTests(unittest.TestCase):
    def test_published_run_closes_generic_workflow_failure_issue(self):
        # #1687: the fallback issue promised auto-close after a
        # successful retry, but no path ever closed it.
        issues = [
            {"number": 1687, "title": "Automated APK build workflow failed"},
            {"number": 9, "title": "[Build Failure] x - y - Download"},
        ]
        commands = []

        def fake_run(args, **_kwargs):
            commands.append(list(args))
            if args[:3] == ["gh", "issue", "list"]:
                return subprocess.CompletedProcess(
                    args, 0, stdout=json.dumps(issues))
            return subprocess.CompletedProcess(args, 0, stdout="")

        with mock.patch.object(cleanup.subprocess, "run", fake_run):
            closed = cleanup._close_scan_failure_issue(
                "https://example.invalid/runs/1", 3,
                release_tag="2026.12.24.0859")
        self.assertEqual(closed, 1)
        closes = [c for c in commands if c[:3] == ["gh", "issue", "close"]]
        self.assertEqual([c[3] for c in closes], ["1687"])
        self.assertIn("scan-failure-recovered", closes[0][-1])


class ExcludedLegsIssueCleanupTests(unittest.TestCase):
    """A7: excluded-legs issues close only on later published assets."""

    ISSUE = {
        "number": 1739,
        "title": "Legs excluded from release 2026.12.26.1833: gboard/panta,slack/rushiranpise",
        "body": "These legs were excluded ... and must be re-run: gboard/panta,slack/rushiranpise",
        "author": {"login": "github-actions[bot]"},
    }
    ASSETS = {
        ("gboard", "panta"): "gboard-arm64-v8a-panta-v1.10.2.apk",
        ("slack", "rushiranpise"): "slack-arm64-v8a-rushiranpise-v1.0.apk",
    }

    def test_all_pairs_in_later_published_release_closes_with_evidence(self):
        basis = cleanup._excluded_issue_evidence(
            self.ISSUE, release_tag="2026.12.26.2313",
            published_assets=self.ASSETS,
        )
        self.assertIsNotNone(basis)
        self.assertIn("gboard-arm64-v8a-panta-v1.10.2.apk", basis)

    def test_partial_or_wrong_source_assets_do_not_close(self):
        partial = {("gboard", "panta"): self.ASSETS[("gboard", "panta")]}
        self.assertIsNone(cleanup._excluded_issue_evidence(
            self.ISSUE, release_tag="2026.12.26.2313", published_assets=partial))
        wrong_source = dict(self.ASSETS)
        wrong_source[("slack", "other")] = wrong_source.pop(("slack", "rushiranpise"))
        self.assertIsNone(cleanup._excluded_issue_evidence(
            self.ISSUE, release_tag="2026.12.26.2313", published_assets=wrong_source))

    def test_same_or_earlier_release_and_draft_do_not_close(self):
        for tag in ("2026.12.26.1833", "2026.12.25.1000"):
            self.assertIsNone(cleanup._excluded_issue_evidence(
                self.ISSUE, release_tag=tag, published_assets=self.ASSETS))
        # Draft / lookup failure surfaces as published_assets=None.
        self.assertIsNone(cleanup._excluded_issue_evidence(
            self.ISSUE, release_tag="2026.12.26.2313", published_assets=None))

    def test_unparseable_issue_never_closes(self):
        issue = dict(self.ISSUE, title=(
            "Legs excluded from release 2026.12.26.1833: all legs (no APKs collected)"))
        self.assertIsNone(cleanup._excluded_issue_evidence(
            issue, release_tag="2026.12.26.2313", published_assets=self.ASSETS))

    def test_close_flow_posts_evidence_comment(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            if args[:3] == ["gh", "issue", "list"]:
                return subprocess.CompletedProcess(
                    args, 0, stdout=json.dumps([self.ISSUE]))
            return subprocess.CompletedProcess(args, 0, stdout="")

        with mock.patch.object(cleanup.subprocess, "run", side_effect=fake_run):
            closed = cleanup._close_excluded_legs_issues(
                "https://example.invalid/run/1",
                release_tag="2026.12.26.2313",
                published_assets=self.ASSETS,
            )
        self.assertEqual(closed, 1)
        close_call = next(c for c in calls if c[:3] == ["gh", "issue", "close"])
        self.assertIn("excluded-legs-published", close_call[-1])
