import json
import subprocess
import unittest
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


def test_open_auto_issues_accepts_actions_bot_login_variants(monkeypatch):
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

    monkeypatch.setattr(cleanup.subprocess, "run", fake_run)

    assert [issue["number"] for issue in cleanup._open_auto_issues()] == [1314, 1319, 1300]


def test_report_only_feature_closes_while_unsupported_stays_open(monkeypatch, tmp_path):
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

    monkeypatch.setattr(cleanup, "_load_reports", lambda _root: [report])
    monkeypatch.setattr(cleanup, "_open_auto_issues", lambda: issues)

    def fake_run(args, **_kwargs):
        commands.append(list(args))
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(cleanup.subprocess, "run", fake_run)

    assert cleanup.close_resolved(tmp_path, "") == 1
    assert [cmd[3] for cmd in commands if cmd[:3] == ["gh", "issue", "close"]] == ["1314"]
