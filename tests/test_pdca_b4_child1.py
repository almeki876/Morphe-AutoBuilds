"""PDCA batch 4 child 1: P-11, P-59, P-84 silent-green fixes.

P-11: patch-source fetch failures, missing releases, and invalid source
files must surface as health outputs and a non-zero exit, without losing
the detected updates the caller still has to dispatch.
P-59: an empty matrix after targets were requested must fail.
P-84: auto-closing issues requires a recorded evidence basis.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_upstream_sources as upstream
from scripts import close_resolved_build_issues as cleanup


def _source(name: str, ref: str = "latest") -> dict:
    return {
        "name": name,
        "owner": "owner",
        "repo": name,
        "ref": ref,
        "gitlab": False,
    }


class UpstreamHealthTests(unittest.TestCase):
    def _run_main(self, sources, resolve, state=None, invalid=()):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_file = root / "last-tags.json"
            state_file.write_text(json.dumps(state or {}), encoding="utf-8")
            output_file = root / "github-output.txt"
            health_file = root / "health.md"
            env = {
                "GITHUB_OUTPUT": str(output_file),
                "UPSTREAM_SOURCE_HEALTH_FILE": str(health_file),
            }
            with (
                mock.patch.object(upstream, "STATE_FILE", state_file),
                mock.patch.object(
                    upstream,
                    "iter_sources_with_errors",
                    return_value=(sources, list(invalid)),
                    create=True,
                ),
                mock.patch.object(upstream, "iter_sources", return_value=sources),
                mock.patch.object(upstream, "resolve_source_tag", side_effect=resolve),
                mock.patch.dict(os.environ, env),
            ):
                rc = upstream.main()
            outputs = {}
            if output_file.exists():
                for line in output_file.read_text(encoding="utf-8").splitlines():
                    key, _, value = line.partition("=")
                    outputs[key] = value
            health = health_file.read_text(encoding="utf-8") if health_file.exists() else ""
            return rc, outputs, health

    def test_fetch_failure_is_unhealthy_and_exits_nonzero(self) -> None:
        def resolve(spec):
            raise RuntimeError("HTTP 404")

        rc, outputs, health = self._run_main([_source("gone")], resolve)
        self.assertEqual(rc, 1)
        self.assertEqual(outputs.get("any_updated"), "false")
        self.assertEqual(outputs.get("source_health_ok"), "false")
        self.assertIn("gone", outputs.get("failed_sources", ""))
        failures = json.loads(outputs["source_failures"])
        self.assertEqual(failures[0]["source"], "gone")
        self.assertIn("404", failures[0]["reason"])
        self.assertIn("gone", health)

    def test_detected_update_survives_another_source_failure(self) -> None:
        def resolve(spec):
            if spec["name"] == "gone":
                raise RuntimeError("boom")
            return "v2"

        rc, outputs, _health = self._run_main(
            [_source("good"), _source("gone")], resolve, state={"good": "v1"}
        )
        self.assertEqual(rc, 1)
        self.assertEqual(outputs.get("any_updated"), "true")
        self.assertEqual(outputs.get("updated_sources"), "good")
        self.assertEqual(json.loads(outputs["source_tags"]), {"good": "v2"})
        self.assertEqual(outputs.get("source_health_ok"), "false")

    def test_missing_release_is_a_failure_not_an_empty_tag(self) -> None:
        rc, outputs, _health = self._run_main([_source("empty")], lambda spec: "")
        self.assertEqual(rc, 1)
        self.assertEqual(outputs.get("source_health_ok"), "false")
        self.assertNotIn("empty", json.loads(outputs["source_tags"]))
        self.assertIn("no published release", outputs["source_failures"])

    def test_invalid_source_file_is_a_failure(self) -> None:
        invalid = [{"source": "broken", "reason": "invalid source file: not a list"}]
        rc, outputs, _health = self._run_main(
            [_source("good")], lambda spec: "v1", state={"good": "v1"}, invalid=invalid
        )
        self.assertEqual(rc, 1)
        self.assertEqual(outputs.get("source_health_ok"), "false")
        self.assertIn("broken", outputs.get("failed_sources", ""))
        self.assertIn("broken", outputs.get("invalid_source_files", ""))

    def test_healthy_run_exits_zero(self) -> None:
        rc, outputs, _health = self._run_main(
            [_source("good")], lambda spec: "v1", state={"good": "v1"}
        )
        self.assertEqual(rc, 0)
        self.assertEqual(outputs.get("source_health_ok"), "true")
        self.assertEqual(outputs.get("failed_sources"), "")
        self.assertEqual(json.loads(outputs["source_failures"]), [])

    def test_iter_sources_reports_invalid_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sources_dir = Path(directory)
            good = [
                {"name": "good"},
                {"user": "o", "repo": "cli"},
                {"user": "o", "repo": "patches"},
            ]
            (sources_dir / "good.json").write_text(json.dumps(good), encoding="utf-8")
            (sources_dir / "short.json").write_text(json.dumps([{"name": "x"}]), encoding="utf-8")
            (sources_dir / "badjson.json").write_text("{nope", encoding="utf-8")
            (sources_dir / "nouser.json").write_text(
                json.dumps([{"name": "nouser"}, {}, {"repo": "patches"}]),
                encoding="utf-8",
            )
            with mock.patch.object(upstream, "SOURCES_DIR", sources_dir):
                sources, failures = upstream.iter_sources_with_errors()
        self.assertEqual([s["name"] for s in sources], ["good"])
        self.assertEqual(
            sorted(f["source"] for f in failures),
            ["badjson", "nouser", "short"],
        )


class SourceHealthIssueSyncTests(unittest.TestCase):
    def _sync(self, failures, issues, run_url="https://example.invalid/run/9", **kwargs):
        commands = []

        def fake_run(args, **_kwargs):
            commands.append(list(args))
            if args[:3] == ["gh", "issue", "list"]:
                return subprocess.CompletedProcess(
                    args, 0, stdout=json.dumps(issues), stderr=""
                )
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with mock.patch.object(cleanup.subprocess, "run", fake_run):
            rc = cleanup.sync_source_health_issue(failures, run_url, **kwargs)
        return rc, commands

    def test_failure_creates_issue_and_returns_nonzero(self) -> None:
        rc, commands = self._sync(
            [{"source": "gone", "reason": "HTTP 404"}], []
        )
        self.assertEqual(rc, 1)
        creates = [c for c in commands if c[:3] == ["gh", "issue", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertIn("gone", creates[0][creates[0].index("--body") + 1])

    def test_failure_updates_existing_issue(self) -> None:
        issues = [{"number": 7, "title": cleanup.SOURCE_HEALTH_ISSUE_TITLE}]
        rc, commands = self._sync(
            [{"source": "gone", "reason": "HTTP 404"}], issues
        )
        self.assertEqual(rc, 1)
        self.assertEqual(
            [c[3] for c in commands if c[:3] == ["gh", "issue", "comment"]],
            ["7"],
        )
        self.assertFalse([c for c in commands if c[:3] == ["gh", "issue", "create"]])

    def test_partial_failure_alerts_without_failing_slot(self) -> None:
        # One dead source, others resolved: the health issue is
        # filed, but the slot does not fail (a failed claimant would
        # make the delayed backup schedule re-run the heavy check).
        rc, commands = self._sync(
            [{"source": "gone", "reason": "HTTP 404"}],
            [],
            resolved_count=42,
            invalid_source_files=[],
        )
        self.assertEqual(rc, 0)
        creates = [c for c in commands if c[:3] == ["gh", "issue", "create"]]
        self.assertEqual(len(creates), 1)

    def test_all_sources_failed_still_fails(self) -> None:
        rc, _commands = self._sync(
            [{"source": "gone", "reason": "HTTP 404"}],
            [],
            resolved_count=0,
            invalid_source_files=[],
        )
        self.assertEqual(rc, 1)

    def test_invalid_source_file_still_fails(self) -> None:
        rc, _commands = self._sync(
            [{"source": "broken", "reason": "invalid source file"}],
            [],
            resolved_count=42,
            invalid_source_files=["broken"],
        )
        self.assertEqual(rc, 1)

    def test_recovery_closes_issue_with_evidence(self) -> None:
        issues = [{"number": 7, "title": cleanup.SOURCE_HEALTH_ISSUE_TITLE}]
        rc, commands = self._sync([], issues)
        self.assertEqual(rc, 0)
        closes = [c for c in commands if c[:3] == ["gh", "issue", "close"]]
        self.assertEqual(len(closes), 1)
        comment = closes[0][closes[0].index("--comment") + 1]
        self.assertIn("Evidence", comment)
        self.assertIn("https://example.invalid/run/9", comment)

    def test_healthy_without_issue_is_quiet_success(self) -> None:
        rc, commands = self._sync([], [])
        self.assertEqual(rc, 0)
        self.assertFalse([c for c in commands if c[:3] == ["gh", "issue", "close"]])


class PrepareMatrixEmptyTests(unittest.TestCase):
    def _run_matrix(self, **environment: str):
        with tempfile.NamedTemporaryFile(mode="r+", delete=False) as output:
            output_path = output.name
        self.addCleanup(lambda: Path(output_path).unlink(missing_ok=True))
        env = os.environ.copy()
        env.update(
            {
                "GITHUB_OUTPUT": output_path,
                "BUILD_ALL_SOURCES": "false",
                "UPDATED_SOURCES": "",
                "UPDATED_APPS": "",
                "APK_UPDATED_APPS": "[]",
                **environment,
            }
        )
        env.pop("RESOLVED_SOURCES", None)
        env.pop("SOURCE_TAGS_JSON", None)
        if "RESOLVED_SOURCES" in environment:
            env["RESOLVED_SOURCES"] = environment["RESOLVED_SOURCES"]
        result = subprocess.run(
            [sys.executable, "scripts/prepare_matrix.py"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        text = Path(output_path).read_text(encoding="utf-8")
        matrix = None
        for line in text.splitlines():
            if line.startswith("matrix="):
                matrix = json.loads(line.removeprefix("matrix="))
        return result, matrix

    def test_unknown_updated_source_fails_instead_of_empty_green(self) -> None:
        result, matrix = self._run_matrix(UPDATED_SOURCES="no-such-source")
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertEqual(matrix, [])
        self.assertIn("no-such-source", result.stderr)

    def test_unknown_updated_app_fails(self) -> None:
        result, _matrix = self._run_matrix(UPDATED_APPS="no-such-app")
        self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_all_targets_excluded_by_resolved_filter_fails(self) -> None:
        result, matrix = self._run_matrix(
            BUILD_ALL_SOURCES="true", RESOLVED_SOURCES="{}"
        )
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertEqual(matrix, [])

    def test_no_targets_requested_stays_green_and_empty(self) -> None:
        result, matrix = self._run_matrix()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(matrix, [])

    def test_apk_updated_apps_alone_selects_matrix(self) -> None:
        result, matrix = self._run_matrix(
            APK_UPDATED_APPS=json.dumps(["amazon-shopping"])
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(matrix)
        self.assertEqual({item["app_name"] for item in matrix}, {"amazon-shopping"})

    def test_known_updated_source_still_builds(self) -> None:
        result, matrix = self._run_matrix(UPDATED_SOURCES="revanced-anddea")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(matrix)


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


class CloseEvidenceTests(unittest.TestCase):
    def _close(self, report, issues, run_url="https://example.invalid/run/1", **kwargs):
        commands = []

        def fake_run(args, **_kwargs):
            commands.append(list(args))
            return subprocess.CompletedProcess(args, 0)

        with (
            mock.patch.object(cleanup, "_open_auto_issues", return_value=issues),
            mock.patch.object(cleanup.subprocess, "run", fake_run),
        ):
            closed = cleanup._close_for_reports([report], run_url, **kwargs)
        closes = [c for c in commands if c[:3] == ["gh", "issue", "close"]]
        return closed, closes

    def test_vt_issue_not_closed_without_release_tag_evidence(self) -> None:
        issue = {
            "number": 11,
            "title": "[VirusTotal Exclusion] appx (srcx) - excluded",
            "body": "This issue was created automatically.",
        }
        closed, closes = self._close(_success_report(), [issue], exclusions=[])
        self.assertEqual(closed, 0)
        self.assertEqual(closes, [])

    def test_feature_issue_not_closed_on_legacy_report_without_evidence(self) -> None:
        issue = {
            "number": 12,
            "title": "[Feature Failure] appx - srcx - v2.0.0 - Cool feature",
            "body": "- **Failed patch feature:** `Cool feature`\n",
        }
        closed, closes = self._close(_success_report(), [issue])
        self.assertEqual(closed, 0)
        self.assertEqual(closes, [])

    def test_build_issue_not_closed_when_report_version_unknown(self) -> None:
        issue = {
            "number": 13,
            "title": "[Build Failure] appx - srcx - Patch - v2.0.0 - boom",
            "body": (
                "- **App:** `appx`\n- **Patch source:** `srcx`\n"
                "- **Phase:** `Patch`\n"
                "- **Attempted APK version:** `2.0.0`\n"
            ),
        }
        closed, closes = self._close(_success_report(version=""), [issue])
        self.assertEqual(closed, 0)
        self.assertEqual(closes, [])

    def test_close_comment_records_evidence(self) -> None:
        issue = {
            "number": 14,
            "title": "[Build Failure] appx - srcx - Patch - v2.0.0 - boom",
            "body": (
                "- **App:** `appx`\n- **Patch source:** `srcx`\n"
                "- **Phase:** `Patch`\n"
                "- **Attempted APK version:** `2.0.0`\n"
            ),
        }
        closed, closes = self._close(_success_report(), [issue])
        self.assertEqual(closed, 1)
        comment = closes[0][closes[0].index("--comment") + 1]
        self.assertIn("Evidence", comment)
        self.assertIn("2.0.0", comment)
        self.assertIn("https://example.invalid/run/1", comment)

    def test_report_only_feature_close_does_not_claim_applied(self) -> None:
        report = _success_report(
            applied_patches=[],
            feature_failures=[
                {"name": "Cool feature", "reason": "[runtime-skipped-default] x"}
            ],
        )
        issue = {
            "number": 15,
            "title": "[Feature Failure] appx - srcx - v2.0.0 - Cool feature",
            "body": "- **Failed patch feature:** `Cool feature`\n",
        }
        closed, closes = self._close(report, [issue])
        self.assertEqual(closed, 1)
        comment = closes[0][closes[0].index("--comment") + 1]
        self.assertIn("report-only", comment)
        self.assertNotIn("was applied", comment)

    def test_deconfigured_sweep_refuses_without_config_evidence(self) -> None:
        issue = {
            "number": 16,
            "title": "[Build Failure] gone-app - srcx - Patch - v1 - boom",
            "body": "- **App:** `gone-app`\n- **Patch source:** `srcx`\n",
        }
        commands = []

        def fake_run(args, **_kwargs):
            commands.append(list(args))
            return subprocess.CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as directory:
            with (
                mock.patch.object(cleanup, "_open_auto_issues", return_value=[issue]),
                mock.patch.object(cleanup.subprocess, "run", fake_run),
            ):
                closed = cleanup._close_deconfigured(
                    "https://example.invalid/run/1",
                    apps_root=Path(directory) / "missing-apps",
                )
        self.assertEqual(closed, 0)
        self.assertEqual(
            [c for c in commands if c[:3] == ["gh", "issue", "close"]], []
        )

    def test_deconfigured_close_records_config_evidence(self) -> None:
        issue = {
            "number": 17,
            "title": "[Build Failure] gone-app - srcx - Patch - v1 - boom",
            "body": "- **App:** `gone-app`\n- **Patch source:** `srcx`\n",
        }
        commands = []

        def fake_run(args, **_kwargs):
            commands.append(list(args))
            return subprocess.CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as directory:
            apps_root = Path(directory) / "apps"
            (apps_root / "mirror").mkdir(parents=True)
            (apps_root / "mirror" / "other-app.json").write_text("{}", encoding="utf-8")
            with (
                mock.patch.object(cleanup, "_open_auto_issues", return_value=[issue]),
                mock.patch.object(cleanup.subprocess, "run", fake_run),
            ):
                closed = cleanup._close_deconfigured(
                    "https://example.invalid/run/1", apps_root=apps_root
                )
        self.assertEqual(closed, 1)
        closes = [c for c in commands if c[:3] == ["gh", "issue", "close"]]
        comment = closes[0][closes[0].index("--comment") + 1]
        self.assertIn("Evidence", comment)
        self.assertIn("gone-app", comment)

    def test_one_close_failure_does_not_stop_the_rest(self) -> None:
        issues = [
            {
                "number": 21,
                "title": "[Source Unavailable] Build tools failed to download for srcx",
                "body": "",
            },
            {
                "number": 22,
                "title": "[Source Unavailable] Build tools failed to download for srcx",
                "body": "",
            },
        ]
        attempted = []

        def fake_run(args, **_kwargs):
            attempted.append(args[3])
            if args[3] == "21":
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0)

        with (
            mock.patch.object(cleanup, "_open_auto_issues", return_value=issues),
            mock.patch.object(cleanup.subprocess, "run", fake_run),
        ):
            with self.assertRaises(RuntimeError):
                cleanup._close_for_reports(
                    [_success_report()], "https://example.invalid/run/1"
                )
        self.assertEqual(attempted, ["21", "22"])


if __name__ == "__main__":
    unittest.main()
