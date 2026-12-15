"""R7-D-5: direct execution tests for scripts that had none.

``detect_version_pinned`` drives the version watch in operations.yml
yet was only ever exercised in production; ``display_release_summary``,
``summarize_workflow_history``, ``verify_cli_recommended_apks`` and
``release_metadata`` likewise had no direct tests, and
``probe_apk_sources`` / ``run_provider_rescue`` were checked only by
string-matching their workflow seams.  (An orphan script formerly
pinned by a subprocess fixture here was deleted, together with its
fixture test, by the owner's ruling on 2026-12-10.)
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    detect_version_pinned,
    display_release_summary,
    probe_apk_sources,
    release_metadata,
    run_provider_rescue,
    summarize_workflow_history,
    verify_cli_recommended_apks,
)
from src import providers, utils
from src.versioning import VersionCandidate

ROOT = Path(__file__).resolve().parent.parent


@contextlib.contextmanager
def _chdir(path: Path):
    old = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old)


class DetectVersionPinnedTests(unittest.TestCase):
    def _classify(self, versions, error=None):
        module = mock.Mock()
        if error is not None:
            module.get_supported_version.side_effect = error
        else:
            module.get_supported_version.return_value = versions
        with mock.patch.object(
            detect_version_pinned, "get_package", return_value="com.example.app"
        ), mock.patch.object(
            detect_version_pinned,
            "find_cli_and_bundle",
            return_value=(Path("cli.jar"), Path("patches.mpp")),
        ), mock.patch.object(
            detect_version_pinned.utils, "get_supported_version", module.get_supported_version
        ):
            return detect_version_pinned.classify_app("example", ["src"])

    def test_recommended_version_means_pinned(self) -> None:
        self.assertEqual(self._classify({"1.2.3"}), ("pinned", False))

    def test_any_version_means_free(self) -> None:
        self.assertEqual(self._classify([]), ("free", False))

    def test_lookup_error_means_free_and_failed(self) -> None:
        kind, failed = self._classify(
            None, error=utils.SupportedVersionLookupError("no constraint")
        )
        self.assertEqual((kind, failed), ("free", True))

    def test_get_package_falls_back_to_app_metadata(self) -> None:
        # Regression (2026-12-12 scheduled run): claude and
        # countdown-widget have no apps/<provider>/ config, only
        # app-metadata/<app>.json, so get_package returned None and
        # both were misclassified as free-version (APK watch) apps.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "apps").mkdir()
            (root / "app-metadata").mkdir()
            (root / "app-metadata" / "claude.json").write_text(
                json.dumps({"package": "com.anthropic.claude"}),
                encoding="utf-8",
            )
            with mock.patch.object(
                detect_version_pinned, "APPS_DIR", root / "apps"
            ), mock.patch.object(
                detect_version_pinned,
                "APP_METADATA_DIR",
                root / "app-metadata",
            ):
                self.assertEqual(
                    detect_version_pinned.get_package("claude"),
                    "com.anthropic.claude",
                )
                self.assertIsNone(
                    detect_version_pinned.get_package("ghost")
                )

    def test_unknown_package_means_free_and_failed(self) -> None:
        with mock.patch.object(detect_version_pinned, "get_package", return_value=None):
            self.assertEqual(
                detect_version_pinned.classify_app("ghost", ["src"]), ("free", True)
            )

    def test_main_writes_all_three_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "my-patch-config.json").write_text(
                json.dumps(
                    {
                        "patch_list": [
                            {"app_name": "a", "source": "s"},
                            {"app_name": "b", "source": "s"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            out = root / "out.txt"
            classify = mock.Mock(
                side_effect=lambda app, sources: {
                    source: (("pinned", False) if app == "a" else ("free", True))
                    for source in sources
                }
            )
            with _chdir(root), mock.patch.dict(
                os.environ, {"GITHUB_OUTPUT": str(out)}
            ), mock.patch.object(detect_version_pinned, "classify_legs", classify):
                self.assertEqual(detect_version_pinned.main(), 0)
            values = dict(
                line.split("=", 1)
                for line in out.read_text(encoding="utf-8").splitlines()
            )
        self.assertEqual(json.loads(values["version_pinned_apps"]), ["a"])
        self.assertEqual(json.loads(values["free_version_apps"]), ["b"])
        self.assertEqual(json.loads(values["lookup_failed_apps"]), ["b"])
        self.assertEqual(json.loads(values["version_pinned_legs"]), ["a:s"])
        self.assertEqual(json.loads(values["free_version_legs"]), ["b:s"])


class DisplayReleaseSummaryTests(unittest.TestCase):
    def test_main_prints_tag_apks_and_download_url(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "release-apks").mkdir()
            (root / "release-apks" / "b.apk").write_bytes(b"b")
            (root / "release-apks" / "a.apk").write_bytes(b"a")
            stdout = io.StringIO()
            with _chdir(root), mock.patch.dict(
                os.environ,
                {"RELEASE_TAG": "2026.12.10.0000", "GITHUB_REPOSITORY": "o/r"},
            ), contextlib.redirect_stdout(stdout):
                self.assertEqual(display_release_summary.main(), 0)
        text = stdout.getvalue()
        self.assertIn("Tag: 2026.12.10.0000", text)
        self.assertIn("a.apk", text)
        self.assertIn("https://github.com/o/r/releases/tag/2026.12.10.0000", text)


class SummarizeWorkflowHistoryTests(unittest.TestCase):
    def test_latest_completed_run_per_workflow_and_failure_count(self) -> None:
        runs = [
            {"id": 100, "path": ".github/workflows/build.yml", "status": "completed",
             "conclusion": "success", "event": "push", "created_at": "2026-12-08T00:00:00Z",
             "html_url": "https://example.test/100"},
            {"id": 300, "path": ".github/workflows/build.yml", "status": "in_progress",
             "conclusion": None, "event": "push", "created_at": "2026-12-10T00:00:00Z",
             "html_url": "https://example.test/300"},
            {"id": 200, "path": ".github/workflows/build.yml", "status": "completed",
             "conclusion": "failure", "event": "push", "created_at": "2026-12-09T00:00:00Z",
             "html_url": "https://example.test/200"},
            {"id": 400, "path": ".github/workflows/operations.yml", "status": "completed",
             "conclusion": "success", "event": "schedule", "created_at": "2026-12-09T00:00:00Z",
             "html_url": "https://example.test/400"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = root / "runs.json"
            payload.write_text(json.dumps([{"workflow_runs": runs}]), encoding="utf-8")
            out = root / "summary.md"
            argv = [
                "summarize_workflow_history.py",
                str(payload),
                "--current-run-id",
                "400",
                "--output",
                str(out),
            ]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(
                io.StringIO()
            ):
                self.assertEqual(summarize_workflow_history.main(), 0)
            text = out.read_text(encoding="utf-8")
        self.assertIn("[200](https://example.test/200)", text)
        self.assertIn("**failure**", text)
        self.assertIn("latest failures visible in fetched history: **1**", text)
        # The current run (400) is excluded, so operations.yml has no
        # completed run to report.
        self.assertIn("no completed run found", text)


class VerifyCliRecommendedApksTests(unittest.TestCase):
    def test_candidate_from_row_uses_cli_fixed_candidate(self) -> None:
        row = {
            "app": "x",
            "candidates": [{"name": "1.0", "code": "10", "display": "1.0 (1 patch)"}],
        }
        candidate, mode = verify_cli_recommended_apks._candidate_from_row(row)
        self.assertEqual((candidate.name, candidate.code), ("1.0", "10"))
        self.assertEqual(mode, "cli-fixed")

    def test_candidate_from_row_any_resolves_latest_from_provider(self) -> None:
        module = mock.Mock()
        module.get_latest_version.return_value = "2.0"
        row = {"app": "x", "candidates": []}
        with mock.patch.object(
            providers, "download_priority", return_value=["apkpure"]
        ), mock.patch.object(
            providers, "load_config", return_value={}
        ), mock.patch.dict(providers.MODULES, {"apkpure": module}):
            candidate, mode = verify_cli_recommended_apks._candidate_from_row(row)
        self.assertEqual(candidate.name, "2.0")
        self.assertEqual(mode, "cli-any")

    def test_candidate_from_row_raises_when_no_provider_answers(self) -> None:
        module = mock.Mock()
        module.get_latest_version.side_effect = RuntimeError("boom")
        row = {"app": "x", "candidates": []}
        with mock.patch.object(
            providers, "download_priority", return_value=["apkpure"]
        ), mock.patch.object(
            providers, "load_config", return_value={}
        ), mock.patch.dict(providers.MODULES, {"apkpure": module}):
            with self.assertRaisesRegex(RuntimeError, "apkpure"):
                verify_cli_recommended_apks._candidate_from_row(row)

    def test_write_report_emits_json_and_markdown(self) -> None:
        results = [
            {
                "app": "x",
                "source": "s",
                "status": "ok",
                "version": "1.0",
                "mode": "cli-fixed",
                "provider": "apkpure",
                "bytes": 42,
            }
        ]
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "r.json"
            md_path = Path(directory) / "r.md"
            verify_cli_recommended_apks._write_report(results, json_path, md_path)
            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8")), results)
            markdown = md_path.read_text(encoding="utf-8")
        self.assertIn("| x | s | `1.0` | cli-fixed | apkpure | OK | 42 |", markdown)


class ReleaseMetadataTests(unittest.TestCase):
    def test_render_counts_and_patch_failure_note(self) -> None:
        reports = [
            {
                "app_name": "bad",
                "source": "morphe",
                "status": "failure",
                "error_category": "PATCH_APPLY_FAILED",
                "error_summary": "patch blew up",
            }
        ]
        text = release_metadata.render(
            [("good", "morphe")], [("bad", "morphe")], [], reports, []
        )
        self.assertIn("- Successful: 1", text)
        self.assertIn("- Failed: 1", text)
        self.assertIn("PATCH_APPLY_FAILED", text)
        self.assertIn("パッチソース（上流）に起因する障害", text)

    def test_render_dedupes_origins(self) -> None:
        origin = {
            "app_name": "good",
            "patch_source": "morphe",
            "version": "1.0",
            "architecture": "arm64-v8a",
            "provider": "apkpure",
        }
        text = release_metadata.render([("good", "morphe")], [], [origin, dict(origin)])
        self.assertEqual(text.count("| good |"), 1)

    def test_main_writes_status_and_failed_count(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "all-apks"
            (artifacts / "apk-good-morphe").mkdir(parents=True)
            (artifacts / "apk-good-morphe" / "good.apk").write_bytes(b"apk")
            reports = root / "build-results"
            reports.mkdir()
            status = root / "build_status.md"
            output = root / "out.txt"
            env = {
                "EXPECTED_MATRIX": json.dumps(
                    [
                        {"app_name": "good", "source": "morphe"},
                        {"app_name": "bad", "source": "morphe"},
                    ]
                ),
                "ARTIFACT_ROOT": str(artifacts),
                "REPORT_ROOT": str(reports),
                "BUILD_STATUS_PATH": str(status),
                "GITHUB_OUTPUT": str(output),
            }
            with mock.patch.dict(os.environ, env):
                release_metadata.main()
            self.assertIn("- Failed: 1", status.read_text(encoding="utf-8"))
            self.assertIn("failed_count=1", output.read_text(encoding="utf-8"))


class ProbeApkSourcesTests(unittest.TestCase):
    def test_resolve_prefers_candidate_resolver(self) -> None:
        module = mock.Mock()
        module.get_download_link_for_candidate.return_value = "https://example.test/a.apk"
        candidate = VersionCandidate(name="1.0")
        with mock.patch.dict(providers.MODULES, {"fake": module}):
            link = probe_apk_sources._resolve("fake", "x", {}, candidate)
        self.assertEqual(link, "https://example.test/a.apk")

    def test_resolve_candidate_resolver_without_link_fails(self) -> None:
        module = mock.Mock()
        module.get_download_link_for_candidate.return_value = None
        with mock.patch.dict(providers.MODULES, {"fake": module}):
            with self.assertRaisesRegex(ValueError, "no link for candidate"):
                probe_apk_sources._resolve("fake", "x", {}, VersionCandidate(name="1.0"))

    def test_resolve_falls_back_to_alias_links(self) -> None:
        module = mock.Mock(spec=["get_download_link"])
        module.get_download_link.return_value = "https://example.test/b.apk"
        candidate = VersionCandidate(name="1.0")
        with mock.patch.dict(providers.MODULES, {"fake": module}):
            link = probe_apk_sources._resolve("fake", "x", {}, candidate)
        self.assertEqual(link, "https://example.test/b.apk")
        self.assertTrue(module.get_download_link.called)

    def _fake_response(self, chunks, headers):
        response = mock.Mock()
        response.status_code = 206
        response.headers = headers
        response.iter_content = lambda chunk_size=4: iter(chunks)
        return response

    def test_probe_archive_accepts_pk_payload(self) -> None:
        response = self._fake_response(
            [b"PK\x03\x04"], {"content-range": "bytes 0-3/999", "content-type": "x"}
        )
        with mock.patch.object(
            probe_apk_sources.utils, "cf_aware_get", return_value=response
        ):
            status, size = probe_apk_sources._probe_archive("https://example.test/a", {})
        self.assertEqual((status, size), (206, "bytes 0-3/999"))

    def test_probe_archive_rejects_non_pk_payload(self) -> None:
        response = self._fake_response([b"<htm"], {"content-type": "text/html"})
        with mock.patch.object(
            probe_apk_sources.utils, "cf_aware_get", return_value=response
        ):
            with self.assertRaisesRegex(ValueError, "not an APK archive"):
                probe_apk_sources._probe_archive("https://example.test/a", {})

    def test_main_reports_ok_for_reachable_provider(self) -> None:
        module = mock.Mock()
        module.get_download_link_for_candidate.return_value = "https://example.test/a.apk"
        argv = [
            "probe_apk_sources.py",
            "--app", "x",
            "--version", "1.0",
            "--providers", "fake",
        ]
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(
            providers.MODULES, {"fake": module}
        ), mock.patch.object(
            providers, "load_config", return_value={}
        ), mock.patch.object(
            probe_apk_sources, "_probe_archive", return_value=(200, "999")
        ), contextlib.redirect_stdout(stdout):
            self.assertEqual(probe_apk_sources.main(), 0)
        results = json.loads(stdout.getvalue())
        self.assertEqual(results[0]["status"], "ok")
        self.assertEqual(results[0]["provider"], "fake")


class RunProviderRescueTests(unittest.TestCase):
    def test_main_clears_exit_node_then_runs_download_unsetting_actions(self) -> None:
        with mock.patch.object(
            run_provider_rescue, "clear_tailscale_exit_node"
        ) as clear, mock.patch.object(
            run_provider_rescue, "run_logged", return_value=7
        ) as logged:
            self.assertEqual(run_provider_rescue.main(), 7)
        clear.assert_called_once_with()
        logged.assert_called_once_with(
            [sys.executable, "scripts/download_apks.py"],
            Path("download-provider-rescue.log"),
            unset_env=("GITHUB_ACTIONS",),
        )

    def test_clear_exit_node_without_tailscale_is_a_noop(self) -> None:
        with mock.patch.object(
            run_provider_rescue.shutil, "which", return_value=None
        ), mock.patch.object(run_provider_rescue.subprocess, "run") as run:
            run_provider_rescue.clear_tailscale_exit_node()
        run.assert_not_called()

    def test_clear_exit_node_invokes_tailscale_set(self) -> None:
        with mock.patch.object(
            run_provider_rescue.shutil, "which", return_value="/usr/bin/tailscale"
        ), mock.patch.object(run_provider_rescue.subprocess, "run") as run:
            run_provider_rescue.clear_tailscale_exit_node()
        self.assertEqual(
            run.call_args.args[0], ["sudo", "/usr/bin/tailscale", "set", "--exit-node="]
        )


class FingerprintAndInterpreterPinTests(unittest.TestCase):
    """R7-D-10: the browser fingerprint and the supported
    interpreter set were unpinned — a curl_cffi upgrade could change
    the impersonation target silently, and the CI (3.11) / local
    (3.12) split had no fixture watching either side."""

    def test_default_chrome_fingerprint_is_pinned(self) -> None:
        from curl_cffi.requests.impersonate import DEFAULT_CHROME

        self.assertEqual(DEFAULT_CHROME, "chrome152")

    def test_http_session_uses_the_pinned_fingerprint(self) -> None:
        import src

        with mock.patch.object(src.requests, "Session") as session_cls:
            src.create_http_session()
        session_cls.assert_called_once_with(impersonate="chrome152")

    def test_supported_interpreters_are_pinned(self) -> None:
        self.assertIn(sys.version_info[:2], {(3, 11), (3, 12)})


if __name__ == "__main__":
    unittest.main()
