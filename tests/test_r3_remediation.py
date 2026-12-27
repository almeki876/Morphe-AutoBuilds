"""Tests for the round-3 audit remediation (R3).

A-Min-R3 (A): merge_apk_bundle recomputes the remaining run budget
after the APKEditor fetch, before subprocess.run.
E-04 (E): the mass-failure incident issue is assigned to the repo
owner so GitHub notifications fire (push channel), with an @mention
in the body as the fallback notification path.
"""

from __future__ import annotations

import contextlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import hashlib
import json
import os
import sys
import types

from src import apk_identity, downloader, run_budget
from src.browser_fallback import BrowserFallbackError, merge_apk_bundle
from scripts import download_all_tools, draft_release, summarize_run_outcomes



def _write_merge_fixture(root: Path) -> tuple[Path, bytes]:
    """Real bundle + merged bytes for fail-closed merge checks."""
    import io
    import zipfile

    module = io.BytesIO()
    with zipfile.ZipFile(module, "w") as apk:
        apk.writestr("AndroidManifest.xml", b"manifest")
        apk.writestr("classes.dex", b"dex")
        apk.writestr("resources.arsc", b"arsc")
    bundle = root / "bundle.apks"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("base.apk", module.getvalue())
    return bundle, module.getvalue()


class MergeBudgetRecomputeTests(unittest.TestCase):
    """A-Min-R3: merge timeout is anchored at merge start, not fetch start."""

    def setUp(self) -> None:
        run_budget.reset_download_run()

    def tearDown(self) -> None:
        run_budget.reset_download_run()

    def test_merge_timeout_uses_budget_remaining_after_fetch(self) -> None:
        # Budget reads: 120 s before the fetch (pre-check), then the
        # fetch "consumes" time so only 25 s remain at merge start.
        readings = iter([120.0, 25.0])
        captured: dict[str, float] = {}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, merged_bytes = _write_merge_fixture(root)

            def fake_run(cmd, **kwargs):
                captured["timeout"] = kwargs["timeout"]
                out = Path(cmd[cmd.index("-o") + 1])
                out.write_bytes(merged_bytes)
                return mock.Mock(returncode=0, stdout="", stderr="")

            with (
                mock.patch.object(
                    run_budget,
                    "run_remaining",
                    side_effect=lambda: next(readings),
                ),
                mock.patch.object(
                    downloader,
                    "download_apkeditor",
                    return_value=root / "editor.jar",
                ),
                mock.patch("subprocess.run", fake_run),
                mock.patch(
                    "src.apk_validation.assert_valid_apk_archive",
                    return_value=None,
                ),
                mock.patch.object(
                    apk_identity, "read_identity",
                    return_value=apk_identity.ApkIdentity("com.example", "1.0", "1"),
                ),
            ):
                result = merge_apk_bundle(bundle, root / "out.apk")
            self.assertEqual(result, root / "out.apk")
        # The merge timeout must be the post-fetch remainder (25),
        # not the pre-fetch one (120).
        self.assertEqual(captured["timeout"], 25.0)

    def test_merge_refuses_when_fetch_consumes_the_budget(self) -> None:
        # R4-D-1: the previous version of this test replaced
        # subprocess.run with a mock raising AssertionError and then
        # asserted "some Exception" — so it passed even when the merge
        # DID attempt to launch (the mock's AssertionError satisfied
        # the assertion).  Record calls instead: the invariant is
        # that subprocess.run is never invoked, and the refusal is
        # specifically BrowserFallbackError.
        readings = iter([10.0, 0.0])
        run_calls: list = []

        def recording_run(cmd, **kwargs):
            run_calls.append((list(cmd), kwargs))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                mock.patch.object(
                    run_budget,
                    "run_remaining",
                    side_effect=lambda: next(readings),
                ),
                mock.patch.object(
                    downloader,
                    "download_apkeditor",
                    return_value=root / "editor.jar",
                ),
                mock.patch("subprocess.run", recording_run),
            ):
                with self.assertRaises(BrowserFallbackError):
                    merge_apk_bundle(root / "bundle.apks", root / "out.apk")
        self.assertEqual(run_calls, [])


class IncidentAssignmentTests(unittest.TestCase):
    """E-04: incident issues notify a human (assignee + mention)."""

    def _run_publish(self, existing: bool, assignee_ok: bool = True):
        commands: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            commands.append(list(cmd))
            if cmd[:3] == ["gh", "issue", "list"]:
                payload = (
                    '[{"number": 7, "title": "'
                    + summarize_run_outcomes.INCIDENT_TITLE
                    + '"}]'
                    if existing
                    else "[]"
                )
                return mock.Mock(returncode=0, stdout=payload, stderr="")
            if "--assignee" in cmd and not assignee_ok:
                raise subprocess.CalledProcessError(1, cmd, stderr="cannot assign")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as directory:
            with (
                mock.patch.object(Path, "cwd", return_value=Path(directory)),
                mock.patch(
                    "scripts.summarize_run_outcomes.subprocess.run",
                    side_effect=fake_run,
                ),
                mock.patch.dict(
                    "os.environ",
                    {"INCIDENT_ASSIGNEE": "almeki876"},
                ),
            ):
                cwd = Path.cwd()
                import os

                old = os.getcwd()
                os.chdir(directory)
                try:
                    summarize_run_outcomes._publish_incident("body text")
                finally:
                    os.chdir(old)
                body = (Path(directory) / "mass-failure-incident.md").read_text(
                    encoding="utf-8"
                )
        return commands, body

    def test_new_incident_is_assigned_to_repo_owner(self) -> None:
        commands, body = self._run_publish(existing=False)
        creates = [c for c in commands if c[:3] == ["gh", "issue", "create"]]
        self.assertTrue(creates)
        self.assertIn("--assignee", creates[0])
        self.assertIn("almeki876", creates[0])
        # The body itself mentions the owner: a notification fires
        # even if assignment is unavailable on the token.
        self.assertIn("@almeki876", body)

    def test_existing_incident_gets_assignee_added(self) -> None:
        commands, _body = self._run_publish(existing=True)
        edits = [c for c in commands if c[:3] == ["gh", "issue", "edit"]]
        self.assertTrue(edits)
        self.assertIn("--add-assignee", edits[0])
        self.assertIn("almeki876", edits[0])

    def test_assignment_failure_never_loses_the_incident(self) -> None:
        # Create-with-assignee fails -> unlabeled/unassigned retry
        # still files the incident.
        commands, _body = self._run_publish(existing=False, assignee_ok=False)
        creates = [c for c in commands if c[:3] == ["gh", "issue", "create"]]
        self.assertGreaterEqual(len(creates), 2)
        self.assertNotIn("--assignee", creates[-1])


class BaseManifestCollectTests(unittest.TestCase):
    """W2-41: manifests collect alone and mirror to base-apk-inputs."""

    def test_manifest_only_collect_mirrors_without_apks(self) -> None:
        contents = {
            "ci-transfer-base-input--aaa--s1--aaa.apk": b"aaa-apk",
            "ci-transfer-base-input--aaa--s1--manifest.json": b'{"app": 1}',
            "ci-transfer-base-manifest--aaa--s1--manifest.json": (
                b'{"app_name": "aaa", "source": "s1"}'
            ),
            "ci-transfer-base-manifest--bbb--s2--manifest.json": (
                b'{"app_name": "bbb", "source": "s2"}'
            ),
        }

        def fake_download(_tag, _repo, name, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(contents[name])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=list(contents)
            ), mock.patch.object(
                draft_release, "release_info", return_value={"isDraft": True}
            ), mock.patch.object(
                draft_release, "download_asset", side_effect=fake_download
            ):
                collected = draft_release.collect_assets(
                    "2026.12.09.1200", "owner/repo", root,
                    only={"base-manifests"},
                )
            self.assertEqual(len(collected["base-manifests"]), 2)
            self.assertEqual(collected["base-inputs"], [])
            # Mirrored to the location the VT gate / snapshot read,
            # and NO base APK was downloaded.
            mirror = root / "base-apk-inputs/base-input-aaa-s1/manifest.json"
            self.assertTrue(mirror.is_file())
            self.assertFalse(
                (root / "base-input-artifacts/base-input-aaa-s1/aaa.apk").exists()
            )


class SharedCliDownloadTests(unittest.TestCase):
    """W2-44: the identical CLI jar is fetched once per run, not per source."""

    def test_cli_release_and_jar_are_shared_across_sources(self) -> None:
        payload = b"shared-bytes"
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            sources_dir = root / "sources"
            sources_dir.mkdir()
            for name, patch_repo in (("alpha", "alpha-patches"), ("beta", "beta-patches")):
                (sources_dir / f"{name}.json").write_text(
                    json.dumps(
                        [
                            {"name": name},
                            {"user": "MorpheApp", "repo": "morphe-cli", "tag": "latest"},
                            {"user": "someone", "repo": patch_repo, "tag": "latest"},
                        ]
                    ),
                    encoding="utf-8",
                )
            (root / "my-patch-config.json").write_text("{}", encoding="utf-8")

            def release_for(user, repo, tag, include_prereleases=False):
                if repo == "morphe-cli":
                    return {
                        "tag_name": "v9.9.9",
                        "assets": [
                            {
                                "name": "morphe-cli.jar",
                                "browser_download_url": "https://example.invalid/cli",
                                "digest": digest,
                            }
                        ],
                    }
                return {
                    "tag_name": "v1.0.0",
                    "assets": [
                        {
                            "name": f"{repo}.mpp",
                            "browser_download_url": f"https://example.invalid/{repo}",
                            "digest": digest,
                        }
                    ],
                }

            detect = mock.Mock(side_effect=release_for)

            def fake_download(url, dest, **kwargs):
                Path(dest).write_bytes(payload)
                return True

            download = mock.Mock(side_effect=fake_download)
            fake_src = types.ModuleType("src")
            fake_src.tool_manifest = types.ModuleType("src.tool_manifest")
            fake_src.tool_manifest.tool_for_repo = lambda user, repo: None
            fake_src.utils = types.ModuleType("src.utils")
            fake_src.utils.detect_github_release = detect

            with (
                mock.patch.dict(
                    sys.modules,
                    {
                        "src": fake_src,
                        "src.utils": fake_src.utils,
                        "src.tool_manifest": fake_src.tool_manifest,
                    },
                ),
                mock.patch.object(download_all_tools, "SOURCES_DIR", sources_dir),
                mock.patch.object(download_all_tools, "TOOLS_DIR", root / "tools"),
                mock.patch.object(
                    download_all_tools,
                    "PATCH_CONFIG_PATH",
                    root / "my-patch-config.json",
                ),
                mock.patch.object(download_all_tools, "download_asset", download),
                mock.patch.dict(os.environ, {}, clear=False),
                # HQ-POL: main() writes build-metadata/ relative to
                # the CWD; run it inside the temp root so the suite
                # does not rewrite the tree's tool-download status.
                contextlib.chdir(root),
            ):
                os.environ.pop("SOURCE_TAGS_JSON", None)
                result = download_all_tools.main()

            self.assertEqual(result, 0)
            cli_detects = [
                c for c in detect.call_args_list if c.args[1] == "morphe-cli"
            ]
            self.assertEqual(len(cli_detects), 1, detect.call_args_list)
            cli_downloads = [
                c
                for c in download.call_args_list
                if c.args[0] == "https://example.invalid/cli"
            ]
            self.assertEqual(len(cli_downloads), 1, download.call_args_list)
            for name in ("alpha", "beta"):
                jar = root / "tools" / name / "morphe-cli.jar"
                self.assertTrue(jar.is_file())
                self.assertEqual(jar.read_bytes(), payload)


class StructuredCodeTests(unittest.TestCase):
    """W2-65 full scope: codes in the identity/downloader layers."""

    def test_identity_error_carries_default_and_specific_codes(self) -> None:
        from src import apk_identity

        plain = apk_identity.ApkIdentityError("boom")
        self.assertEqual(plain.code, "APK_VALIDATION_FAILED")
        coded = apk_identity.ApkIdentityError("boom", code="APK_SIGNER_MISMATCH")
        self.assertEqual(coded.code, "APK_SIGNER_MISMATCH")
        self.assertEqual(str(coded), "boom")

    def test_signer_mismatch_uses_signer_code(self) -> None:
        from src import apk_identity

        with mock.patch.object(
            apk_identity,
            "read_signing_certs",
            return_value=[{"a" * 64}],
        ):
            with self.assertRaises(apk_identity.ApkIdentityError) as ctx:
                apk_identity.verify_signing_cert(Path("x.apk"), "b" * 64)
        self.assertEqual(ctx.exception.code, "APK_SIGNER_MISMATCH")

    def test_error_code_of_prefers_exception_code(self) -> None:
        from src import apk_identity

        err = apk_identity.ApkIdentityError("x", code="APK_JAPANESE_MISSING")
        self.assertEqual(downloader.error_code_of(err), "APK_JAPANESE_MISSING")
        self.assertEqual(
            downloader.error_code_of(TimeoutError("t")), "DOWNLOAD_TIMEOUT"
        )
        self.assertEqual(
            downloader.error_code_of(ValueError("v")), "APK_DOWNLOAD_FAILED"
        )

    def test_aggregate_error_code_rules(self) -> None:
        agg = downloader.aggregate_error_code
        self.assertEqual(agg([]), "APK_DOWNLOAD_FAILED")
        self.assertEqual(
            agg(["APK_SIGNER_MISMATCH", "APK_SIGNER_MISMATCH"]),
            "APK_SIGNER_MISMATCH",
        )
        self.assertEqual(
            agg(["APK_SIGNER_MISMATCH", "APK_PACKAGE_MISMATCH"]),
            "APK_VALIDATION_FAILED",
        )
        self.assertEqual(
            agg(["APK_SIGNER_MISMATCH", "DOWNLOAD_TIMEOUT"]),
            "APK_DOWNLOAD_FAILED",
        )
        self.assertEqual(
            agg(["DOWNLOAD_TIMEOUT", "DOWNLOAD_TIMEOUT"]), "DOWNLOAD_TIMEOUT"
        )

    def test_download_result_code_defaults_to_none(self) -> None:
        result = downloader.DownloadResult(Path("a.apk"), "1.0")
        self.assertIsNone(result.code)
        failed = downloader.DownloadResult(None, None, "r", code="APK_SIGNER_MISMATCH")
        self.assertEqual(failed.code, "APK_SIGNER_MISMATCH")

    def test_failure_category_reads_last_marker(self) -> None:
        from scripts import record_download_status

        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "download.log"
            log.write_text(
                "noise download_error_code=APK_DOWNLOAD_FAILED\n"
                "more\n"
                "❌ download_error_code=APK_SIGNER_MISMATCH\n",
                encoding="utf-8",
            )
            self.assertEqual(
                record_download_status.failure_category(log),
                "APK_SIGNER_MISMATCH",
            )
            log.write_text("no marker here\n", encoding="utf-8")
            self.assertEqual(
                record_download_status.failure_category(log),
                "APK_DOWNLOAD_FAILED",
            )
            self.assertEqual(
                record_download_status.failure_category(
                    Path(directory) / "missing.log"
                ),
                "APK_DOWNLOAD_FAILED",
            )


class ProviderHealthFallbackTests(unittest.TestCase):
    """E3-02: health advances on failed runs via the fallback path."""

    def test_records_merge_into_health_file(self) -> None:
        from scripts import persist_provider_health

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outcomes = root / "provider-outcomes"
            outcomes.mkdir()
            (outcomes / "app-src.json").write_text(
                json.dumps(
                    [
                        {
                            "provider": "apkmirror",
                            "success": False,
                            "at": "2026-12-09T00:00:00+00:00",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            records = persist_provider_health.load_outcome_records(outcomes)
            self.assertEqual(len(records), 1)
            # P-86: HEALTH_FILE is repository-absolute, so the test
            # must name its temp health file explicitly; relying on
            # the CWD would write into the real tree.
            health_file = root / "provider-health-state.json"
            changed = persist_provider_health.apply_records(
                records, health_file=health_file
            )
            self.assertTrue(changed)
            state = json.loads(health_file.read_text(encoding="utf-8"))
            entry = state["providers"]["apkmirror"]
            self.assertEqual(entry["consecutive_failures"], 1)
            # Re-applying in the same state advances the count;
            # double application across jobs is prevented by the
            # workflow gate, not here.

    def test_health_state_file_is_not_gitignored(self) -> None:
        # 2026-12-11 front run: persist fallback died at
        # `git add -- provider-health-state.json` (exit 1) because
        # .gitignore's provider-health*.json swallowed the state file
        # both persist paths commit to main. It must stay addable.
        root = Path(__file__).resolve().parent.parent
        result = subprocess.run(
            ["git", "check-ignore", "-q", "provider-health-state.json"],
            cwd=root,
        )
        self.assertEqual(result.returncode, 1)

    def test_workflow_fallback_job_is_gated_and_serialized(self) -> None:
        import yaml

        build = yaml.safe_load(
            (Path(__file__).resolve().parent.parent
             / ".github/workflows/build.yml").read_text(encoding="utf-8")
        )
        job = build["jobs"]["persist-provider-health"]
        condition = job["if"]
        self.assertIn("persist-successful-state.result != 'success'", condition)
        self.assertEqual(
            job["concurrency"]["group"], "main-branch-push"
        )
        self.assertIn("persist-successful-state", job["needs"])


class VersionTransitionTests(unittest.TestCase):
    """W3-02: release notes/details show from -> to version changes."""

    def test_previous_versions_reads_archived_build_reports(self) -> None:
        from scripts import generate_release_details as details

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report_dir = (
                root
                / "2026.12.08.1000/apps/myapp/variants/morphe/developer"
            )
            report_dir.mkdir(parents=True)
            (report_dir / "build-report.json").write_text(
                json.dumps(
                    {
                        "app_name": "myapp",
                        "source": "morphe",
                        "version": "1.2.3",
                    }
                ),
                encoding="utf-8",
            )
            # A NEWER directory than the previous one must be ignored
            # when it is not < current tag; a same-day earlier one wins.
            later_dir = (
                root
                / "2026.12.09.0900/apps/myapp/variants/morphe/developer"
            )
            later_dir.mkdir(parents=True)
            (later_dir / "build-report.json").write_text(
                json.dumps(
                    {
                        "app_name": "myapp",
                        "source": "morphe",
                        "version": "9.9.9",
                    }
                ),
                encoding="utf-8",
            )
            previous = details._previous_versions(root, "2026.12.09.1200")
            self.assertEqual(
                previous, {("myapp", "morphe"): "9.9.9"}
            )
            previous = details._previous_versions(root, "2026.12.09.0800")
            self.assertEqual(
                previous, {("myapp", "morphe"): "1.2.3"}
            )
            self.assertEqual(
                details._previous_versions(root, "2026.12.08.0900"), {}
            )

    def test_transition_cell_rendering(self) -> None:
        from scripts import generate_release_details as details

        variants = [
            {"app_name": "myapp", "source": "morphe", "version": "2.0.0"},
            {"app_name": "myapp", "source": "other", "version": "3.0.0"},
        ]
        previous = {("myapp", "morphe"): "1.0.0", ("myapp", "other"): "3.0.0"}
        cell = details._version_transition(variants, previous)
        self.assertIn("`1.0.0` → `2.0.0`", cell)
        # Unchanged version renders plain (no noisy self-transition).
        self.assertNotIn("`3.0.0` → `3.0.0`", cell)
        self.assertIn("`3.0.0`", cell)
        # No previous data at all: plain versions.
        cell = details._version_transition(variants, {})
        self.assertNotIn("→", cell)


class JapaneseIssueSummaryTests(unittest.TestCase):
    """W3-03: failure issues open with a plain-Japanese summary."""

    def _status(self) -> dict:
        return {
            "app": "myapp",
            "source": "morphe",
            "phase": "Build",
            "status": "failure",
            "error_summary": "boom",
            "log": "line1\nline2",
            "run": "https://example.invalid/run/1",
            "error_code": "APK_BUILD_FAILED",
        }

    def test_per_app_body_has_english_summary(self) -> None:
        from scripts import report_build_failure

        body = report_build_failure._body(self._status(), Path("."))
        self.assertIn("No action is usually needed", body)
        self.assertIn("retries automatically", body)
        self.assertIn("closes after a successful retry", body)
        # Summary precedes the diagnostic sections.
        self.assertLess(
            body.index("No action is usually needed"), body.index("## Hypothesis")
        )



if __name__ == "__main__":
    unittest.main()
