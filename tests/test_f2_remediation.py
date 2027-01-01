"""Regression tests for the third-party audit remediation, team F2 (scripts).

Covers AO-SCR-01 (scripts side), AO-SCR-02..05, AO-SCR-07..09,
AO-X-02 and AO-X-14.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from scripts import (
    create_release,
    draft_release,
    record_build_status,
    release_notes,
    save_successful_state,
    update_patch_bundle_cache,
    virustotal_gate,
)


class DescriptiveVerdictTests(unittest.TestCase):
    def test_engine_only_unsafe_maps_to_unknown(self) -> None:
        # AO-SCR-09: unsafe derived purely from a major engine's
        # detection, with malicious/suspicious counts both zero, has
        # no description in the exclusions vocabulary.
        item = {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 5,
            "undetected": 5,
            "engines": {"Microsoft": {"category": "malicious"}},
            "method": "uploaded",
            "analysis_id": "analysis-1",
            "last_analysis_date": int(time.time()) - 60,
        }
        self.assertEqual(virustotal_gate._effective_verdict(
            item, int(time.time()) - 3600), "unsafe")
        self.assertEqual(virustotal_gate._descriptive_verdict(
            item, int(time.time()) - 3600), "unknown")

    def test_count_based_verdicts_still_describe(self) -> None:
        base = {"harmless": 5, "undetected": 5, "engines": {},
                "method": "uploaded", "analysis_id": "analysis-1",
                "last_analysis_date": int(time.time()) - 60}
        self.assertEqual(
            virustotal_gate._descriptive_verdict(
                {**base, "malicious": 2, "suspicious": 0},
                int(time.time()) - 3600,
            ),
            "malicious",
        )
        self.assertEqual(
            virustotal_gate._descriptive_verdict(
                {**base, "malicious": 0, "suspicious": 1},
                int(time.time()) - 3600,
            ),
            "suspicious",
        )


class GateMatrixUnionWarningTests(unittest.TestCase):
    def _run_gate(self, env: dict[str, str]) -> str:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report_root = root / "build-results"
            report_root.mkdir()
            (report_root / "app-src.json").write_text(
                json.dumps(
                    {"status": "success", "app_name": "app", "source": "src"}
                ),
                encoding="utf-8",
            )
            output = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                redirect_stdout(output),
            ):
                if "EXPECTED_MATRIX" not in env:
                    os.environ.pop("EXPECTED_MATRIX", None)
                exclusions = virustotal_gate.enforce_release_gate(
                    vt_report=root / "missing-vt.json",
                    artifact_root=root / "all-apks",
                    report_root=report_root,
                    release_dir=root / "release-apks",
                    exclusions_path=root / "excl.json",
                    release_tag="2026.12.09.1200",
                )
            # The report-derived pair is gated either way (no VT report
            # -> withheld as unknown).
            self.assertEqual(len(exclusions), 1)
            return output.getvalue()

    def test_missing_expected_matrix_warns(self) -> None:
        # AO-SCR-01 (scripts side): the inactive union must not be silent.
        output = self._run_gate({})
        self.assertIn("EXPECTED_MATRIX is not set", output)

    def test_present_expected_matrix_does_not_warn(self) -> None:
        output = self._run_gate({"EXPECTED_MATRIX": "[]"})
        self.assertNotIn("EXPECTED_MATRIX is not set", output)


class ExclusionsTagBindingTests(unittest.TestCase):
    def test_release_notes_ignores_other_releases_exclusions(self) -> None:
        # AO-SCR-02: release_notes must bind the exclusions file to
        # RELEASE_TAG.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "virustotal_exclusions.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "release_tag": "2026.12.08.2359",
                        "exclusions": [
                            {"app_name": "app", "source": "src"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            previous = Path.cwd()
            os.chdir(root)
            try:
                with mock.patch.dict(
                    os.environ, {"RELEASE_TAG": "2026.12.09.1200"}
                ):
                    self.assertEqual(release_notes._excluded_pairs(), set())
                with mock.patch.dict(
                    os.environ, {"RELEASE_TAG": "2026.12.08.2359"}
                ):
                    self.assertEqual(
                        release_notes._excluded_pairs(), {("app", "src")}
                    )
            finally:
                os.chdir(previous)

    def test_generate_release_details_passes_expected_tag(self) -> None:
        source = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "generate_release_details.py"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "load_exclusions(exclusions_path, expected_tag=args.tag)", source
        )


class BundleCacheRemediationTests(unittest.TestCase):
    def test_repo_access_failure_returns_1(self) -> None:
        # AO-SCR-04.
        fake_gh = mock.Mock()
        fake_gh.get_repo.side_effect = RuntimeError("api down")
        with (
            mock.patch.object(
                update_patch_bundle_cache, "_get_github", return_value=fake_gh
            ),
            mock.patch.dict(
                os.environ,
                {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "owner/repo"},
                clear=False,
            ),
        ):
            self.assertEqual(update_patch_bundle_cache.main(), 1)

    def test_prune_skipped_when_current_tag_bundle_missing(self) -> None:
        # AO-SCR-03: the new tag's download failed (tools dir empty),
        # so the old tag's asset is the source's last good bundle and
        # must survive; the completeness gate still fails the run.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools_dir = root / "tools"
            (tools_dir / "morphe").mkdir(parents=True)
            old_asset = mock.Mock()
            old_asset.name = "morphe--v1.0.0--patches.mpp"
            fake_release = mock.Mock()
            fake_release.get_assets.return_value = [old_asset]
            fake_release.tag_name = "patch-bundle-cache-v1"
            fake_repo = mock.Mock()
            fake_repo.get_releases.return_value = [fake_release]
            fake_gh = mock.Mock()
            fake_gh.get_repo.return_value = fake_repo
            with (
                mock.patch.object(update_patch_bundle_cache, "TOOLS_DIR", tools_dir),
                mock.patch.object(
                    update_patch_bundle_cache, "_get_github", return_value=fake_gh
                ),
                mock.patch.object(
                    update_patch_bundle_cache, "upload_with_retry", return_value=True
                ),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "configured_sources",
                    return_value=["morphe"],
                ),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "FAILURES_FILE",
                    root / "failures.json",
                ),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "STATE_FILE",
                    root / "last-tags.json",
                ),
                mock.patch.dict(
                    os.environ,
                    {
                        "GITHUB_TOKEN": "t",
                        "GITHUB_REPOSITORY": "owner/repo",
                        "SOURCE_TAGS_JSON": json.dumps({"morphe": "v2.0.0"}),
                    },
                    clear=False,
                ),
            ):
                result = update_patch_bundle_cache.main()
            self.assertEqual(result, 1)  # gate still fails loudly
            old_asset.delete_asset.assert_not_called()


class DraftReleaseRemediationTests(unittest.TestCase):
    def test_recorded_output_apks_stop_at_heredoc(self) -> None:
        # AO-SCR-05: log text after the heredoc marker is not fields.
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / "app-src-build.txt"
            status.write_text(
                "app=app\n"
                "status=success\n"
                "apk=real-output.apk\n"
                "\n"
                "traceback_or_error_tail<<EOF\n"
                "apk=forged-by-log.apk\n"
                "EOF\n",
                encoding="utf-8",
            )
            self.assertEqual(
                draft_release._recorded_output_apks(status), ["real-output.apk"]
            )

    def test_list_releases_uses_limit_1000(self) -> None:
        # AO-SCR-07.
        completed = mock.Mock(stdout="[]")
        with mock.patch.object(
            draft_release, "run", return_value=completed
        ) as run_mock:
            self.assertEqual(draft_release.list_releases("owner/repo"), [])
        args = run_mock.call_args.args[0]
        self.assertEqual(args[args.index("--limit") + 1], "1000")


class CreateReleaseClobberTests(unittest.TestCase):
    def test_kept_apk_reuploaded_when_draft_copy_is_stale(self) -> None:
        # AO-SCR-08 + W2-40: SHA256SUMS is computed from local
        # bytes, so a same-name draft asset holding DIFFERENT bytes
        # (digest mismatch, mocked below) must be replaced with the
        # local bytes.  Keep-in-place applies only on a proven
        # digest match (covered by test_r2c_remediation).
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release_dir = root / "release-apks"
            release_dir.mkdir()
            (release_dir / "App.apk").write_bytes(b"local-bytes")
            vt_report = root / "vt.json"
            vt_report.write_text("{}", encoding="utf-8")
            # The gate is mocked below; in production it always
            # writes the exclusions file, and create_release now
            # refuses to publish without it (RC-C R-A2).
            (root / "excl.json").write_text(
                '{"version": 1, "release_tag": "tag", "exclusions": []}',
                encoding="utf-8",
            )
            notes = root / "release_notes.md"
            notes.write_text("notes", encoding="utf-8")
            info = {"isDraft": True, "assets": [{"name": "App.apk"}]}
            # HQ-H-32 state: after the re-upload, the stored digest
            # becomes the local digest (the fake backend reflects
            # the upload, like the real one).
            state = {"uploaded": False}

            def fake_records(_tag, _repo):
                if state["uploaded"]:
                    digest = hashlib.sha256(b"local-bytes").hexdigest()
                    return [("App.apk", f"sha256:{digest}")]
                return [("App.apk", "sha256:" + "0" * 64)]

            def fake_upload(_tag, _repo, path):
                if Path(path).name == "App.apk":
                    state["uploaded"] = True
            with (
                mock.patch.object(create_release, "RELEASE_DIR", release_dir),
                mock.patch.object(create_release, "VT_REPORT", vt_report),
                mock.patch.object(create_release, "VT_CACHE", root / "cache.json"),
                mock.patch.object(create_release, "RELEASE_NOTES", notes),
                mock.patch.object(
                    create_release, "SHA256SUMS", root / "SHA256SUMS.txt"
                ),
                mock.patch.object(
                    create_release, "EXCLUSIONS_PATH", root / "excl.json"
                ),
                mock.patch.object(
                    create_release, "ARTIFACT_ROOT", root / "all-apks"
                ),
                mock.patch.object(
                    create_release, "REPORT_ROOT", root / "build-results"
                ),
                mock.patch.object(
                    create_release.virustotal_gate,
                    "enforce_release_gate",
                    return_value=[],
                ),
                mock.patch.object(
                    create_release,
                    "export_cache",
                    side_effect=lambda _report, cache: (
                        cache.write_text("{}", encoding="utf-8"), 3
                    )[1],
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "release_info",
                    return_value=info,
                ),
                # C8-02/D-1: list_asset_names must be mocked too —
                # unmocked it shells out to the real `gh` and burns
                # real retry sleeps (5s + 10s per call).
                mock.patch.object(
                    create_release.draft_release,
                    "list_asset_names",
                    return_value=["App.apk"],
                ),
                # W2-40: the stored digest describes other bytes, so
                # the kept APK must still be re-uploaded.
                mock.patch.object(
                    create_release.draft_release,
                    "list_asset_records",
                    side_effect=fake_records,
                ),
                mock.patch.object(
                    create_release.draft_release, "upload_asset",
                    side_effect=fake_upload,
                ) as upload,
                mock.patch.object(
                    create_release.draft_release, "upload_assets",
                    side_effect=lambda t, r, items: [
                        upload(t, r, p) or (n or p.name) for p, n in items
                    ],
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "remove_transfer_assets",
                    return_value=[],
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "remove_incomplete_assets",
                    return_value=[],
                ),
                mock.patch.object(create_release, "verify_ready_to_publish"),
                mock.patch.object(create_release.draft_release, "publish_draft"),
            ):
                create_release.create_release("tag", "owner/repo")
            uploaded = [call.args[2].name for call in upload.call_args_list]
            # RC-D B4: the upload set is a publish decision — assert it
            # exactly (under this fixture's mocked paths: VT_CACHE is
            # root/cache.json, EXCLUSIONS_PATH is root/excl.json), so an
            # extra or missing upload fails here instead of shipping.
            # A-3: vt.json (the VT report) is uploaded by
            # create_release itself before verification.
            self.assertEqual(
                sorted(uploaded),
                ["App.apk", "SHA256SUMS.txt", "cache.json", "excl.json",
                 "vt.json"],
            )


class PersistWithheldTests(unittest.TestCase):
    def _manifest_root(self, root: Path) -> Path:
        (root / "app-src").mkdir(parents=True)
        (root / "app-src" / "manifest.json").write_text(
            json.dumps(
                {"app_name": "app", "source": "src", "version": "1.2.3"}
            ),
            encoding="utf-8",
        )
        return root

    def test_withheld_pair_version_does_not_advance(self) -> None:
        # AO-X-02.
        with tempfile.TemporaryDirectory() as directory:
            root = self._manifest_root(Path(directory))
            self.assertEqual(
                save_successful_state.successful_apk_versions(
                    root, {"app"}, set(), {("app", "src")}
                ),
                {},
            )
            self.assertEqual(
                save_successful_state.successful_apk_versions(
                    root, {"app"}, set()
                ),
                {"app": "1.2.3"},
            )

    def test_withheld_pairs_reads_snapshot_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            results = root / "build-results"
            results.mkdir()
            (results / "virustotal_exclusions.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "release_tag": "2026.12.09.1200",
                        "exclusions": [
                            {"app_name": "app", "source": "src"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            previous = Path.cwd()
            os.chdir(root)
            try:
                with mock.patch.dict(
                    os.environ, {"RELEASE_TAG": "2026.12.09.1200"}
                ):
                    self.assertEqual(
                        save_successful_state.withheld_pairs(results),
                        {("app", "src")},
                    )
            finally:
                os.chdir(previous)


class RecordBuildStatusAuthorityTests(unittest.TestCase):
    def _run_main(self, root: Path, report: dict | None) -> tuple[str, dict]:
        (root / "build-metadata").mkdir(parents=True)
        if report is not None:
            (root / "build-metadata" / "build-report.json").write_text(
                json.dumps(report), encoding="utf-8"
            )
        (root / "build.log").write_text("", encoding="utf-8")
        env = {
            "APP_NAME": "myapp",
            "SOURCE": "src",
            "SOURCE_NAME": "Src",
            "BUILD_STATUS": "success",
            "RUN_URL": "https://example.invalid/run",
        }
        previous = Path.cwd()
        os.chdir(root)
        try:
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("GITHUB_STEP_SUMMARY", None)
                self.assertEqual(record_build_status.main(), 0)
        finally:
            os.chdir(previous)
        text = (root / "build-status" / "myapp-src-build.txt").read_text(
            encoding="utf-8"
        )
        payload = json.loads(
            (root / "build-status" / "myapp-src.json").read_text(
                encoding="utf-8"
            )
        )
        return text, payload

    def test_report_output_apks_win_over_glob(self) -> None:
        # AO-X-14: src's recorded list is authoritative; the cwd glob
        # is only a fallback.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "myapp-arm64-v8a-src-v9.9.apk").write_bytes(b"x")
            text, payload = self._run_main(
                root,
                {
                    "app_name": "myapp",
                    "source": "src",
                    "status": "success",
                    "output_apks": ["recorded-output.apk"],
                },
            )
            self.assertIn("apk=recorded-output.apk\n", text)
            self.assertNotIn("apk=myapp-arm64-v8a-src-v9.9.apk", text)
            self.assertEqual(payload["output_apks"], ["recorded-output.apk"])

    def test_glob_fallback_when_report_records_none(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "myapp-arm64-v8a-src-v9.9.apk").write_bytes(b"x")
            text, payload = self._run_main(
                root,
                {"app_name": "myapp", "source": "src", "status": "success"},
            )
            self.assertIn("apk=myapp-arm64-v8a-src-v9.9.apk\n", text)
            self.assertEqual(
                payload["output_apks"], ["myapp-arm64-v8a-src-v9.9.apk"]
            )


if __name__ == "__main__":
    unittest.main()
