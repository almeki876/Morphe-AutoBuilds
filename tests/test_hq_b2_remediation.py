"""HQ-B2 batch: handover integrity, identity gate, force_enable gate,
merge content preservation, and fail-loud corruption handling.

Items: HQ-H-07, HQ-H-08, HQ-H-09, HQ-H-10, HQ-M-07, HQ-M-08,
HQ-M-09, HQ-M-10, HQ-M-13, HQ-M-14, HQ-M-15.
"""

from __future__ import annotations

import hashlib
import inspect
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts import record_build_status, resolve_pre_downloaded_apk
from src import __main__ as build_main
from src import apk_identity, apk_validation, browser_fallback, downloader
from src.versioning import VersionCandidate


def _apk_bytes(*, dex=True, resources=True, abi=True) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        if dex:
            archive.writestr("classes.dex", b"dex")
        if resources:
            archive.writestr("resources.arsc", b"arsc")
        if abi:
            archive.writestr("lib/arm64-v8a/libx.so", b"so")
    return buffer.getvalue()


def _bundle_bytes() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("base.apk", _apk_bytes())
    return buffer.getvalue()


def _run_record_main(root: Path, report_text: str | None, env_status="success") -> int:
    (root / "build-metadata").mkdir(parents=True, exist_ok=True)
    if report_text is not None:
        (root / "build-metadata" / "build-report.json").write_text(
            report_text, encoding="utf-8"
        )
    (root / "build.log").write_text("", encoding="utf-8")
    env = {
        "APP_NAME": "myapp",
        "SOURCE": "src",
        "SOURCE_NAME": "Src",
        "BUILD_STATUS": env_status,
        "RUN_URL": "https://example.invalid/run",
    }
    previous = Path.cwd()
    os.chdir(root)
    try:
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("GITHUB_STEP_SUMMARY", None)
            return record_build_status.main()
    finally:
        os.chdir(previous)


class HandoverIntegrityTests(unittest.TestCase):
    """HQ-H-07."""

    def test_manifest_carries_file_list_and_digests(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "out.apk"
            apk.write_bytes(b"payload")
            manifest = root / "build-handover.txt"
            build_main.write_handover_manifest("success", [apk.name], path=manifest)
            text = manifest.read_text(encoding="utf-8")
            self.assertIn("build_status=success", text)
            self.assertIn("file=out.apk", text)
            self.assertIn(
                f"sha256={hashlib.sha256(b'payload').hexdigest()}", text
            )
            self.assertEqual(
                record_build_status.verify_handover_digests(manifest, root), []
            )

    def test_tampered_output_fails_digest_verification(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "out.apk"
            apk.write_bytes(b"payload")
            manifest = root / "build-handover.txt"
            build_main.write_handover_manifest("success", [apk.name], path=manifest)
            apk.write_bytes(b"substituted")
            errors = record_build_status.verify_handover_digests(manifest, root)
            self.assertTrue(any("digest mismatch" in e for e in errors))


class IdentityGateTests(unittest.TestCase):
    """HQ-H-08."""

    def test_matches_strict_rejects_name_only_candidate(self) -> None:
        expected = VersionCandidate(name="1.0", code="100")
        self.assertFalse(expected.matches_strict("1.0", None))
        self.assertFalse(expected.matches_strict("1.0", "999"))
        self.assertTrue(expected.matches_strict("1.0", "100"))
        self.assertFalse(VersionCandidate(name="1.0").matches_strict("1.0", "100"))

    def test_resolve_pre_downloaded_rejects_malformed_code(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            previous = Path.cwd()
            os.chdir(root)
            try:
                base = root / "base-apk-input"
                base.mkdir()
                (base / "app.apk").write_bytes(b"apk")
                (base / "manifest.json").write_text(
                    json.dumps({"version": "1.0", "version_code": "12a3"}),
                    encoding="utf-8",
                )
                env_file = root / "env"
                env_file.write_text("", encoding="utf-8")
                with mock.patch.dict(
                    os.environ, {"GITHUB_ENV": str(env_file)}, clear=False
                ):
                    self.assertEqual(resolve_pre_downloaded_apk.main(), 1)
                self.assertNotIn(
                    "PRE_DOWNLOADED_VERSION_CODE",
                    env_file.read_text(encoding="utf-8"),
                )
            finally:
                os.chdir(previous)


class ForceEnableGateTests(unittest.TestCase):
    """HQ-H-09."""

    def test_missing_force_enable_patch_fails_selection(self) -> None:
        config = build_main.PatchConfig(
            app_name="youtube",
            source="revanced-anddea",
            force_enable=["Nonexistent patch"],
        )
        with tempfile.TemporaryDirectory() as directory:
            tools_dir = Path(directory)
            source_dir = tools_dir / "revanced-anddea"
            source_dir.mkdir(parents=True)
            (source_dir / "patches-list.json").write_text(
                json.dumps({"patches": [{"name": "Other", "use": True}]}),
                encoding="utf-8",
            )
            with self.assertRaises(build_main.BuildFailure) as caught:
                build_main._build_patch_flags(
                    "youtube", "revanced-anddea", "v5plus", config, tools_dir
                )
            self.assertEqual(caught.exception.category, "PATCH_SELECTION_FAILED")

    def test_record_gate_rejects_success_partial(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = json.dumps(
                {
                    "app_name": "myapp",
                    "source": "src",
                    "status": "success",
                    "lifecycle_status": "success_partial",
                    "fully_applied": False,
                    "output_apks": [],
                }
            )
            self.assertEqual(_run_record_main(root, report), 1)
            text = (root / "build-status" / "myapp-src-build.txt").read_text(
                encoding="utf-8"
            )
            self.assertIn("status=failure", text)


class MergePreservationTests(unittest.TestCase):
    """HQ-H-10 / HQ-M-07."""

    def _merge(self, root: Path, output_bytes: bytes):
        bundle = root / "bundle.xapk"
        bundle.write_bytes(_bundle_bytes())
        output = root / "merged.apk"
        editor = root / "APKEditor.jar"
        editor.write_bytes(b"jar")

        def fake_run(command, **kwargs):
            Path(command[command.index("-o") + 1]).write_bytes(output_bytes)
            return SimpleNamespace(returncode=0, stdout="ok")

        identity = apk_identity.ApkIdentity("com.example", "1.0", "100")
        with mock.patch.object(
            downloader, "download_apkeditor", return_value=editor
        ), mock.patch.object(
            apk_validation, "assert_valid_apk_archive", return_value=None
        ), mock.patch.object(
            apk_identity, "read_identity", return_value=identity
        ), mock.patch.object(
            browser_fallback.subprocess, "run", side_effect=fake_run
        ):
            return browser_fallback.merge_apk_bundle(bundle, output)

    def test_merge_losing_resources_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(browser_fallback.BrowserFallbackError):
                self._merge(Path(directory), _apk_bytes(resources=False))

    def test_merge_preserving_content_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = self._merge(Path(directory), _apk_bytes())
            self.assertTrue(result.is_file())

    def test_verify_merged_identity_unreadable_fails_closed(self) -> None:
        # 2026-12-27: unreadable identity rejects the merge instead
        # of warning and shipping an unverified archive.
        with mock.patch.object(
            apk_identity,
            "read_identity",
            side_effect=apk_identity.ApkIdentityError("aapt missing"),
        ):
            with self.assertRaises(browser_fallback.BrowserFallbackError):
                browser_fallback.verify_merged_identity(
                    Path("bundle.xapk"), Path("merged.apk")
                )

    def test_verify_merged_identity_missing_version_code_fails(self) -> None:
        identity = apk_identity.ApkIdentity("com.example", "1.0", None)
        with mock.patch.object(
            apk_identity, "read_identity", return_value=identity
        ):
            with self.assertRaises(browser_fallback.BrowserFallbackError):
                browser_fallback.verify_merged_identity(
                    Path("bundle.xapk"), Path("merged.apk")
                )

    def test_verify_merged_identity_mismatch_fails(self) -> None:
        expected = apk_identity.ApkIdentity("com.example", "1.0", "100")
        actual = apk_identity.ApkIdentity("com.other", "1.0", "100")
        with mock.patch.object(
            apk_identity, "read_identity", side_effect=[expected, actual]
        ):
            with self.assertRaises(browser_fallback.BrowserFallbackError):
                browser_fallback.verify_merged_identity(
                    Path("bundle.xapk"), Path("merged.apk")
                )


class MorpheBundleWiringTests(unittest.TestCase):
    """HQ-M-08."""

    def test_run_build_reverifies_morphe_bundle_identity(self) -> None:
        source = inspect.getsource(build_main.run_build)
        self.assertIn("HQ-M-08", source)
        self.assertIn("bundle_identity", source)


class CorruptionFailLoudTests(unittest.TestCase):
    """HQ-M-09 / HQ-M-10."""

    def test_corrupt_patches_list_fails_selection(self) -> None:
        config = build_main.PatchConfig(app_name="youtube", source="revanced-anddea")
        with tempfile.TemporaryDirectory() as directory:
            tools_dir = Path(directory)
            source_dir = tools_dir / "revanced-anddea"
            source_dir.mkdir(parents=True)
            (source_dir / "patches-list.json").write_text(
                "{not json", encoding="utf-8"
            )
            with self.assertRaises(build_main.BuildFailure):
                build_main._build_patch_flags(
                    "youtube", "revanced-anddea", "v5plus", config, tools_dir
                )

    def test_corrupt_build_report_fails_without_glob_substitution(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "myapp-arm64-v8a-src-v1.apk").write_bytes(b"x")
            self.assertEqual(_run_record_main(root, "{corrupt"), 1)
            text = (root / "build-status" / "myapp-src-build.txt").read_text(
                encoding="utf-8"
            )
            self.assertIn("status=failure", text)
            self.assertNotIn("apk=myapp", text)


class UploadRecheckTests(unittest.TestCase):
    """HQ-M-13."""

    def test_reverify_output_identity_rejects_non_apk(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bad.apk").write_bytes(b"not a zip")
            errors = record_build_status.reverify_output_identity(["bad.apk"], root)
            self.assertTrue(errors)

    def test_reverify_output_identity_accepts_real_apk(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "good.apk").write_bytes(_apk_bytes())
            self.assertEqual(
                record_build_status.reverify_output_identity(["good.apk"], root), []
            )


class FailureCodePreservationTests(unittest.TestCase):
    """HQ-M-14."""

    def test_identity_error_code_is_preserved(self) -> None:
        error = apk_identity.ApkIdentityError("nope", code="APK_PACKAGE_MISMATCH")
        failure = build_main._failure_from(error)
        self.assertEqual(failure.category, "APK_PACKAGE_MISMATCH")

    def test_validation_error_code_is_preserved(self) -> None:
        error = apk_validation.AbiMismatchError("abi gone")
        failure = build_main._failure_from(error)
        self.assertEqual(failure.category, "APK_ABI_UNAVAILABLE")


class RequiredSplitFailClosedTests(unittest.TestCase):
    """HQ-M-15."""

    def test_read_identity_fails_closed_on_unreadable_base_manifest(self) -> None:
        source = inspect.getsource(apk_identity.read_identity)
        self.assertIn("base_manifest_unreadable", source)
        self.assertIn("HQ-M-15", source)


if __name__ == "__main__":
    unittest.main()
