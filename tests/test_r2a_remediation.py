"""R2-A regression tests (audit re-audit closure remediation).

Written as plain unittest TestCases so the module runs under BOTH
pytest and ``unittest discover`` (the CI runner).  Orders covered:
A-C1-R, B2-01, A-C4-R, A-M8-R, A-M24-R, A-Min-R1, A-Min-R2.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import check_release_assets, generate_release_tag
from src import apk_identity, aurora_play, downloader, patch_bundle_cache, run_budget
from src import play_version_resolver, tool_manifest, utils as src_utils
from src.browser_fallback import BrowserFallbackError, merge_apk_bundle
from src.versioning import VersionCandidate, parse_candidate


# ------------------------------------------------------------- A-C1-R


class DisplayFragmentRemovalTests(unittest.TestCase):
    """matches() must never relax an asserted code (A-C1-R)."""

    def test_asserted_code_mismatch_fails_even_for_fragment_shape(self) -> None:
        # A candidate whose code coincides with a dotted component of
        # its name, constructed WITH the code asserted (config /
        # resolution provenance): the old display-fragment exception
        # let this pass on the name alone.
        candidate = VersionCandidate(
            name="1.0.111", code="111", raw="111 (1.0.111)"
        )
        self.assertFalse(candidate.matches("1.0.111", "222"))

    def test_asserted_code_unknown_actual_fails_closed(self) -> None:
        candidate = VersionCandidate(
            name="1.0.111", code="111", raw="111 (1.0.111)"
        )
        self.assertFalse(candidate.matches("1.0.111", None))

    def test_asserted_code_exact_match_still_passes(self) -> None:
        candidate = VersionCandidate(
            name="1.0.111", code="111", raw="111 (1.0.111)"
        )
        self.assertTrue(candidate.matches("1.0.111", "111"))

    def test_config_code_coinciding_with_name_component_stays_strict(self) -> None:
        candidate = VersionCandidate(name="4.3.2360", code="2360")
        self.assertTrue(candidate.matches("4.3.2360", "2360"))
        self.assertFalse(candidate.matches("4.3.2360", "2361"))


class DisplayFragmentParseTests(unittest.TestCase):
    """Fragments are neutralised at parse time (A-C1-R)."""

    def test_google_news_fragment_is_not_asserted_as_code(self) -> None:
        candidate = parse_candidate("931240252 (5.161.0.931240252)")
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.name, "5.161.0.931240252")
        self.assertIsNone(candidate.code)
        # Real-data behaviour preserved: the genuine APK carries an
        # unrelated manifest versionCode and must still match.
        self.assertTrue(candidate.matches("5.161.0.931240252", "2022244226"))

    def test_camscanner_fragment_is_not_asserted_as_code(self) -> None:
        candidate = parse_candidate("2607250000 (7.22.5.2607250000)")
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertIsNone(candidate.code)
        self.assertTrue(candidate.matches("7.22.5.2607250000", "72252"))

    def test_real_code_prefix_is_kept(self) -> None:
        candidate = parse_candidate("2508 (6.106.7)")
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.code, "2508")
        self.assertTrue(candidate.matches("6.106.7", "2508"))
        self.assertFalse(candidate.matches("6.106.7", "2509"))


# ------------------------------------------------------------- B2-01


class BareNumericCandidateTests(unittest.TestCase):
    def test_parse_does_not_assert_code_for_bare_numeric(self) -> None:
        candidate = parse_candidate("88600")
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.name, "88600")
        self.assertIsNone(candidate.code)

    def test_resolved_bare_numeric_rejects_differing_known_code(self) -> None:
        parsed = parse_candidate("88600")
        assert parsed is not None
        # Resolution attaches the real manifest code.
        resolved = VersionCandidate(name=parsed.name, code="88600")
        self.assertFalse(resolved.matches("88600", "88601"))
        self.assertFalse(resolved.matches("8.8.6", "88601"))

    def test_resolved_bare_numeric_accepts_exact_code(self) -> None:
        resolved = VersionCandidate(name="88600", code="88600")
        self.assertTrue(resolved.matches("8.8.6", "88600"))
        # Actual code unknown: the exact name match carries it.
        self.assertTrue(resolved.matches("88600", None))


# ------------------------------------------------------------- A-C4-R


class ResumeRoutingTests(unittest.TestCase):
    """check_release_assets routes a re-run to the resume path."""

    def _run_main(self, root: Path, published: bool) -> tuple[int, str]:
        output = root / "github-output.txt"
        env = {
            "GITHUB_OUTPUT": str(output),
            "RELEASE_TAG": "2026.12.09.1200",
            "GITHUB_REPOSITORY": "owner/repo",
        }
        with (
            mock.patch.object(
                check_release_assets, "RELEASE_DIR", root / "release-apks"
            ),
            mock.patch.object(
                check_release_assets, "published_release_exists",
                return_value=published,
            ),
            mock.patch.dict(os.environ, env, clear=False),
        ):
            (root / "release-apks").mkdir(parents=True, exist_ok=True)
            code = check_release_assets.main()
        return code, output.read_text(encoding="utf-8") if output.exists() else ""

    def test_total_zero_with_published_tag_routes_to_resume(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, outputs = self._run_main(Path(directory), published=True)
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", outputs)
            self.assertIn("resumed=true", outputs)

    def test_total_zero_without_published_tag_skips(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, outputs = self._run_main(Path(directory), published=False)
            self.assertEqual(code, 0)
            self.assertIn("skip_release=true", outputs)
            self.assertNotIn("resumed=true", outputs)


# ------------------------------------------------------------- A-M8-R


def _manifest_bytes(source: str, tag: str, files: dict[str, bytes]) -> bytes:
    return json.dumps(
        {
            "source": source,
            "tag": tag,
            "files": [
                {
                    "file": name,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data),
                }
                for name, data in sorted(files.items())
            ],
        }
    ).encode("utf-8")


def _remote(source: str, bundles: dict[str, dict[str, bytes]]) -> dict[str, bytes]:
    remote: dict[str, bytes] = {}
    for tag, files in bundles.items():
        for name, data in files.items():
            remote[patch_bundle_cache.make_asset_name(source, tag, name)] = data
        remote[
            patch_bundle_cache.make_asset_name(
                source, tag, patch_bundle_cache.MANIFEST_FILENAME
            )
        ] = _manifest_bytes(source, tag, files)
    return remote


class _FakeGhDownload:
    def __init__(self, remote_assets: dict[str, bytes]) -> None:
        self.remote_assets = remote_assets

    def __call__(self, cmd, **kwargs):
        dest = Path(cmd[cmd.index("--dir") + 1])
        pattern = cmd[cmd.index("--pattern") + 1]
        dest.mkdir(parents=True, exist_ok=True)
        for name, data in self.remote_assets.items():
            if fnmatch.fnmatchcase(name, pattern):
                (dest / name).write_bytes(data)
        return mock.Mock(returncode=0, stdout="", stderr="")


class BundleTagFallbackTests(unittest.TestCase):
    def test_restore_falls_back_to_older_tag_when_newest_fails_verification(
        self,
    ) -> None:
        remote = _remote(
            "morphe",
            {
                "v1.0.0": {"patches.mpp": b"old-good"},
                "v2.0.0": {"patches.mpp": b"new-good"},
            },
        )
        # Tamper with the newest tag's payload after manifest creation.
        newest = patch_bundle_cache.make_asset_name(
            "morphe", "v2.0.0", "patches.mpp"
        )
        remote[newest] = b"tampered!"
        gh = _FakeGhDownload(remote)
        with tempfile.TemporaryDirectory() as directory:
            dest_dir = Path(directory)
            with mock.patch("subprocess.run", gh):
                restored = patch_bundle_cache.restore_cached_bundle(
                    "morphe", dest_dir, repository="owner/repo", token="t"
                )
            self.assertEqual(restored, ["patches.mpp"])
            self.assertEqual((dest_dir / "patches.mpp").read_bytes(), b"old-good")

    def test_restore_returns_empty_when_no_tag_verifies(self) -> None:
        remote = _remote(
            "morphe",
            {
                "v1.0.0": {"patches.mpp": b"one"},
                "v2.0.0": {"patches.mpp": b"two"},
            },
        )
        for tag in ("v1.0.0", "v2.0.0"):
            name = patch_bundle_cache.make_asset_name("morphe", tag, "patches.mpp")
            remote[name] = b"tampered!"
        gh = _FakeGhDownload(remote)
        with tempfile.TemporaryDirectory() as directory:
            dest_dir = Path(directory)
            with mock.patch("subprocess.run", gh):
                restored = patch_bundle_cache.restore_cached_bundle(
                    "morphe", dest_dir, repository="owner/repo", token="t"
                )
            self.assertEqual(restored, [])
            self.assertFalse((dest_dir / "patches.mpp").exists())


# ------------------------------------------------------------- A-M24-R


class LinkedLegSignerPinTests(unittest.TestCase):
    """The no-candidate linked-gplaydl leg must enforce the pin."""

    PIN = "ab" * 32

    def _download(self, root: Path, verify_side_effect=None):
        linked_file = root / "linked.apk"
        linked_file.write_bytes(b"apk-bytes")
        verify = mock.Mock(side_effect=verify_side_effect)
        with (
            mock.patch.object(aurora_play, "google_play_enabled", return_value=True),
            mock.patch.object(
                play_version_resolver, "resolve_candidate", return_value=None
            ),
            mock.patch.object(
                aurora_play, "_download_with_fast_gplaydl",
                side_effect=RuntimeError("fast failed"),
            ),
            mock.patch.object(
                aurora_play, "_download_with_playfetch_google_play",
                side_effect=RuntimeError("playfetch failed"),
            ),
            mock.patch.object(
                aurora_play, "_download_with_apkeep_google_play",
                side_effect=RuntimeError("apkeep failed"),
            ),
            mock.patch.object(
                aurora_play, "_download_with_linked_gplaydl",
                return_value=linked_file,
            ),
            mock.patch.object(apk_identity, "verify_signing_cert", verify),
        ):
            result = aurora_play.download_candidate(
                "com.example.app",
                None,
                root,
                expected_signing_cert_sha256=self.PIN,
            )
        return result, verify, linked_file

    def test_linked_leg_verifies_signer_pin(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result, verify, linked_file = self._download(Path(directory))
            self.assertEqual(result, linked_file)
            verify.assert_called_once_with(linked_file, self.PIN)

    def test_linked_leg_rejects_wrong_signer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RuntimeError):
                self._download(
                    Path(directory),
                    verify_side_effect=apk_identity.ApkIdentityError(
                        "signing certificate mismatch"
                    ),
                )
            self.assertFalse((Path(directory) / "linked.apk").exists())


# ------------------------------------------------------------- A-Min-R1


class AssetProjectionRealityTests(unittest.TestCase):
    def test_coefficients_match_measured_producers(self) -> None:
        # HQ-C-10 correction: the original measurement missed the
        # provider-outcomes upload and the duplicate base-manifest
        # upload; the real per-target count was 12, not 10.  LEG-02
        # aggregation bundles each producer step's small payloads
        # into one asset, and leg-meta merged the download leg's
        # bundles; successful legs add a build-status bundle for
        # resume-from-draft, so the count is now 4 per target.
        self.assertEqual(generate_release_tag.ASSETS_PER_TARGET_ESTIMATE, 4)
        self.assertEqual(generate_release_tag.RUN_LEVEL_ASSET_ESTIMATE, 7)
        self.assertEqual(generate_release_tag.projected_asset_count([{}]), 11)
        self.assertEqual(generate_release_tag.projected_asset_count([{}] * 90), 367)


# ------------------------------------------------------------- A-Min-R2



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


class ApkEditorBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        run_budget.reset_download_run()

    def tearDown(self) -> None:
        run_budget.reset_download_run()

    def test_merge_refuses_to_start_when_budget_exhausted(self) -> None:
        run_budget.begin_download_run(0.05)
        time.sleep(0.1)
        self.assertLessEqual(run_budget.run_remaining(), 0)
        with mock.patch.object(
            downloader, "download_apkeditor",
            side_effect=AssertionError("fetch must not start"),
        ):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with self.assertRaises(BrowserFallbackError):
                    merge_apk_bundle(root / "bundle.apks", root / "out.apk")

    def test_merge_timeout_is_capped_by_remaining_budget(self) -> None:
        run_budget.begin_download_run(30)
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
                    downloader, "download_apkeditor", return_value=root / "editor.jar"
                ),
                mock.patch("subprocess.run", fake_run),
                mock.patch(
                    "src.apk_validation.assert_valid_apk_archive", return_value=None
                ),
                mock.patch.object(
                    apk_identity, "read_identity",
                    return_value=apk_identity.ApkIdentity("com.example", "1.0", "1"),
                ),
            ):
                result = merge_apk_bundle(bundle, root / "out.apk")
            self.assertEqual(result, root / "out.apk")
        self.assertGreater(captured["timeout"], 0)
        self.assertLessEqual(captured["timeout"], 30)

    def test_fetch_refuses_to_start_when_budget_exhausted(self) -> None:
        run_budget.begin_download_run(0.05)
        time.sleep(0.1)
        pin = mock.Mock()
        pin.user, pin.repo, pin.version = "u", "r", "v1"
        pin.assets = ["APKEditor.jar"]
        release = {
            "assets": [
                {"name": "APKEditor.jar", "browser_download_url": "https://x/y"}
            ]
        }
        with (
            mock.patch.object(tool_manifest, "get_tool", return_value=pin),
            mock.patch.object(
                src_utils, "detect_github_release", return_value=release
            ),
            mock.patch.object(
                downloader, "download_resource",
                side_effect=AssertionError("fetch must not start"),
            ),
        ):
            with self.assertRaises(TimeoutError):
                downloader.download_apkeditor()

    def test_fetch_timeout_is_capped_by_remaining_budget(self) -> None:
        run_budget.begin_download_run(30)
        pin = mock.Mock()
        pin.user, pin.repo, pin.version = "u", "r", "v1"
        pin.assets = ["APKEditor.jar"]
        release = {
            "assets": [
                {"name": "APKEditor.jar", "browser_download_url": "https://x/y"}
            ]
        }
        captured: dict[str, float] = {}

        def fake_call_with_timeout(fn, timeout, what):
            captured["timeout"] = timeout
            return fn()

        with tempfile.TemporaryDirectory() as directory:
            jar = Path(directory) / "APKEditor.jar"
            jar.write_bytes(b"jar")
            with (
                mock.patch.object(tool_manifest, "get_tool", return_value=pin),
                mock.patch.object(
                    src_utils, "detect_github_release", return_value=release
                ),
                mock.patch.object(
                    downloader, "download_resource", return_value=jar
                ),
                mock.patch.object(
                    downloader, "_call_with_timeout", fake_call_with_timeout
                ),
                mock.patch.object(tool_manifest, "verify_tool_file", return_value=None),
            ):
                result = downloader.download_apkeditor()
            self.assertEqual(result, jar)
        self.assertGreater(captured["timeout"], 0)
        self.assertLessEqual(captured["timeout"], 30)


if __name__ == "__main__":
    unittest.main()
