"""G1 root-cause remediation regression tests (RC-A / RC-B / RC-C / RC-E).

Each test models the production shape that hid the original defect:
free-text version strings with spaces, CDN responses that ignore Range,
details objects with drifting attributes, cache candidates whose local
mtimes disagree with their names.
"""

import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from src import apk_cache, apk_identity, cache_contract, downloader, gplaydl_profile_retry, google_play_metadata, patch_bundle_cache, providers, utils
from src.apk_identity import ApkIdentity, ApkIdentityError
from src.versioning import VersionCandidate


class GplaydlProfileLoggingTests(unittest.TestCase):
    def test_unknown_preferred_profile_warns_instead_of_name_error(self) -> None:
        # RC-A A5-P1: logging was never imported at module level, so this
        # "safe degradation" path raised NameError.
        profiles = [("pixel_9", {"UserReadableName": "Pixel 9"})]
        with self.assertLogs(level="WARNING") as logs:
            result = gplaydl_profile_retry.ordered_priority_profiles(
                profiles, "pixle_9_typo"
            )
        self.assertEqual(result, profiles)
        self.assertIn("matches no known device profile", "\n".join(logs.output))


class DeliverableNameTests(unittest.TestCase):
    def test_version_with_spaces_is_sanitized_at_creation(self) -> None:
        # RC-A A3-F1 with the exact production Discord version string.
        from src import __main__ as build_main

        name = build_main._deliverable_apk_name(
            "discord", "arm64-v8a", "venus", "351.11 - Stable"
        )
        self.assertEqual(name, "discord-arm64-v8a-venus-v351.11---Stable.apk")
        self.assertNotIn(" ", name)

    def test_version_with_separator_cannot_escape_directory(self) -> None:
        from src import __main__ as build_main

        name = build_main._deliverable_apk_name("app", "arm64-v8a", "src", "1.0/../../x")
        self.assertNotIn("/", name)
        self.assertNotIn("\\", name)
        self.assertEqual(Path(name).name, name)


class GitLabTagTests(unittest.TestCase):
    def test_missing_tag_raises_instead_of_using_latest(self) -> None:
        # RC-C C-A13
        payload = json.dumps(
            [{"tag_name": "v9.9.9", "name": "v9.9.9", "assets": {"links": []}}]
        ).encode()
        response = mock.MagicMock()
        response.read.return_value = payload
        response.__enter__ = lambda s: response
        response.__exit__ = lambda *a: False
        with mock.patch("urllib.request.urlopen", return_value=response):
            with self.assertRaisesRegex(ValueError, "no release for tag"):
                utils.detect_gitlab_release(
                    "user", "repo", "v1.0.0", retries=1, retry_delay=0
                )


class PlayIdentityDriftTests(unittest.TestCase):
    def test_details_without_package_attribute_yield_no_identity(self) -> None:
        # RC-C C-A11: the requested package was the getattr default, so a
        # drifting response object passed the package check vacuously.
        details = SimpleNamespace(version_string="1.2.3", version_code="123")
        self.assertIsNone(google_play_metadata._identity(details, "com.example.app"))

    def test_details_with_matching_package_yield_identity(self) -> None:
        details = SimpleNamespace(
            package="com.example.app", version_string="1.2.3", version_code="123"
        )
        candidate = google_play_metadata._identity(details, "com.example.app")
        self.assertEqual(candidate, VersionCandidate(name="1.2.3", code="123"))


class VersionOrderingTests(unittest.TestCase):
    def test_prerelease_ranks_below_stable(self) -> None:
        # RC-A A4-01
        self.assertEqual(
            utils.get_highest_version(["1.2.3-rc1", "1.2.3"]), "1.2.3"
        )
        self.assertEqual(
            utils.get_highest_version(["26.12.1", "26.12.1+rc1"]), "26.12.1"
        )
        self.assertEqual(
            utils.get_highest_version(["1.0 - Stable", "1.0-rc1"]), "1.0 - Stable"
        )

    def test_trailing_zero_components_compare_equal(self) -> None:
        self.assertEqual(utils.normalize_version("1.2"), utils.normalize_version("1.2.0"))
        self.assertEqual(
            utils.get_highest_version(["1.2", "1.2.0", "1.1.9"]), "1.2"
        )


class Plain403Tests(unittest.TestCase):
    def test_plain_403_fails_request_without_poisoning_host(self) -> None:
        # RC-A A4-02
        response = SimpleNamespace(
            status_code=403,
            url="https://example.com/app",
            headers={},
            text="",
            content=b"",
            close=lambda: None,
        )
        session = SimpleNamespace(get=lambda url, **kw: response)
        with mock.patch.object(utils, "is_bot_challenge", return_value=False), \
            mock.patch("src.session", session):
            utils._BLOCKED_HOSTS.discard("example.com")
            with self.assertRaises(utils.BotProtectionError):
                utils.cf_aware_get("https://example.com/app", retries=1)
        self.assertNotIn("example.com", utils._BLOCKED_HOSTS)


class ApkPureProbeTests(unittest.TestCase):
    def _response(self, status: int, filename: str | None) -> SimpleNamespace:
        headers = {"content-type": "application/octet-stream"}
        if filename:
            headers["content-disposition"] = f'attachment; filename="{filename}"'
        return SimpleNamespace(
            status_code=status,
            headers=headers,
            content=b"PK\x03\x04",
            raise_for_status=lambda: None,
            close=lambda: None,
        )

    def test_probe_rejects_non_206_response(self) -> None:
        # RC-A A4-03: CDN ignored Range and streamed the whole APK.
        from src import apkpure

        with mock.patch.object(
            utils, "cf_aware_get", return_value=self._response(200, "App_1.0_APKPure.apk")
        ):
            with self.assertRaisesRegex(ValueError, "ignored the Range"):
                apkpure._probe_direct_endpoint("https://example.invalid/dl")

    def test_probe_rejects_unusable_filename(self) -> None:
        from src import apkpure

        with mock.patch.object(
            utils, "cf_aware_get", return_value=self._response(206, None)
        ), mock.patch.object(utils, "extract_filename", return_value="com.example.app"):
            with self.assertRaisesRegex(ValueError, "no usable filename"):
                apkpure._probe_direct_endpoint("https://example.invalid/dl")

    def test_probe_returns_versioned_filename(self) -> None:
        from src import apkpure

        with mock.patch.object(
            utils,
            "cf_aware_get",
            return_value=self._response(206, "App_1.2.3_APKPure.apk"),
        ):
            self.assertEqual(
                apkpure._probe_direct_endpoint("https://example.invalid/dl"),
                "App_1.2.3_APKPure.apk",
            )


class SplitIdentityTests(unittest.TestCase):
    def test_unreadable_base_apk_is_not_substituted_by_split(self) -> None:
        # RC-C C-A10: a parseable split used to supply the identity for a
        # container whose base.apk could not be read.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.apkm"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("base.apk", b"base")
                archive.writestr("split_config.arm64_v8a.apk", b"split")
            with mock.patch.object(
                apk_identity, "find_aapt", return_value="aapt"
            ), mock.patch.object(
                apk_identity,
                "_read_plain_apk_identity",
                side_effect=[
                    ApkIdentityError("corrupt manifest"),
                    ApkIdentity("com.example.app", "1.0", "1"),
                ],
            ):
                with self.assertRaisesRegex(ApkIdentityError, "base.apk.*unreadable"):
                    apk_identity.read_identity(path)


class BundleCacheNameTests(unittest.TestCase):
    def test_tag_with_plus_and_unicode_roundtrips(self) -> None:
        # RC-A A3-F2: legal tags like v1.0+build5 were corrupted by
        # GitHub sanitization under raw concatenation.
        name = patch_bundle_cache.make_asset_name("morphe", "v1.0+build5", "patches.mpp")
        self.assertNotIn("+", name)
        self.assertEqual(
            patch_bundle_cache.parse_asset_name(name),
            ("morphe", "v1.0+build5", "patches.mpp"),
        )
        name = patch_bundle_cache.make_asset_name("s", "タグ", "f.mpp")
        self.assertEqual(
            patch_bundle_cache.parse_asset_name(name), ("s", "タグ", "f.mpp")
        )


class BaseCacheDeterminismTests(unittest.TestCase):
    def _asset(self, directory: Path, payload: bytes) -> Path:
        # The digest segment must be the payload's real SHA-256 (the
        # cache validates it against the file), so hash after writing.
        import hashlib

        raw = directory / "raw.zip"
        with zipfile.ZipFile(raw, "w") as archive:
            archive.writestr("AndroidManifest.xml", payload)
        digest = hashlib.sha256(raw.read_bytes()).hexdigest()
        name = (
            f"baseapk-v2--p_{apk_cache._encode('com.example.app')}"
            f"--v_{apk_cache._encode('1.0')}--{digest}"
            f"--dp_{apk_cache.delivery_profile('apkpure', 'arm64-v8a')}.apk"
        )
        path = directory / name
        raw.replace(path)
        return path

    def test_restore_winner_is_name_determined_not_mtime(self) -> None:
        # RC-E E-CACHE-1: newest local mtime used to pick the winner.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache_dir = root / "cache"
            cache_dir.mkdir()
            first = self._asset(cache_dir, b"first")
            second = self._asset(cache_dir, b"second")
            earlier, later = sorted([first, second], key=lambda p: p.name)
            payloads = {first: b"first", second: b"second"}
            os.utime(earlier, (1_000_000, 1_000_000))
            os.utime(later, (2_000_000, 2_000_000))  # newer mtime, later name
            from src.apk_language import JapaneseResourceInspection, JapaneseResourceStatus

            present = JapaneseResourceInspection(
                JapaneseResourceStatus.PRESENT, "values-ja present"
            )
            with mock.patch.object(apk_cache, "CACHE_DIR", cache_dir), mock.patch.object(
                apk_cache, "inspect_japanese_resources", return_value=present
            ):
                # R7-D-6: restore() copies the winner into the CWD as
                # cached-<app>-v<version>.apk — run it inside a temp
                # working directory so the suite stops writing that
                # file into the repository tree.
                work = root / "work"
                work.mkdir()
                old_cwd = Path.cwd()
                os.chdir(work)
                try:
                    restored = apk_cache.restore(
                        "com.example.app", "1.0", "myapp", arch="arm64-v8a"
                    )
                finally:
                    os.chdir(old_cwd)
            self.assertIsNotNone(restored)
            with zipfile.ZipFile(work / restored) as archive:
                self.assertEqual(
                    archive.read("AndroidManifest.xml"), payloads[earlier]
                )


class CacheContractTests(unittest.TestCase):
    def test_apk_cache_tag_matches_contract(self) -> None:
        # RC-E E-CACHE-3: one canonical tag across modules.
        self.assertEqual(apk_cache.CACHE_TAG, cache_contract.CACHE_CONTRACT_TAG)

    def test_enforce_overrides_legacy_tag_loudly(self) -> None:
        # RC-B B-05: the override must be visible, not silent.
        with mock.patch.dict(
            os.environ, {"BASE_APK_CACHE_TAG": "base-apk-cache-v2"}
        ):
            with self.assertLogs(level="WARNING") as logs:
                cache_contract.enforce()
            self.assertEqual(
                os.environ["BASE_APK_CACHE_TAG"], cache_contract.CACHE_CONTRACT_TAG
            )
        self.assertIn("Ignoring legacy BASE_APK_CACHE_TAG", "\n".join(logs.output))


class DirectUrlVersionTests(unittest.TestCase):
    def test_unresolved_version_comes_from_downloaded_manifest(self) -> None:
        # RC-C P-A1: previously the version degraded to the literal
        # "latest" and the identity gate ran with candidate=None.
        with tempfile.TemporaryDirectory() as directory:
            payload = Path(directory) / "download.apk"
            with zipfile.ZipFile(payload, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
            config = {
                "direct_url": "https://example.invalid/app.apk",
                "package": "com.example.app",
            }
            gate_candidates: list = []

            def fake_validate(path, package, candidate=None, **kwargs):
                gate_candidates.append(candidate)
                return ApkIdentity(package, "3.2.1", "77")

            with mock.patch.object(
                providers, "load_config", return_value=dict(config)
            ), mock.patch.object(providers, "MODULES", {}), mock.patch.object(
                providers, "signing_cert_sha256", return_value=None
            ), mock.patch.object(
                downloader.apk_cache, "restore", return_value=None
            ), mock.patch.object(
                downloader.apk_cache, "is_valid_apk_archive", return_value=True
            ), mock.patch.object(
                downloader.apk_cache, "stage", return_value=None
            ), mock.patch.object(
                downloader, "download_resource", return_value=payload
            ), mock.patch.object(
                apk_identity, "validate_identity", side_effect=fake_validate
            ), mock.patch.object(
                apk_identity,
                "read_identity",
                return_value=ApkIdentity("com.example.app", "3.2.1", "77"),
            ), mock.patch.object(
                downloader.apk_validation, "validate_required_abi", return_value=set()
            ), mock.patch.object(
                downloader.provenance, "record", return_value=None
            ):
                result = downloader.download_platform(
                    "myapp", "github", "cli", "bundle", version_candidates=[]
                )
            self.assertEqual(result[1], "3.2.1")
            self.assertTrue(gate_candidates)
            self.assertTrue(
                all(c is not None and c.name == "3.2.1" for c in gate_candidates)
            )


if __name__ == "__main__":
    unittest.main()
