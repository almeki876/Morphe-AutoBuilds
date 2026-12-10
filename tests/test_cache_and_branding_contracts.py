import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from src import apk_cache, apk_validation


class CacheAndBrandingContractTests(unittest.TestCase):
    def test_cache_rejects_apk_when_japanese_check_is_unavailable(self) -> None:
        # RC-E E-CACHE-4 / RC-C C-A8: the cache's ja gate was a no-op that
        # accepted everything. UNVERIFIED (aapt unavailable) now fails
        # closed under the default require_japanese=True; the structural
        # check still passes when Japanese is not required.
        with tempfile.TemporaryDirectory() as temp:
            apk = Path(temp) / "base.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
            with patch("src.apk_language._find_aapt", return_value=None):
                with self.assertLogs(level="WARNING") as logs:
                    self.assertFalse(apk_cache.is_valid_apk_archive(apk))
                self.assertTrue(
                    apk_cache.is_valid_apk_archive(apk, require_japanese=False)
                )
            self.assertIn("Japanese resources: unverified", "\n".join(logs.output))

    def test_provider_does_not_control_language_acceptance(self) -> None:
        self.assertNotEqual(
            apk_cache.delivery_profile("aurora-google-play"),
            apk_cache.delivery_profile("apkmirror"),
        )
        self.assertTrue(apk_cache.delivery_profile("apkmirror").endswith("generic-v1"))

    def test_legacy_profileless_asset_is_not_parseable(self) -> None:
        legacy = (
            "baseapk-v1--p_Y29tLmV4YW1wbGU--v_MS4w--"
            + "0" * 64
            + ".apks"
        )
        self.assertIsNone(apk_cache.parse_asset_name(legacy))

    def test_cache_stage_rejects_absent_japanese_resources(self) -> None:
        # RC-E E-CACHE-4 / RC-C C-A8: stage() used to discard the gate
        # result entirely. With Japanese required (default) an ABSENT
        # result now blocks staging for every provider; only an explicit
        # require_japanese=False stages it.
        with tempfile.TemporaryDirectory() as temp:
            apk = Path(temp) / "base.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
                archive.writestr("classes.dex", b"dex")

            with patch("src.apk_cache._contains_japanese", return_value=False):
                with patch.object(apk_cache, "CACHE_DIR", Path(temp) / "cache"):
                    self.assertIsNone(
                        apk_cache.stage(apk, "com.example.app", "1.0", "apkmirror")
                    )
                    self.assertIsNone(
                        apk_cache.stage(
                            apk, "com.example.app", "1.0", "aurora-google-play"
                        )
                    )
                    staged_without_japanese = apk_cache.stage(
                        apk,
                        "com.example.app",
                        "1.0",
                        "apkmirror",
                        require_japanese=False,
                    )
                self.assertIsNotNone(staged_without_japanese)

            with patch("src.apk_cache._contains_japanese", return_value=True):
                # R7-D-6: CACHE_DIR is bound at import time, so setting
                # the env var here never redirected anything — stage()
                # wrote into the tree's real base-apk-cache-out/.
                # Patch the module attribute, as the block above does.
                with patch.object(apk_cache, "CACHE_DIR", Path(temp) / "cache"):
                    staged = apk_cache.stage(
                        apk, "com.example.app", "1.0", "apkmirror"
                    )
                self.assertIsNotNone(staged)
                self.assertIn("apkmirror-generic-v1", staged.name)

    def test_anddea_icon_validator_rejects_default_icon_output(self) -> None:
        app = "youtube"
        source = "revanced-anddea"
        icon_root = Path("patch-assets/anddea/youtube/xisr_evergreen")
        foreground = next(icon_root.glob("mipmap-*/morphe_adaptive_foreground_custom.png"))
        background = next(icon_root.glob("mipmap-*/morphe_adaptive_background_custom.png"))

        with tempfile.TemporaryDirectory() as temp:
            apk = Path(temp) / "youtube-arm64-v8a-patch-v20.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
                archive.writestr("classes.dex", b"dex")
                archive.writestr("res/mipmap/ic_launcher.png", b"default")

            with patch.dict(os.environ, {"APP_NAME": app, "SOURCE": source}, clear=False):
                with self.assertRaises(apk_validation.ApkValidationError):
                    apk_validation.validate_apk(apk, expected_abi="universal")

            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
                archive.writestr("classes.dex", b"dex")
                archive.writestr("res/mipmap/custom_foreground.png", foreground.read_bytes())
                archive.writestr("res/mipmap/custom_background.png", background.read_bytes())

            with patch.dict(os.environ, {"APP_NAME": app, "SOURCE": source}, clear=False):
                apk_validation.validate_apk(apk, expected_abi="universal")


if __name__ == "__main__":
    unittest.main()
