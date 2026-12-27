from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from src import apk_validation, browser_fallback, downloader


class BrowserFallbackRegressionTests(unittest.TestCase):
    def test_uptodown_generic_current_download_is_not_historical_proof(self) -> None:
        self.assertTrue(
            browser_fallback._is_generic_uptodown_url(
                "https://example.en.uptodown.com/android/download"
            )
        )
        self.assertFalse(
            browser_fallback._is_generic_uptodown_url(
                "https://example.en.uptodown.com/android/download/123456789"
            )
        )
        self.assertFalse(
            browser_fallback._is_generic_uptodown_url(
                "https://dw.uptodown.com/dwn/release-token"
            )
        )

    def test_assert_apk_or_bundle_rejects_unrelated_zip(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "not-an-apk.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("readme.txt", "not an APK bundle")

            with self.assertRaisesRegex(
                browser_fallback.BrowserFallbackError, "no APK modules"
            ):
                browser_fallback.assert_apk_or_bundle(archive)

    def test_assert_apk_or_bundle_keeps_split_bundle_unmerged(self) -> None:
        # 2026-12-27 (gmail): download routes must not merge before
        # the identity/signer gate; the container passes through
        # byte-identical and merging happens after verification.
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "release.xapk"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("base.apk", b"base")
                bundle.writestr("config.arm64_v8a.apk", b"split")
            original = archive.read_bytes()
            with mock.patch.object(
                browser_fallback, "merge_apk_bundle"
            ) as merge:
                result = browser_fallback.assert_apk_or_bundle(archive)
            merge.assert_not_called()
            self.assertEqual(result, archive)
            self.assertEqual(archive.read_bytes(), original)

    def test_signer_mismatch_module_rejects_container(self) -> None:
        # A module signed by a different signer than its siblings
        # must reject the whole container at the gate.
        from src import apk_identity

        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "release.xapk"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("base.apk", b"base")
                bundle.writestr("config.arm64_v8a.apk", b"split")
            with mock.patch.object(
                apk_identity,
                "read_signing_certs",
                return_value=[{"a" * 64}, {"b" * 64}],
            ):
                with self.assertRaises(apk_identity.ApkIdentityError):
                    apk_identity.verify_signer_present(archive)

    def test_container_without_modules_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "empty.xapk"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("manifest.json", "{}")
            with self.assertRaises(browser_fallback.BrowserFallbackError):
                browser_fallback.assert_apk_or_bundle(archive)

if __name__ == "__main__":
    unittest.main()
