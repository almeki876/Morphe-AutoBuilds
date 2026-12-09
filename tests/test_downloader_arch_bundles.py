"""Arch gate for split bundles in src/downloader.py.

``download_with_justapk`` cannot forward an arch request to the pinned
justapk release, so it ABI-checks the downloaded archive after the fact
via ``_reject_apk_without_arch``. That check used ``validate_apk``,
which requires a manifest/DEX at the top level of the archive -- a
split bundle (.apkm/.apks/.xapk) keeps those inside its nested modules,
so every bundle was rejected, including bundles whose splits provide
exactly the requested ABI (e.g. an armeabi-v7a-only Android TV app).
These tests pin the bundle behaviour with generated fixtures.
"""

from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import downloader


def _apk_bytes(abi: str | None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        archive.writestr("classes.dex", b"dex")
        if abi:
            archive.writestr(f"lib/{abi}/libapp.so", b"native")
    return buffer.getvalue()


def _bundle_bytes(modules: dict[str, str | None]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, abi in modules.items():
            archive.writestr(name, _apk_bytes(abi))
    return buffer.getvalue()


class RejectApkWithoutArchBundleTests(unittest.TestCase):
    def _write(self, directory: str, name: str, data: bytes) -> Path:
        path = Path(directory) / name
        path.write_bytes(data)
        return path

    def test_v7a_apkm_bundle_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp,
                "netflix.apkm",
                _bundle_bytes(
                    {
                        "base.apk": None,
                        "split_config.armeabi_v7a.apk": "armeabi-v7a",
                    }
                ),
            )
            downloader._reject_apk_without_arch(path, "armeabi-v7a")
            self.assertTrue(path.exists())

    def test_arm64_only_apkm_bundle_rejected_for_v7a(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp,
                "wrong.apkm",
                _bundle_bytes(
                    {
                        "base.apk": None,
                        "split_config.arm64_v8a.apk": "arm64-v8a",
                    }
                ),
            )
            with self.assertRaises(IOError):
                downloader._reject_apk_without_arch(path, "armeabi-v7a")
            self.assertFalse(path.exists())

    def test_v7a_xapk_bundle_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp,
                "app.xapk",
                _bundle_bytes(
                    {
                        "base.apk": None,
                        "config.armeabi_v7a.apk": "armeabi-v7a",
                    }
                ),
            )
            downloader._reject_apk_without_arch(path, "armeabi-v7a")
            self.assertTrue(path.exists())

    def test_abi_neutral_bundle_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp,
                "neutral.apks",
                _bundle_bytes({"base.apk": None, "split_feature.apk": None}),
            )
            downloader._reject_apk_without_arch(path, "armeabi-v7a")
            self.assertTrue(path.exists())

    def test_plain_apk_behaviour_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good = self._write(tmp, "good.apk", _apk_bytes("armeabi-v7a"))
            downloader._reject_apk_without_arch(good, "armeabi-v7a")
            self.assertTrue(good.exists())

            bad = self._write(tmp, "bad.apk", _apk_bytes("arm64-v8a"))
            with self.assertRaises(IOError):
                downloader._reject_apk_without_arch(bad, "armeabi-v7a")
            self.assertFalse(bad.exists())


class FallbackChainArchGateTests(unittest.TestCase):
    """The fallback chain must discard wrong-ABI results per attempt.

    Only download_with_justapk checks its own result; apkeep and
    fdroid-archive results used to be returned unchecked, so a wrong-ABI
    file reached the caller and failed the whole build instead of
    letting the chain try the next tool.
    """

    def test_wrong_abi_results_fall_through_to_next_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrong = root / "wrong.apk"
            wrong.write_bytes(_apk_bytes("arm64-v8a"))
            wrong_bundle = root / "wrong.apkm"
            wrong_bundle.write_bytes(
                _bundle_bytes(
                    {
                        "base.apk": None,
                        "split_config.arm64_v8a.apk": "arm64-v8a",
                    }
                )
            )
            good = root / "good.apk"
            good.write_bytes(_apk_bytes("armeabi-v7a"))

            with (
                mock.patch.object(
                    downloader, "download_with_justapk", return_value=wrong
                ),
                mock.patch.object(
                    downloader, "download_with_apkeep", return_value=wrong_bundle
                ),
                mock.patch.object(
                    downloader,
                    "download_from_fdroid_archive",
                    return_value=good,
                ),
            ):
                result = downloader.download_with_fallback_chain(
                    "com.example.tv", "1.0", root, arch="armeabi-v7a"
                )

            self.assertEqual(result, good)
            self.assertFalse(wrong.exists())
            self.assertFalse(wrong_bundle.exists())
            self.assertTrue(good.exists())


if __name__ == "__main__":
    unittest.main()
