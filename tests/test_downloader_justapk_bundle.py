"""justapk split-bundle handling in src/downloader.py.

justapk's own XAPK auto-conversion merges splits at the file level
and drops every config split's ``resources.arsc``, silently
destroying all locale/density resources.  ``download_with_justapk``
therefore disables the auto-conversion and returns split bundles
UNMERGED (2026-12-27): merging before the caller's identity gate
rewrites the archive and destroys the original signature, so the
signer gate rejected genuine downloads (gmail/bearinmindcat).
The container is verified as-is; merging happens only afterwards
in the patch pipeline.
"""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from src import browser_fallback, downloader


def _write_bundle(path: Path) -> bytes:
    with zipfile.ZipFile(path, "w") as bundle:
        bundle.writestr("base.apk", b"base-module")
        bundle.writestr("config.arm64_v8a.apk", b"split-module")
    return path.read_bytes()


def _write_plain_apk(path: Path) -> bytes:
    with zipfile.ZipFile(path, "w") as apk:
        apk.writestr("AndroidManifest.xml", b"<manifest/>")
        apk.writestr("classes.dex", b"dex")
        apk.writestr("resources.arsc", b"arsc")
    return path.read_bytes()


class _FakeDownloader:
    """Stand-in for justapk.APKDownloader with a preset result."""

    instances: list["_FakeDownloader"] = []
    next_path: Path | None = None

    def __init__(
        self,
        sources: object = None,
        auto_convert_xapk: bool = True,
    ) -> None:
        self.kwargs = {"auto_convert_xapk": auto_convert_xapk}
        _FakeDownloader.instances.append(self)

    def download(self, package: str, **kwargs: object) -> SimpleNamespace:
        assert _FakeDownloader.next_path is not None
        return SimpleNamespace(path=_FakeDownloader.next_path)


class DownloadWithJustapkBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        _FakeDownloader.instances = []
        _FakeDownloader.next_path = None

    def _download(self, path: Path) -> Path:
        _FakeDownloader.next_path = path
        with mock.patch("justapk.APKDownloader", _FakeDownloader):
            return downloader.download_with_justapk(
                "com.example.app", "1.0", path.parent
            )

    def test_auto_convert_is_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            _write_plain_apk(path)
            self._download(path)
        instance = _FakeDownloader.instances[-1]
        self.assertEqual(instance.kwargs.get("auto_convert_xapk"), False)

    def test_bundle_result_is_returned_unmerged_byte_identical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.xapk"
            original = _write_bundle(path)
            with mock.patch.object(
                browser_fallback, "merge_apk_bundle"
            ) as merge:
                result = self._download(path)
            merge.assert_not_called()
            self.assertEqual(result, path)
            self.assertEqual(path.read_bytes(), original)

    def test_plain_apk_result_is_returned_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            original = _write_plain_apk(path)
            result = self._download(path)
            self.assertEqual(result, path)
            self.assertEqual(path.read_bytes(), original)

    def test_unrelated_zip_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.xapk"
            with zipfile.ZipFile(path, "w") as bundle:
                bundle.writestr("readme.txt", "not an APK bundle")
            with self.assertRaises(browser_fallback.BrowserFallbackError):
                self._download(path)


if __name__ == "__main__":
    unittest.main()
