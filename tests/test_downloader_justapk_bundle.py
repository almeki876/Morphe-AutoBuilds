"""justapk split-bundle handling in src/downloader.py.

justapk's own XAPK auto-conversion merges splits at the file level
and drops every config split's ``resources.arsc``, silently
destroying all locale/density resources (harness run 2: the merged
countdown-widget APK lost its Japanese resources and was rejected by
the Japanese gate). ``download_with_justapk`` therefore disables the
auto-conversion and routes bundles through the APKEditor merge
shared with the browser download path.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from src import downloader


class _FakeDownloader:
    """Stand-in for justapk.APKDownloader with a preset result."""

    instances: list["_FakeDownloader"] = []
    next_path: Path | None = None

    # Mirror the pinned justapk 0.1.1 constructor signature; the code
    # under test inspects it to decide whether the flag can be passed.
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

    def _download(self, directory: Path, name: str) -> Path:
        raw = directory / name
        raw.write_bytes(b"bundle-or-apk")
        _FakeDownloader.next_path = raw
        with mock.patch("justapk.APKDownloader", _FakeDownloader):
            return downloader.download_with_justapk(
                "com.example.app", "1.0", directory
            )

    def test_auto_convert_is_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self._download(Path(tmp), "app.apk")
        instance = _FakeDownloader.instances[-1]
        self.assertEqual(instance.kwargs.get("auto_convert_xapk"), False)

    def test_bundle_result_is_merged_via_apkeditor_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            merged = root / "app-merged.apk"
            normalize = mock.Mock(return_value=merged)
            with mock.patch(
                "src.browser_fallback._normalize_apk_bundle", normalize
            ):
                result = self._download(root, "app.xapk")
        normalize.assert_called_once()
        self.assertEqual(result, merged)

    def test_plain_apk_result_is_returned_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            normalize = mock.Mock()
            with mock.patch(
                "src.browser_fallback._normalize_apk_bundle", normalize
            ):
                result = self._download(root, "app.apk")
        normalize.assert_not_called()
        self.assertEqual(result.name, "app.apk")


class NormalizeJustapkBundleTests(unittest.TestCase):
    def test_non_bundle_suffix_passes_through(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            path.write_bytes(b"apk")
            with mock.patch(
                "src.browser_fallback._normalize_apk_bundle"
            ) as normalize:
                self.assertEqual(
                    downloader._normalize_justapk_bundle(path), path
                )
            normalize.assert_not_called()

    def test_bundle_suffix_delegates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apks"
            path.write_bytes(b"bundle")
            merged = Path(tmp) / "merged.apk"
            with mock.patch(
                "src.browser_fallback._normalize_apk_bundle",
                return_value=merged,
            ) as normalize:
                self.assertEqual(
                    downloader._normalize_justapk_bundle(path), merged
                )
            normalize.assert_called_once_with(path)


if __name__ == "__main__":
    unittest.main()
