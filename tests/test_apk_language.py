import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src.apk_language import (
    JapaneseResourceStatus,
    inspect_japanese_resources,
)


class ApkLanguageTests(unittest.TestCase):
    def _apk(self, root: Path, name: str = "app.apk", *entries: str) -> Path:
        path = root / name
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            for entry in entries:
                archive.writestr(entry, b"resource")
        return path

    @mock.patch("src.apk_language._find_aapt", return_value=None)
    def test_missing_aapt_is_unverified(self, _aapt: mock.Mock) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = inspect_japanese_resources(self._apk(Path(directory)))
        self.assertIs(result.status, JapaneseResourceStatus.UNVERIFIED)
        self.assertIn("unavailable", result.detail)

    @mock.patch("src.apk_language._find_aapt", return_value="aapt")
    @mock.patch("src.apk_language.subprocess.run")
    def test_aapt_config_ja_is_present(
        self, run: mock.Mock, _aapt: mock.Mock
    ) -> None:
        run.return_value = subprocess.CompletedProcess(
            [], 0, "config (ja-rJP)\n", ""
        )
        with tempfile.TemporaryDirectory() as directory:
            result = inspect_japanese_resources(self._apk(Path(directory)))
        self.assertIs(result.status, JapaneseResourceStatus.PRESENT)

    @mock.patch("src.apk_language._find_aapt", return_value="aapt")
    @mock.patch("src.apk_language.subprocess.run")
    def test_successful_aapt_without_ja_is_absent(
        self, run: mock.Mock, _aapt: mock.Mock
    ) -> None:
        run.return_value = subprocess.CompletedProcess([], 0, "config en\n", "")
        with tempfile.TemporaryDirectory() as directory:
            result = inspect_japanese_resources(self._apk(Path(directory)))
        self.assertIs(result.status, JapaneseResourceStatus.ABSENT)

    @mock.patch("src.apk_language._find_aapt", return_value="aapt")
    @mock.patch("src.apk_language.subprocess.run")
    def test_aapt_failure_is_unverified(
        self, run: mock.Mock, _aapt: mock.Mock
    ) -> None:
        run.return_value = subprocess.CompletedProcess([], 1, "", "bad archive")
        with tempfile.TemporaryDirectory() as directory:
            result = inspect_japanese_resources(self._apk(Path(directory)))
        self.assertIs(result.status, JapaneseResourceStatus.UNVERIFIED)
        self.assertIn("exited with 1", result.detail)

    @mock.patch("src.apk_language._find_aapt", return_value=None)
    def test_values_bcp47_path_is_supplemental_present(
        self, _aapt: mock.Mock
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = inspect_japanese_resources(
                self._apk(Path(directory), "app.apk", "res/values-b+ja+JP/strings.xml")
            )
        self.assertIs(result.status, JapaneseResourceStatus.PRESENT)

    @mock.patch("src.apk_language._find_aapt", return_value=None)
    def test_locale_config_ja_is_supplemental_present(
        self, _aapt: mock.Mock
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = self._apk(root)
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr(
                    "res/xml/locales_config.xml",
                    '<locale-config><locale android:name="ja"/></locale-config>',
                )
            result = inspect_japanese_resources(path)
        self.assertIs(result.status, JapaneseResourceStatus.PRESENT)

    @mock.patch("src.apk_language._find_aapt", return_value=None)
    def test_split_container_uses_japanese_split_name(
        self, _aapt: mock.Mock
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = self._apk(root, "base.apk")
            path = root / "bundle.apks"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("base.apk", base.read_bytes())
                archive.writestr("split_config.ja.apk", base.read_bytes())
            result = inspect_japanese_resources(path)
        self.assertIs(result.status, JapaneseResourceStatus.PRESENT)


    @mock.patch("src.apk_language._find_aapt", return_value=None)
    def test_split_container_present_despite_resourceless_config_split(
        self, _aapt: mock.Mock
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = self._apk(root, "base.apk", "res/values-ja/strings.xml")
            config = self._apk(
                root, "config.apk", "lib/arm64-v8a/libfoo.so"
            )
            path = root / "bundle.apks"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("base.apk", base.read_bytes())
                archive.writestr(
                    "config.arm64_v8a.apk", config.read_bytes()
                )
            result = inspect_japanese_resources(path)
        self.assertIs(result.status, JapaneseResourceStatus.PRESENT)

    @mock.patch("src.apk_language._find_aapt", return_value="aapt")
    @mock.patch("src.apk_language.subprocess.run")
    def test_split_container_absent_not_poisoned_by_resourceless_split(
        self, run: mock.Mock, _aapt: mock.Mock
    ) -> None:
        # Real aapt fails on a module without resources.arsc ("Failed to
        # retrieve resource table"); pre-fix that UNVERIFIED poisoned the
        # container verdict even though the resource-bearing base split
        # was inspected and found ABSENT.
        def fake_aapt(command, **_kwargs):
            with zipfile.ZipFile(command[-1]) as archive:
                names = archive.namelist()
            if "resources.arsc" not in names:
                return subprocess.CompletedProcess(
                    command,
                    1,
                    "",
                    "error: Failed to retrieve resource table.",
                )
            return subprocess.CompletedProcess(command, 0, "config en\n", "")

        run.side_effect = fake_aapt
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = self._apk(root, "base.apk", "resources.arsc")
            config = self._apk(
                root, "config.apk", "lib/arm64-v8a/libfoo.so"
            )
            path = root / "bundle.apks"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("base.apk", base.read_bytes())
                archive.writestr(
                    "config.arm64_v8a.apk", config.read_bytes()
                )
            result = inspect_japanese_resources(path)
        self.assertIs(result.status, JapaneseResourceStatus.ABSENT)

    @mock.patch("src.apk_language._find_aapt", return_value=None)
    def test_split_container_all_resourceless_is_unverified(
        self, _aapt: mock.Mock
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = self._apk(
                root, "config.apk", "lib/arm64-v8a/libfoo.so"
            )
            path = root / "bundle.apks"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(
                    "config.arm64_v8a.apk", config.read_bytes()
                )
            result = inspect_japanese_resources(path)
        self.assertIs(result.status, JapaneseResourceStatus.UNVERIFIED)
        self.assertIn("no nested APK carries a resource table", result.detail)


if __name__ == "__main__":
    unittest.main()
