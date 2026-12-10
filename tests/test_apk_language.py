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
    """Unit tests for paths the real-capture fixtures cannot reach.

    D-4: parser verdicts (PRESENT/ABSENT from tool output) are NOT
    tested here with fabricated stdout — that is the anti-pattern
    that let C2-01 ship.  Those verdicts are covered by
    RealToolOutputFixtureTests below over genuine tool captures
    (aapt/aapt2 x present/absent).  The two fabricated-stdout tests
    that duplicated that coverage were removed.

    Remaining mocks and why fixtures cannot replace them:
    - ``_find_aapt -> None``: no tool installed — a fixture is tool
      *output*; it cannot express the tool being absent.
    - aapt exit-1 failure: fixtures are successful (exit 0) captures;
      the UNVERIFIED-on-failure path needs a failing process.
    - the split-container fake below *simulates per-module tool
      behavior* (aapt fails on modules without resources.arsc) to
      exercise container aggregation; fixtures are single-APK dumps
      and cannot express a multi-module container.
    """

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
            ja = self._apk(root, "ja.apk", "res/values-ja/strings.xml")
            path = root / "bundle.apks"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("base.apk", base.read_bytes())
                archive.writestr("split_config.ja.apk", ja.read_bytes())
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


class RealToolOutputFixtureTests(unittest.TestCase):
    """Parser regression tests over REAL captured tool output (C2-01).

    The fixtures under tests/fixtures/apk_language/ are excerpts of
    actual ``aapt``/``aapt2 dump resources`` runs (Android build-tools
    36.0.0 and 37.0.0) against two real APKs:

    - ``line``: the real LINE base APK (jp.naver.line.android), which
      genuinely contains Japanese resources;
    - ``countdown-apkeditor``: countdown-widget merged with APKEditor,
      Japanese resources intact;
    - ``countdown-justapk``: the same app merged by justapk's lossy
      file-level merge, which destroyed every config split's
      resources.arsc -- both tools must keep reporting ABSENT for it,
      and its only "ja" occurrences are inside the word "adjacent".

    The pre-fix parser understood only the aapt v1 ``config ja``
    header format, so every aapt2 fixture below fell through to
    ABSENT. Mocking subprocess.run is unavoidable (CI has no SDK),
    but the text fed to the parser is real tool output, never
    hand-written format guesses.

    Recapture procedure (D-4): when the Android build-tools version
    is bumped, regenerate these fixtures from the same reference APKs
    (real LINE base APK; countdown-widget merged by APKEditor and by
    justapk) with ``aapt dump resources <apk>`` and
    ``aapt2 dump resources <apk>``, replacing the corresponding
    ``<tool>-<version>-<subject>.txt`` files, and update the version
    numbers in the file names and in this docstring.
    """

    FIXTURES = Path(__file__).parent / "fixtures" / "apk_language"

    def _inspect_with_output(self, fixture: str, tool: str) -> object:
        text = (self.FIXTURES / fixture).read_text(encoding="utf-8")
        completed = subprocess.CompletedProcess([], 0, text, "")
        with tempfile.TemporaryDirectory() as directory:
            apk = self._apk(Path(directory))
            with (
                mock.patch(
                    "src.apk_language._find_aapt", return_value=tool
                ),
                mock.patch(
                    "src.apk_language.subprocess.run",
                    return_value=completed,
                ),
            ):
                return inspect_japanese_resources(apk)

    def _apk(self, root: Path) -> Path:
        path = root / "app.apk"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("resources.arsc", b"table")
        return path

    def test_aapt_line_fixtures_are_present(self) -> None:
        for fixture in ("aapt-36.0.0-line.txt", "aapt-37.0.0-line.txt"):
            with self.subTest(fixture=fixture):
                result = self._inspect_with_output(fixture, "aapt")
                self.assertIs(result.status, JapaneseResourceStatus.PRESENT)

    def test_aapt2_line_fixtures_are_present(self) -> None:
        # Regression for C2-01: aapt2 prefixes values with "(ja)"
        # instead of printing "config ja" headers.
        for fixture in ("aapt2-36.0.0-line.txt", "aapt2-37.0.0-line.txt"):
            with self.subTest(fixture=fixture):
                result = self._inspect_with_output(fixture, "aapt2")
                self.assertIs(result.status, JapaneseResourceStatus.PRESENT)

    def test_countdown_apkeditor_fixtures_are_present(self) -> None:
        for fixture, tool in (
            ("aapt-37.0.0-countdown-apkeditor.txt", "aapt"),
            ("aapt2-37.0.0-countdown-apkeditor.txt", "aapt2"),
        ):
            with self.subTest(fixture=fixture):
                result = self._inspect_with_output(fixture, tool)
                self.assertIs(result.status, JapaneseResourceStatus.PRESENT)

    def test_countdown_justapk_fixtures_stay_absent(self) -> None:
        # The lossy merge really removed the Japanese resources, so a
        # correct parser must NOT rescue this file: no "(ja)" config
        # token and no "config ja" header exist in either dump.
        for fixture, tool in (
            ("aapt-37.0.0-countdown-justapk.txt", "aapt"),
            ("aapt2-37.0.0-countdown-justapk.txt", "aapt2"),
        ):
            with self.subTest(fixture=fixture):
                result = self._inspect_with_output(fixture, tool)
                self.assertIs(result.status, JapaneseResourceStatus.ABSENT)


if __name__ == "__main__":
    unittest.main()
