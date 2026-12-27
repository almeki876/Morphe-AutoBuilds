"""AO-SRC-01 regression tests: the APKEditor merge path must work.

The 100-point I1 batch rewired ``__main__._merge_bundle_with_apkeditor``
to delegate to ``browser_fallback.merge_apk_bundle`` -- a function
that did not exist, so every split-bundle build failed with
AttributeError while the suite stayed green (no test invoked the merge
path). These tests actually call the merge functions with the
APKEditor subprocess stubbed.
"""

import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from src import apk_identity, apk_validation, browser_fallback, downloader
from src import __main__ as build_main


def _apk_bytes(*, dex: bool = True) -> bytes:
    import io

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        if dex:
            archive.writestr("classes.dex", b"dex")
        archive.writestr("resources.arsc", b"arsc")
    return buffer.getvalue()


def _make_bundle(root: Path) -> Path:
    bundle = root / "release.xapk"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("base.apk", _apk_bytes())
        archive.writestr("config.arm64_v8a.apk", _apk_bytes(dex=False))
    return bundle


def _fake_editor(root: Path, returncode: int = 0):
    editor = root / "APKEditor.jar"
    editor.write_bytes(b"jar")
    commands: list[list[str]] = []

    def fake_run(command, **kwargs):
        commands.append(command)
        if returncode == 0:
            output = Path(command[command.index("-o") + 1])
            output.write_bytes(_apk_bytes())
        return SimpleNamespace(returncode=returncode, stdout="editor log")

    return editor, commands, fake_run


class MergeApkBundleTests(unittest.TestCase):
    def test_merge_apk_bundle_writes_validated_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = _make_bundle(root)
            output = root / "out" / "merged.apk"
            editor, commands, fake_run = _fake_editor(root)
            validated: list[Path] = []

            identity = apk_identity.ApkIdentity("com.example", "1.0", "100")
            with mock.patch.object(
                downloader, "download_apkeditor", return_value=editor
            ), mock.patch.object(
                apk_validation,
                "assert_valid_apk_archive",
                side_effect=lambda path: validated.append(path),
            ), mock.patch.object(
                apk_identity, "read_identity", return_value=identity
            ), mock.patch.object(
                browser_fallback.subprocess, "run", side_effect=fake_run
            ):
                result = browser_fallback.merge_apk_bundle(bundle, output)

            self.assertEqual(result, output)
            self.assertEqual(output.read_bytes(), _apk_bytes())
            self.assertEqual(validated, [output])
            self.assertIn("-validate-modules", commands[0])
            self.assertEqual(commands[0][commands[0].index("-i") + 1], str(bundle))

    def test_merge_apk_bundle_failure_removes_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = _make_bundle(root)
            output = root / "merged.apk"
            editor, _commands, fake_run = _fake_editor(root, returncode=1)

            with mock.patch.object(
                downloader, "download_apkeditor", return_value=editor
            ), mock.patch.object(
                browser_fallback.subprocess, "run", side_effect=fake_run
            ):
                with self.assertRaises(browser_fallback.BrowserFallbackError):
                    browser_fallback.merge_apk_bundle(bundle, output)
            self.assertFalse(output.exists())

    def test_main_merge_helper_returns_merged_file(self) -> None:
        # The exact call __main__ makes for every split-bundle build.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = _make_bundle(root)
            editor, _commands, fake_run = _fake_editor(root)
            old_cwd = Path.cwd()
            import os

            os.chdir(root)
            try:
                identity = apk_identity.ApkIdentity("com.example", "1.0", "100")
                with mock.patch.object(
                    downloader, "download_apkeditor", return_value=editor
                ), mock.patch.object(
                    apk_validation,
                    "assert_valid_apk_archive",
                    return_value=None,
                ), mock.patch.object(
                    apk_identity, "read_identity", return_value=identity
                ), mock.patch.object(
                    browser_fallback.subprocess, "run", side_effect=fake_run
                ):
                    merged = build_main._merge_bundle_with_apkeditor(
                        bundle, "myapp", "arm64-v8a"
                    )
            finally:
                os.chdir(old_cwd)
            self.assertTrue(merged.is_file())
            self.assertEqual(merged.read_bytes(), _apk_bytes())

    def test_main_merge_helper_failure_is_validation_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = _make_bundle(root)
            editor, _commands, fake_run = _fake_editor(root, returncode=1)
            old_cwd = Path.cwd()
            import os

            os.chdir(root)
            try:
                with mock.patch.object(
                    downloader, "download_apkeditor", return_value=editor
                ), mock.patch.object(
                    browser_fallback.subprocess, "run", side_effect=fake_run
                ):
                    with self.assertRaises(build_main.BuildFailure) as caught:
                        build_main._merge_bundle_with_apkeditor(
                            bundle, "myapp", "arm64-v8a"
                        )
            finally:
                os.chdir(old_cwd)
            self.assertEqual(caught.exception.category, "APK_VALIDATION_FAILED")


if __name__ == "__main__":
    unittest.main()
