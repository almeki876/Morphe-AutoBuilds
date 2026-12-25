"""Tests for the tools-manifest pinning (audit M-14/M-16/M-17/M-18/M-23)."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import download_all_tools, resolve_build_tools
from src import downloader, tool_manifest


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _manifest_dict(tools: dict) -> dict:
    return {"schema": 1, "tools": tools}


def _tool_entry(version="V1.0.0", assets=None, user="Example", repo="Tool"):
    return {"user": user, "repo": repo, "version": version, "assets": assets or {}}


def _asset_entry(data: bytes, url="https://example.com/tool.jar"):
    return {"url": url, "sha256": _sha256(data), "size": len(data)}


class ManifestLoadingTests(unittest.TestCase):
    def _write(self, payload) -> Path:
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        )
        with handle:
            json.dump(payload, handle)
        return Path(handle.name)

    def test_real_manifest_pins_current_tools(self) -> None:
        pins = tool_manifest.load_manifest()
        self.assertEqual(pins["apkeditor"].version, "V1.4.9")
        self.assertEqual(pins["apkeditor"].user, "REAndroid")
        # The exact CLI pin moves with verified auto-bumps; assert the
        # pin is a concrete release whose asset name carries it.
        cli = pins["morphe-cli"]
        self.assertRegex(cli.version, r"^v\d+\.\d+\.\d+$")
        self.assertIn(cli.version.lstrip("v"), next(iter(cli.assets)))
        self.assertTrue(pins["morphe-cli"].matches_repo("MorpheApp", "morphe-desktop"))
        for pin in pins.values():
            for asset in pin.assets.values():
                self.assertEqual(len(asset.sha256), 64)

    def test_moving_selector_version_is_rejected(self) -> None:
        path = self._write(
            _manifest_dict(
                {"tool": _tool_entry(version="latest", assets={"a.jar": _asset_entry(b"x")})}
            )
        )
        with self.assertRaises(tool_manifest.ToolManifestError):
            tool_manifest.load_manifest(path)

    def test_bad_digest_is_rejected(self) -> None:
        entry = _asset_entry(b"x")
        entry["sha256"] = "not-a-digest"
        path = self._write(
            _manifest_dict({"tool": _tool_entry(assets={"a.jar": entry})})
        )
        with self.assertRaises(tool_manifest.ToolManifestError):
            tool_manifest.load_manifest(path)

    def test_missing_manifest_is_rejected(self) -> None:
        with self.assertRaises(tool_manifest.ToolManifestError):
            tool_manifest.load_manifest(Path("/nonexistent/tools-manifest.json"))


class VerifyToolFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = b"pinned tool bytes"
        self.pin = tool_manifest.ToolPin(
            name="tool",
            user="Example",
            repo="Tool",
            version="V1.0.0",
            assets={"tool.jar": tool_manifest.ToolAsset(
                name="tool.jar",
                url="https://example.com/tool.jar",
                sha256=_sha256(self.data),
                size=len(self.data),
            )},
        )

    def _file(self, data: bytes, name="tool.jar") -> Path:
        directory = tempfile.mkdtemp()
        path = Path(directory) / name
        path.write_bytes(data)
        return path

    def test_matching_file_passes(self) -> None:
        asset = tool_manifest.verify_tool_file(self.pin, self._file(self.data))
        self.assertEqual(asset.name, "tool.jar")

    def test_digest_mismatch_fails_closed(self) -> None:
        # R7-D-9: the tamper must be the SAME length as the pinned
        # payload — the previous fixture (b"tampered bytes!", 15
        # bytes vs the pinned 17) was rejected by the size check
        # before the digest branch was ever reached, so disabling
        # the SHA-256 comparison went undetected (mutation M13).
        tampered = bytes(byte ^ 0x01 for byte in self.data)
        self.assertEqual(len(tampered), len(self.data))
        self.assertNotEqual(tampered, self.data)
        with self.assertRaises(tool_manifest.ToolManifestError):
            tool_manifest.verify_tool_file(self.pin, self._file(tampered))

    def test_size_mismatch_fails_closed(self) -> None:
        with self.assertRaises(tool_manifest.ToolManifestError):
            tool_manifest.verify_tool_file(self.pin, self._file(b"short"))

    def test_unpinned_asset_name_fails_closed(self) -> None:
        with self.assertRaises(tool_manifest.ToolManifestError):
            tool_manifest.verify_tool_file(
                self.pin, self._file(self.data, name="other.jar")
            )


class DownloadApkEditorTests(unittest.TestCase):
    def _run(self, payload: bytes):
        pin = tool_manifest.ToolPin(
            name="apkeditor",
            user="REAndroid",
            repo="APKEditor",
            version="V9.9.9",
            assets={"APKEditor-9.9.9.jar": tool_manifest.ToolAsset(
                name="APKEditor-9.9.9.jar",
                url="https://example.com/APKEditor-9.9.9.jar",
                sha256=_sha256(payload),
                size=len(payload),
            )},
        )
        release = {
            "tag_name": "V9.9.9",
            "assets": [{
                "name": "APKEditor-9.9.9.jar",
                "browser_download_url": "https://example.com/APKEditor-9.9.9.jar",
            }],
        }
        directory = tempfile.mkdtemp()
        target = Path(directory) / "APKEditor-9.9.9.jar"

        def fake_download(url):
            target.write_bytes(payload)
            return target

        with mock.patch.object(tool_manifest, "get_tool", return_value=pin), \
            mock.patch.object(
                downloader.utils, "detect_github_release", return_value=release
            ) as detect, \
            mock.patch.object(downloader, "download_resource", side_effect=fake_download):
            result = downloader.download_apkeditor()
        return result, target, detect

    def test_pinned_tag_is_requested_and_bytes_verified(self) -> None:
        result, target, detect = self._run(b"editor jar bytes")
        self.assertEqual(result, target)
        detect.assert_called_once_with(
            "REAndroid", "APKEditor", "V9.9.9", include_prereleases=False
        )

    def test_tampered_jar_is_deleted_and_raises(self) -> None:
        payload = b"editor jar bytes"
        pin = tool_manifest.ToolPin(
            name="apkeditor",
            user="REAndroid",
            repo="APKEditor",
            version="V9.9.9",
            assets={"APKEditor-9.9.9.jar": tool_manifest.ToolAsset(
                name="APKEditor-9.9.9.jar",
                url="https://example.com/APKEditor-9.9.9.jar",
                sha256=_sha256(b"the genuine bytes"),
                size=len(b"the genuine bytes"),
            )},
        )
        release = {
            "tag_name": "V9.9.9",
            "assets": [{
                "name": "APKEditor-9.9.9.jar",
                "browser_download_url": "https://example.com/APKEditor-9.9.9.jar",
            }],
        }
        directory = tempfile.mkdtemp()
        target = Path(directory) / "APKEditor-9.9.9.jar"

        def fake_download(url):
            target.write_bytes(payload)
            return target

        with mock.patch.object(tool_manifest, "get_tool", return_value=pin), \
            mock.patch.object(
                downloader.utils, "detect_github_release", return_value=release
            ), \
            mock.patch.object(downloader, "download_resource", side_effect=fake_download):
            with self.assertRaises(tool_manifest.ToolManifestError):
                downloader.download_apkeditor()
        self.assertFalse(target.exists())


class ApplyToolManifestTests(unittest.TestCase):
    def test_uncovered_repo_is_untouched(self) -> None:
        expected: dict = {}
        error = download_all_tools.apply_tool_manifest(
            expected, ["patches.mpp"], "SomeUser", "some-patches"
        )
        self.assertIsNone(error)
        self.assertEqual(expected, {})

    def test_manifest_digest_overrides_published_digest(self) -> None:
        pin = tool_manifest.get_tool("morphe-cli")
        asset_name = next(iter(pin.assets))
        expected = {asset_name: ("sha256", "0" * 64)}
        error = download_all_tools.apply_tool_manifest(
            expected, [asset_name], "MorpheApp", "morphe-desktop"
        )
        self.assertIsNone(error)
        self.assertEqual(
            expected[asset_name],
            ("sha256", pin.assets[asset_name].sha256),
        )

    def test_unpinned_asset_from_pinned_repo_is_an_error(self) -> None:
        error = download_all_tools.apply_tool_manifest(
            {}, ["surprise-new.jar"], "MorpheApp", "morphe-desktop"
        )
        self.assertIsNotNone(error)
        self.assertIn("not pinned", error)


class CacheKeyToolPinTests(unittest.TestCase):
    def test_tool_version_change_busts_cache_key(self) -> None:
        resolved = {"venus": "v1.0.0"}
        first = resolve_build_tools.cache_key(
            "cfg", resolve_build_tools.key_material(resolved, {"morphe-cli": "v2.6.3"})
        )
        second = resolve_build_tools.cache_key(
            "cfg", resolve_build_tools.key_material(resolved, {"morphe-cli": "v2.6.4"})
        )
        self.assertNotEqual(first, second)

    def test_tool_pins_are_recorded_from_manifest(self) -> None:
        pins = resolve_build_tools.tool_pins()
        manifest = tool_manifest.load_manifest()
        self.assertEqual(pins["morphe-cli"], manifest["morphe-cli"].version)
        self.assertEqual(pins["apkeditor"], manifest["apkeditor"].version)


class ToolPinsWithoutSrcPackageTests(unittest.TestCase):
    """Batch N: tool_pins() must not execute src/__init__.py.

    The resolve step runs before the dependencies step installs
    curl_cffi/PyGithub, and src/__init__.py imports both at package
    level.  `from src import tool_manifest` therefore killed run #21
    with ModuleNotFoundError: No module named 'curl_cffi'.
    tool_pins() now loads src/tool_manifest.py by file path.  This
    test reproduces the run-#21 interpreter state in a fresh
    subprocess (curl_cffi and github made unimportable, src never
    imported) and requires tool_pins() to succeed there.
    """

    def test_tool_pins_succeeds_with_curl_cffi_unavailable(self) -> None:
        import subprocess
        import sys

        repo_root = Path(__file__).resolve().parent.parent
        probe = (
            "import sys; "
            "sys.modules['curl_cffi'] = None; "
            "sys.modules['github'] = None; "
            "from scripts import resolve_build_tools; "
            "pins = resolve_build_tools.tool_pins(); "
            "print(pins); "
            "print('SRC_IMPORTED', 'src' in sys.modules)"
        )
        result = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(
            result.returncode,
            0,
            f"tool_pins() failed without curl_cffi: {result.stderr}",
        )
        manifest = tool_manifest.load_manifest()
        self.assertIn(
            f"'morphe-cli': '{manifest['morphe-cli'].version}'", result.stdout
        )
        self.assertIn(
            f"'apkeditor': '{manifest['apkeditor'].version}'", result.stdout
        )
        self.assertIn("SRC_IMPORTED False", result.stdout)


if __name__ == "__main__":
    unittest.main()
