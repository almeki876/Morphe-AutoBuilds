"""HQ-T2 batch: HQ-H-20 / HQ-H-19 note / HQ-L-37 / HQ-L-38 / HQ-L-39.

Discriminating tests: each fails on the pre-fix tree (warn-and-accept
CLI downloads, live bundle_url path, hard-coded play-client pins,
top-level curl_cffi import, conflated updater exit codes).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from scripts import download_all_tools, install_google_play_clients, update_tool_manifest as updater
from src import downloader, tool_manifest


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class H20DownloadAllToolsTests(unittest.TestCase):
    def test_cli_asset_without_any_digest_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources_dir = root / "sources"
            sources_dir.mkdir()
            (sources_dir / "testsrc.json").write_text(
                json.dumps(
                    [
                        {"name": "testsrc"},
                        {"user": "MorpheApp", "repo": "morphe-cli", "tag": "latest"},
                    ]
                ),
                encoding="utf-8",
            )
            fake_src = types.ModuleType("src")
            fake_src.tool_manifest = types.ModuleType("src.tool_manifest")
            fake_src.tool_manifest.tool_for_repo = lambda user, repo: None
            fake_src.utils = types.ModuleType("src.utils")
            fake_src.utils.detect_github_release = lambda *a, **k: {
                "tag_name": "v1.0.0",
                "assets": [
                    {"name": "cli.jar", "browser_download_url": "https://example.invalid/cli.jar"}
                ],
            }

            def fake_download(url, dest, **kwargs):
                Path(dest).write_bytes(b"cli-bytes")
                return True

            cwd = Path.cwd()
            try:
                os.chdir(root)
                with (
                    mock.patch.dict(
                        sys.modules,
                        {"src": fake_src, "src.utils": fake_src.utils, "src.tool_manifest": fake_src.tool_manifest},
                    ),
                    mock.patch.object(download_all_tools, "SOURCES_DIR", sources_dir),
                    mock.patch.object(download_all_tools, "TOOLS_DIR", root / "tools"),
                    mock.patch.object(download_all_tools, "download_asset", fake_download),
                ):
                    result = download_all_tools.main()
            finally:
                os.chdir(cwd)
            self.assertEqual(result, 1)
            self.assertFalse((root / "tools" / "testsrc").exists())
            status = json.loads(
                (root / "build-metadata" / "tool-download-status.json").read_text(encoding="utf-8")
            )
            reasons = status["failed"]["testsrc"]["reasons"]
            self.assertTrue(any("no verified digest" in r for r in reasons), reasons)


class H20DownloaderTests(unittest.TestCase):
    def _run_required(self, root: Path, patch_asset: dict, payload: bytes):
        sources_dir = root / "sources"
        sources_dir.mkdir(parents=True)
        (sources_dir / "mysrc.json").write_text(
            json.dumps(
                [
                    {"name": "mysrc"},
                    {"user": "Example", "repo": "example-cli", "tag": "v1"},
                    {"user": "Example", "repo": "example-patches", "tag": "v1"},
                ]
            ),
            encoding="utf-8",
        )
        cli_asset = {
            "name": "cli.jar",
            "browser_download_url": "https://example.invalid/cli.jar",
            "digest": "sha256:" + _sha256(payload),
        }

        def fake_detect(user, repo, tag, **kwargs):
            assets = [cli_asset] if repo == "example-cli" else [patch_asset]
            return {"tag_name": "v1", "assets": assets}

        target = root / "downloaded.bin"

        def fake_resource(url):
            target.write_bytes(payload)
            return target

        cwd = Path.cwd()
        try:
            os.chdir(root)
            with (
                mock.patch.object(downloader.utils, "detect_github_release", side_effect=fake_detect),
                mock.patch.object(downloader, "download_resource", side_effect=fake_resource),
            ):
                return downloader.download_required("mysrc")
        finally:
            os.chdir(cwd)

    def test_patch_asset_without_digest_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            patch_asset = {"name": "patches.mpp", "browser_download_url": "https://example.invalid/p.mpp"}
            with self.assertRaises(tool_manifest.ToolManifestError):
                self._run_required(root, patch_asset, b"payload-bytes")

    def test_patch_asset_with_matching_digest_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = b"payload-bytes"
            patch_asset = {
                "name": "patches.mpp",
                "browser_download_url": "https://example.invalid/p.mpp",
                "digest": "sha256:" + _sha256(payload),
            }
            files, name = self._run_required(root, patch_asset, payload)
            self.assertEqual(name, "mysrc")
            self.assertEqual(len(files), 2)

    def test_bundle_url_source_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources_dir = root / "sources"
            sources_dir.mkdir()
            (sources_dir / "b.json").write_text(
                json.dumps({"bundle_url": "https://example.invalid/b.json", "name": "b"}),
                encoding="utf-8",
            )
            cwd = Path.cwd()
            try:
                os.chdir(root)
                with self.assertRaises(tool_manifest.ToolManifestError):
                    downloader.download_required("b")
            finally:
                os.chdir(cwd)

    def test_download_from_bundle_is_disabled(self) -> None:
        with self.assertRaises(tool_manifest.ToolManifestError):
            downloader.download_from_bundle({"bundle_url": "https://example.invalid/b.json"})


class H19NoteTests(unittest.TestCase):
    def test_trust_source_limitation_is_documented(self) -> None:
        doc = tool_manifest.__doc__ or ""
        self.assertIn("Trust-source limitation", doc)
        self.assertIn("transport integrity only", doc)
        self.assertIn("LEG-04", doc)


class L37ConsolidationTests(unittest.TestCase):
    def test_play_and_actionlint_pins_live_in_manifest(self) -> None:
        pins = tool_manifest.load_manifest()
        playfetch = pins["playfetch"]
        playfetch_asset = next(iter(playfetch.assets.values()))
        self.assertIn(playfetch.version, playfetch_asset.url)
        self.assertEqual(len(playfetch_asset.sha256), 64)
        self.assertEqual(pins["apkeep"].version, "1.1.0")
        self.assertEqual(pins["actionlint"].version, "v1.7.12")
        self.assertEqual(
            pins["actionlint"].assets["actionlint_1.7.12_linux_amd64.tar.gz"].sha256,
            "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
        )

    def test_install_clients_read_from_manifest_and_share_hash(self) -> None:
        pins = tool_manifest.load_manifest()
        by_name = {c.name: c for c in install_google_play_clients.CLIENTS}
        self.assertEqual(by_name["playfetch"].sha256, next(iter(pins["playfetch"].assets.values())).sha256)
        self.assertEqual(by_name["apkeep"].url, pins["apkeep"].assets["apkeep-x86_64-unknown-linux-gnu"].url)
        self.assertIs(install_google_play_clients.sha256_file, install_google_play_clients.tool_manifest.sha256_file)


class L38LazyCurlCffiTests(unittest.TestCase):
    def test_import_src_without_curl_cffi(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        probe = (
            "import sys; sys.modules['curl_cffi'] = None; "
            "import src; print('SESSION', src.session); print('OK')"
        )
        result = subprocess.run(
            [sys.executable, "-c", probe], cwd=repo_root, capture_output=True, text=True, timeout=120
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SESSION None", result.stdout)
        self.assertIn("OK", result.stdout)


class LazyPyGithubTests(unittest.TestCase):
    def test_release_notes_render_without_pygithub_or_vt_report(self) -> None:
        # create-release installs no third-party dependencies; when
        # the merged VT report is missing, release_notes falls back
        # to render(), which reaches src.versioning through the src
        # package.  An eager PyGithub import in src/__init__ (or in
        # src.utils, imported by the gboard adapter install) killed
        # that path with ModuleNotFoundError.
        repo_root = Path(__file__).resolve().parent.parent
        probe = (
            "import os, sys; "
            "sys.modules['github'] = None; sys.modules['curl_cffi'] = None; "
            "[os.environ.pop(k, None) for k in "
            "('EXPECTED_MATRIX', 'RELEASE_TAG', 'GITHUB_OUTPUT')]; "
            "from pathlib import Path; "
            "from scripts import release_notes; "
            "out = release_notes.render(Path('no-vt.json'), "
            "Path('no-base-inputs'), Path('no-last-tags.json')); "
            "assert 'Included APKs' in out, out; "
            "from src.versioning import parse_candidate; "
            "assert parse_candidate('1.2.3') is not None; "
            "print('OK')"
        )
        result = subprocess.run(
            [sys.executable, "-c", probe], cwd=repo_root, capture_output=True, text=True, timeout=120
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK", result.stdout)


class L39ExitCodeTests(unittest.TestCase):
    def test_exit_codes_are_distinct(self) -> None:
        self.assertNotEqual(updater.EXIT_FAILED, updater.EXIT_INFRASTRUCTURE)
        self.assertNotIn(updater.EXIT_INFRASTRUCTURE, (updater.EXIT_CURRENT, updater.EXIT_BUMPED))

    def test_missing_manifest_is_infrastructure_not_verification(self) -> None:
        code = updater.run(manifest=Path("/nonexistent/tools-manifest.json"))
        self.assertEqual(code, updater.EXIT_INFRASTRUCTURE)

    def test_verification_failure_stays_exit_failed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tools-manifest.json"
            path.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "tools": {
                            "apkeditor": {
                                "user": "REAndroid",
                                "repo": "APKEditor",
                                "version": "V1.4.9",
                                "assets": {
                                    "APKEditor-1.4.9.jar": {
                                        "url": "https://github.com/REAndroid/APKEditor/releases/download/V1.4.9/APKEditor-1.4.9.jar",
                                        "sha256": "a" * 64,
                                        "size": 3,
                                    }
                                },
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            def boom(_url):
                raise OSError("unreachable")

            code = updater.run(manifest=path, fetch_json=boom, download=lambda u: ("b" * 64, 3))
            self.assertEqual(code, updater.EXIT_FAILED)


if __name__ == "__main__":
    unittest.main()
