import contextlib
import hashlib
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from scripts import download_all_tools

_BUNDLE_BYTES = b"bundle-bytes"
_BUNDLE_DIGEST = "sha256:" + hashlib.sha256(_BUNDLE_BYTES).hexdigest()


def _patches_json_bytes() -> bytes:
    from src import reseam_index

    return json.dumps({
        "bundle": {
            "name": "rvx-patches", "author": "anddea",
            "public_key": reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY,
        },
        "releases": [{
            "version": "5.0.0", "prerelease": False,
            "download_url": "https://example.invalid/rvx-patches.reseam",
            "patches": [],
        }],
    }).encode()


_PATCHES_JSON_BYTES = _patches_json_bytes()
_PATCHES_JSON_DIGEST = (
    "sha256:" + hashlib.sha256(_PATCHES_JSON_BYTES).hexdigest()
)


def _write_download(url, dest, **kwargs):
    """Fake download_asset that actually writes the expected bytes."""
    if Path(dest).name == "patches.json":
        Path(dest).write_bytes(_PATCHES_JSON_BYTES)
    elif Path(dest).name == "patches-list.json":
        # P-39: patches-list.json is JSON-validated after download.
        Path(dest).write_text("[]", encoding="utf-8")
    else:
        Path(dest).write_bytes(_BUNDLE_BYTES)
    return True


class DownloadAllToolsTests(unittest.TestCase):
    def test_anddea_reseam_index_is_converted_from_downloaded_release(self) -> None:
        pinned_tag = "v5.0.0"
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            sources_dir = root / "sources"
            sources_dir.mkdir()
            (sources_dir / "revanced-anddea.json").write_text(
                json.dumps(
                    [
                        {"name": "revanced-anddea"},
                        {
                            "user": "Reseam",
                            "repo": "reseam",
                            "tag": "latest",
                        },
                        {
                            "user": "anddea",
                            "repo": "revanced-patches",
                            "tag": "latest",
                        },
                    ]
                ),
                encoding="utf-8",
            )
            config_path = root / "my-patch-config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "patch_list": [
                            {"app_name": "youtube", "source": "revanced-anddea"}
                        ]
                    }
                ),
                encoding="utf-8",
            )

            detect_release = mock.Mock(
                side_effect=[
                    {
                        "tag_name": "v1.2.3",
                        "assets": [
                            {
                                "name": "reseam-linux-x64",
                                "browser_download_url": "https://example.invalid/cli",
                                "digest": _BUNDLE_DIGEST,
                            }
                        ],
                    },
                    {
                        "tag_name": pinned_tag,
                        "assets": [
                            {
                                "name": "rvx-patches.reseam",
                                "browser_download_url": "https://example.invalid/bundle",
                                # W1-20: patch bundles require a published
                                # strong digest now; the fixture carries
                                # the API digest of the bytes the fake
                                # download writes.
                                "digest": _BUNDLE_DIGEST,
                            },
                            {
                                "name": "patches.json",
                                "browser_download_url": "https://example.invalid/index",
                                "digest": _PATCHES_JSON_DIGEST,
                            }
                        ],
                    },
                ]
            )
            fake_src = types.ModuleType("src")
            fake_src.tool_manifest = types.ModuleType("src.tool_manifest")
            fake_src.tool_manifest.tool_for_repo = lambda user, repo: None
            fake_src.utils = types.ModuleType("src.utils")
            fake_src.utils.detect_github_release = detect_release
            from src import reseam_index as _real_reseam_index

            fake_src.reseam_index = _real_reseam_index
            download = mock.Mock(side_effect=_write_download)

            with (
                mock.patch.dict(
                    sys.modules,
                    {"src": fake_src, "src.utils": fake_src.utils, "src.tool_manifest": fake_src.tool_manifest, "src.reseam_index": fake_src.reseam_index},
                ),
                mock.patch.dict(
                    os.environ,
                    {"SOURCE_TAG_REVANCED_ANDDEA": pinned_tag},
                    clear=False,
                ),
                mock.patch.object(download_all_tools, "SOURCES_DIR", sources_dir),
                mock.patch.object(download_all_tools, "TOOLS_DIR", root / "tools"),
                mock.patch.object(
                    download_all_tools,
                    "PATCH_CONFIG_PATH",
                    config_path,
                ),
                mock.patch.object(download_all_tools, "download_asset", download),
                # HQ-POL: main() writes build-metadata/ relative to
                # the CWD; run it inside the temp root so the suite
                # does not rewrite the tree's tool-download status.
                contextlib.chdir(root),
            ):
                result = download_all_tools.main()

        self.assertEqual(result, 0)
        self.assertEqual(
            detect_release.call_args_list,
            [
                # CLI: GitHub "releases/latest" (stable only).
                mock.call("Reseam", "reseam", "latest", include_prereleases=False),
                # Patch bundles follow the newest release, pre-releases included.
                mock.call("anddea", "revanced-patches", pinned_tag, include_prereleases=True),
            ],
        )
        downloaded_urls = [call.args[0] for call in download.call_args_list]
        self.assertIn("https://example.invalid/index", downloaded_urls)
        self.assertFalse(
            any("raw.githubusercontent.com" in url for url in downloaded_urls)
        )

    def test_prune_stale_tool_files_keeps_current_set_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            dest = Path(temp_dir)
            for name in (
                "morphe-desktop-2.8.0-all.jar",
                "morphe-desktop-2.6.3-all.jar",
                "patches-2.0.0.mpp",
                "patches-1.0.0.mpp",
                "patches-list.json",
                "notes.txt",
            ):
                (dest / name).write_bytes(b"x")
            removed = download_all_tools.prune_stale_tool_files(
                dest, {"morphe-desktop-2.8.0-all.jar", "patches-2.0.0.mpp"}
            )
            self.assertEqual(
                removed,
                [
                    "morphe-desktop-2.6.3-all.jar",
                    "patches-1.0.0.mpp",
                    "patches-list.json",
                ],
            )
            self.assertEqual(
                sorted(p.name for p in dest.iterdir()),
                [
                    "morphe-desktop-2.8.0-all.jar",
                    "notes.txt",
                    "patches-2.0.0.mpp",
                ],
            )
            # No bundle in the wanted set: never prune.
            self.assertEqual(
                download_all_tools.prune_stale_tool_files(
                    dest, {"morphe-desktop-2.8.0-all.jar"}
                ),
                [],
            )
            self.assertTrue((dest / "patches-2.0.0.mpp").exists())

    def test_successful_download_prunes_historical_tool_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            sources_dir = root / "sources"
            sources_dir.mkdir()
            (sources_dir / "good.json").write_text(
                json.dumps([
                    {"name": "good"},
                    {"user": "MorpheApp", "repo": "morphe-cli", "tag": "latest"},
                    {"user": "good-user", "repo": "good-patches", "tag": "latest"},
                ]),
                encoding="utf-8",
            )
            tools_dir = root / "tools"
            source_dir = tools_dir / "good"
            source_dir.mkdir(parents=True)
            # Historical accumulation restored from the Actions cache.
            (source_dir / "morphe-desktop-2.6.3-all.jar").write_bytes(b"old")
            (source_dir / "patches-0.9.0.mpp").write_bytes(b"old")

            fake_src = types.ModuleType("src")
            fake_src.tool_manifest = types.ModuleType("src.tool_manifest")
            fake_src.tool_manifest.tool_for_repo = lambda user, repo: None
            fake_src.utils = types.ModuleType("src.utils")
            fake_src.utils.detect_github_release = lambda user, repo, tag, **kw: {
                "tag_name": "v1.0.0",
                "assets": [
                    {
                        "name": "cli.jar" if repo == "morphe-cli" else "patches.mpp",
                        "browser_download_url": "https://example.com/x",
                        "digest": _BUNDLE_DIGEST,
                    }
                ],
            }
            with (
                mock.patch.dict(
                    sys.modules,
                    {"src": fake_src, "src.utils": fake_src.utils, "src.tool_manifest": fake_src.tool_manifest},
                ),
                mock.patch.dict(
                    os.environ,
                    {"SOURCE_TAGS_JSON": json.dumps({"good": "v1.0.0"})},
                    clear=False,
                ),
                mock.patch.object(download_all_tools, "SOURCES_DIR", sources_dir),
                mock.patch.object(download_all_tools, "TOOLS_DIR", tools_dir),
                mock.patch.object(
                    download_all_tools, "download_asset",
                    mock.Mock(side_effect=_write_download),
                ),
                contextlib.chdir(root),
            ):
                result = download_all_tools.main()
            self.assertEqual(result, 0)
            self.assertEqual(
                sorted(p.name for p in source_dir.iterdir()),
                ["cli.jar", "patches.mpp"],
            )

    def test_tagged_metadata_url_requires_a_resolved_release(self) -> None:
        with self.assertRaisesRegex(ValueError, "resolved patch bundle release tag"):
            download_all_tools.tagged_patches_list_url(
                "anddea",
                "revanced-patches",
                " ",
                "patches-list.json",
            )

    def test_excluded_sources_are_skipped_without_download(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            sources_dir = root / "sources"
            sources_dir.mkdir()
            (sources_dir / "excluded.json").write_text(
                json.dumps([{"name": "excluded"}]), encoding="utf-8"
            )
            fake_src = types.ModuleType("src")
            fake_src.tool_manifest = types.ModuleType("src.tool_manifest")
            fake_src.tool_manifest.tool_for_repo = lambda user, repo: None
            fake_src.utils = types.ModuleType("src.utils")
            fake_src.utils.detect_github_release = mock.Mock()

            with (
                mock.patch.dict(
                    sys.modules,
                    {"src": fake_src, "src.utils": fake_src.utils, "src.tool_manifest": fake_src.tool_manifest},
                ),
                mock.patch.dict(
                    os.environ,
                    {"SOURCE_TAGS_JSON": json.dumps({"other": "v1.0.0"})},
                    clear=False,
                ),
                mock.patch.object(download_all_tools, "SOURCES_DIR", sources_dir),
                mock.patch.object(download_all_tools, "TOOLS_DIR", root / "tools"),
                contextlib.chdir(root),  # HQ-POL: see above
            ):
                result = download_all_tools.main()

            self.assertEqual(result, 0)
            fake_src.utils.detect_github_release.assert_not_called()

    def test_partial_download_failure_continues_and_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            sources_dir = root / "sources"
            sources_dir.mkdir()
            (sources_dir / "good.json").write_text(
                json.dumps([
                    {"name": "good"},
                    {"user": "MorpheApp", "repo": "morphe-cli", "tag": "latest"},
                    {"user": "good-user", "repo": "good-patches", "tag": "latest"},
                ]),
                encoding="utf-8",
            )
            (sources_dir / "bad.json").write_text(
                json.dumps([
                    {"name": "bad"},
                    {"user": "MorpheApp", "repo": "morphe-cli", "tag": "latest"},
                    {"user": "bad-user", "repo": "bad-patches", "tag": "latest"},
                ]),
                encoding="utf-8",
            )
            tools_dir = root / "tools"
            metadata_dir = root / "build-metadata"
            output_file = root / "github_output.txt"

            fake_src = types.ModuleType("src")
            fake_src.tool_manifest = types.ModuleType("src.tool_manifest")
            fake_src.tool_manifest.tool_for_repo = lambda user, repo: None
            fake_src.utils = types.ModuleType("src.utils")
            fake_src.patch_bundle_cache = types.ModuleType("src.patch_bundle_cache")
            fake_src.patch_bundle_cache.restore_cached_bundle = mock.Mock(return_value=None)

            def mock_detect(user: str, repo: str, tag: str, **kwargs):
                if user == "bad-user":
                    raise RuntimeError("403 Forbidden: Repository access blocked")
                return {
                    "tag_name": "v1.0.0",
                    "assets": [{"name": "cli.jar", "browser_download_url": "https://example.com/cli.jar", "digest": _BUNDLE_DIGEST}]
                    if repo == "morphe-cli"
                    else [{
                        "name": "patches.mpp",
                        "browser_download_url": "https://example.com/patches.mpp",
                        # W1-20: patch bundles require a published
                        # strong digest (see _write_download).
                        "digest": _BUNDLE_DIGEST,
                    }],
                }

            fake_src.utils.detect_github_release = mock_detect
            fake_download = mock.Mock(side_effect=_write_download)

            with (
                mock.patch.dict(
                    sys.modules,
                    {"src": fake_src, "src.utils": fake_src.utils, "src.tool_manifest": fake_src.tool_manifest},
                ),
                mock.patch.dict(
                    os.environ,
                    {
                        "SOURCE_TAGS_JSON": json.dumps({"good": "v1.0.0", "bad": "v1.0.0"}),
                        "GITHUB_OUTPUT": str(output_file),
                    },
                    clear=False,
                ),
                mock.patch.object(download_all_tools, "SOURCES_DIR", sources_dir),
                mock.patch.object(download_all_tools, "TOOLS_DIR", tools_dir),
                mock.patch.object(download_all_tools, "download_asset", fake_download),
                # HQ-POL: patching Path.cwd() does NOT redirect the
                # relative ``build-metadata/`` writes in main() (they
                # resolve against the OS cwd); chdir into the temp
                # root instead so the tree's status files stay clean.
                contextlib.chdir(root),
            ):
                result = download_all_tools.main()

            self.assertEqual(result, 0)
            self.assertTrue((tools_dir / "good").is_dir())
            self.assertFalse((tools_dir / "bad").is_dir())
            failures_path = root / "build-metadata" / "tool-download-failures.json"
            if failures_path.is_file():
                data = json.loads(failures_path.read_text(encoding="utf-8"))
                self.assertIn("bad", data)


if __name__ == "__main__":
    unittest.main()
