"""Wave-1 batch W1-C regression tests: bundle & cache integrity.

Covers:
- W1-09 (C3-01/C2-08/C10-07): restore verifies against the sha256
  cache-manifest, fail-closed; producer replaces provably-different
  cached bytes instead of first-writer-wins.
- W1-10 (C3-02/C2-14): deterministic current-tag selection; the
  resolver's cached-tag fallback rejects moving selectors.
- W1-11 (C3-03): the prune guard never deletes the last complete
  bundle when the new tag holds only a partial/non-bundle set.
- W1-12 (C3-08/C2-13): _version_order_key ranks prereleases below
  their release (live shapes: sd-maid-se, disney-plus).
- W1-20 (C10-04/C5-12): MD5 is not a verification digest; patch assets
  without a strong published digest are unverified.
"""

import fnmatch
import hashlib
import io
import json
import os
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import patch_bundle_cache
from scripts import download_all_tools, resolve_build_tools, update_patch_bundle_cache
from scripts.save_successful_state import _version_order_key


def _bundle(marker: bytes) -> bytes:
    """Real bundles are zips; fixtures must pass the structural gate."""
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("patches.txt", marker)
    return raw.getvalue()


def _manifest_bytes(source: str, tag: str, files: dict[str, bytes]) -> bytes:
    return json.dumps(
        {
            "source": source,
            "tag": tag,
            "files": [
                {
                    "file": name,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data),
                }
                for name, data in sorted(files.items())
            ],
        }
    ).encode("utf-8")


def _remote(source: str, bundles: dict[str, dict[str, bytes]]) -> dict[str, bytes]:
    """Remote assets for {tag: {filename: bytes}}, each with a manifest."""
    remote: dict[str, bytes] = {}
    for tag, files in bundles.items():
        for name, data in files.items():
            remote[patch_bundle_cache.make_asset_name(source, tag, name)] = data
        remote[
            patch_bundle_cache.make_asset_name(
                source, tag, patch_bundle_cache.MANIFEST_FILENAME
            )
        ] = _manifest_bytes(source, tag, files)
    return remote


class _FakeGhDownload:
    def __init__(self, remote_assets: dict[str, bytes]) -> None:
        self.remote_assets = remote_assets

    def __call__(self, cmd, **kwargs):
        dest = Path(cmd[cmd.index("--dir") + 1])
        pattern = cmd[cmd.index("--pattern") + 1]
        dest.mkdir(parents=True, exist_ok=True)
        for name, data in self.remote_assets.items():
            if fnmatch.fnmatchcase(name, pattern):
                (dest / name).write_bytes(data)
        return mock.Mock(returncode=0, stdout="", stderr="")


def _restore_via_gh(remote, source="morphe"):
    gh = _FakeGhDownload(remote)
    tmp = tempfile.TemporaryDirectory()
    dest_dir = Path(tmp.name)
    with mock.patch("subprocess.run", gh):
        restored = patch_bundle_cache.restore_cached_bundle(
            source, dest_dir, repository="owner/repo", token="t"
        )
    return restored, dest_dir, tmp


class RestoreIntegrityTests(unittest.TestCase):
    def test_restore_rejects_tampered_bytes(self) -> None:
        remote = _remote("morphe", {"v2.0.0": {"patches.mpp": _bundle(b"good")}})
        name = patch_bundle_cache.make_asset_name("morphe", "v2.0.0", "patches.mpp")
        remote[name] = b"evil"  # same length class, different bytes
        restored, dest_dir, tmp = _restore_via_gh(remote)
        with tmp:
            self.assertEqual(restored, [])
            self.assertFalse((dest_dir / "patches.mpp").exists())

    def test_restore_rejects_missing_manifest(self) -> None:
        remote = {
            patch_bundle_cache.make_asset_name(
                "morphe", "v2.0.0", "patches.mpp"
            ): b"good"
        }
        restored, dest_dir, tmp = _restore_via_gh(remote)
        with tmp:
            self.assertEqual(restored, [])
            self.assertFalse((dest_dir / "patches.mpp").exists())

    def test_restore_rejects_incomplete_bundle(self) -> None:
        files = {"patches.mpp": _bundle(b"mpp"), "patches-list.json": b"[]"}
        remote = _remote("morphe", {"v2.0.0": files})
        missing = patch_bundle_cache.make_asset_name(
            "morphe", "v2.0.0", "patches-list.json"
        )
        del remote[missing]
        restored, dest_dir, tmp = _restore_via_gh(remote)
        with tmp:
            self.assertEqual(restored, [])
            self.assertFalse((dest_dir / "patches.mpp").exists())

    def test_restore_never_mixes_tags(self) -> None:
        # v1 is complete and carries a patches-list.json; v2 (newer) is
        # complete without one.  The restore must install v2 only —
        # pairing v2's bundle with v1's list is the Franken-bundle.
        remote = _remote(
            "morphe",
            {
                "v1.0.0": {"patches.mpp": _bundle(b"old"), "patches-list.json": b"[1]"},
                "v2.0.0": {"patches.mpp": _bundle(b"new")},
            },
        )
        restored, dest_dir, tmp = _restore_via_gh(remote)
        with tmp:
            self.assertEqual(restored, ["patches.mpp"])
            self.assertEqual((dest_dir / "patches.mpp").read_bytes(), _bundle(b"new"))
            self.assertFalse((dest_dir / "patches-list.json").exists())

    def test_restore_pygithub_path_verifies_manifest(self) -> None:
        files = {"patches.mpp": _bundle(b"mpp-bytes")}
        remote = _remote("morphe", {"v3.0.0": files})
        assets = []
        for asset_name, data in remote.items():
            asset = types.SimpleNamespace()
            asset.name = asset_name
            asset.url = f"https://example.invalid/{asset_name}"
            assets.append(asset)
        release = types.SimpleNamespace()
        release.tag_name = patch_bundle_cache.CACHE_TAG
        release.get_assets = lambda: assets
        repo = types.SimpleNamespace()
        repo.get_releases = lambda: [release]
        gh_client = types.SimpleNamespace()
        gh_client.get_repo = lambda slug: repo

        def fake_run(cmd, **kwargs):
            if cmd[0] == "gh":
                return mock.Mock(returncode=1, stdout="", stderr="no gh")
            out = Path(cmd[cmd.index("-o") + 1])
            url = cmd[cmd.index("-o") - 1]
            out.write_bytes(remote[url.rsplit("/", 1)[1]])
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            dest_dir = Path(tmp)
            with (
                mock.patch("subprocess.run", fake_run),
                mock.patch.object(
                    patch_bundle_cache, "_get_github", return_value=gh_client
                ),
            ):
                restored = patch_bundle_cache.restore_cached_bundle(
                    "morphe", dest_dir, repository="owner/repo", token="t"
                )
            self.assertEqual(restored, ["patches.mpp"])
            self.assertEqual(
                (dest_dir / "patches.mpp").read_bytes(), _bundle(b"mpp-bytes")
            )
            # No .part or asset-named leftovers at the trusted names.
            self.assertEqual(
                [p.name for p in dest_dir.iterdir()], ["patches.mpp"]
            )


class ProducerHealingTests(unittest.TestCase):
    def _run_main(self, tmp: Path, remote_bytes: bytes, local_bytes: bytes):
        tools_dir = tmp / "tools"
        source_dir = tools_dir / "morphe"
        source_dir.mkdir(parents=True)
        (source_dir / "patches.mpp").write_bytes(local_bytes)

        asset = mock.Mock()
        asset.name = patch_bundle_cache.make_asset_name(
            "morphe", "v2.0.0", "patches.mpp"
        )
        asset.browser_download_url = "https://example.invalid/patches.mpp"
        asset.delete_asset = mock.Mock()
        fake_release = mock.Mock()
        fake_release.get_assets.return_value = [asset]
        fake_release.tag_name = patch_bundle_cache.CACHE_TAG
        fake_repo = mock.Mock()
        fake_repo.get_releases.return_value = [fake_release]
        fake_gh = mock.Mock()
        fake_gh.get_repo.return_value = fake_repo

        def fake_curl(cmd, **kwargs):
            out = Path(cmd[cmd.index("-o") + 1])
            out.write_bytes(remote_bytes)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with (
            mock.patch.object(update_patch_bundle_cache, "TOOLS_DIR", tools_dir),
            mock.patch.object(
                update_patch_bundle_cache, "_get_github", return_value=fake_gh
            ),
            mock.patch.object(
                update_patch_bundle_cache, "upload_with_retry", return_value=True
            ) as fake_upload,
            mock.patch.object(
                update_patch_bundle_cache,
                "configured_sources",
                return_value=["morphe"],
            ),
            mock.patch.object(
                update_patch_bundle_cache,
                "FAILURES_FILE",
                tmp / "failures.json",
            ),
            mock.patch("subprocess.run", fake_curl),
            mock.patch.dict(
                "os.environ",
                {
                    "GITHUB_TOKEN": "test_token",
                    "GITHUB_REPOSITORY": "owner/repo",
                    "SOURCE_TAGS_JSON": json.dumps({"morphe": "v2.0.0"}),
                },
                clear=False,
            ),
        ):
            result = update_patch_bundle_cache.main()
        return result, asset, fake_upload

    def test_identical_cached_bytes_are_kept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, asset, fake_upload = self._run_main(
                Path(tmp), _bundle(b"same"), _bundle(b"same")
            )
            self.assertEqual(result, 0)
            asset.delete_asset.assert_not_called()
            uploaded_names = [c.args[2] for c in fake_upload.call_args_list]
            self.assertNotIn(
                patch_bundle_cache.make_asset_name(
                    "morphe", "v2.0.0", "patches.mpp"
                ),
                uploaded_names,
            )

    def test_different_cached_bytes_are_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, asset, fake_upload = self._run_main(
                Path(tmp), _bundle(b"stale"), _bundle(b"fresh")
            )
            self.assertEqual(result, 0)
            asset.delete_asset.assert_called_once()
            uploaded_names = [c.args[2] for c in fake_upload.call_args_list]
            self.assertIn(
                patch_bundle_cache.make_asset_name(
                    "morphe", "v2.0.0", "patches.mpp"
                ),
                uploaded_names,
            )


class TagSelectionTests(unittest.TestCase):
    def test_get_cached_bundle_tags_is_order_independent(self) -> None:
        names = [
            patch_bundle_cache.make_asset_name("morphe", "v1.0.0", "a.mpp"),
            patch_bundle_cache.make_asset_name("morphe", "latest", "a.mpp"),
            patch_bundle_cache.make_asset_name("morphe", "v2.0.0-rc1", "a.mpp"),
            patch_bundle_cache.make_asset_name("morphe", "v2.0.0", "a.mpp"),
        ]
        results = []
        for ordering in (names, list(reversed(names))):
            fake = mock.Mock(
                returncode=0, stdout="\n".join(ordering), stderr=""
            )
            with mock.patch("subprocess.run", return_value=fake):
                results.append(
                    patch_bundle_cache.get_cached_bundle_tags(
                        repository="owner/repo", token="t"
                    )
                )
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], {"morphe": "v2.0.0"})

    def test_resolver_fallback_rejects_moving_cached_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            previous = Path.cwd()
            try:
                os.chdir(tmp)
                with (
                    mock.patch.object(
                        resolve_build_tools,
                        "iter_sources",
                        return_value=[{"name": "demo"}],
                    ),
                    mock.patch.object(
                        resolve_build_tools,
                        "resolve_source_tag",
                        side_effect=RuntimeError("upstream gone"),
                    ),
                    mock.patch.object(
                        patch_bundle_cache,
                        "get_cached_bundle_tags_with_status",
                        return_value=({"demo": "latest"}, True),
                    ),
                ):
                    with self.assertRaises(RuntimeError):
                        resolve_build_tools.resolve_all({})
                failures = json.loads(
                    (
                        Path(tmp)
                        / "build-metadata"
                        / "tool-download-failures.json"
                    ).read_text(encoding="utf-8")
                )
                self.assertIn("moving selector", failures["demo"]["reasons"][0])
            finally:
                os.chdir(previous)

    def test_resolver_fallback_accepts_real_cached_tag(self) -> None:
        with (
            mock.patch.object(
                resolve_build_tools,
                "iter_sources",
                return_value=[{"name": "demo"}],
            ),
            mock.patch.object(
                resolve_build_tools,
                "resolve_source_tag",
                side_effect=RuntimeError("upstream gone"),
            ),
            mock.patch.object(
                patch_bundle_cache,
                "get_cached_bundle_tags_with_status",
                return_value=({"demo": "v1.2.3"}, True),
            ),
        ):
            self.assertEqual(
                resolve_build_tools.resolve_all({}), {"demo": "v1.2.3"}
            )


class CacheListingStatusTests(unittest.TestCase):
    def test_failed_listing_is_unknown_not_empty(self) -> None:
        fake = mock.Mock(returncode=1, stdout="", stderr="not found")
        with (
            mock.patch("subprocess.run", return_value=fake),
            mock.patch.object(
                patch_bundle_cache, "_get_github", return_value=None
            ),
        ):
            tags, known = (
                patch_bundle_cache.get_cached_bundle_tags_with_status(
                    repository="owner/repo", token="t"
                )
            )
        self.assertEqual(tags, {})
        self.assertFalse(known)

    def test_successful_empty_listing_is_known(self) -> None:
        fake = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch("subprocess.run", return_value=fake):
            tags, known = (
                patch_bundle_cache.get_cached_bundle_tags_with_status(
                    repository="owner/repo", token="t"
                )
            )
        self.assertEqual(tags, {})
        self.assertTrue(known)

    def test_resolver_unknown_listing_uses_last_recorded_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            previous = Path.cwd()
            try:
                os.chdir(tmp)
                Path("last-tags.json").write_text(
                    json.dumps({"demo": "v9.9.9"}), encoding="utf-8"
                )
                with (
                    mock.patch.object(
                        resolve_build_tools,
                        "iter_sources",
                        return_value=[{"name": "demo"}],
                    ),
                    mock.patch.object(
                        resolve_build_tools,
                        "resolve_source_tag",
                        side_effect=RuntimeError("upstream gone"),
                    ),
                ):
                    # Supplied by the contents:write pre-job; known
                    # listing with the cached tag present.
                    self.assertEqual(
                        resolve_build_tools.resolve_all(
                            {
                                "CACHED_BUNDLE_TAGS_JSON": json.dumps(
                                    {"demo": "v1.2.3"}
                                ),
                                "CACHED_BUNDLE_TAGS_KNOWN": "true",
                            }
                        ),
                        {"demo": "v1.2.3"},
                    )
                    # Unknown listing: last recorded tag, not a drop.
                    self.assertEqual(
                        resolve_build_tools.resolve_all(
                            {
                                "CACHED_BUNDLE_TAGS_JSON": "{}",
                                "CACHED_BUNDLE_TAGS_KNOWN": "false",
                            }
                        ),
                        {"demo": "v9.9.9"},
                    )
            finally:
                os.chdir(previous)


class PruneGuardTests(unittest.TestCase):
    def _run_main(self, tmp: Path, local_files: dict[str, bytes], upload_ok):
        tools_dir = tmp / "tools"
        source_dir = tools_dir / "morphe"
        source_dir.mkdir(parents=True)
        for name, data in local_files.items():
            (source_dir / name).write_bytes(data)

        old_asset = mock.Mock()
        old_asset.name = patch_bundle_cache.make_asset_name(
            "morphe", "v1.0.0", "patches.mpp"
        )
        old_asset.delete_asset = mock.Mock()
        fake_release = mock.Mock()
        fake_release.get_assets.return_value = [old_asset]
        fake_release.tag_name = patch_bundle_cache.CACHE_TAG
        fake_repo = mock.Mock()
        fake_repo.get_releases.return_value = [fake_release]
        fake_gh = mock.Mock()
        fake_gh.get_repo.return_value = fake_repo

        def fake_upload(release, path, asset_name):
            return upload_ok(asset_name)

        with (
            mock.patch.object(update_patch_bundle_cache, "TOOLS_DIR", tools_dir),
            mock.patch.object(
                update_patch_bundle_cache, "_get_github", return_value=fake_gh
            ),
            mock.patch.object(
                update_patch_bundle_cache,
                "upload_with_retry",
                side_effect=fake_upload,
            ),
            mock.patch.object(
                update_patch_bundle_cache,
                "configured_sources",
                return_value=["morphe"],
            ),
            mock.patch.object(
                update_patch_bundle_cache,
                "FAILURES_FILE",
                tmp / "failures.json",
            ),
            mock.patch.dict(
                "os.environ",
                {
                    "GITHUB_TOKEN": "test_token",
                    "GITHUB_REPOSITORY": "owner/repo",
                    "SOURCE_TAGS_JSON": json.dumps({"morphe": "v2.0.0"}),
                },
                clear=False,
            ),
        ):
            result = update_patch_bundle_cache.main()
        return result, old_asset

    def test_prune_keeps_last_bundle_when_only_jar_lands(self) -> None:
        # A lone CLI jar at the new tag is cacheable but is not a patch
        # bundle: it must not authorise deleting the last complete one.
        with tempfile.TemporaryDirectory() as tmp:
            result, old_asset = self._run_main(
                Path(tmp), {"morphe-cli.jar": b"jar"}, lambda name: True
            )
            old_asset.delete_asset.assert_not_called()
            self.assertEqual(result, 1)  # gate still fails loudly

    def test_prune_keeps_last_bundle_when_upload_is_partial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jar_asset = patch_bundle_cache.make_asset_name(
                "morphe", "v2.0.0", "patch-lib.jar"
            )
            result, old_asset = self._run_main(
                Path(tmp),
                {"patches.mpp": b"mpp", "patch-lib.jar": b"jar"},
                lambda name: name != jar_asset,
            )
            old_asset.delete_asset.assert_not_called()


class VersionOrderKeyTests(unittest.TestCase):
    def test_sd_maid_se_rc_does_not_block_final(self) -> None:
        # Live last-tags.json: apk_sd-maid-se = "2.0.3-rc0".  The final
        # must compare newer, or the guard keeps the rc forever.
        self.assertLess(
            _version_order_key("2.0.3-rc0"), _version_order_key("2.0.3")
        )

    def test_disney_plus_rc_does_not_block_final(self) -> None:
        # Live last-tags.json: apk_disney-plus = "26.16.0+rc2-2026.09.08".
        self.assertLess(
            _version_order_key("26.16.0+rc2-2026.09.08"),
            _version_order_key("26.16.0"),
        )

    def test_prerelease_markers_sort_below_release(self) -> None:
        for pre in ("2.0-rc1", "1.2.3-beta", "1.2.3-dev.4", "1.2.3-alpha"):
            core = pre.split("-", 1)[0]
            self.assertLess(_version_order_key(pre), _version_order_key(core))

    def test_smart_launcher_build_suffix(self) -> None:
        # Live last-tags.json: apk_smart_launcher = "6.6 build 020";
        # its digit runs must not outrank the next point release.
        self.assertLess(
            _version_order_key("6.6 build 020"), _version_order_key("6.6.7")
        )

    def test_abi_suffix_digits_do_not_decide(self) -> None:
        self.assertLessEqual(
            _version_order_key("1.21.0-release-arm64-v8a"),
            _version_order_key("1.21.0"),
        )

    def test_newer_release_still_wins(self) -> None:
        self.assertGreater(
            _version_order_key("21.13.165"), _version_order_key("21.13.164")
        )
        self.assertGreater(
            _version_order_key("2.0.3-rc1"), _version_order_key("2.0.3-rc0")
        )


class DigestPolicyTests(unittest.TestCase):
    def test_md5_is_not_a_verification_digest(self) -> None:
        self.assertNotIn(".md5", download_all_tools.CHECKSUM_SUFFIX_ALGORITHMS)
        self.assertNotIn("md5sums.txt", download_all_tools.AGGREGATE_CHECKSUM_NAMES)
        md5_hex = "0" * 32
        self.assertEqual(
            download_all_tools._parse_checksum_lines(f"{md5_hex}  patches.mpp"),
            [],
        )

    def test_unverified_patch_assets(self) -> None:
        expected = {
            "a.mpp": ("sha256", "0" * 64),
            "b.mpp": ("md5", "0" * 32),
        }
        self.assertEqual(
            download_all_tools.unverified_patch_assets(
                ["a.mpp", "b.mpp", "c.mpp"], expected
            ),
            ["b.mpp", "c.mpp"],
        )


if __name__ == "__main__":
    unittest.main()
