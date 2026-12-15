"""Cache-corruption fault injection (さき order 2026-12-11).

「キャッシュも壊れてるやつが混入しないように」: a corrupt, truncated,
starter (interrupted-upload), or digest-mismatched cache entry must
never be restored into a build, never be re-uploaded into a durable
cache, and must be evicted/quarantined so it cannot poison later
runs.  Cache corruption falls through to a fresh fetch; it never
fails the build by itself.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts import backup_cache_drafts, update_base_apk_cache
from scripts import update_patch_bundle_cache
from src import apk_cache, patch_bundle_cache


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_STORED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return raw.getvalue()


def _corrupt_zip_bytes(entries: dict[str, bytes]) -> bytes:
    """Valid central directory, one entry's payload byte flipped."""
    data = bytearray(_zip_bytes(entries))
    marker = next(iter(entries.values()))
    at = data.index(marker)
    data[at] ^= 0xFF
    return bytes(data)


def _apk_bytes() -> bytes:
    return _zip_bytes(
        {"AndroidManifest.xml": b"manifest-bytes", "classes.dex": b"dex-bytes"}
    )


class ToolFileBytesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _write(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def test_good_bundle_passes(self):
        path = self._write("patches.mpp", _zip_bytes({"a.txt": b"hello-world"}))
        self.assertTrue(patch_bundle_cache.verify_tool_file_bytes(path))

    def test_corrupt_entry_crc_refused(self):
        path = self._write(
            "patches.mpp", _corrupt_zip_bytes({"a.txt": b"hello-world"})
        )
        self.assertFalse(patch_bundle_cache.verify_tool_file_bytes(path))

    def test_truncated_bundle_refused(self):
        good = _zip_bytes({"a.txt": b"hello-world"})
        path = self._write("cli.jar", good[: len(good) // 2])
        self.assertFalse(patch_bundle_cache.verify_tool_file_bytes(path))

    def test_corrupt_patches_list_refused(self):
        path = self._write("patches-list.json", b"{not json")
        self.assertFalse(patch_bundle_cache.verify_tool_file_bytes(path))

    def test_empty_file_refused(self):
        path = self._write("patches.rvp", b"")
        self.assertFalse(patch_bundle_cache.verify_tool_file_bytes(path))


class ManifestCertifiedCorruptionTest(unittest.TestCase):
    def test_manifest_matching_corrupt_bytes_still_refused(self):
        corrupt = _corrupt_zip_bytes({"a.txt": b"hello-world"})
        with tempfile.TemporaryDirectory() as tmp:
            staging = Path(tmp) / "staging"
            dest = Path(tmp) / "dest"
            staging.mkdir()
            dest.mkdir()
            bundle = staging / "patches.mpp"
            bundle.write_bytes(corrupt)
            manifest = {
                "source": "src",
                "tag": "v1",
                "files": [
                    {
                        "file": "patches.mpp",
                        "sha256": hashlib.sha256(corrupt).hexdigest(),
                        "size": len(corrupt),
                    }
                ],
            }
            manifest_path = staging / patch_bundle_cache.MANIFEST_FILENAME
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            installed = patch_bundle_cache._verify_and_install(
                {
                    "patches.mpp": bundle,
                    patch_bundle_cache.MANIFEST_FILENAME: manifest_path,
                },
                "src",
                "v1",
                dest,
            )
            self.assertEqual(installed, [])
            self.assertFalse((dest / "patches.mpp").exists())


class ApkCacheCorruptionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache_dir = Path(self.tmp.name) / "cache"
        self.cache_dir.mkdir()
        patcher = mock.patch.object(apk_cache, "CACHE_DIR", self.cache_dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        apk_cache._RELEASE_ASSETS.clear()
        apk_cache._REMOTE_MISSES.clear()

    def test_corrupt_entry_crc_rejected_by_validate(self):
        path = Path(self.tmp.name) / "x.apk"
        path.write_bytes(
            _corrupt_zip_bytes(
                {"AndroidManifest.xml": b"manifest-bytes", "classes.dex": b"dex"}
            )
        )
        self.assertFalse(apk_cache._validate(path))

    def test_stage_refuses_corrupt_apk(self):
        path = Path(self.tmp.name) / "x.apk"
        path.write_bytes(
            _corrupt_zip_bytes(
                {"AndroidManifest.xml": b"manifest-bytes", "classes.dex": b"dex"}
            )
        )
        self.assertIsNone(
            apk_cache.stage(path, "com.example", "1.0", "apkmirror")
        )
        self.assertEqual(list(self.cache_dir.iterdir()), [])

    def test_restore_deletes_corrupt_local_and_falls_through(self):
        good = _apk_bytes()
        digest = hashlib.sha256(good).hexdigest()
        name = (
            f"{apk_cache._asset_prefix('com.example', '1.0')}"
            f"{digest}--dp_apkmirror-arm64-v8a-generic-v1.apk"
        )
        staged = self.cache_dir / name
        staged.write_bytes(
            _corrupt_zip_bytes(
                {"AndroidManifest.xml": b"manifest-bytes", "classes.dex": b"dex-bytes"}
            )
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GITHUB_TOKEN", None)
            result = apk_cache.restore(
                "com.example", "1.0", "example", arch="arm64-v8a"
            )
        self.assertIsNone(result)
        self.assertFalse(staged.exists())
        self.assertTrue(apk_cache.is_rejected(name))

    def _fake_remote(self, assets):
        release = SimpleNamespace(get_assets=lambda: assets)
        repo = SimpleNamespace()
        github = SimpleNamespace(get_repo=lambda _slug: repo)
        return mock.patch.multiple(
            apk_cache,
            Github=lambda auth=None, per_page=None: github,
            find_release=lambda _repo, tag=None: release,
        )

    def test_remote_starter_and_digest_mismatch_filtered(self):
        good = _apk_bytes()
        digest = hashlib.sha256(good).hexdigest()
        prefix = apk_cache._asset_prefix("com.example", "1.0")
        assets = [
            SimpleNamespace(
                name=f"{prefix}{digest}--dp_a-generic-v1.apk",
                url="https://example.invalid/starter",
                state="starter",
                size=10,
                digest="",
            ),
            SimpleNamespace(
                name=f"{prefix}{digest}--dp_b-generic-v1.apk",
                url="https://example.invalid/corrupt",
                state="uploaded",
                size=len(good),
                digest="sha256:" + "0" * 64,
            ),
            SimpleNamespace(
                name=f"{prefix}{digest}--dp_c-generic-v1.apk",
                url="https://example.invalid/good",
                state="uploaded",
                size=len(good),
                digest=f"sha256:{digest}",
            ),
        ]
        with self._fake_remote(assets):
            listing = apk_cache._remote_assets("o/r", "tag", "token")
        self.assertEqual(
            listing,
            [(assets[2].name, "https://example.invalid/good")],
        )
        self.assertTrue(apk_cache.is_rejected(assets[0].name))
        self.assertTrue(apk_cache.is_rejected(assets[1].name))

    def test_evict_deletes_remote_poison(self):
        prefix = apk_cache._asset_prefix("com.example", "1.0")
        deleted = []
        asset = SimpleNamespace(
            name=f"{prefix}{'a' * 64}--dp_a-generic-v1.apk",
            delete_asset=lambda: deleted.append(True),
        )
        with self._fake_remote([asset]), mock.patch.dict(
            os.environ,
            {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r"},
        ):
            apk_cache.evict("com.example", "1.0")
        self.assertEqual(deleted, [True])
        self.assertTrue(apk_cache.is_rejected(asset.name))


class UpdateBaseApkCacheTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "asset.apk"
        self.path.write_bytes(_apk_bytes())
        self.digest = hashlib.sha256(self.path.read_bytes()).hexdigest()

    def test_starter_existing_is_replaced(self):
        existing = SimpleNamespace(state="starter", size=3, digest="")
        self.assertTrue(
            update_base_apk_cache.should_reupload(existing, self.path)
        )

    def test_size_mismatch_existing_is_replaced(self):
        existing = SimpleNamespace(state="uploaded", size=3, digest="")
        self.assertTrue(
            update_base_apk_cache.should_reupload(existing, self.path)
        )

    def test_identical_existing_kept(self):
        existing = SimpleNamespace(
            state="uploaded",
            size=self.path.stat().st_size,
            digest=f"sha256:{self.digest}",
        )
        self.assertFalse(
            update_base_apk_cache.should_reupload(existing, self.path)
        )

    def test_verify_upload_rejects_starter_and_wrong_digest(self):
        for asset in (
            SimpleNamespace(
                name=self.path.name,
                state="starter",
                size=self.path.stat().st_size,
                digest=f"sha256:{self.digest}",
            ),
            SimpleNamespace(
                name=self.path.name,
                state="uploaded",
                size=self.path.stat().st_size,
                digest="sha256:" + "0" * 64,
            ),
        ):
            release = SimpleNamespace(get_assets=lambda a=asset: [a])
            self.assertFalse(
                update_base_apk_cache.verify_upload(release, self.path)
            )


class PatchBundleUploadGateTest(unittest.TestCase):
    def test_starter_existing_asset_provably_differs(self):
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "patches.mpp"
            local.write_bytes(_zip_bytes({"a.txt": b"hello-world"}))
            asset = SimpleNamespace(state="starter", digest="", url="")
            self.assertFalse(
                update_patch_bundle_cache._existing_asset_matches(
                    asset, local, "token"
                )
            )


class BackupDraftsTest(unittest.TestCase):
    def _record(self, name, state="uploaded", digest="", size=10):
        return backup_cache_drafts.AssetRecord(
            asset_id=1, name=name, digest=digest, size=size, state=state
        )

    def test_starter_source_not_copied_and_dest_kept(self):
        source = [self._record("a.apk", state="starter")]
        dest = [self._record("a.apk")]
        copy, delete = backup_cache_drafts.plan_changes(source, dest)
        self.assertEqual(copy, [])
        self.assertEqual(delete, [])

    def test_starter_dest_replaced_by_good_source(self):
        source = [self._record("a.apk")]
        dest = [self._record("a.apk", state="starter")]
        copy, delete = backup_cache_drafts.plan_changes(source, dest)
        self.assertEqual(copy, ["a.apk"])
        self.assertEqual(delete, [])

    def test_download_digest_mismatch_refused(self):
        data = b"x" * 10
        record = self._record(
            "a.apk",
            digest="sha256:" + hashlib.sha256(b"y" * 10).hexdigest(),
            size=len(data),
        )

        def fake_run_gh_to_file(command, *, token=None, destination, timeout=None):
            Path(destination).write_bytes(data)
            return SimpleNamespace(returncode=0, stderr="")

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            backup_cache_drafts, "run_gh_to_file", fake_run_gh_to_file
        ):
            with self.assertRaises(backup_cache_drafts.BackupError):
                backup_cache_drafts._download_asset(
                    "o/r", "tag", record, Path(tmp), None
                )
            self.assertEqual(list(Path(tmp).iterdir()), [])


class DownloadRequiredCorruptToolsTest(unittest.TestCase):
    def test_corrupt_cached_bundle_deleted_and_refetched(self):
        from src import downloader

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sources").mkdir()
            (root / "sources" / "src.json").write_text(
                json.dumps(
                    [
                        {"name": "src"},
                        {"user": "u", "repo": "cli", "tag": "v1"},
                    ]
                ),
                encoding="utf-8",
            )
            tools = root / "tools" / "src"
            tools.mkdir(parents=True)
            corrupt = tools / "patches.mpp"
            corrupt.write_bytes(
                _corrupt_zip_bytes({"a.txt": b"hello-world"})
            )
            cwd = os.getcwd()
            os.chdir(root)
            try:
                with mock.patch.object(
                    downloader.utils,
                    "detect_github_release",
                    side_effect=RuntimeError("offline"),
                ):
                    files, name = downloader.download_required("src")
            finally:
                os.chdir(cwd)
            self.assertEqual((files, name), ([], "src"))
            self.assertFalse(corrupt.exists())


if __name__ == "__main__":
    unittest.main()
