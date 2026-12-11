"""R7-D-4: end-to-end coverage for ``update_base_apk_cache.main()``.

The pure helpers (``orphan_sidecars`` / ``unaccounted_assets``) gained
tests in R4-X, but the destructive body — draft creation, upload
skips, orphan deletion, newest-set protection and the prune itself —
was executed by no test.  These fixtures drive ``main()`` against a
fake GitHub release and pin, among other things, the R7-B-09 spec:
the protected "newest" set is chosen by VERSION order, with the
upload timestamp only as a tiebreak.
"""

from __future__ import annotations

import os
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from scripts import update_base_apk_cache
from src import apk_cache

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)


def _asset_name(package: str, version: str, digest: str = "a" * 64) -> str:
    return (
        f"{apk_cache._asset_prefix(package, version)}"
        f"{digest}--dp_apkmirror-generic-v1.apk"
    )


class FakeAsset:
    def __init__(self, name: str, size: int = 100, created_at: datetime | None = None):
        self.name = name
        self.size = size
        self.created_at = created_at
        self.updated_at = created_at
        self.deleted = False

    def delete_asset(self) -> None:
        self.deleted = True


class FakeRelease:
    def __init__(self, assets=()):
        self.assets = list(assets)
        self.uploaded: list[FakeAsset] = []

    def get_assets(self):
        return [asset for asset in self.assets if not asset.deleted]

    def upload_asset(self, path, label=None, content_type=None, name=None):
        asset = FakeAsset(
            name or Path(path).name,
            size=Path(path).stat().st_size,
            created_at=NOW,
        )
        self.assets.append(asset)
        self.uploaded.append(asset)
        return asset


class FakeRepo:
    def __init__(self, release: FakeRelease):
        self.release = release
        self.created: dict | None = None

    def create_git_release(self, **kwargs):
        self.created = kwargs
        return self.release


def _candidate_file(directory: Path, package: str, version: str) -> Path:
    raw = Path(directory) / f"raw-{version}.apk"
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        archive.writestr("classes.dex", b"dex")
    digest = apk_cache._sha256(raw)
    path = Path(directory) / (
        f"{apk_cache._asset_prefix(package, version)}"
        f"{digest}--dp_apkmirror-generic-v1.apk"
    )
    raw.replace(path)
    return path


class UpdateBaseApkCacheMainTests(unittest.TestCase):
    def _run_main(self, release, repo=None, upload_dir=None, keep=None):
        repo = repo if repo is not None else FakeRepo(release)
        github = mock.Mock()
        github.get_repo.return_value = repo
        patches = [
            mock.patch.dict(
                os.environ,
                {"GITHUB_TOKEN": "token", "GITHUB_REPOSITORY": "owner/repo"},
            ),
            mock.patch.object(update_base_apk_cache, "Github", return_value=github),
            mock.patch.object(
                update_base_apk_cache, "find_release", return_value=release
            ),
        ]
        if upload_dir is not None:
            patches.append(
                mock.patch.object(update_base_apk_cache, "UPLOAD_DIR", upload_dir)
            )
        if keep is not None:
            patches.append(
                mock.patch.object(update_base_apk_cache, "KEEP_PER_PACKAGE", keep)
            )
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        update_base_apk_cache.main()
        return repo

    def test_creates_draft_release_when_missing(self) -> None:
        release = FakeRelease()
        repo = FakeRepo(release)
        github = mock.Mock()
        github.get_repo.return_value = repo
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            os.environ,
            {"GITHUB_TOKEN": "token", "GITHUB_REPOSITORY": "owner/repo"},
        ), mock.patch.object(
            update_base_apk_cache, "Github", return_value=github
        ), mock.patch.object(
            update_base_apk_cache, "find_release", return_value=None
        ), mock.patch.object(
            update_base_apk_cache, "UPLOAD_DIR", Path(directory)
        ):
            update_base_apk_cache.main()
        self.assertIsNotNone(repo.created)
        assert repo.created is not None
        self.assertEqual(repo.created["tag"], update_base_apk_cache.CACHE_TAG)
        self.assertTrue(repo.created["draft"])

    def test_uploads_new_candidates_with_sidecars_and_skips_existing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            existing = _candidate_file(root, "com.example.app", "1.0")
            fresh = _candidate_file(root, "com.example.app", "2.0")
            (root / (fresh.name + ".origin.json")).write_text("{}", encoding="utf-8")
            release = FakeRelease(
                [
                    FakeAsset(
                        existing.name,
                        size=existing.stat().st_size,
                        created_at=NOW,
                    )
                ]
            )
            # The candidate archives carry no Japanese resources; the
            # language gate itself is covered by the apk_cache suites.
            with mock.patch.object(apk_cache, "_contains_japanese", return_value=True):
                self._run_main(release, upload_dir=root)
        uploaded_names = [asset.name for asset in release.uploaded]
        self.assertEqual(
            sorted(uploaded_names),
            sorted([fresh.name, fresh.name + ".origin.json"]),
        )

    def test_orphan_sidecar_is_deleted(self) -> None:
        # The sidecar's own APK (v1.0) is absent from the release —
        # that is what makes it an orphan.
        orphan = FakeAsset(
            _asset_name("com.example.app", "1.0") + ".origin.json", created_at=NOW
        )
        kept = FakeAsset(_asset_name("com.example.app", "2.0"), created_at=NOW)
        release = FakeRelease([orphan, kept])
        with tempfile.TemporaryDirectory() as directory:
            self._run_main(release, upload_dir=Path(directory))
        self.assertTrue(orphan.deleted)
        self.assertFalse(kept.deleted)

    def test_newest_set_is_chosen_by_version_order_not_upload_time(self) -> None:
        # R7-B-09 discriminating fixture: v1.0 was (re-)uploaded most
        # recently, v2.0 is the semantically newest version.  With
        # keep=1 the protected set must be v2.0; ranking by timestamp
        # (the pre-R7 behaviour) protects v1.0 and prunes v2.0.
        old_version_recent = FakeAsset(
            _asset_name("com.example.app", "1.0", "b" * 64), created_at=NOW
        )
        new_version_old = FakeAsset(
            _asset_name("com.example.app", "2.0", "c" * 64),
            created_at=NOW - timedelta(days=10),
        )
        release = FakeRelease([old_version_recent, new_version_old])
        with tempfile.TemporaryDirectory() as directory:
            self._run_main(release, upload_dir=Path(directory), keep=1)
        self.assertTrue(old_version_recent.deleted)
        self.assertFalse(new_version_old.deleted)

    def test_prune_evicts_oldest_versions_beyond_keep_cap(self) -> None:
        assets = [
            FakeAsset(
                _asset_name("com.example.app", version, digest),
                created_at=NOW - timedelta(days=days),
            )
            for version, digest, days in (
                ("1.0", "b" * 64, 30),
                ("2.0", "c" * 64, 20),
                ("3.0", "d" * 64, 10),
            )
        ]
        release = FakeRelease(assets)
        with tempfile.TemporaryDirectory() as directory:
            self._run_main(release, upload_dir=Path(directory), keep=2)
        self.assertTrue(assets[0].deleted)
        self.assertFalse(assets[1].deleted)
        self.assertFalse(assets[2].deleted)

    def test_unaccounted_assets_are_never_deleted(self) -> None:
        mystery = FakeAsset("some-foreign-file.bin", created_at=NOW)
        release = FakeRelease([mystery])
        with tempfile.TemporaryDirectory() as directory:
            self._run_main(release, upload_dir=Path(directory), keep=1)
        self.assertFalse(mystery.deleted)


if __name__ == "__main__":
    unittest.main()
