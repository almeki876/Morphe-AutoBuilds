"""Speed batch: base-APK cache miss cost (HQ-M-50 / Div 6 M-3, HQ-M-51 / Div 6 M-4).

Before this change, restore() paid a full remote lookup -- get_repo +
get_release (+ a full get_releases() scan when the tag was missing) +
a `gh release download` of every prefix match + a per-asset API
download loop -- once per candidate version and once per platform
attempt, in every leg process. On a full run with moved versions that
was all miss cost, repeated ~5x per process and 3x per leg
(Primary/Japan/Rescue).

The new shape, all inside src/apk_cache.py:

* one release listing per process, name-filtered before any byte moves
  (a miss is decided from the listing alone);
* only the best-ranked matching asset is downloaded (exact name, one
  at a time, gh first then the API fallback for that one asset);
* name-determined misses are memoized to a run-scoped file
  (GITHUB_RUN_ID) so the Japan/Rescue legs on the same runner skip
  the lookup entirely; byte-level failures are NOT memoized, so a
  later leg still retries the download;
* an API-fetched hit is staged locally under its asset name, so the
  next leg hits the local dir with no network.
"""

import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from github.GithubException import GithubException, UnknownObjectException

from src import apk_cache


def _apk_bytes(marker: bytes = b"manifest") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", marker)
        archive.writestr("classes.dex", b"dex")
        archive.writestr("resources.arsc", b"resources")
    return buffer.getvalue()


def _asset_name(package: str, version: str, payload: bytes, profile: str) -> str:
    import hashlib

    digest = hashlib.sha256(payload).hexdigest()
    return (
        f"{apk_cache._asset_prefix(package, version)}"
        f"{digest}--dp_{profile}.apk"
    )


class _FakeRelease:
    def __init__(self, assets):
        self.tag_name = apk_cache.CACHE_TAG
        self._assets = assets
        self.get_assets_calls = 0

    def get_assets(self):
        self.get_assets_calls += 1
        return list(self._assets)


class _FakeRepo:
    def __init__(self, release=None, *, raise_on_release=None):
        self._release = release
        self._raise_on_release = raise_on_release
        self.get_release_calls = 0
        self.get_releases_calls = 0

    def get_release(self, tag):
        self.get_release_calls += 1
        if self._raise_on_release is not None:
            raise self._raise_on_release
        return self._release

    def get_releases(self):
        self.get_releases_calls += 1
        return [] if self._release is None else [self._release]


class SpeedCacheTests(unittest.TestCase):
    PACKAGE = "com.example.app"
    ARCH = "arm64-v8a"

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._old_cwd = os.getcwd()
        os.chdir(self.root)
        self.cache_dir = self.root / "base-apk-cache-out"
        self.cache_dir.mkdir()
        self._old_cache_dir = apk_cache.CACHE_DIR
        apk_cache.CACHE_DIR = self.cache_dir
        apk_cache._REMOTE_MISSES.clear()
        apk_cache._RELEASE_ASSETS.clear()
        self.memo_path = self.root / "memo.json"
        env = {
            "GITHUB_TOKEN": "test-token",
            "GITHUB_REPOSITORY": "owner/repo",
            "BASE_APK_CACHE_REPOSITORY": "owner/repo",
            "GITHUB_RUN_ID": "424242",
            "BASE_APK_CACHE_MISS_MEMO": str(self.memo_path),
        }
        self._env = mock.patch.dict(os.environ, env, clear=False)
        self._env.start()
        # Fake Github client: Github(auth=...).get_repo(...) -> fake repo.
        self.github = mock.Mock()
        self.repo = _FakeRepo(_FakeRelease([]))
        self.github.return_value.get_repo.return_value = self.repo
        self._github_patch = mock.patch.object(apk_cache, "Github", self.github)
        self._github_patch.start()
        # Fake gh download: serve name -> bytes into CACHE_DIR.
        self.gh_calls: list[str] = []
        self.gh_payloads: dict[str, bytes] = {}
        self._gh_patch = mock.patch.object(
            apk_cache, "_download_with_gh", side_effect=self._fake_gh
        )
        self._gh_patch.start()
        # Fake API download: write name -> bytes into CWD, return the path.
        self.api_calls: list[str] = []
        self.api_payloads: dict[str, bytes] = {}
        self._api_patch = mock.patch(
            "src.downloader.download_resource", side_effect=self._fake_api
        )
        self._api_patch.start()

    def tearDown(self) -> None:
        self._api_patch.stop()
        self._gh_patch.stop()
        self._github_patch.stop()
        self._env.stop()
        apk_cache.CACHE_DIR = self._old_cache_dir
        apk_cache._REMOTE_MISSES.clear()
        apk_cache._RELEASE_ASSETS.clear()
        os.chdir(self._old_cwd)
        self._tmp.cleanup()

    # -- fakes ---------------------------------------------------------
    def _fake_gh(self, repository, tag, pattern):
        self.gh_calls.append(pattern)
        payload = self.gh_payloads.get(pattern)
        if payload is None:
            return []
        path = self.cache_dir / pattern
        path.write_bytes(payload)
        return [path]

    def _fake_api(self, url, *, name=None, headers=None):
        self.api_calls.append(name)
        payload = self.api_payloads.get(name)
        if payload is None:
            raise RuntimeError(f"no fake API payload for {name}")
        path = self.root / name
        path.write_bytes(payload)
        return path

    def _set_listing(self, assets):
        release = _FakeRelease(assets)
        self.repo = _FakeRepo(release)
        self.github.return_value.get_repo.return_value = self.repo

    def _asset(self, version, payload, provider="apkpure", arch=ARCH):
        profile = apk_cache.delivery_profile(provider, arch)
        name = _asset_name(self.PACKAGE, version, payload, profile)
        return SimpleNamespace(
            name=name, url=f"https://api.github.com/assets/{name}"
        )

    def _simulate_new_process(self):
        """Clear process-local caches the way a new leg process starts."""
        apk_cache._REMOTE_MISSES.clear()
        apk_cache._RELEASE_ASSETS.clear()

    # -- HQ-M-51: one listing per process ------------------------------
    def test_five_candidate_misses_cost_one_listing(self) -> None:
        self._set_listing([])
        for version in ("1.0", "1.1", "1.2", "1.3", "1.4"):
            self.assertIsNone(
                apk_cache.restore(self.PACKAGE, version, "example", arch=self.ARCH)
            )
        self.assertEqual(self.repo.get_release_calls, 1)
        self.assertEqual(self.repo._release.get_assets_calls, 1)
        self.assertEqual(self.gh_calls, [])
        self.assertEqual(self.api_calls, [])

    def test_disk_memo_skips_lookup_in_next_leg_process(self) -> None:
        self._set_listing([])
        self.assertIsNone(
            apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
        )
        self.assertTrue(self.memo_path.is_file())
        memo = json.loads(self.memo_path.read_text(encoding="utf-8"))
        self.assertEqual(memo["run_id"], "424242")
        self.assertEqual(len(memo["entries"]), 1)
        self._simulate_new_process()
        self.assertIsNone(
            apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
        )
        # No second listing: the memo, not the API, answered the miss.
        self.assertEqual(self.repo.get_release_calls, 1)
        self.assertEqual(self.repo._release.get_assets_calls, 1)

    def test_missing_release_is_memoized_across_processes(self) -> None:
        self.repo = _FakeRepo(
            None, raise_on_release=UnknownObjectException(404, {"message": "x"}, {})
        )
        self.github.return_value.get_repo.return_value = self.repo
        self.assertIsNone(
            apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
        )
        # get_release raised, then the get_releases() scan found nothing.
        self.assertEqual(self.repo.get_release_calls, 1)
        self.assertEqual(self.repo.get_releases_calls, 1)
        self._simulate_new_process()
        self.assertIsNone(
            apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
        )
        self.assertEqual(self.repo.get_release_calls, 1)
        self.assertEqual(self.repo.get_releases_calls, 1)

    def test_no_run_id_means_no_disk_memo(self) -> None:
        with mock.patch.dict(os.environ, {"GITHUB_RUN_ID": ""}, clear=False):
            self._set_listing([])
            self.assertIsNone(
                apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
            )
        self.assertFalse(self.memo_path.exists())

    def test_lookup_failure_is_not_memoized(self) -> None:
        self.github.return_value.get_repo.side_effect = GithubException(
            500, {"message": "boom"}, {}
        )
        self.assertIsNone(
            apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
        )
        self._simulate_new_process()
        # A transient failure must be retried, not posed as a miss.
        self.assertIsNone(
            apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
        )
        self.assertEqual(self.github.return_value.get_repo.call_count, 2)
        self.assertFalse(self.memo_path.exists())

    # -- HQ-M-50: download only the usable winner ----------------------
    def test_only_best_ranked_asset_is_downloaded(self) -> None:
        payload = _apk_bytes()
        mirror = self._asset("1.0", payload, provider="apkmirror")
        pure = self._asset("1.0", payload, provider="apkpure")
        self._set_listing([pure, mirror])
        self.gh_payloads[mirror.name] = payload
        self.gh_payloads[pure.name] = payload
        restored = apk_cache.restore(
            self.PACKAGE, "1.0", "example", arch=self.ARCH
        )
        self.assertIsNotNone(restored)
        # apkmirror (rank 2) beats apkpure (rank 4); only it is fetched.
        self.assertEqual(self.gh_calls, [mirror.name])
        self.assertEqual(self.api_calls, [])

    def test_wrong_arch_asset_is_never_downloaded(self) -> None:
        payload = _apk_bytes()
        asset = self._asset("1.0", payload, provider="apkpure", arch="armeabi-v7a")
        self._set_listing([asset])
        self.assertIsNone(
            apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
        )
        self.assertEqual(self.gh_calls, [])
        self.assertEqual(self.api_calls, [])
        # Name-determined miss: the next leg process skips the lookup too.
        self._simulate_new_process()
        self.assertIsNone(
            apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
        )
        self.assertEqual(self.repo.get_release_calls, 1)

    def test_corrupt_first_candidate_is_dropped_and_next_tried(self) -> None:
        good = _apk_bytes(b"manifest")
        bad_payload = _apk_bytes(b"other-manifest")
        first = self._asset("1.0", good, provider="apkmirror")
        second = self._asset("1.0", good, provider="apkpure")
        self._set_listing([second, first])
        # Serve wrong bytes under the first asset's name: its SHA fails.
        self.gh_payloads[first.name] = bad_payload
        self.gh_payloads[second.name] = good
        restored = apk_cache.restore(
            self.PACKAGE, "1.0", "example", arch=self.ARCH
        )
        self.assertIsNotNone(restored)
        self.assertEqual(self.gh_calls, [first.name, second.name])
        # Poisoned bytes are not left in the staging dir to be re-hashed.
        self.assertFalse((self.cache_dir / first.name).exists())
        self.assertTrue((self.cache_dir / second.name).exists())

    # -- HQ-M-50: population timing ------------------------------------
    def test_api_hit_populates_local_cache_for_next_leg(self) -> None:
        payload = _apk_bytes()
        asset = self._asset("1.0", payload, provider="apkpure")
        self._set_listing([asset])
        self.api_payloads[asset.name] = payload
        restored = apk_cache.restore(
            self.PACKAGE, "1.0", "example", arch=self.ARCH
        )
        self.assertIsNotNone(restored)
        self.assertEqual(self.gh_calls, [asset.name])
        self.assertEqual(self.api_calls, [asset.name])
        # The validated bytes are staged locally under the asset name...
        self.assertTrue((self.cache_dir / asset.name).exists())
        # ...so the next leg process hits the local dir, no API at all.
        self._simulate_new_process()
        self.github.return_value.get_repo.side_effect = AssertionError(
            "remote must not be consulted after local staging"
        )
        again = apk_cache.restore(self.PACKAGE, "1.0", "example", arch=self.ARCH)
        self.assertIsNotNone(again)

    def test_local_hit_short_circuits_remote(self) -> None:
        payload = _apk_bytes()
        source = self.root / "input.apk"
        source.write_bytes(payload)
        staged = apk_cache.stage(
            source, self.PACKAGE, "1.0", "apkpure", arch=self.ARCH
        )
        self.assertIsNotNone(staged)
        self.github.return_value.get_repo.side_effect = AssertionError(
            "remote must not be consulted on a local hit"
        )
        restored = apk_cache.restore(
            self.PACKAGE, "1.0", "example", arch=self.ARCH
        )
        self.assertIsNotNone(restored)
        self.assertEqual(self.gh_calls, [])
        self.assertEqual(self.api_calls, [])


if __name__ == "__main__":
    unittest.main()
