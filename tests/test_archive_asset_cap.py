"""Asset-cap fail-fast + archive count-cap pruning (2026-12-11).

job-log-archive-v1 reached GitHub's 1,000-asset release cap; every
leg's Archive Job Logs upload got a permanent HTTP 422 file_count
error and burned ~147 s retrying it 5 times, losing the bundle.
Uploads must fail fast on permanent cap rejections (transient
rate-limit/5xx keep retries), and archive pruning must keep the
newest ~800 assets regardless of age.
"""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from scripts import archive_job_logs, draft_release
from src import patch_bundle_cache


class PermanentUploadDetailTests(unittest.TestCase):
    def test_file_count_422_is_permanent(self) -> None:
        detail = (
            "HTTP 422: Validation Failed "
            '{"resource":"ReleaseAsset","code":"custom",'
            '"field":"data","message":"file_count is limited"}'
        )
        self.assertTrue(draft_release._is_permanent_upload_detail(detail))

    def test_transient_details_are_not_permanent(self) -> None:
        for detail in (
            "HTTP 403: API rate limit exceeded for installation",
            "HTTP 502: Server Error",
            "HTTP 422: Validation Failed already_exists",
            "boom",
        ):
            self.assertFalse(
                draft_release._is_permanent_upload_detail(detail), detail
            )

    def test_upload_file_fails_fast_on_file_count(self) -> None:
        failure = mock.Mock(
            returncode=1,
            stdout="",
            stderr="HTTP 422: Validation Failed file_count is limited",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.tar.gz"
            path.write_bytes(b"x")
            with mock.patch.object(
                draft_release, "run", return_value=failure
            ) as run, mock.patch.object(draft_release.time, "sleep") as sleep:
                with self.assertRaisesRegex(
                    RuntimeError, "Failed to upload release asset"
                ):
                    draft_release._upload_file("job-log-archive-v1", "o/r", path)
        self.assertEqual(run.call_count, 1)
        sleep.assert_not_called()


class ArchiveCapPruneTests(unittest.TestCase):
    def _assets(self, count: int, now: datetime) -> list[dict]:
        # Asset i is i minutes old: asset-0000 is newest.
        return [
            {
                "name": f"job-logs-{i:04d}.tar.gz",
                "createdAt": (now - timedelta(minutes=i)).isoformat(),
            }
            for i in range(count)
        ]

    def test_cap_prune_keeps_newest_800_regardless_of_age(self) -> None:
        now = datetime(2026, 12, 11, tzinfo=timezone.utc)
        assets = self._assets(1000, now)  # all fresh, none age-expired
        doomed = archive_job_logs.assets_to_prune(assets, now=now)
        self.assertEqual(len(doomed), 200)
        self.assertEqual(set(doomed), {f"job-logs-{i:04d}.tar.gz" for i in range(800, 1000)})

    def test_under_cap_fresh_assets_survive(self) -> None:
        now = datetime(2026, 12, 11, tzinfo=timezone.utc)
        doomed = archive_job_logs.assets_to_prune(self._assets(800, now), now=now)
        self.assertEqual(doomed, [])

    def test_cap_prune_respects_keep(self) -> None:
        now = datetime(2026, 12, 11, tzinfo=timezone.utc)
        assets = self._assets(10, now)
        doomed = archive_job_logs.assets_to_prune(
            assets, now=now, keep={"job-logs-0009.tar.gz"}, max_assets=8
        )
        # Oldest non-keep assets go; the kept oldest survives.
        self.assertEqual(
            set(doomed), {"job-logs-0007.tar.gz", "job-logs-0008.tar.gz"}
        )


class SiblingCacheFailFastTests(unittest.TestCase):
    def test_patch_bundle_upload_fails_fast_on_file_count(self) -> None:
        release = mock.Mock()
        release.upload_asset.side_effect = patch_bundle_cache.GithubException(
            422, {"message": "Validation Failed: file_count is limited"}, None
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.mpp"
            path.write_bytes(b"x")
            with mock.patch.object(patch_bundle_cache.time, "sleep") as sleep:
                ok = patch_bundle_cache.upload_with_retry(release, path, "bundle.mpp")
        self.assertFalse(ok)
        self.assertEqual(release.upload_asset.call_count, 1)
        sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
