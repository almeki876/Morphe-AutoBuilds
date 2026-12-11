"""Draft collect must not spend API calls on doomed by-tag probes.

Back run 48704819352 (2026-12-11): 8+ build legs died at collect
when the installation API quota ran dry.  Every leg was spending
calls on a by-tag ``gh release download`` probe per asset (drafts
404 by tag, always) and a second paginated asset listing to resolve
ids the first listing already carried.
"""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import draft_release

TAG = "2026.12.11.1222"
REPO = "almeki876/Morphe-AutoBuilds"


class DraftApiWasteTests(unittest.TestCase):
    def setUp(self) -> None:
        draft_release._KNOWN_DRAFT_RELEASES.discard((REPO, TAG))
        draft_release._asset_id_cache.pop((TAG, REPO), None)
        self.addCleanup(
            draft_release._KNOWN_DRAFT_RELEASES.discard, (REPO, TAG)
        )
        self.addCleanup(
            draft_release._asset_id_cache.pop, (TAG, REPO), None
        )

    def test_known_draft_skips_by_tag_probe(self) -> None:
        draft_release._KNOWN_DRAFT_RELEASES.add((REPO, TAG))
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "asset.json"

            def fake_by_id(repository, asset_id, destination):
                destination.write_bytes(b"{}")
                return None

            with (
                mock.patch.object(draft_release, "run") as run_mock,
                mock.patch.object(
                    draft_release, "_asset_id", return_value=42
                ),
                mock.patch.object(
                    draft_release,
                    "_download_asset_by_id",
                    side_effect=fake_by_id,
                ),
            ):
                draft_release.download_asset(TAG, REPO, "asset.json", dest)
            run_mock.assert_not_called()
            self.assertTrue(dest.is_file())

    def test_by_tag_not_found_marks_draft_for_later_assets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "asset.json"
            not_found = subprocess.CompletedProcess(
                args=[], returncode=1, stdout="", stderr="release not found"
            )

            def fake_by_id(repository, asset_id, destination):
                destination.write_bytes(b"{}")
                return None

            with (
                mock.patch.object(
                    draft_release, "run", return_value=not_found
                ) as run_mock,
                mock.patch.object(
                    draft_release, "_asset_id", return_value=42
                ),
                mock.patch.object(
                    draft_release,
                    "_download_asset_by_id",
                    side_effect=fake_by_id,
                ),
            ):
                draft_release.download_asset(TAG, REPO, "asset.json", dest)
                self.assertIn(
                    (REPO, TAG), draft_release._KNOWN_DRAFT_RELEASES
                )
                draft_release.download_asset(TAG, REPO, "asset.json", dest)
            # Only the first asset paid for the doomed probe.
            self.assertEqual(run_mock.call_count, 1)

    def test_paginated_listing_populates_asset_id_cache(self) -> None:
        result = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="11\ta.apk\n12\tb.apk\n", stderr=""
        )
        with (
            mock.patch.object(
                draft_release, "_release_id", return_value="42"
            ),
            mock.patch.object(
                draft_release, "run_readonly", return_value=result
            ),
        ):
            self.assertEqual(
                draft_release._paginated_asset_names(TAG, REPO),
                ["a.apk", "b.apk"],
            )
        # _asset_id now resolves from cache: no second listing.
        with mock.patch.object(draft_release, "run_readonly") as listing:
            self.assertEqual(
                draft_release._asset_id(TAG, REPO, "b.apk"), 12
            )
            listing.assert_not_called()


if __name__ == "__main__":
    unittest.main()
