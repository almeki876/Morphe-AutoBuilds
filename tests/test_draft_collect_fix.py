"""Regression tests for the draft-collect fix (run 48503848673).

Root cause: GitHub's by-tag lookups (``gh release view``,
``releases/tags/<tag>``) answer 404 for DRAFT releases, so
``scripts/draft_release.py collect`` resolved nothing, restored
nothing, and exited 0 — and all 90 build legs died at the staging
gate.  These tests fake the `gh` seam with the REAL recorded gh
behavior for drafts (by-tag 404, draft visible in the releases
list) and pin the new contract:

- drafts resolve through the releases list, by numeric id;
- a missing release, an empty collect on an existing release, and
  a pair collect with no pair assets all FAIL LOUDLY;
- a by-tag download that reports "not found" falls back to a
  download by asset id;
- scripts/backup_cache_drafts.py resolves its cache drafts the
  same way (its by-tag-only ``_release_id`` was the sibling bug).
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import backup_cache_drafts as backup
from scripts import draft_release

REPO = "almeki876/Morphe-AutoBuilds"
TAG = "2026.12.10.1724"
RELEASE_ID = 476361030
ASSET_NAMES = [
    "ci-transfer-download-status--youtube--morphe--youtube-morphe-download.txt",
    "ci-transfer-base-input--youtube--morphe--youtube-morphe-arm64-v8a.apk",
]


def _completed(returncode=0, stdout="", stderr=""):
    return mock.Mock(returncode=returncode, stdout=stdout, stderr=stderr)


class DraftGh:
    """Fake `gh` seam modeling GitHub's real draft behavior.

    By-tag lookups 404 for the draft; the draft is visible in the
    releases list and fetchable by numeric id.
    """

    def __init__(self, *, tag_in_list: bool = True):
        self.tag_in_list = tag_in_list
        self.calls: list[list[str]] = []

    def __call__(self, command, **_kwargs):
        self.calls.append(command)
        if command[:3] == ["gh", "release", "view"]:
            # Drafts 404 by tag.
            return _completed(1, "", "release not found")
        if command[:2] == ["gh", "api"]:
            path = command[3] if command[2] == "--paginate" else command[2]
            if path.endswith(f"/releases/tags/{TAG}"):
                return _completed(1, "", "gh: Not Found (HTTP 404)")
            if "/releases?" in path:  # the releases list
                lines = []
                if self.tag_in_list:
                    lines.append(json.dumps({
                        "id": RELEASE_ID, "tag_name": TAG, "draft": True,
                    }))
                lines.append(json.dumps({
                    "id": 111, "tag_name": "2026.12.03.2334", "draft": False,
                }))
                return _completed(0, "\n".join(lines) + "\n")
            if path.endswith(f"/releases/{RELEASE_ID}/assets?per_page=100"):
                if "--jq" in command:
                    jq = command[command.index("--jq") + 1]
                    if "@tsv" in jq:
                        return _completed(0, "".join(
                            f"{9000 + i}\t{name}\n"
                            for i, name in enumerate(ASSET_NAMES)
                        ))
                return _completed(0, "".join(f"{n}\n" for n in ASSET_NAMES))
            if path.endswith(f"/releases/{RELEASE_ID}"):
                return _completed(0, json.dumps({
                    "id": RELEASE_ID,
                    "tag_name": TAG,
                    "draft": True,
                    "assets": [
                        {"name": n, "size": 42,
                         "created_at": "2026-12-10T08:24:00Z"}
                        for n in ASSET_NAMES
                    ],
                }))
        raise AssertionError(f"unexpected gh command: {command}")


class DraftResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        draft_release._RELEASE_ID_CACHE.clear()
        draft_release._RELEASE_INFO_CACHE.clear()
        draft_release._ASSET_TABLE_CACHE.clear()
        draft_release._DRAFT_PROOF.clear()
        draft_release._asset_id_cache.clear()

    def tearDown(self) -> None:
        draft_release._RELEASE_ID_CACHE.clear()
        draft_release._RELEASE_INFO_CACHE.clear()
        draft_release._ASSET_TABLE_CACHE.clear()
        draft_release._DRAFT_PROOF.clear()
        draft_release._asset_id_cache.clear()

    def test_release_info_resolves_draft_despite_by_tag_404(self) -> None:
        gh = DraftGh()
        with mock.patch.object(draft_release, "run", side_effect=gh):
            info = draft_release.release_info(TAG, REPO)
        self.assertIsNotNone(info)
        self.assertTrue(info["isDraft"])
        self.assertEqual(info["id"], RELEASE_ID)
        self.assertEqual(
            [a["name"] for a in info["assets"]], ASSET_NAMES
        )
        # The fallback keeps the view fields consumers read, so
        # archive pruning does not silently disable on drafts.
        self.assertEqual(info["assets"][0]["size"], 42)
        self.assertEqual(
            info["assets"][0]["createdAt"], "2026-12-10T08:24:00Z"
        )

    def test_release_info_none_when_absent_everywhere(self) -> None:
        gh = DraftGh(tag_in_list=False)
        with mock.patch.object(draft_release, "run", side_effect=gh):
            self.assertIsNone(draft_release.release_info(TAG, REPO))

    def test_release_id_resolves_draft_via_list(self) -> None:
        gh = DraftGh()
        with mock.patch.object(draft_release, "run", side_effect=gh):
            self.assertEqual(
                draft_release._release_id(TAG, REPO), str(RELEASE_ID)
            )

    def test_list_asset_names_returns_draft_assets(self) -> None:
        gh = DraftGh()
        with mock.patch.object(draft_release, "run", side_effect=gh):
            self.assertEqual(
                draft_release.list_asset_names(TAG, REPO), ASSET_NAMES
            )


class CollectFailLoudTests(unittest.TestCase):
    def test_collect_restores_draft_assets(self) -> None:
        gh = DraftGh()

        def fake_download(_tag, _repo, name, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(b"payload")

        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "run", side_effect=gh
            ), mock.patch.object(
                draft_release, "download_asset", side_effect=fake_download
            ):
                collected = draft_release.collect_assets(
                    TAG, REPO, Path(directory),
                    only={"base-inputs", "download-results"},
                    pair=("youtube", "morphe"),
                )
            self.assertEqual(len(collected["base-inputs"]), 1)
            self.assertEqual(len(collected["download-results"]), 1)

    def test_collect_rejects_payload_kind_as_group(self) -> None:
        # 2026-12-11 front run 48623970430: create-release collect
        # asked for the KIND "download-status" instead of the GROUP
        # "download-results", restored zero download records, and
        # the release check then refused the download-failed leg.
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(
                ValueError, "download-results"
            ):
                draft_release.collect_assets(
                    TAG, REPO, Path(directory),
                    only={"apks", "download-status"},
                )

    def test_workflow_collect_only_names_valid_groups(self) -> None:
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github" / "workflows" / "build.yml"
        ).read_text(encoding="utf-8")
        only_lists = re.findall(
            r"draft_release collect [^\n]*--only ([a-z0-9,-]+)", workflow
        )
        self.assertTrue(only_lists)
        for only_list in only_lists:
            for group in only_list.split(","):
                self.assertIn(group, draft_release.GROUPS)

    def test_collect_raises_when_release_missing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=[]
            ), mock.patch.object(
                draft_release, "release_info", return_value=None
            ):
                with self.assertRaisesRegex(RuntimeError, "could not be resolved"):
                    draft_release.collect_assets(TAG, REPO, Path(directory))

    def test_collect_raises_when_existing_release_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=[]
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "id": RELEASE_ID, "assets": []},
            ):
                with self.assertRaisesRegex(RuntimeError, "0 asset"):
                    draft_release.collect_assets(TAG, REPO, Path(directory))

    def test_collect_raises_when_pair_has_no_assets(self) -> None:
        names = [
            "ci-transfer-base-input--other--src--other.apk",
        ]
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=names
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "id": RELEASE_ID, "assets": []},
            ):
                with self.assertRaisesRegex(RuntimeError, "none for pair"):
                    draft_release.collect_assets(
                        TAG, REPO, Path(directory),
                        only={"base-inputs"}, pair=("youtube", "morphe"),
                    )


class DownloadFallbackTests(unittest.TestCase):
    def test_by_tag_not_found_falls_back_to_asset_id(self) -> None:
        gh = DraftGh()
        seen: dict[str, int] = {}

        def fake_run(command, **kwargs):
            if command[:3] == ["gh", "release", "download"]:
                return _completed(1, "", "release not found")
            return gh(command, **kwargs)

        def fake_by_id(_repo, asset_id, destination):
            seen["asset_id"] = asset_id
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(b"apk-bytes")
            return None

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / ASSET_NAMES[1]
            draft_release._asset_id_cache.clear()
            with mock.patch.object(
                draft_release, "run", side_effect=fake_run
            ), mock.patch.object(
                draft_release, "_download_asset_by_id", side_effect=fake_by_id
            ), mock.patch.object(draft_release.time, "sleep"):
                draft_release.download_asset(TAG, REPO, ASSET_NAMES[1], destination)
            self.assertTrue(destination.is_file())
            # ASSET_NAMES[1] is the second asset in the fake listing.
            self.assertEqual(seen["asset_id"], 9001)


class BackupDraftResolutionTests(unittest.TestCase):
    """Sibling bug: backup_cache_drafts resolved cache DRAFTS by tag."""

    CACHE_TAG = "patch-bundle-cache-v1"

    def _fake_run_gh(self, command, *, token, timeout=300):
        if command[:2] == ["gh", "api"] and "/releases/tags/" in command[2]:
            return _completed(1, "", "gh: Not Found (HTTP 404)")
        if command[:3] == ["gh", "api", "--paginate"] and "/releases?" in command[3]:
            return _completed(0, f"777\t{self.CACHE_TAG}\n888\tother-tag\n")
        raise AssertionError(f"unexpected gh command: {command}")

    def test_cache_draft_resolves_via_list(self) -> None:
        with mock.patch.object(backup, "run_gh", side_effect=self._fake_run_gh):
            self.assertEqual(
                backup._release_id(REPO, self.CACHE_TAG, None), "777"
            )

    def test_absent_tag_still_none(self) -> None:
        with mock.patch.object(backup, "run_gh", side_effect=self._fake_run_gh):
            self.assertIsNone(backup._release_id(REPO, "no-such-tag", None))


if __name__ == "__main__":
    unittest.main()
