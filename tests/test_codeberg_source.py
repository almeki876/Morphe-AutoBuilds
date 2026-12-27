"""Codeberg patch-source support (mirrors the GitLab/paresh path)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_upstream_sources, update_tool_manifest
from scripts import generate_direct_download_md, release_notes
from scripts import validate_repository
from src import utils


def _release(tag: str, published: str, *, draft: bool = False,
             asset: str | None = None) -> dict:
    name = asset or f"patches-{tag.lstrip('v')}.mpp"
    return {
        "tag_name": tag,
        "name": tag,
        "draft": draft,
        "prerelease": "dev" in tag,
        "published_at": published,
        "assets": [
            {
                "name": name,
                "browser_download_url": (
                    f"https://codeberg.org/hoodles/morphe-patches"
                    f"/releases/download/{tag}/{name}"
                ),
            }
        ],
    }


class _Response:
    def __init__(self, payload: object) -> None:
        self._payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def read(self) -> bytes:
        return self._payload


class LatestCodebergTagTests(unittest.TestCase):
    def test_dev_prerelease_included_and_version_order_decides(self) -> None:
        releases = [
            _release("v1.47.1", "2026-12-01T03:05:39+01:00"),
            _release("v1.47.2-dev.2", "2026-12-02T02:45:08+01:00"),
            # Newer publication, older version line: must not win.
            _release("v1.46.9", "2026-12-03T00:00:00+01:00"),
        ]
        with mock.patch.object(
            check_upstream_sources, "urlopen",
            return_value=_Response(releases),
        ) as urlopen:
            tag = check_upstream_sources.latest_codeberg_tag(
                "hoodles", "morphe-patches"
            )
        self.assertEqual(tag, "v1.47.2-dev.2")
        request = urlopen.call_args.args[0]
        self.assertEqual(
            request.full_url,
            "https://codeberg.org/api/v1/repos/hoodles/morphe-patches"
            "/releases?limit=100",
        )

    def test_draft_and_bundle_less_releases_are_skipped(self) -> None:
        releases = [
            _release("v2.0.0", "2026-12-05T00:00:00+01:00", draft=True),
            _release(
                "v1.48.0", "2026-12-04T00:00:00+01:00",
                asset="diagnostic.apk",
            ),
            _release("v1.47.1", "2026-12-01T03:05:39+01:00"),
        ]
        with mock.patch.object(
            check_upstream_sources, "urlopen",
            return_value=_Response(releases),
        ):
            tag = check_upstream_sources.latest_codeberg_tag(
                "hoodles", "morphe-patches"
            )
        self.assertEqual(tag, "v1.47.1")

    def test_resolve_source_tag_dispatches_to_codeberg(self) -> None:
        source = {
            "name": "hoodles",
            "owner": "hoodles",
            "repo": "morphe-patches",
            "ref": "latest",
            "gitlab": False,
            "codeberg": True,
        }
        with mock.patch.object(
            check_upstream_sources, "latest_codeberg_tag",
            return_value="v1.47.2-dev.2",
        ) as latest, mock.patch.object(
            check_upstream_sources, "_cap_to_manifest_pin",
            side_effect=lambda _source, tag: tag,
        ):
            tag = check_upstream_sources.resolve_source_tag(source)
        self.assertEqual(tag, "v1.47.2-dev.2")
        latest.assert_called_once_with(
            "hoodles", "morphe-patches", include_prereleases=True
        )


class DetectCodebergReleaseTests(unittest.TestCase):
    def _detect(self, releases: list, tag: str) -> dict:
        with mock.patch(
            "urllib.request.urlopen", return_value=_Response(releases)
        ) as urlopen:
            release = utils.detect_codeberg_release(
                "hoodles", "morphe-patches", tag, retries=1
            )
        _, kwargs = urlopen.call_args
        self.assertEqual(kwargs.get("timeout"), 30)
        return release

    def test_latest_returns_github_shaped_assets(self) -> None:
        release = self._detect(
            [
                _release("v1.47.2-dev.2", "2026-12-02T02:45:08+01:00"),
                _release("v1.47.1", "2026-12-01T03:05:39+01:00"),
            ],
            "latest",
        )
        self.assertEqual(release["tag_name"], "v1.47.2-dev.2")
        self.assertEqual(
            release["assets"][0]["browser_download_url"],
            "https://codeberg.org/hoodles/morphe-patches/releases"
            "/download/v1.47.2-dev.2/patches-1.47.2-dev.2.mpp",
        )

    def test_exact_tag_must_exist(self) -> None:
        with self.assertRaises(ValueError):
            self._detect(
                [_release("v1.47.1", "2026-12-01T03:05:39+01:00")],
                "v9.9.9",
            )


class SourceValidationTests(unittest.TestCase):
    def _validate(self, item: dict) -> list[str]:
        validation = validate_repository.Validation()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = root / "sources"
            sources.mkdir()
            (sources / "hoodles.json").write_text(
                json.dumps([
                    {"name": "hoodles"},
                    {"user": "MorpheApp", "repo": "morphe-cli",
                     "tag": "latest"},
                    item,
                ]),
                encoding="utf-8",
            )
            with mock.patch.object(validate_repository, "ROOT", root):
                validate_repository._validate_sources(validation)
        return validation.errors

    def test_codeberg_flag_is_accepted(self) -> None:
        errors = self._validate({
            "user": "hoodles", "repo": "morphe-patches",
            "tag": "latest", "codeberg": True,
        })
        self.assertEqual(errors, [])

    def test_gitlab_and_codeberg_are_mutually_exclusive(self) -> None:
        errors = self._validate({
            "user": "hoodles", "repo": "morphe-patches",
            "tag": "latest", "gitlab": True, "codeberg": True,
        })
        self.assertTrue(any("mutually exclusive" in e for e in errors))

    def test_non_bool_host_flag_is_rejected(self) -> None:
        errors = self._validate({
            "user": "hoodles", "repo": "morphe-patches",
            "tag": "latest", "codeberg": "yes",
        })
        self.assertTrue(any("must be a boolean" in e for e in errors))


class SourceUrlTests(unittest.TestCase):
    def _write_source(self, root: Path) -> None:
        (root / "hoodles.json").write_text(
            json.dumps([
                {"name": "hoodles"},
                {"user": "MorpheApp", "repo": "morphe-cli",
                 "tag": "latest"},
                {"user": "hoodles", "repo": "morphe-patches",
                 "tag": "latest", "codeberg": True},
            ]),
            encoding="utf-8",
        )

    def test_direct_download_metadata_uses_codeberg_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_source(root)
            metadata = generate_direct_download_md.source_metadata(root)
        self.assertEqual(
            metadata["hoodles"][1],
            "https://codeberg.org/hoodles/morphe-patches",
        )

    def test_release_notes_source_url_uses_codeberg_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = root / "sources"
            sources.mkdir()
            self._write_source(sources)
            with mock.patch.object(
                release_notes.Path, "cwd", return_value=root
            ):
                import os

                previous = os.getcwd()
                os.chdir(root)
                try:
                    url = release_notes._source_url("hoodles")
                finally:
                    os.chdir(previous)
        self.assertEqual(url, "https://codeberg.org/hoodles/morphe-patches")


class CodebergToolPinTests(unittest.TestCase):
    def _manifest(self, root: Path) -> Path:
        path = root / "tools-manifest.json"
        path.write_text(
            json.dumps({
                "schema": 1,
                "tools": {
                    "hoodles-patches": {
                        "user": "hoodles",
                        "repo": "morphe-patches",
                        "version": "v1.47.1",
                        "assets": {
                            "patches-1.47.1.mpp": {
                                "url": (
                                    "https://codeberg.org/hoodles/"
                                    "morphe-patches/releases/download/"
                                    "v1.47.1/patches-1.47.1.mpp"
                                ),
                                "sha256": "c" * 64,
                                "size": 456,
                            }
                        },
                    }
                },
            }),
            encoding="utf-8",
        )
        return path

    def test_codeberg_pin_auto_tracks_with_one_download(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._manifest(Path(tmp))
            downloaded: list[str] = []

            def download(url: str) -> tuple[str, int]:
                downloaded.append(url)
                return "d" * 64, 789

            code = update_tool_manifest.run(
                manifest=path,
                fetch_json=lambda _url: [
                    _release("v1.47.2-dev.2", "2026-12-02T02:45:08+01:00")
                ],
                download=download,
            )
            self.assertEqual(code, update_tool_manifest.EXIT_BUMPED)
            updated = json.loads(path.read_text(encoding="utf-8"))
            pin = updated["tools"]["hoodles-patches"]
            self.assertEqual(pin["version"], "v1.47.2-dev.2")
            asset = pin["assets"]["patches-1.47.2-dev.2.mpp"]
            self.assertEqual(asset["sha256"], "d" * 64)
            self.assertTrue(asset["url"].startswith("https://codeberg.org/"))
            self.assertEqual(len(downloaded), 1)

    def test_codeberg_same_version_change_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._manifest(Path(tmp))
            before = path.read_text(encoding="utf-8")
            code = update_tool_manifest.run(
                manifest=path,
                fetch_json=lambda _url: [
                    _release("v1.47.1", "2026-12-01T03:05:39+01:00")
                ],
                download=lambda _url: ("d" * 64, 456),
            )
            self.assertEqual(code, update_tool_manifest.EXIT_FAILED)
            self.assertEqual(path.read_text(encoding="utf-8"), before)


if __name__ == "__main__":
    unittest.main()
