"""RC-F-AUTO: update_tool_manifest two-route pin tracking.

Network is fully faked: ``fetch_json`` serves a recorded latest
release and ``download`` returns the digest/size of fixture bytes.
The contract under test: a bump happens ONLY when the API digest and
the self-measured digest agree; any disagreement, missing digest,
renamed asset, or unreachable route leaves the manifest untouched
and exits non-zero.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from scripts import update_tool_manifest as updater

FIXTURE_BYTES = b"new-tool-bytes"
FIXTURE_DIGEST = hashlib.sha256(FIXTURE_BYTES).hexdigest()


def _manifest(directory: Path) -> Path:
    path = directory / "tools-manifest.json"
    data = {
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
                        "size": 123,
                    }
                },
            }
        },
    }
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _release(*, digest: str | None = FIXTURE_DIGEST, asset_name: str = "APKEditor-1.5.0.jar") -> dict:
    asset: dict = {
        "name": asset_name,
        "browser_download_url": f"https://example.invalid/{asset_name}",
        "size": len(FIXTURE_BYTES),
    }
    if digest is not None:
        asset["digest"] = f"sha256:{digest}"
    return {"tag_name": "V1.5.0", "assets": [asset]}


def _download_ok(_url: str) -> tuple[str, int]:
    return FIXTURE_DIGEST, len(FIXTURE_BYTES)


class UpdateToolManifestTests(unittest.TestCase):
    def test_agreeing_routes_bump_the_pin(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
            code = updater.run(
                manifest=path,
                fetch_json=lambda _url: _release(),
                download=_download_ok,
            )
            self.assertEqual(code, updater.EXIT_BUMPED)
            data = json.loads(path.read_text(encoding="utf-8"))
            entry = data["tools"]["apkeditor"]
            self.assertEqual(entry["version"], "V1.5.0")
            asset = entry["assets"]["APKEditor-1.5.0.jar"]
            self.assertEqual(asset["sha256"], FIXTURE_DIGEST)
            self.assertEqual(asset["size"], len(FIXTURE_BYTES))

    def test_disagreeing_routes_change_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
            before = path.read_text(encoding="utf-8")
            code = updater.run(
                manifest=path,
                fetch_json=lambda _url: _release(digest="b" * 64),
                download=_download_ok,
            )
            self.assertEqual(code, updater.EXIT_FAILED)
            self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_missing_api_digest_changes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
            before = path.read_text(encoding="utf-8")
            code = updater.run(
                manifest=path,
                fetch_json=lambda _url: _release(digest=None),
                download=_download_ok,
            )
            self.assertEqual(code, updater.EXIT_FAILED)
            self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_unreachable_route_changes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
            before = path.read_text(encoding="utf-8")

            def boom(_url: str) -> dict:
                raise OSError("network unreachable")

            code = updater.run(manifest=path, fetch_json=boom, download=_download_ok)
            self.assertEqual(code, updater.EXIT_FAILED)
            self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_renamed_asset_changes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
            before = path.read_text(encoding="utf-8")
            code = updater.run(
                manifest=path,
                fetch_json=lambda _url: _release(asset_name="APKEditorNG.jar"),
                download=_download_ok,
            )
            self.assertEqual(code, updater.EXIT_FAILED)
            self.assertEqual(path.read_text(encoding="utf-8"), before)

    def _add_paresh(self, path: Path) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        data["tools"]["paresh-patches"] = {
            "user": "Paresh-Maheshwari",
            "repo": "paresh-patches",
            "version": "v1.20.1",
            "assets": {
                "patches-1.20.1.mpp": {
                    "url": "https://gitlab.com/Paresh-Maheshwari/paresh-patches/-/releases/v1.20.1/downloads/patches-1.20.1.mpp",
                    "sha256": "c" * 64,
                    "size": 456,
                }
            },
        }
        path.write_text(json.dumps(data), encoding="utf-8")

    @staticmethod
    def _gitlab_releases(tag: str = "v1.21.0") -> list:
        name = f"patches-{tag.lstrip('v')}.mpp"
        return [
            {
                "tag_name": tag,
                "released_at": "2026-12-20T00:00:00Z",
                "assets": {
                    "links": [
                        {
                            "name": name,
                            "url": f"https://gitlab.com/Paresh-Maheshwari/paresh-patches/-/releases/{tag}/downloads/{name}",
                            "direct_asset_url": f"https://gitlab.com/Paresh-Maheshwari/paresh-patches/-/releases/{tag}/downloads/{name}?inline=false",
                        }
                    ]
                },
            }
        ]

    def test_gitlab_pin_auto_tracks_with_one_download(self) -> None:
        # Owner decision 2026-12-17: same-host two-route verification
        # has no real effect; a new paresh version is downloaded once
        # and its digest/size recorded as the pin.
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
            self._add_paresh(path)
            downloaded: list[str] = []

            def fetch(url: str):
                if "gitlab.com" in url:
                    return self._gitlab_releases()
                return _release()

            def download(url: str) -> tuple[str, int]:
                downloaded.append(url)
                return FIXTURE_DIGEST, len(FIXTURE_BYTES)

            code = updater.run(manifest=path, fetch_json=fetch, download=download)
            self.assertEqual(code, updater.EXIT_BUMPED)
            updated = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(updated["tools"]["apkeditor"]["version"], "V1.5.0")
            paresh = updated["tools"]["paresh-patches"]
            self.assertEqual(paresh["version"], "v1.21.0")
            asset = paresh["assets"]["patches-1.21.0.mpp"]
            self.assertEqual(asset["sha256"], FIXTURE_DIGEST)
            self.assertIn("/-/releases/v1.21.0/downloads/", asset["url"])
            gitlab_downloads = [u for u in downloaded if "gitlab.com" in u]
            self.assertEqual(len(gitlab_downloads), 1)

    def test_gitlab_generic_package_asset_uses_api_link_not_constructed_url(
        self,
    ) -> None:
        # #1709: gin-patches assets are generic packages; the
        # constructed /-/releases/<tag>/downloads/<name> URL 404s.
        # The download must use the API asset link verbatim.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tools-manifest.json"
            data = {
                "schema": 1,
                "tools": {
                    "gin-patches": {
                        "user": "ginDoki19",
                        "repo": "gin-patches",
                        "version": "v0.2.0",
                        "assets": {
                            "patches-0.2.0.mpp": {
                                "url": "https://gitlab.com/api/v4/projects/89958166/packages/generic/gin-patches/0.2.0/patches-0.2.0.mpp",
                                "sha256": "c" * 64,
                                "size": 456,
                            }
                        },
                    }
                },
            }
            path.write_text(json.dumps(data), encoding="utf-8")
            generic_url = (
                "https://gitlab.com/api/v4/projects/89958166/packages/"
                "generic/gin-patches/0.3.0-dev.1/patches-0.3.0-dev.1.mpp"
            )
            releases = [
                {
                    "tag_name": "v0.3.0-dev.1",
                    "released_at": "2026-12-24T00:00:00Z",
                    "assets": {
                        "links": [
                            {
                                "name": "patches-0.3.0-dev.1.mpp",
                                "url": generic_url,
                                "direct_asset_url": generic_url,
                            }
                        ]
                    },
                }
            ]
            downloaded: list[str] = []

            def download(url: str) -> tuple[str, int]:
                downloaded.append(url)
                if "/-/releases/" in url:
                    raise OSError("HTTP Error 404: Not Found")
                return FIXTURE_DIGEST, len(FIXTURE_BYTES)

            code = updater.run(
                manifest=path,
                fetch_json=lambda _url: releases,
                download=download,
            )
            self.assertEqual(code, updater.EXIT_BUMPED)
            self.assertEqual(downloaded, [generic_url])
            updated = json.loads(path.read_text(encoding="utf-8"))
            gin = updated["tools"]["gin-patches"]
            self.assertEqual(gin["version"], "v0.3.0-dev.1")
            self.assertEqual(
                gin["assets"]["patches-0.3.0-dev.1.mpp"]["url"], generic_url
            )

    def test_gitlab_same_version_change_fails_and_changes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tools-manifest.json"
            path.write_text(json.dumps({"schema": 1, "tools": {}}), encoding="utf-8")
            self._add_paresh(path)
            before = path.read_text(encoding="utf-8")
            # Pin is current (v1.20.1) but the asset bytes changed
            # under the same version: recorded digest is "c"*64/456.
            code = updater.run(
                manifest=path,
                fetch_json=lambda _url: self._gitlab_releases("v1.20.1"),
                download=lambda _url: ("d" * 64, 456),
            )
            self.assertEqual(code, updater.EXIT_FAILED)
            self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_gitlab_current_pin_is_a_no_op(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tools-manifest.json"
            path.write_text(json.dumps({"schema": 1, "tools": {}}), encoding="utf-8")
            self._add_paresh(path)
            before = path.read_text(encoding="utf-8")
            code = updater.run(
                manifest=path,
                fetch_json=lambda _url: self._gitlab_releases("v1.20.1"),
                download=lambda _url: ("c" * 64, 456),
            )
            self.assertEqual(code, updater.EXIT_CURRENT)
            self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_unknown_host_pin_fails_not_current(self) -> None:
        # P-19: a pin with no verification route must never be
        # reported as current.
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
            data = json.loads(path.read_text(encoding="utf-8"))
            data["tools"]["apkeditor"]["assets"]["APKEditor-1.4.9.jar"]["url"] = (
                "https://example.invalid/APKEditor-1.4.9.jar"
            )
            path.write_text(json.dumps(data), encoding="utf-8")
            before = path.read_text(encoding="utf-8")
            code = updater.run(
                manifest=path,
                fetch_json=lambda _url: _release(),
                download=_download_ok,
            )
            self.assertEqual(code, updater.EXIT_FAILED)
            self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_partial_application_bumps_verified_tools(self) -> None:
        # P-20: one tool failing verification must not block another
        # tool's verified bump; the exit code reports both halves.
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
            self._add_paresh(path)

            def fetch(url: str):
                if "gitlab.com" in url:
                    raise OSError("gitlab unreachable")
                return _release()

            code = updater.run(
                manifest=path, fetch_json=fetch, download=_download_ok
            )
            self.assertEqual(code, updater.EXIT_PARTIAL)
            updated = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(updated["tools"]["apkeditor"]["version"], "V1.5.0")
            self.assertEqual(
                updated["tools"]["paresh-patches"]["version"], "v1.20.1"
            )

    def test_current_pin_is_a_no_op(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
            before = path.read_text(encoding="utf-8")
            release = _release()
            release["tag_name"] = "V1.4.9"
            code = updater.run(
                manifest=path,
                fetch_json=lambda _url: release,
                download=_download_ok,
            )
            self.assertEqual(code, updater.EXIT_CURRENT)
            self.assertEqual(path.read_text(encoding="utf-8"), before)


if __name__ == "__main__":
    unittest.main()
