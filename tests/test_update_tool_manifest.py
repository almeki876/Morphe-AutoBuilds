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

    def test_non_github_pin_is_skipped_not_failed(self) -> None:
        # Issue #1678: paresh-patches is hosted on GitLab, so the
        # GitHub latest-release query 404s forever and the
        # all-or-nothing run blocked verified bumps behind it.
        with tempfile.TemporaryDirectory() as directory:
            path = _manifest(Path(directory))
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

            def fetch(url: str) -> dict:
                if "paresh" in url:
                    raise AssertionError("non-GitHub pin must not be queried")
                return _release()

            code = updater.run(
                manifest=path,
                fetch_json=fetch,
                download=_download_ok,
            )
            self.assertEqual(code, updater.EXIT_BUMPED)
            updated = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(updated["tools"]["apkeditor"]["version"], "V1.5.0")
            self.assertEqual(
                updated["tools"]["paresh-patches"]["version"], "v1.20.1"
            )

    def test_only_non_github_pin_is_current(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tools-manifest.json"
            data = {
                "schema": 1,
                "tools": {
                    "paresh-patches": {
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
                },
            }
            path.write_text(json.dumps(data), encoding="utf-8")
            before = path.read_text(encoding="utf-8")

            def boom(_url: str) -> dict:
                raise AssertionError("non-GitHub pin must not be queried")

            code = updater.run(manifest=path, fetch_json=boom, download=_download_ok)
            self.assertEqual(code, updater.EXIT_CURRENT)
            self.assertEqual(path.read_text(encoding="utf-8"), before)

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
