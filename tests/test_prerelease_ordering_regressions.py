"""2026-12-25 regressions: prerelease ordering, channel tags,
toolchain anchor, App Status published version, provider-health
cached-bundle continuation.

Root causes (independent cross-check, 2026-12-25): the prerelease
token regex did not consume the ``.N`` in ``-dev.N``, so a dev tag
ordered above its same-core stable release -- stable releases were
never detected for six sources and six more rebuilt perpetually --
and the older-than-recorded suppression compared bare version keys,
so a recorded channel tag (``test-212``) blocked the plain
``v1.72.5`` release forever.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    check_upstream_sources,
    download_all_tools,
    generate_app_status_md as status,
    morphe_toolchain_fallback,
    update_tool_manifest as updater,
)
from src import utils
from src.tool_manifest import ToolAsset, ToolPin
from src.versioning import (
    VersionCandidate,
    classify_release_change,
    version_name_order_key,
)

ROOT = Path(__file__).resolve().parent.parent
_BUNDLE_BYTES = b"bundle-bytes"
_BUNDLE_DIGEST = "sha256:" + hashlib.sha256(_BUNDLE_BYTES).hexdigest()


class _Response:
    def __init__(self, payload: object) -> None:
        self._payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def read(self) -> bytes:
        return self._payload


class PrereleaseOrderKeyTests(unittest.TestCase):
    def test_dev_orders_below_same_core_stable(self) -> None:
        self.assertLess(
            version_name_order_key("v1.1.0-dev.2"),
            version_name_order_key("v1.1.0"),
        )
        self.assertLess(
            version_name_order_key("v1.24.0-dev.1"),
            version_name_order_key("v1.24.0"),
        )

    def test_prerelease_number_is_numeric(self) -> None:
        self.assertGreater(
            version_name_order_key("v2.6.0-dev.10"),
            version_name_order_key("v2.6.0-dev.2"),
        )
        self.assertGreater(
            version_name_order_key("v2.6.0-rc.2"),
            version_name_order_key("v2.6.0-rc1"),
        )

    def test_rc0_orders_below_stable(self) -> None:
        self.assertLess(
            version_name_order_key("2.2.3-rc0"),
            version_name_order_key("2.2.3"),
        )

    def test_next_core_dev_orders_above_current_stable(self) -> None:
        self.assertGreater(
            version_name_order_key("v1.21.0-dev.1"),
            version_name_order_key("v1.20.1"),
        )

    def test_classify_dev_to_stable_is_updated(self) -> None:
        self.assertEqual(
            classify_release_change(
                VersionCandidate(name="v5.1.0-dev.2"),
                VersionCandidate(name="v5.1.0"),
            ),
            "updated",
        )

    def test_classify_stable_to_dev_is_downgrade(self) -> None:
        self.assertEqual(
            classify_release_change(
                VersionCandidate(name="v5.1.0"),
                VersionCandidate(name="v5.1.0-dev.2"),
            ),
            "downgrade",
        )


class CheckUpstreamOrderingTests(unittest.TestCase):
    def test_channel_record_does_not_block_plain_release(self) -> None:
        # ajstrick81: recorded test-212, upstream plain v1.72.5.
        self.assertFalse(
            check_upstream_sources._is_older_than_recorded(
                "v1.72.5", "test-212"
            )
        )

    def test_old_line_hotfix_is_older_than_recorded(self) -> None:
        self.assertTrue(
            check_upstream_sources._is_older_than_recorded(
                "v1.9.1", "v2.0.0"
            )
        )

    def test_stable_after_dev_is_not_older_and_dev_after_stable_is(self) -> None:
        self.assertFalse(
            check_upstream_sources._is_older_than_recorded(
                "v1.1.0", "v1.1.0-dev.2"
            )
        )
        # Recorded stable, selection must not flap back to the dev.
        self.assertTrue(
            check_upstream_sources._is_older_than_recorded(
                "v1.1.0-dev.2", "v1.1.0"
            )
        )

    def test_latest_tag_picks_stable_over_same_core_dev(self) -> None:
        releases = [
            {
                "tag_name": "v1.1.0-dev.2",
                "published_at": "2026-09-01T00:00:00Z",
                "assets": [{"name": "patches-1.1.0-dev.2.mpp"}],
            },
            {
                "tag_name": "v1.1.0",
                "published_at": "2026-09-02T00:00:00Z",
                "assets": [{"name": "patches-1.1.0.mpp"}],
            },
            {
                # Old-line hotfix published last must not hide it.
                "tag_name": "v1.0.9",
                "published_at": "2026-09-03T00:00:00Z",
                "assets": [{"name": "patches-1.0.9.mpp"}],
            },
        ]
        with mock.patch.object(
            check_upstream_sources,
            "urlopen",
            return_value=_Response(releases),
        ):
            tag = check_upstream_sources.latest_tag("owner", "repo")
        self.assertEqual(tag, "v1.1.0")


def _gitlab_pin(version: str) -> ToolPin:
    name = f"patches-{version.lstrip('v')}.mpp"
    return ToolPin(
        name="paresh-patches",
        user="Paresh-Maheshwari",
        repo="paresh-patches",
        version=version,
        assets={
            name: ToolAsset(
                name=name,
                url=(
                    "https://gitlab.com/Paresh-Maheshwari/paresh-patches"
                    f"/-/releases/{version}/downloads/{name}"
                ),
                sha256="c" * 64,
                size=456,
            )
        },
    )


def _gitlab_release(tag: str, released_at: str, **extra) -> dict:
    name = f"patches-{tag.lstrip('v')}.mpp"
    release = {
        "tag_name": tag,
        "released_at": released_at,
        "assets": {
            "links": [
                {
                    "name": name,
                    "url": (
                        "https://gitlab.com/Paresh-Maheshwari/"
                        f"paresh-patches/-/releases/{tag}/downloads/{name}"
                    ),
                    "direct_asset_url": (
                        "https://gitlab.com/Paresh-Maheshwari/"
                        f"paresh-patches/-/releases/{tag}/downloads/{name}"
                    ),
                }
            ]
        },
    }
    release.update(extra)
    return release


class ManifestOrderingTests(unittest.TestCase):
    def test_version_key_dev_pin_below_stable_next_dev_above(self) -> None:
        self.assertLess(
            updater._version_key("v1.21.0-dev.1"),
            updater._version_key("v1.21.0"),
        )
        self.assertGreater(
            updater._version_key("v1.21.0-dev.1"),
            updater._version_key("v1.20.1"),
        )
        self.assertGreater(
            updater._version_key("v0.3.0"),
            updater._version_key("v0.3.0-dev.1"),
        )

    def test_gitlab_dev_pin_advances_to_same_core_stable(self) -> None:
        releases = [
            _gitlab_release("v1.21.0-dev.1", "2026-12-01T00:00:00Z"),
            _gitlab_release("v1.21.0", "2026-12-02T00:00:00Z"),
            # Later-published noise that must not be selected:
            _gitlab_release("v1.20.2", "2026-12-05T00:00:00Z"),
            _gitlab_release(
                "v1.22.0", "2026-12-06T00:00:00Z", upcoming_release=True
            ),
            _gitlab_release("integration-v9.9.9", "2026-12-07T00:00:00Z"),
            {
                "tag_name": "v1.23.0",
                "released_at": "2026-12-08T00:00:00Z",
                "assets": {"links": [{"name": "notes.txt"}]},
            },
        ]
        outcome = updater.evaluate_tool(
            _gitlab_pin("v1.21.0-dev.1"),
            fetch_json=lambda _url: releases,
            download=lambda _url: ("d" * 64, 789),
        )
        self.assertEqual(outcome.status, "bumped")
        self.assertEqual(outcome.new_entry["version"], "v1.21.0")

    def test_gitlab_stable_pin_advances_to_next_core_dev(self) -> None:
        releases = [
            _gitlab_release("v1.20.1", "2026-11-01T00:00:00Z"),
            _gitlab_release("v1.21.0-dev.1", "2026-12-01T00:00:00Z"),
        ]
        outcome = updater.evaluate_tool(
            _gitlab_pin("v1.20.1"),
            fetch_json=lambda _url: releases,
            download=lambda _url: ("d" * 64, 789),
        )
        self.assertEqual(outcome.status, "bumped")
        self.assertEqual(outcome.new_entry["version"], "v1.21.0-dev.1")

    def test_codeberg_dev_pin_advances_to_same_core_stable(self) -> None:
        def release(tag: str, published_at: str) -> dict:
            name = f"patches-{tag.lstrip('v')}.mpp"
            return {
                "tag_name": tag,
                "published_at": published_at,
                "draft": False,
                "assets": [
                    {
                        "name": name,
                        "browser_download_url": (
                            f"https://codeberg.org/hoodles/patches/"
                            f"releases/download/{tag}/{name}"
                        ),
                    }
                ],
            }

        pin = ToolPin(
            name="hoodles-patches",
            user="hoodles",
            repo="patches",
            version="v1.47.2-dev.2",
            assets={
                "patches-1.47.2-dev.2.mpp": ToolAsset(
                    name="patches-1.47.2-dev.2.mpp",
                    url=(
                        "https://codeberg.org/hoodles/patches/releases/"
                        "download/v1.47.2-dev.2/patches-1.47.2-dev.2.mpp"
                    ),
                    sha256="c" * 64,
                    size=456,
                )
            },
        )
        outcome = updater.evaluate_tool(
            pin,
            fetch_json=lambda _url: [
                release("v1.47.2-dev.2", "2026-12-01T00:00:00Z"),
                release("v1.47.2", "2026-12-02T00:00:00Z"),
                # Old-line hotfix published later must not hide it.
                release("v1.46.9", "2026-12-03T00:00:00Z"),
            ],
            download=lambda _url: ("d" * 64, 789),
        )
        self.assertEqual(outcome.status, "bumped")
        self.assertEqual(outcome.new_entry["version"], "v1.47.2")


class ToolchainAnchorTests(unittest.TestCase):
    def test_primary_tags_pick_newest_among_accumulated_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = Path(tmp)
            for name in (
                "morphe-cli-2.6.3-all.jar",
                "morphe-desktop-2.7.0-all.jar",
                "morphe-desktop-2.8.0-all.jar",
                "patches-2.6.0-dev.10.mpp",
                "patches-2.7.0.mpp",
                "patches-2.8.0-dev.5.mpp",
            ):
                (tools / name).write_bytes(b"x")
            self.assertEqual(
                morphe_toolchain_fallback.primary_toolchain_tags(tools),
                ("v2.8.0", "v2.8.0-dev.5"),
            )

    def test_find_morphe_cli_prefers_newer_desktop_over_ancient_cli(self) -> None:
        files = [
            Path("morphe-cli-2.6.3-all.jar"),
            Path("morphe-desktop-2.8.0-all.jar"),
            Path("morphe-desktop-2.9.0-dev.1-all.jar"),
            Path("patches-2.8.0.mpp"),
        ]
        self.assertEqual(
            utils.find_morphe_cli(files).name,
            "morphe-desktop-2.8.0-all.jar",
        )

    def test_find_latest_patch_bundle_dev_number_and_stable(self) -> None:
        files = [
            Path("patches-2.6.0-dev.2.mpp"),
            Path("patches-2.6.0-dev.10.mpp"),
        ]
        self.assertEqual(
            utils.find_latest_patch_bundle(files, (".mpp",)).name,
            "patches-2.6.0-dev.10.mpp",
        )
        files.append(Path("patches-2.6.0.mpp"))
        self.assertEqual(
            utils.find_latest_patch_bundle(files, (".mpp",)).name,
            "patches-2.6.0.mpp",
        )


class AppStatusPublishedVersionTests(unittest.TestCase):
    def test_published_versions_reads_newest_leg_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for tag, version in (
                ("2026.01.01.0000", "12.11.0"),
                ("2026.02.01.0000", "12.12.0"),
            ):
                variant = (
                    root / tag / "apps" / "fing" / "variants" / "paresh"
                )
                (variant / "developer").mkdir(parents=True)
                (variant / "developer" / "build-report.json").write_text(
                    json.dumps({"version": version}), encoding="utf-8"
                )
            versions = status.published_versions(root)
        self.assertEqual(versions[("fing", "paresh")], "12.12.0")

    def test_render_shows_published_not_resolvable_anchor(self) -> None:
        rendered = status.render(
            {"apk_fing": "12.13.6"},
            [("fing", "paresh")],
            {"fing": "2026.02.01.1200"},
            "en",
            published={("fing", "paresh"): "12.12.0"},
        )
        self.assertIn("`12.12.0`", rendered)
        self.assertNotIn("12.13.6", rendered)


class ProviderHealthCachedBundleTests(unittest.TestCase):
    """Dead patch upstream + draft cache invisible to this job."""

    def _run(self, env_extra: dict) -> tuple[int, dict]:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            sources_dir = root / "sources"
            sources_dir.mkdir()
            (sources_dir / "dead.json").write_text(
                json.dumps([
                    {"name": "dead"},
                    {"user": "MorpheApp", "repo": "morphe-cli", "tag": "latest"},
                    {"user": "dead-user", "repo": "dead-patches", "tag": "latest"},
                ]),
                encoding="utf-8",
            )
            fake_src = types.ModuleType("src")
            fake_src.tool_manifest = types.ModuleType("src.tool_manifest")
            fake_src.tool_manifest.tool_for_repo = lambda user, repo: None
            fake_src.utils = types.ModuleType("src.utils")
            fake_src.patch_bundle_cache = types.ModuleType(
                "src.patch_bundle_cache"
            )
            # Draft cache invisible to this job's token: restore fails
            # even though the bundle exists.
            fake_src.patch_bundle_cache.restore_cached_bundle = mock.Mock(
                return_value=None
            )
            fake_src.patch_bundle_cache.get_cached_bundle_tags = (
                lambda: {}
            )

            def detect(user, repo, tag, **kwargs):
                if user == "dead-user":
                    raise RuntimeError("404 Not Found")
                return {
                    "tag_name": "v2.8.0",
                    "assets": [{
                        "name": "morphe-desktop-2.8.0-all.jar",
                        "browser_download_url": "https://example.invalid/cli",
                        "digest": _BUNDLE_DIGEST,
                    }],
                }

            fake_src.utils.detect_github_release = detect

            def write_download(url, dest, **kwargs):
                Path(dest).write_bytes(_BUNDLE_BYTES)
                return True

            env = {
                "SOURCE_TAGS_JSON": "{}",
                "CACHED_BUNDLE_TAGS_JSON": "",
                "CACHED_BUNDLE_TAGS_KNOWN": "",
            }
            env.update(env_extra)
            with (
                mock.patch.dict(
                    sys.modules,
                    {
                        "src": fake_src,
                        "src.utils": fake_src.utils,
                        "src.tool_manifest": fake_src.tool_manifest,
                        "src.patch_bundle_cache": fake_src.patch_bundle_cache,
                    },
                ),
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch.object(
                    download_all_tools, "SOURCES_DIR", sources_dir
                ),
                mock.patch.object(
                    download_all_tools, "TOOLS_DIR", root / "tools"
                ),
                mock.patch.object(
                    download_all_tools,
                    "download_asset",
                    mock.Mock(side_effect=write_download),
                ),
                contextlib.chdir(root),
            ):
                result = download_all_tools.main()
            status_data = json.loads(
                (root / "build-metadata" / "tool-download-status.json")
                .read_text(encoding="utf-8")
            )
            return result, status_data

    def test_known_cached_tag_continues_on_cached_tag(self) -> None:
        result, status_data = self._run({
            "CACHED_BUNDLE_TAGS_JSON": json.dumps({"dead": "v1.2.3"}),
            "CACHED_BUNDLE_TAGS_KNOWN": "true",
        })
        self.assertEqual(result, 0)
        self.assertEqual(status_data["succeeded"], {"dead": "v1.2.3"})
        self.assertEqual(status_data["failed"], {})

    def test_known_listing_without_cache_fails_closed(self) -> None:
        result, status_data = self._run({
            "CACHED_BUNDLE_TAGS_JSON": json.dumps({"other": "v1.0.0"}),
            "CACHED_BUNDLE_TAGS_KNOWN": "true",
        })
        self.assertEqual(result, 1)
        self.assertIn("dead", status_data["failed"])

    def test_unknown_listing_fails_closed(self) -> None:
        result, status_data = self._run({
            "CACHED_BUNDLE_TAGS_JSON": json.dumps({"dead": "v1.2.3"}),
            "CACHED_BUNDLE_TAGS_KNOWN": "false",
        })
        self.assertEqual(result, 1)
        self.assertIn("dead", status_data["failed"])

    def test_provider_health_workflow_wiring(self) -> None:
        workflow = (
            ROOT / ".github" / "workflows" / "operations.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("inputs.task == 'provider-health'", workflow)
        provider_health = workflow.split("\n  provider-health:\n", 1)[1]
        self.assertIn("needs: cached-bundle-tags", provider_health)
        self.assertIn(
            "CACHED_BUNDLE_TAGS_JSON: "
            "${{ needs.cached-bundle-tags.outputs.cached_bundle_tags_json }}",
            provider_health,
        )
        self.assertIn(
            "CACHED_BUNDLE_TAGS_KNOWN: "
            "${{ needs.cached-bundle-tags.outputs.cached_bundle_tags_known }}",
            provider_health,
        )


if __name__ == "__main__":
    unittest.main()
