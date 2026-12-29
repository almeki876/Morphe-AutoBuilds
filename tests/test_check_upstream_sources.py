from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

from scripts import check_upstream_sources


class _Response:
    def __init__(self, payload: object) -> None:
        self._payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def read(self) -> bytes:
        return self._payload


class CheckUpstreamSourcesTests(unittest.TestCase):
    def test_latest_github_tag_skips_newer_apk_only_release(self) -> None:
        releases = [
            {
                "tag_name": "diagnostic-build",
                "published_at": "2026-09-18T00:00:00Z",
                "assets": [{"name": "diagnostic.apk"}],
            },
            {
                "tag_name": "v1.37.2",
                "published_at": "2026-09-17T00:00:00Z",
                "assets": [{"name": "patches-1.37.2.mpp"}],
            },
        ]

        with mock.patch.object(
            check_upstream_sources,
            "urlopen",
            return_value=_Response(releases),
        ):
            tag = check_upstream_sources.latest_tag("owner", "repo")

        self.assertEqual(tag, "v1.37.2")

    def test_patch_jar_is_a_valid_bundle_asset(self) -> None:
        self.assertTrue(check_upstream_sources._is_patch_asset_name("patches-1.0.jar"))
        self.assertFalse(check_upstream_sources._is_patch_asset_name("tool-1.0.jar"))

    def test_latest_gitlab_tag_ignores_channel_prefixed_line(self) -> None:
        releases = [
            {
                "tag_name": "integration-v1.0.1-dev.2",
                "released_at": "2026-12-08T12:23:00Z",
                "assets": {"links": [{"name": "patches-1.0.1-dev.2.mpp"}]},
            },
            {
                "tag_name": "v0.2.0",
                "released_at": "2026-12-23T08:30:02Z",
                "assets": {"links": [{"name": "patches-0.2.0.mpp"}]},
            },
        ]
        with mock.patch.object(
            check_upstream_sources,
            "urlopen",
            return_value=_Response(releases),
        ):
            tag = check_upstream_sources.latest_gitlab_tag("ginDoki19", "gin-patches")
        self.assertEqual(tag, "v0.2.0")


class DetectionHealthTests(unittest.TestCase):
    """2026-12-25: registered/upstream mismatches must error, not pass."""

    def _diagnostics(self, releases, selected, host="github", final_url="",
                     owner="owner", repo="repo", today=None,
                     include_prereleases=True):
        return check_upstream_sources._release_diagnostics(
            releases,
            host=host,
            owner=owner,
            repo=repo,
            today=today,
            final_url=final_url,
            published_key="published_at",
            has_bundle=check_upstream_sources._github_release_has_patch_bundle,
            selected_tag=selected,
            include_prereleases=include_prereleases,
        )

    def test_format_change_newer_plain_release_without_bundle(self) -> None:
        # A newer plain release with no accepted bundle asset
        # (unknown future format) must not report UNCHANGED.
        releases = [
            {"tag_name": "v5.0.0", "published_at": "2026-12-24T00:00:00Z",
             "assets": [{"name": "patches.json"}, {"name": "rvx-patches.zip"}]},
            {"tag_name": "v4.4.0-dev.9", "published_at": "2026-11-23T00:00:00Z",
             "assets": [{"name": "patches-4.4.0-dev.9.rvp"}]},
        ]
        reasons = self._diagnostics(releases, "v4.4.0-dev.9")
        self.assertEqual(len(reasons), 1)
        self.assertIn("v5.0.0", reasons[0])
        self.assertIn("reseam", reasons[0])

    def _anddea_releases(self, tag="v5.0.0", assets=None):
        return [
            {"tag_name": tag, "published_at": "2026-12-24T00:00:00Z",
             "assets": assets if assets is not None else
             [{"name": "patches.json"}, {"name": "rvx-patches.reseam"}]},
            {"tag_name": "v4.4.0-dev.9", "published_at": "2026-11-23T00:00:00Z",
             "assets": [{"name": "patches-4.4.0-dev.9.rvp"}]},
        ]

    def test_anddea_reseam_release_is_accepted_no_exception(self) -> None:
        # .reseam is a registered bundle kind: the v5 release
        # resolves as the newest bundle release and produces no
        # health failure and no exception note (no silent hold).
        releases = self._anddea_releases()
        selected = check_upstream_sources._select_tag(
            releases, "published_at",
            check_upstream_sources._github_release_has_patch_bundle,
        )
        self.assertEqual(selected, "v5.0.0")
        reasons = self._diagnostics(
            releases, selected,
            owner="anddea", repo="revanced-patches",
        )
        self.assertEqual(reasons, [])
        self.assertEqual(check_upstream_sources._LAST_RELEASE_NOTES, [])

    def test_newer_release_without_any_bundle_still_alerts(self) -> None:
        # A future format change (no accepted bundle asset) is
        # still a loud detection failure, for anddea and others.
        for owner in ("anddea", "other"):
            reasons = self._diagnostics(
                self._anddea_releases(
                    tag="v6.0.0", assets=[{"name": "patches.zip"}]
                ),
                "v5.0.0", owner=owner, repo="revanced-patches",
            )
            self.assertEqual(len(reasons), 1, (owner, reasons))
            self.assertIn(".reseam", reasons[0])

    def test_channel_non_bundle_release_is_not_format_change(self) -> None:
        releases = [
            {"tag_name": "diagnostic-build", "published_at": "2026-09-18T00:00:00Z",
             "assets": [{"name": "diagnostic.apk"}]},
            {"tag_name": "v1.37.2", "published_at": "2026-09-17T00:00:00Z",
             "assets": [{"name": "patches-1.37.2.mpp"}]},
        ]
        self.assertEqual(self._diagnostics(releases, "v1.37.2"), [])

    def test_older_non_bundle_release_is_not_format_change(self) -> None:
        releases = [
            {"tag_name": "v1.0.0", "published_at": "2026-09-18T00:00:00Z",
             "assets": [{"name": "app.apk"}]},
            {"tag_name": "v2.0.0", "published_at": "2026-09-17T00:00:00Z",
             "assets": [{"name": "patches-2.0.0.mpp"}]},
        ]
        self.assertEqual(self._diagnostics(releases, "v2.0.0"), [])

    def test_moved_repository_redirect_is_mismatch(self) -> None:
        reasons = self._diagnostics(
            [], "", final_url="https://api.github.com/repos/new-owner/new-repo/releases?per_page=100"
        )
        self.assertEqual(len(reasons), 1)
        self.assertIn("new-owner/new-repo", reasons[0])

    def test_same_identity_redirect_is_not_mismatch(self) -> None:
        reasons = self._diagnostics(
            [], "", final_url="https://api.github.com/repos/Owner/Repo/releases?per_page=100"
        )
        self.assertEqual(reasons, [])

    def test_pin_lag_is_diagnostic(self) -> None:
        source = {"name": "paresh", "owner": "Paresh-Maheshwari",
                  "repo": "paresh-patches", "ref": "latest", "gitlab": True}
        with mock.patch.object(
            check_upstream_sources, "latest_gitlab_tag", return_value="v9.9.9"
        ):
            tag = check_upstream_sources.resolve_source_tag(source)
        self.assertNotEqual(tag, "v9.9.9")  # held at the verified pin
        reasons = check_upstream_sources._LAST_SOURCE_DIAGNOSTICS
        self.assertTrue(any("pin" in reason for reason in reasons), reasons)

    def _run_main(self, sources, resolve, state):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_file = root / "last-tags.json"
            state_file.write_text(json.dumps(state), encoding="utf-8")
            output_file = root / "out.txt"
            env = {"GITHUB_OUTPUT": str(output_file),
                   "UPSTREAM_SOURCE_HEALTH_FILE": str(root / "health.md")}
            with (
                mock.patch.object(check_upstream_sources, "STATE_FILE", state_file),
                mock.patch.object(
                    check_upstream_sources, "iter_sources_with_errors",
                    return_value=(sources, []),
                ),
                mock.patch.object(
                    check_upstream_sources, "resolve_source_tag", side_effect=resolve
                ),
                # No proven withdrawal by default: older-than-
                # recorded stays fail-loud and no test hits a host.
                mock.patch.object(
                    check_upstream_sources, "_recorded_release_withdrawn",
                    return_value=False,
                ),
                mock.patch.dict(os.environ, env),
            ):
                rc = check_upstream_sources.main()
            outputs = dict(
                line.split("=", 1)
                for line in output_file.read_text().splitlines() if "=" in line
            )
            return rc, outputs

    def test_channel_tag_stuck_in_state_errors(self) -> None:
        source = {"name": "s", "owner": "o", "repo": "r", "ref": "latest",
                  "gitlab": False}
        rc, outputs = self._run_main([source], lambda spec: "test-212",
                                     {"s": "v2.0.0"})
        self.assertEqual(rc, 1)
        self.assertEqual(outputs["source_health_ok"], "false")
        self.assertIn("older than recorded", outputs["source_failures"])
        self.assertEqual(json.loads(outputs["source_tags"]), {"s": "v2.0.0"})

    def test_duplicate_registered_name_errors(self) -> None:
        source = {"name": "s", "owner": "o", "repo": "r", "ref": "latest",
                  "gitlab": False}
        rc, outputs = self._run_main([source, dict(source)],
                                     lambda spec: "v1.0.0", {"s": "v1.0.0"})
        self.assertEqual(rc, 1)
        self.assertIn("duplicate registered source name",
                      outputs["source_failures"])

    # --- 2026-12-27 audit100 A2/A3 ---
    def _swiftkey_releases(self):
        return [
            {"tag_name": "v0.7.31-beta.9", "prerelease": True,
             "published_at": "2026-12-26T19:16:00Z",
             "assets": [{"name": "patches-0.7.31-beta.9.mpp"}]},
            {"tag_name": "v0.7.27-gigaam-mods", "prerelease": False,
             "published_at": "2026-12-23T00:00:00Z",
             "assets": [{"name": "patches-0.7.27.mpp"}]},
        ]

    def test_include_prereleases_false_selects_stable(self) -> None:
        # swiftkey-gigaam (#1756): beta bundles target another
        # package; the check must resolve the stable tag so the
        # SOURCE_TAG hand-over cannot override download-side
        # stable-only selection.
        with mock.patch.object(
            check_upstream_sources, "urlopen",
            return_value=_Response(self._swiftkey_releases()),
        ):
            tag = check_upstream_sources.latest_tag(
                "ElectroUndead", "SwiftKey-GigaAM-Offline-Voice",
                include_prereleases=False,
            )
        self.assertEqual(tag, "v0.7.27-gigaam-mods")
        self.assertEqual(
            check_upstream_sources._LAST_RELEASE_DIAGNOSTICS, []
        )

    def test_include_prereleases_default_keeps_prerelease(self) -> None:
        # No opt-out key: historical behaviour is unchanged.
        with mock.patch.object(
            check_upstream_sources, "urlopen",
            return_value=_Response(self._swiftkey_releases()),
        ):
            tag = check_upstream_sources.latest_tag("owner", "repo")
        self.assertEqual(tag, "v0.7.31-beta.9")

    def test_opted_out_prerelease_non_bundle_not_format_change(self) -> None:
        releases = [
            {"tag_name": "v9.0.0-beta.1", "prerelease": True,
             "published_at": "2026-12-26T00:00:00Z",
             "assets": [{"name": "app-beta.apk"}]},
            {"tag_name": "v1.0.0", "prerelease": False,
             "published_at": "2026-12-20T00:00:00Z",
             "assets": [{"name": "patches-1.0.0.mpp"}]},
        ]
        self.assertEqual(
            self._diagnostics(releases, "v1.0.0", include_prereleases=False),
            [],
        )
        # Without the opt-out the same shape still alerts.
        self.assertEqual(len(self._diagnostics(releases, "v1.0.0")), 1)

    def test_iter_sources_preserves_include_prereleases_opt_out(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "swiftkey-gigaam.json").write_text(json.dumps([
                {"name": "swiftkey-gigaam"},
                {"user": "MorpheApp", "repo": "morphe-desktop", "tag": "latest"},
                {"user": "ElectroUndead",
                 "repo": "SwiftKey-GigaAM-Offline-Voice", "tag": "latest",
                 "include_prereleases": False},
            ]), encoding="utf-8")
            (root / "plain.json").write_text(json.dumps([
                {"name": "plain"},
                {"user": "a", "repo": "b", "tag": "latest"},
                {"user": "c", "repo": "d", "tag": "latest"},
            ]), encoding="utf-8")
            with mock.patch.object(
                check_upstream_sources, "SOURCES_DIR", root
            ):
                sources, failures = (
                    check_upstream_sources.iter_sources_with_errors()
                )
        self.assertEqual(failures, [])
        by_name = {source["name"]: source for source in sources}
        self.assertIs(by_name["swiftkey-gigaam"]["include_prereleases"], False)
        self.assertIs(by_name["plain"]["include_prereleases"], True)

    def test_pixelboard_old_high_version_non_bundle_not_format_change(self) -> None:
        # #1757: v18.0.3 (APK only, 2026-09-17) outranks selected
        # 1.4.2 (2026-12-17) by version number alone; it predates
        # the selected bundle release, so it is an old line, not a
        # format change.
        releases = [
            {"tag_name": "v18.0.3", "published_at": "2026-09-17T00:00:00Z",
             "assets": [{"name": "PixelBoard.apk"}]},
            {"tag_name": "1.4.2", "published_at": "2026-12-17T00:00:00Z",
             "assets": [{"name": "patches-1.4.2.mpp"}]},
        ]
        self.assertEqual(self._diagnostics(releases, "1.4.2"), [])

    def test_non_bundle_published_after_selected_still_reported(self) -> None:
        releases = [
            {"tag_name": "v18.0.3", "published_at": "2026-12-20T00:00:00Z",
             "assets": [{"name": "PixelBoard.apk"}]},
            {"tag_name": "1.4.2", "published_at": "2026-12-17T00:00:00Z",
             "assets": [{"name": "patches-1.4.2.mpp"}]},
        ]
        reasons = self._diagnostics(releases, "1.4.2")
        self.assertEqual(len(reasons), 1)
        self.assertIn("v18.0.3", reasons[0])

    def test_non_bundle_unknown_or_equal_date_reported_fail_closed(self) -> None:
        # Missing/unparseable/equal timestamps never suppress:
        # suppression needs positive proof of predating.
        selected = {"tag_name": "1.4.2",
                    "published_at": "2026-12-17T00:00:00Z",
                    "assets": [{"name": "patches-1.4.2.mpp"}]}
        for published in (None, "not-a-date", "2026-12-17T00:00:00Z"):
            candidate = {"tag_name": "v18.0.3",
                         "assets": [{"name": "PixelBoard.apk"}]}
            if published is not None:
                candidate["published_at"] = published
            reasons = self._diagnostics([candidate, selected], "1.4.2")
            self.assertEqual(len(reasons), 1, published)


if __name__ == "__main__":
    unittest.main()
