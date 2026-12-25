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
                     owner="owner", repo="repo", today=None):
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
        )

    def test_format_change_newer_plain_release_without_bundle(self) -> None:
        # revanced-anddea shape: v5.0.0 ships only .reseam, the old
        # bundle tag kept reporting UNCHANGED.
        releases = [
            {"tag_name": "v5.0.0", "published_at": "2026-12-24T00:00:00Z",
             "assets": [{"name": "patches.json"}, {"name": "rvx-patches.reseam"}]},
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

    def test_anddea_reseam_interim_exception_until_deadline(self) -> None:
        # Owner decision 2026-12-26: known v5 .reseam shape is
        # decided-pending-Reseam until 2027-01-31, recorded as a
        # note, not a failure (no wolf-boy alert every cycle).
        reasons = self._diagnostics(
            self._anddea_releases(), "v4.4.0-dev.9",
            owner="anddea", repo="revanced-patches",
            today=date(2027, 1, 31),
        )
        self.assertEqual(reasons, [])
        notes = check_upstream_sources._LAST_RELEASE_NOTES
        self.assertEqual(len(notes), 1)
        self.assertIn("decided-pending-Reseam", notes[0])
        self.assertIn("2027-01-31", notes[0])

    def test_anddea_reseam_exception_expires_after_deadline(self) -> None:
        reasons = self._diagnostics(
            self._anddea_releases(), "v4.4.0-dev.9",
            owner="anddea", repo="revanced-patches",
            today=date(2027, 2, 1),
        )
        self.assertEqual(len(reasons), 1)
        self.assertIn("EXPIRED", reasons[0])

    def test_new_mismatch_still_alerts_during_exception(self) -> None:
        # v6 line, v5 without .reseam, and another source with the
        # same shape are all NEW mismatches: still failures.
        for releases, owner, repo in (
            (self._anddea_releases(tag="v6.0.0"), "anddea", "revanced-patches"),
            (self._anddea_releases(assets=[{"name": "patches.zip"}]),
             "anddea", "revanced-patches"),
            (self._anddea_releases(), "other", "revanced-patches"),
        ):
            reasons = self._diagnostics(
                releases, "v4.4.0-dev.9", owner=owner, repo=repo,
                today=date(2026, 12, 26),
            )
            self.assertEqual(len(reasons), 1, (owner, repo, reasons))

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


if __name__ == "__main__":
    unittest.main()
