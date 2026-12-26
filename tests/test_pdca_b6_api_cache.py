"""PDCA batch 6 regression tests: API load and cache assets.

Covers P-15 (budget model includes uncounted spend, per_page=100,
shared cache asset snapshot), P-16 (tripwire timeout), P-22
(asset-count caps), P-49 (validation history page), P-51 (manual
dispatch guards, operations concurrency), P-82/P-93 (archive and
artifact bounds pinned in workflow/SETUP text).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts import api_count_report, check_dispatch_quota, dispatch_build
from scripts import update_patch_bundle_cache
from src import apk_cache, cache_policy

ROOT = Path(__file__).resolve().parents[1]
BUILD_YML = (ROOT / ".github/workflows/build.yml").read_text()
OPERATIONS_YML = (ROOT / ".github/workflows/operations.yml").read_text()
CONFIG_YML = (ROOT / ".github/workflows/configuration-check.yml").read_text()


class QuotaModelTest(unittest.TestCase):
    def test_breakdown_sums_and_includes_uncounted(self):
        breakdown = check_dispatch_quota.estimate_breakdown(92)
        self.assertEqual(
            sum(breakdown.values()),
            check_dispatch_quota.estimate_run_calls(92),
        )
        # Previously uncounted surfaces are explicit model terms.
        self.assertGreater(breakdown["base_apk_cache"], 92)
        self.assertEqual(breakdown["patch_bundle_cache"], 184)
        self.assertGreater(breakdown["uncounted_fixed"], 0)

    def test_coefficients_match_current_shape(self):
        # leg-meta + base + build-status + patched APK.
        self.assertEqual(check_dispatch_quota.ASSETS_PER_LEG, 4)
        # The old model said ~1,400 for 92 legs while excluding the
        # cache listing alone (~830 calls at 200 assets).  The
        # reconciled model must sit clearly above that.  Reaudit2
        # added the cache-update jobs + tripwire polls: 2,856.
        self.assertGreater(check_dispatch_quota.estimate_run_calls(92), 2700)
        self.assertLess(check_dispatch_quota.estimate_run_calls(92), 3100)  # +28 sources 2026-12-26: 3,004

    def test_inventory_sees_pygithub_surface(self):
        sites = api_count_report.scan_call_sites(ROOT)
        apk_cache_sites = [
            s for s in sites if s["path"] == "src/apk_cache.py"
        ]
        self.assertTrue(apk_cache_sites)
        self.assertTrue(
            any(s["kind"].startswith("pygithub") for s in apk_cache_sites)
        )


class CacheSnapshotTest(unittest.TestCase):
    def setUp(self):
        apk_cache._RELEASE_ASSETS.clear()
        self.addCleanup(apk_cache._RELEASE_ASSETS.clear)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # Filtering the starter row records a rejection under
        # CACHE_DIR; keep that write inside the tmp tree.
        cache_patch = mock.patch.object(
            apk_cache, "CACHE_DIR", Path(self.tmp.name) / "cache"
        )
        cache_patch.start()
        self.addCleanup(cache_patch.stop)
        self.snapshot = Path(self.tmp.name) / "snapshot.json"
        digest = hashlib.sha256(b"apk").hexdigest()
        prefix = apk_cache._asset_prefix("com.example", "1.0")
        self.good = f"{prefix}{digest}--dp_a-generic-v1.apk"
        self.rows = [
            {
                "name": self.good,
                "url": "https://example.invalid/good",
                "state": "uploaded",
                "digest": f"sha256:{digest}",
                "size": 3,
            },
            {
                "name": f"{prefix}{digest}--dp_b-generic-v1.apk",
                "url": "https://example.invalid/starter",
                "state": "starter",
                "digest": "",
                "size": 3,
            },
        ]

    def _write_snapshot(self, run_id="42"):
        self.snapshot.write_text(json.dumps({
            "version": 1,
            "run_id": run_id,
            "repository": "o/r",
            "tag": "tag",
            "assets": self.rows,
        }))

    def test_snapshot_serves_listing_without_api(self):
        self._write_snapshot()
        env = {
            apk_cache.ASSET_SNAPSHOT_ENV: str(self.snapshot),
            "GITHUB_RUN_ID": "42",
        }
        with mock.patch.dict(os.environ, env), mock.patch.object(
            apk_cache, "Github",
            side_effect=AssertionError("API must not be called"),
        ):
            listing = apk_cache._remote_assets("o/r", "tag", "token")
        self.assertEqual(
            listing, [(self.good, "https://example.invalid/good")]
        )

    def test_stale_snapshot_falls_back_to_api_at_per_page_100(self):
        self._write_snapshot(run_id="41")
        captured = {}

        class FakeGithub:
            def __init__(self, auth=None, per_page=None):
                captured["per_page"] = per_page

            def get_repo(self, repository):
                return SimpleNamespace()

        release = SimpleNamespace(get_assets=lambda: [
            SimpleNamespace(
                name=self.good,
                url="https://example.invalid/good",
                state="uploaded",
                digest=self.rows[0]["digest"],
                size=3,
            )
        ])
        env = {
            apk_cache.ASSET_SNAPSHOT_ENV: str(self.snapshot),
            "GITHUB_RUN_ID": "42",
        }
        with mock.patch.dict(os.environ, env), mock.patch.object(
            apk_cache, "Github", FakeGithub
        ), mock.patch.object(
            apk_cache, "find_release", lambda repo, tag=None: release
        ):
            listing = apk_cache._remote_assets("o/r", "tag", "token")
        self.assertEqual(captured["per_page"], 100)
        self.assertEqual(len(listing), 1)
        # The fresh listing rewrites the snapshot for this run.
        payload = json.loads(self.snapshot.read_text())
        self.assertEqual(payload["run_id"], "42")
        self.assertEqual(len(payload["assets"]), 1)


class AssetCapTest(unittest.TestCase):
    def _group(self, owner, version, names, complete=True):
        return cache_policy.VersionGroup(
            owner=owner, version=version, order=0.0,
            names=list(names), size=10, complete=complete,
        )

    def test_asset_cap_evicts_oldest_unprotected(self):
        groups = [
            self._group("a", "1.0", ["a1.apk", "a1.origin.json"]),
            self._group("a", "2.0", ["a2.apk", "a2.origin.json"]),
            self._group("b", "1.0", ["b1.apk", "b1.origin.json"]),
        ]
        doomed = cache_policy.plan_version_prune(
            groups, keep_versions=10, max_total_assets=4,
        )
        self.assertEqual(doomed, ["a1.apk", "a1.origin.json"])

    def test_unowned_assets_count_toward_cap(self):
        groups = [
            self._group("a", "1.0", ["a1.apk"]),
            self._group("a", "2.0", ["a2.apk"]),
        ]
        doomed = cache_policy.plan_version_prune(
            groups, keep_versions=10, max_total_assets=3,
            unowned_assets=2,
        )
        self.assertEqual(doomed, ["a1.apk"])

    def test_protected_newest_never_evicted_for_cap(self):
        groups = [self._group("a", "2.0", ["a2.apk", "a2.origin.json"])]
        doomed = cache_policy.plan_version_prune(
            groups, keep_versions=10, max_total_assets=1,
        )
        self.assertEqual(doomed, [])

    def test_default_caps_below_release_limit(self):
        for draft in cache_policy.CACHE_DRAFTS.values():
            self.assertEqual(draft.max_assets(), 800)
            self.assertLess(draft.max_assets(), 1000)

    def test_patch_bundle_cap_plan_protects_current_tag(self):
        def asset(day):
            stamp = SimpleNamespace(timestamp=lambda: float(day))
            return SimpleNamespace(created_at=stamp, updated_at=None)

        existing = {
            "src-a--v1--bundle.mpp": asset(1),
            "src-a--v2--bundle.mpp": asset(2),
            "src-b--v1--bundle.mpp": asset(3),
            "unparseable.bin": asset(0),
        }
        with mock.patch.object(
            update_patch_bundle_cache, "parse_asset_name",
            lambda name: (
                (name.split("--")[0], name.split("--")[1], "bundle.mpp")
                if "--" in name else None
            ),
        ):
            doomed = update_patch_bundle_cache.plan_asset_cap_prune(
                existing, {"src-a": "v2", "src-b": "v1"}, cap=3,
            )
        self.assertEqual(doomed, ["unparseable.bin"])


class WorkflowPinsTest(unittest.TestCase):
    def test_tripwire_timeout_above_monitor_cap(self):
        match = re.search(
            r"tripwire:\n(?:.*\n)*?    timeout-minutes: (\d+)", BUILD_YML
        )
        self.assertIsNotNone(match)
        # Monitor self-cap is 6 hours; job timeout is a backstop
        # above it so a timeout never fails the watched run.  The
        # monitor step itself stays fail-loud (gave-up = exit 3).
        self.assertGreaterEqual(int(match.group(1)), 360)
        tripwire = BUILD_YML.split("  tripwire:", 1)[1].split(
            "\n  prepare-matrix:", 1
        )[0]
        monitor = tripwire.split("Monitor Run for Mass Download Failure", 1)[1]
        monitor = monitor.split("- name:", 1)[0]
        self.assertNotIn("continue-on-error", monitor)
        self.assertIn("sparse-checkout: scripts/tripwire_monitor.py",
                      tripwire)

    def test_validation_history_single_page(self):
        self.assertNotIn(
            'gh api --paginate \\\n            "repos/${{ github.repository }}'
            '/actions/runs?per_page=100"',
            CONFIG_YML,
        )
        self.assertIn("actions/runs?per_page=100", CONFIG_YML)

    def test_operations_check_upstream_serialized(self):
        # Job-level group shared by manual + scheduled check-upstream.
        self.assertIn("group: operations-check-upstream", OPERATIONS_YML)
        self.assertIn("queue: max", OPERATIONS_YML)

    def test_build_entry_quota_guard_and_snapshot_handoff(self):
        self.assertIn("Check API Quota Headroom", BUILD_YML)
        self.assertIn("Snapshot Base APK Cache Assets", BUILD_YML)
        self.assertIn("base-apk-cache-asset-snapshot", BUILD_YML)
        self.assertIn("BASE_APK_CACHE_ASSET_SNAPSHOT", BUILD_YML)
        self.assertIn("assets?per_page=100", BUILD_YML)

    def test_artifact_retention_inventory(self):
        # Every upload-artifact step declares retention; only the
        # tripwire log archive may exceed 1 day (P-93).
        blocks = re.findall(
            r"uses: actions/upload-artifact@[^\n]+\n"
            r"(?:.*\n)*?          retention-days: (\d+)",
            BUILD_YML,
        )
        self.assertTrue(blocks)
        self.assertEqual(
            sorted(int(days) for days in blocks if int(days) > 1), [14]
        )
        # Exactly one APK-bearing artifact path.
        self.assertEqual(BUILD_YML.count("            *.apk"), 1)


class DispatchBuildTest(unittest.TestCase):
    def test_estimate_legs_matches_operations(self):
        self.assertEqual(dispatch_build.estimate_legs("", "a,b", False), 2)
        self.assertEqual(dispatch_build.estimate_legs("morphe", "", False), dispatch_build.FULL_RUN_LEGS)
        self.assertEqual(dispatch_build.estimate_legs("", "", True), dispatch_build.FULL_RUN_LEGS)
        self.assertEqual(dispatch_build.estimate_legs("", "", False), dispatch_build.FULL_RUN_LEGS)

    def test_dry_run_applies_guards(self):
        with mock.patch.object(
            dispatch_build.check_dispatch_quota, "main", return_value=0
        ), mock.patch.object(
            dispatch_build, "find_covering_run", return_value=None
        ):
            status = dispatch_build.main(
                ["--repo", "o/r", "--apps", "youtube", "--dry-run"]
            )
        self.assertEqual(status, 0)

    def test_duplicate_and_quota_refusals(self):
        with mock.patch.object(
            dispatch_build.check_dispatch_quota, "main", return_value=3
        ):
            self.assertEqual(
                dispatch_build.main(["--repo", "o/r", "--apps", "a"]), 3
            )
        with mock.patch.object(
            dispatch_build.check_dispatch_quota, "main", return_value=0
        ), mock.patch.object(
            dispatch_build, "find_covering_run",
            return_value={"databaseId": 7},
        ):
            self.assertEqual(
                dispatch_build.main(["--repo", "o/r", "--apps", "a"]), 3
            )


if __name__ == "__main__":
    unittest.main()
