"""PDCA reaudit2 fix-b regression tests (ops / API budget).

Covers the three push-blocking items assigned to this batch:

3. P-15: the API budget model counts the cache-update jobs
   (base-APK + patch-bundle) and tripwire polls, and
   ``update_base_apk_cache`` verifies a whole upload batch with
   one asset listing instead of one full walk per candidate.
6. Quota headroom is a first-window (phase) estimate: a full
   build is no longer refused at remaining 1,500/5,000, and no
   longer waved through at 800/1,000.
7. Tripwire gave-up (6 h cap / dead polling) is a loud warning,
   never a failed build.
"""

from __future__ import annotations

import io
import os
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts import check_dispatch_quota as quota
from scripts import tripwire_monitor as tw
from scripts import update_base_apk_cache as ub
from src import apk_cache

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


class CacheUpdateModelTest(unittest.TestCase):
    def test_breakdown_counts_cache_update_jobs(self):
        breakdown = quota.estimate_breakdown(92)
        # Base-APK update: draft collect (4 listing pages + 92
        # downloads) + 2 listing walks at the 800 cap (16) + 184
        # uploads + up to 184 prune deletes.
        self.assertEqual(breakdown["base_apk_cache_update"], 480)
        # Patch-bundle update: 1 listing walk at the cap (8) +
        # every configured source x 3 uploads (bundle + manifest).
        # The source count is read from sources/ by the model, so
        # adding a source updates the estimate instead of staling it.
        self.assertEqual(
            breakdown["patch_bundle_cache_update"],
            8 + quota.PATCH_SOURCES * 3,
        )
        # Tripwire polls: 6 h cap / 120 s cadence.
        self.assertEqual(breakdown["tripwire_poll"], 180)
        self.assertEqual(
            sum(breakdown.values()), quota.estimate_run_calls(92)
        )

    def test_cache_update_terms_scale_with_candidates(self):
        small = quota.estimate_breakdown(10)
        large = quota.estimate_breakdown(92)
        self.assertLess(
            small["base_apk_cache_update"], large["base_apk_cache_update"]
        )


class WindowModelTest(unittest.TestCase):
    def test_first_window_is_phase_estimate_not_total(self):
        # Download + build phases and everything before them;
        # upload/tail/base-cache-update spend from later windows.
        # 1,373 was the value at 43 sources; each added source adds
        # its upstream check and cache-update uploads to the window.
        self.assertEqual(
            quota.first_window_calls(92),
            1373 + (quota.PATCH_SOURCES - 43) * 3,
        )
        self.assertLess(
            quota.first_window_calls(92), quota.estimate_run_calls(92)
        )

    def test_full_build_not_refused_at_1500_of_5000(self):
        # Reaudit2 M-1 false-stop: required was the whole-run
        # total (2,059) and deferred this dispatch.
        self.assertEqual(
            quota.required_headroom(92, 5000),
            1373 + (quota.PATCH_SOURCES - 43) * 3,
        )
        self.assertEqual(
            quota.main(
                ["--legs", "92", "--remaining", "1500", "--limit", "5000"]
            ),
            0,
        )

    def test_small_limit_not_waved_through_at_800_of_1000(self):
        # Reaudit2 M-1 pass-through: required was 0.8 * limit =
        # 800 although the early phases alone spend 1,373.  Now a
        # full window is required -- the most that can ever be
        # visible, so dispatch is deferred, not deadlocked.
        self.assertEqual(quota.required_headroom(92, 1000), 1000)
        self.assertEqual(
            quota.main(
                ["--legs", "92", "--remaining", "800", "--limit", "1000"]
            ),
            3,
        )
        self.assertEqual(
            quota.main(
                ["--legs", "92", "--remaining", "1000", "--limit", "1000"]
            ),
            0,
        )

    def test_floor_and_limit_cap(self):
        # Small runs keep the 500 floor.
        self.assertEqual(quota.required_headroom(1, 5000), 500)
        # A limit below the floor caps the requirement at a full
        # window instead of deferring forever.
        self.assertEqual(quota.required_headroom(92, 400), 400)
        # Genuinely dry quota still defers (fail-closed).
        self.assertEqual(
            quota.main(
                ["--legs", "92", "--remaining", "100", "--limit", "5000"]
            ),
            3,
        )


class _CountingRelease:
    """Fake release whose get_assets walks are counted."""

    def __init__(self, assets=()):
        self.assets = list(assets)
        self.walks = 0
        self.uploaded = []

    def get_assets(self):
        self.walks += 1
        return [asset for asset in self.assets if not asset.deleted]

    def upload_asset(self, path, label=None, content_type=None, name=None):
        asset = _FakeAsset(
            name or Path(path).name, size=Path(path).stat().st_size
        )
        self.assets.append(asset)
        self.uploaded.append(asset)
        return asset


class _FakeAsset:
    def __init__(self, name, size=100, state="uploaded", digest=""):
        self.name = name
        self.size = size
        self.state = state
        self.digest = digest
        self.created_at = NOW
        self.updated_at = NOW
        self.deleted = False

    def delete_asset(self):
        self.deleted = True


def _candidate(directory: Path, package: str, version: str) -> Path:
    raw = directory / f"raw-{version}.apk"
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        archive.writestr("classes.dex", b"dex")
    digest = apk_cache._sha256(raw)
    path = directory / (
        f"{apk_cache._asset_prefix(package, version)}"
        f"{digest}--dp_apkmirror-generic-v1.apk"
    )
    raw.replace(path)
    return path


class BatchedVerifyTest(unittest.TestCase):
    def test_verify_uploads_one_walk_for_whole_batch(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index in range(20):
                path = Path(directory) / f"cand{index}.apk"
                path.write_bytes(b"apk")
                paths.append(path)
            release = _CountingRelease(
                [_FakeAsset(f"old{index}.apk") for index in range(50)]
                + [_FakeAsset(path.name, size=3) for path in paths]
            )
            verified, snapshot = ub.verify_uploads(release, paths)
        self.assertEqual(verified, {path.name for path in paths})
        self.assertEqual(release.walks, 1)
        self.assertEqual(len(snapshot), 70)

    def test_verify_uploads_stays_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            good = Path(directory) / "good.apk"
            good.write_bytes(b"apk")
            starter = Path(directory) / "starter.apk"
            starter.write_bytes(b"apk")
            wrong = Path(directory) / "wrong.apk"
            wrong.write_bytes(b"apk")
            missing = Path(directory) / "missing.apk"
            missing.write_bytes(b"apk")
            release = _CountingRelease(
                [
                    _FakeAsset("good.apk", size=3),
                    _FakeAsset("starter.apk", size=3, state="starter"),
                    _FakeAsset(
                        "wrong.apk", size=3, digest="sha256:" + "0" * 64
                    ),
                ]
            )
            verified, _snapshot = ub.verify_uploads(
                release, [good, starter, wrong, missing]
            )
        self.assertEqual(verified, {"good.apk"})

    def test_main_lists_assets_twice_not_per_candidate(self):
        # One shared snapshot (sweep/existing/prune) + one batched
        # verification listing, however many candidates upload.
        # Before the fix this was 5 walks + 1 per candidate.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fresh = [
                _candidate(root, f"com.example.app{index}", "1.0")
                for index in range(5)
            ]
            for path in fresh:
                (root / (path.name + ".origin.json")).write_text(
                    "{}", encoding="utf-8"
                )
            release = _CountingRelease()
            github = mock.Mock()
            github.get_repo.return_value = SimpleNamespace()
            with mock.patch.dict(
                os.environ,
                {"GITHUB_TOKEN": "token", "GITHUB_REPOSITORY": "o/r"},
            ), mock.patch.object(
                ub, "Github", return_value=github
            ), mock.patch.object(
                ub, "find_release", return_value=release
            ), mock.patch.object(
                ub, "UPLOAD_DIR", root
            ), mock.patch.object(
                apk_cache, "_contains_japanese", return_value=True
            ):
                ub.main()
        self.assertEqual(len(release.uploaded), 10)
        self.assertEqual(release.walks, 2)

    def test_prune_reuses_and_updates_caller_snapshot(self):
        orphan = _FakeAsset("gone.apk.origin.json")
        kept = _FakeAsset("kept.apk")
        snapshot = [orphan, kept]
        release = _CountingRelease(snapshot)
        ub.prune_cache_assets(release, assets=snapshot)
        self.assertEqual(release.walks, 0)
        self.assertTrue(orphan.deleted)
        self.assertEqual(snapshot, [kept])


class TripwireGaveUpTest(unittest.TestCase):
    def _gave_up_monitor(self, github_output=None):
        payload = (
            '{"status": "in_progress", "conclusion": null, "jobs": ['
            '{"name": "Download app0 with Source",'
            ' "status": "in_progress", "conclusion": null,'
            ' "databaseId": 1}]}'
        )
        now = [0.0]
        logs: list[str] = []
        code = tw.monitor(
            "1",
            "o/r",
            gh_call=lambda argv: payload,
            poll_seconds=0.0,
            max_seconds=1000.0,
            sleep_fn=lambda _s: now.__setitem__(0, now[0] + 600.0),
            clock_fn=lambda: now[0],
            log=logs.append,
            github_output=github_output,
        )
        return code, logs

    def test_gave_up_warns_and_signals(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github_output.txt"
            code, logs = self._gave_up_monitor(github_output=str(output))
            signalled = output.read_text(encoding="utf-8")
        self.assertEqual(code, tw.EXIT_GAVE_UP)
        self.assertIn("gave_up=true", signalled)
        self.assertTrue(
            any(line.startswith("::warning::TRIPWIRE GAVE UP") for line in logs),
            logs,
        )
        self.assertFalse(
            any(line.startswith("::error::") for line in logs), logs
        )

    def test_main_maps_gave_up_to_clean_exit_with_warning(self):
        stdout = io.StringIO()
        with mock.patch.object(
            tw, "monitor", return_value=tw.EXIT_GAVE_UP
        ), redirect_stdout(stdout):
            code = tw.main(["--run-id", "1", "--repo", "o/r"])
        self.assertEqual(code, 0)
        self.assertIn("::warning::", stdout.getvalue())

    def test_main_still_fails_on_trip_and_cancel_failure(self):
        for verdict in (tw.EXIT_TRIPPED, tw.EXIT_TRIPPED_CANCEL_FAILED):
            with mock.patch.object(tw, "monitor", return_value=verdict):
                self.assertEqual(
                    tw.main(["--run-id", "1", "--repo", "o/r"]), verdict
                )

    def test_main_missing_args_is_wiring_error_not_gave_up(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(tw.main([]), 1)

    def test_workflow_surfaces_gave_up_in_summary(self):
        build_yml = (ROOT / ".github/workflows/build.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("steps.monitor.outputs.gave_up == 'true'", build_yml)
        self.assertNotIn("still fails this step", build_yml)


if __name__ == "__main__":
    unittest.main()
