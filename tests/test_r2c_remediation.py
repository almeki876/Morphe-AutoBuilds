"""R2-C remediation tests: Wave-2 core (provider health, cascade, cache).

Covers W2-01 (provider circuit breaker with cross-run memory),
W2-39 (cascade cause grouping in the run summary), W2-46 (cache
quota/key policy) and the W2-40 remainder (digest-proven
keep-in-place for kept release assets).  Written as unittest
TestCases so both pytest and the CI unittest-discover gate collect
them (C8-03).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import archive_job_logs, create_release, save_successful_state, summarize_run_outcomes  # noqa: E402
from src import cache_policy, provider_breaker  # noqa: E402

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


def _env(**overrides):
    return mock.patch.dict(
        os.environ,
        {
            "PROVIDER_BREAKER_THRESHOLD": "3",
            "PROVIDER_BREAKER_COOLDOWN_SECONDS": "3600",
            **overrides,
        },
    )


class ProviderBreakerTests(unittest.TestCase):
    def setUp(self) -> None:
        provider_breaker.reset_for_tests()

    def tearDown(self) -> None:
        provider_breaker.reset_for_tests()

    def test_circuit_opens_after_threshold_consecutive_failures(self) -> None:
        with _env():
            state = provider_breaker.empty_state()
            for _ in range(2):
                provider_breaker.apply_outcome(state, "apkmirror", False, now=NOW)
            self.assertTrue(provider_breaker.is_available(state, "apkmirror", now=NOW))
            provider_breaker.apply_outcome(state, "apkmirror", False, now=NOW)
            self.assertFalse(provider_breaker.is_available(state, "apkmirror", now=NOW))

    def test_success_resets_and_closes(self) -> None:
        with _env():
            state = provider_breaker.empty_state()
            for _ in range(3):
                provider_breaker.apply_outcome(state, "apkpure", False, now=NOW)
            self.assertFalse(provider_breaker.is_available(state, "apkpure", now=NOW))
            later = NOW + timedelta(hours=2)
            provider_breaker.apply_outcome(state, "apkpure", True, now=later)
            self.assertTrue(provider_breaker.is_available(state, "apkpure", now=later))
            self.assertEqual(
                state["providers"]["apkpure"]["consecutive_failures"], 0
            )

    def test_half_open_probe_and_reopen_on_failure(self) -> None:
        with _env():
            state = provider_breaker.empty_state()
            for _ in range(3):
                provider_breaker.apply_outcome(state, "aptoide", False, now=NOW)
            probe_at = NOW + timedelta(hours=1, seconds=1)
            self.assertTrue(provider_breaker.is_available(state, "aptoide", now=probe_at))
            provider_breaker.apply_outcome(state, "aptoide", False, now=probe_at)
            self.assertFalse(
                provider_breaker.is_available(
                    state, "aptoide", now=probe_at + timedelta(minutes=30)
                )
            )

    def test_filter_chain_skips_open_but_never_empties(self) -> None:
        with _env(), tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            state = provider_breaker.empty_state()
            for provider in ("apkmirror", "apkpure"):
                for _ in range(3):
                    provider_breaker.apply_outcome(state, provider, False, now=NOW)
            provider_breaker.save_state(state, state_file)
            with mock.patch.dict(
                os.environ, {"PROVIDER_HEALTH_STATE_PATH": str(state_file)}
            ):
                provider_breaker.reset_for_tests()
                attemptable, skipped = provider_breaker.filter_chain(
                    ["apkmirror", "uptodown"], now=NOW
                )
                self.assertEqual(attemptable, ["uptodown"])
                self.assertEqual(skipped, ["apkmirror"])
                attemptable, skipped = provider_breaker.filter_chain(
                    ["apkmirror", "apkpure"], now=NOW
                )
                self.assertEqual(attemptable, ["apkmirror", "apkpure"])
                self.assertEqual(skipped, [])

    def test_load_state_missing_and_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.json"
            self.assertEqual(
                provider_breaker.load_state(missing),
                provider_breaker.empty_state(),
            )
            corrupt = Path(tmp) / "bad.json"
            corrupt.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                provider_breaker.load_state(corrupt)

    def test_flush_and_persist_merge_roundtrip(self) -> None:
        with _env(), tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "provider-health-state.json"
            outcomes_dir = Path(tmp) / "provider-outcomes"
            with mock.patch.dict(
                os.environ, {"PROVIDER_HEALTH_STATE_PATH": str(state_file)}
            ):
                provider_breaker.reset_for_tests()
                for _ in range(3):
                    provider_breaker.record_outcome("apkmirror", False)
                written = provider_breaker.flush_outcomes(
                    outcomes_dir, "youtube", "morphe"
                )
                self.assertIsNotNone(written)
                records = json.loads(written.read_text(encoding="utf-8"))
                self.assertEqual(len(records), 3)
                # A second pass appends to the same leg file.
                provider_breaker.record_outcome("apkpure", True)
                provider_breaker.flush_outcomes(outcomes_dir, "youtube", "morphe")
                records = json.loads(written.read_text(encoding="utf-8"))
                self.assertEqual(len(records), 4)
            merged = provider_breaker.load_state(state_file)
            self.assertFalse(
                provider_breaker.is_available(
                    merged, "apkmirror", now=datetime.now(timezone.utc)
                )
            )
            fresh = provider_breaker.empty_state()
            provider_breaker.apply_outcome_records(fresh, records)
            self.assertEqual(
                fresh["providers"]["apkmirror"]["consecutive_failures"], 3
            )
            self.assertEqual(fresh["providers"]["apkpure"]["total_successes"], 1)

    def test_advance_provider_health_merges_snapshot_outcomes(self) -> None:
        with _env(), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outcomes = root / "persist-inputs" / "provider-outcomes"
            outcomes.mkdir(parents=True)
            (outcomes / "youtube-morphe.json").write_text(
                json.dumps(
                    [
                        {"provider": "softonic", "success": False,
                         "at": "2026-12-09T00:00:00+00:00"},
                        {"provider": "softonic", "success": False,
                         "at": "2026-12-09T00:01:00+00:00"},
                        {"provider": "softonic", "success": False,
                         "at": "2026-12-09T00:02:00+00:00"},
                    ]
                ),
                encoding="utf-8",
            )
            (root / "provider-health-state.json").write_text(
                json.dumps(provider_breaker.empty_state()), encoding="utf-8"
            )
            with contextlib.chdir(root):
                self.assertTrue(save_successful_state._advance_provider_health())
                state = json.loads(
                    (root / "provider-health-state.json").read_text(encoding="utf-8")
                )
            self.assertEqual(
                state["providers"]["softonic"]["consecutive_failures"], 3
            )


def _status(app: str, category: str, status: str = "failure") -> dict:
    return {
        "app": app,
        "source": "morphe",
        "phase": "Build",
        "status": status,
        "category": category,
    }


class CascadeCauseTests(unittest.TestCase):
    def test_shared_root_category_becomes_one_cascade_cause(self) -> None:
        statuses = [
            _status(f"app-{letter}", "JAPANESE_RESOURCES_MISSING")
            for letter in "abcd"
        ] + [_status("solo", "APK_DOWNLOAD_FAILED")]
        summary = summarize_run_outcomes.summarize(statuses)
        self.assertEqual(len(summary["cascade_causes"]), 1)
        cause = summary["cascade_causes"][0]
        self.assertEqual(cause["category"], "JAPANESE_RESOURCES_MISSING")
        self.assertEqual(cause["count"], 4)
        self.assertEqual(cause["apps"], ["app-a", "app-b", "app-c", "app-d"])
        markdown = summarize_run_outcomes.render_markdown(summary)
        self.assertIn("### Cascade causes", markdown)
        # The cascaded apps appear once (in the cause entry); the
        # lone failure keeps its per-app line.
        self.assertEqual(markdown.count("`app-a`"), 1)
        self.assertIn("`solo` / `morphe`", markdown)

    def test_below_threshold_stays_per_app(self) -> None:
        statuses = [
            _status("app-a", "APK_DOWNLOAD_FAILED"),
            _status("app-b", "APK_DOWNLOAD_FAILED"),
        ]
        summary = summarize_run_outcomes.summarize(statuses)
        self.assertEqual(summary["cascade_causes"], [])
        markdown = summarize_run_outcomes.render_markdown(summary)
        self.assertNotIn("Cascade causes", markdown)
        self.assertIn("`app-a` / `morphe`", markdown)


class CachePolicyTests(unittest.TestCase):
    def test_registry_tags_follow_standard_and_match_canonical(self) -> None:
        from src import patch_bundle_cache
        from src.cache_contract import CACHE_CONTRACT_TAG

        for draft in cache_policy.CACHE_DRAFTS.values():
            self.assertTrue(cache_policy.validate_cache_tag(draft.tag), draft.tag)
        self.assertEqual(
            cache_policy.CACHE_DRAFTS["base-apk"].tag, CACHE_CONTRACT_TAG
        )
        self.assertEqual(
            cache_policy.CACHE_DRAFTS["patch-bundle"].tag,
            patch_bundle_cache.CACHE_TAG,
        )
        self.assertEqual(
            cache_policy.CACHE_DRAFTS["job-log"].tag, archive_job_logs.ARCHIVE_TAG
        )

    def test_invalid_tags_rejected(self) -> None:
        for bad in ("", "cache", "Cache-V1", "base_apk_cache_v1", "v1", "-v2"):
            self.assertFalse(cache_policy.validate_cache_tag(bad), bad)

    def _group(self, owner, version, order, *, complete=False, size=100):
        return cache_policy.VersionGroup(
            owner=owner,
            version=version,
            order=order,
            names=[f"{owner}-{version}.apk"],
            size=size,
            complete=complete,
        )

    def test_prune_evicts_beyond_keep_oldest_first(self) -> None:
        groups = [
            self._group("pkg", f"v{i}", float(i), complete=(i == 4))
            for i in range(1, 5)
        ]
        doomed = cache_policy.plan_version_prune(groups, keep_versions=2)
        self.assertEqual(doomed, ["pkg-v1.apk", "pkg-v2.apk"])

    def test_prune_never_evicts_newest_complete(self) -> None:
        groups = [
            self._group("pkg", "v1", 1.0),
            self._group("pkg", "v2", 2.0, complete=True),
            self._group("pkg", "v3", 3.0),
        ]
        doomed = cache_policy.plan_version_prune(groups, keep_versions=1)
        self.assertEqual(doomed, ["pkg-v1.apk"])

    def test_size_cap_evicts_superseded_but_not_protected(self) -> None:
        groups = [
            self._group("pkg", "v1", 1.0, size=500),
            self._group("pkg", "v2", 2.0, size=500, complete=True),
            self._group("other", "v1", 1.5, size=500),
        ]
        doomed = cache_policy.plan_version_prune(
            groups, keep_versions=5, max_total_bytes=600
        )
        self.assertNotIn("pkg-v2.apk", doomed)
        self.assertIn("pkg-v1.apk", doomed)
        self.assertIn("other-v1.apk", doomed)

    def test_account_sizes(self) -> None:
        result = cache_policy.account_sizes(
            [("a-1.apk", 10), ("a-2.apk", 20), ("b-1.apk", 5)],
            lambda name: name.split("-")[0],
        )
        self.assertEqual(result["total_bytes"], 35)
        self.assertEqual(result["by_owner"]["a"]["bytes"], 30)
        self.assertEqual(result["by_owner"]["b"]["assets"], 1)


class SyncKeptApksTests(unittest.TestCase):
    def _run(self, records):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "My App.apk"
            apk.write_bytes(b"apk-bytes")
            digest = "sha256:" + hashlib.sha256(b"apk-bytes").hexdigest()
            stored = create_release.draft_release.github_asset_name(apk.name)
            remote = {stored: records} if not isinstance(records, dict) else records
            with mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                return_value=list(remote.items()),
            ), mock.patch.object(
                create_release.draft_release, "upload_assets",
                side_effect=lambda t, r, items: [n or p.name for p, n in items],
            ) as upload:
                kept, uploaded = create_release.sync_kept_apks(
                    "2026.01.01.0000", "owner/repo", [apk]
                )
            return kept, uploaded, upload, digest

    def test_digest_match_keeps_in_place(self) -> None:
        digest = "sha256:" + hashlib.sha256(b"apk-bytes").hexdigest()
        kept, uploaded, upload, _ = self._run(digest)
        self.assertEqual(kept, ["My App.apk"])
        self.assertEqual(uploaded, [])
        upload.assert_not_called()

    def test_digest_mismatch_uploads(self) -> None:
        kept, uploaded, upload, _ = self._run("sha256:" + "0" * 64)
        self.assertEqual(kept, [])
        self.assertEqual(uploaded, ["My App.apk"])
        upload.assert_called_once()

    def test_missing_digest_uploads(self) -> None:
        kept, uploaded, upload, _ = self._run(None)
        self.assertEqual(kept, [])
        self.assertEqual(uploaded, ["My App.apk"])
        upload.assert_called_once()


if __name__ == "__main__":
    unittest.main()
