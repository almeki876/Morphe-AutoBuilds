"""PDCA batch 2: download history, circuit, demotion (P-03/P-04/
P-56/P-75/P-85/P-86/P-87).

Each test is the reversal of a reproduced investigation finding:
phantom failures for never-attempted providers, single-run Play
demotion with no probe, cache successes credited to providers,
malformed health state raising, last-resort fallbacks ignoring
exclusions, CWD-relative config/health paths, and the unrestricted
fallback dead-end.
"""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import download_apks
from src import provider_breaker, providers
from src.versioning import VersionCandidate

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


def _record(app, provider, success, *, run="run-1", at=NOW, cause=None):
    record = {
        "provider": provider,
        "success": success,
        "at": at.isoformat(),
        "run_id": run,
        "app": app,
        "source": "morphe",
    }
    if cause:
        record["cause"] = cause
    return record


class PhantomFailureTests(unittest.TestCase):
    """P-03: no-config skips are not failures, anywhere."""

    def test_no_attempt_cause_moves_no_counter(self):
        state = provider_breaker.empty_state()
        provider_breaker.apply_outcome_records(
            state,
            [
                _record("app-a", "fdroid", False, cause="no_provider_config"),
                _record("app-a", "github", False, cause="no_provider_config"),
            ],
        )
        self.assertEqual(state["providers"], {})
        self.assertEqual(state["apps"], {})

    def test_download_priority_excludes_unattemptable_providers(self):
        # youtube has no github/softonic config and those providers
        # have no auto-config route, and androidapksfree is
        # identity-only: they must not enter the chain at all.
        # F-Droid is the exception since PDCA P-06 made it a real,
        # package-addressed download provider, so youtube can
        # genuinely attempt it and it belongs in the chain.
        priority = providers.download_priority("youtube")
        for provider in ("github", "androidapksfree", "softonic"):
            self.assertNotIn(provider, priority)
        self.assertIn("fdroid", priority)
        self.assertIn("apkmirror", priority)
        # adguard does have a github config: attemptable, and its
        # primary promotion still applies.
        self.assertEqual(providers.download_priority("adguard")[0], "github")

    def test_prune_removes_phantom_history_and_reopens_nothing(self):
        state = provider_breaker.empty_state()
        records = [
            # Phantom: github is never attempted for youtube (no
            # config, no auto-config route).  The fdroid records
            # are real since PDCA P-06: F-Droid is a
            # package-addressed download provider, so youtube and
            # brave genuinely attempt it and its failures are
            # history, not phantom history.
            _record("youtube", "fdroid", False, at=NOW),
            _record("youtube", "github", False, at=NOW),
            _record("brave", "fdroid", False, at=NOW),
            # Real: apkmirror failures for two apps, one success.
            _record("youtube", "apkmirror", False, at=NOW),
            _record("brave", "apkmirror", False, at=NOW),
            _record("slack", "apkmirror", True, at=NOW),
            # Real Play failure must survive the prune.
            _record("youtube", "google-play", False, at=NOW),
        ]
        provider_breaker.apply_outcome_records(state, records)
        removed = providers.prune_phantom_health(state)
        # Only the github/youtube record is phantom; the two
        # fdroid failures survive as real history (PDCA P-06).
        self.assertEqual(removed, 1)
        self.assertEqual(state["providers"]["fdroid"]["total_failures"], 2)
        self.assertNotIn("github", state["providers"])
        self.assertEqual(state["providers"]["apkmirror"]["total_failures"], 2)
        self.assertEqual(state["providers"]["apkmirror"]["total_successes"], 1)
        self.assertEqual(
            state["apps"]["youtube"]["providers"]["google-play"]["failures"], 1
        )
        # Idempotent.
        self.assertEqual(providers.prune_phantom_health(state), 0)

    def test_single_app_failures_do_not_open_global_circuit(self):
        state = provider_breaker.empty_state()
        for _ in range(5):
            provider_breaker.apply_outcome(
                state, "apkmirror", False, now=NOW, app="tasker"
            )
        # Per-app circuit opens; the provider-wide one does not, so
        # unrelated apps still attempt apkmirror.
        self.assertTrue(provider_breaker.is_available(state, "apkmirror", now=NOW))
        self.assertFalse(
            provider_breaker._app_available(state, "tasker", "apkmirror", now=NOW)
        )
        self.assertTrue(
            provider_breaker._app_available(state, "youtube", "apkmirror", now=NOW)
        )

    def test_multi_app_failures_open_global_circuit(self):
        state = provider_breaker.empty_state()
        for app in ("app-a", "app-b", "app-a"):
            provider_breaker.apply_outcome(
                state, "apkmirror", False, now=NOW, app=app
            )
        self.assertFalse(provider_breaker.is_available(state, "apkmirror", now=NOW))

    def test_stale_streak_does_not_accumulate_into_global_circuit(self):
        state = provider_breaker.empty_state()
        old = NOW - timedelta(days=3)
        provider_breaker.apply_outcome(state, "apkmirror", False, now=old, app="a")
        provider_breaker.apply_outcome(state, "apkmirror", False, now=old, app="b")
        provider_breaker.apply_outcome(state, "apkmirror", False, now=NOW, app="c")
        self.assertTrue(provider_breaker.is_available(state, "apkmirror", now=NOW))


class DemotionTests(unittest.TestCase):
    """P-04: run-unit demotion, cause separation, probe."""

    def _play_state(self, records):
        state = provider_breaker.empty_state()
        provider_breaker.apply_outcome_records(state, records)
        return state

    def test_single_run_double_failure_does_not_demote_play(self):
        state = self._play_state(
            [
                _record("app-a", "google-play", False, run="run-1"),
                _record("app-a", "google-play", False, run="run-1"),
            ]
        )
        order = providers.provider_order("app-a", health_state=state, now=NOW)
        self.assertEqual(order[0], "google-play")

    def test_two_run_failures_demote_play_behind_whole_module_chain(self):
        state = self._play_state(
            [
                _record("app-a", "google-play", False, run="run-1"),
                _record("app-a", "google-play", False, run="run-2"),
            ]
        )
        order = providers.provider_order("app-a", health_state=state, now=NOW)
        # Declared order matches actual attempt order: modules
        # first, Play last (not merely behind the preferred trio).
        self.assertEqual(order[-1], "google-play")
        self.assertLess(order.index("apkcombo"), order.index("google-play"))

    def test_infrastructure_failures_never_demote_and_are_tallied(self):
        state = self._play_state(
            [
                _record(
                    "app-a", "google-play", False, run="run-1",
                    cause="infrastructure",
                ),
                _record(
                    "app-a", "google-play", False, run="run-2",
                    cause="timeout",
                ),
            ]
        )
        order = providers.provider_order("app-a", health_state=state, now=NOW)
        self.assertEqual(order[0], "google-play")
        stats = provider_breaker.app_provider_stats(state, "app-a")["google-play"]
        self.assertEqual(stats["failures"], 0)
        self.assertEqual(stats["infra_failures"], 2)
        self.assertEqual(
            stats["failure_causes"], {"infrastructure": 1, "timeout": 1}
        )

    def test_failure_cause_is_recorded_for_audit(self):
        state = self._play_state(
            [_record("app-a", "google-play", False, run="run-1")]
        )
        stats = provider_breaker.app_provider_stats(state, "app-a")["google-play"]
        self.assertEqual(stats["failure_causes"], {"provider": 1})
        self.assertEqual(stats["failure_runs"], ["run-1"])

    def test_probe_due_after_seven_days(self):
        old = NOW - timedelta(days=8)
        state = self._play_state(
            [
                _record("app-a", "google-play", False, run="run-1", at=old),
                _record("app-a", "google-play", False, run="run-2", at=old),
            ]
        )
        order = providers.provider_order("app-a", health_state=state, now=NOW)
        self.assertEqual(order[0], "google-play")

    def test_probe_due_after_other_app_play_success(self):
        failed_at = NOW - timedelta(days=1)
        state = self._play_state(
            [
                _record("app-a", "google-play", False, run="run-1", at=failed_at),
                _record("app-a", "google-play", False, run="run-2", at=failed_at),
                _record("app-b", "google-play", True, run="run-3", at=NOW),
            ]
        )
        order = providers.provider_order("app-a", health_state=state, now=NOW)
        self.assertEqual(order[0], "google-play")

    def test_no_probe_before_seven_days_without_other_success(self):
        failed_at = NOW - timedelta(days=1)
        state = self._play_state(
            [
                _record("app-a", "google-play", False, run="run-1", at=failed_at),
                _record("app-a", "google-play", False, run="run-2", at=failed_at),
            ]
        )
        order = providers.provider_order("app-a", health_state=state, now=NOW)
        self.assertNotEqual(order[0], "google-play")


class CacheAttributionTests(unittest.TestCase):
    """P-56: cache successes are not provider successes."""

    def test_cache_success_tallied_separately(self):
        state = provider_breaker.empty_state()
        provider_breaker.apply_outcome_records(
            state,
            [_record("app-a", "apkmirror", True, cause="cache")],
        )
        stats = provider_breaker.app_provider_stats(state, "app-a")["apkmirror"]
        self.assertEqual(stats["successes"], 0)
        self.assertEqual(stats["cache_hits"], 1)
        self.assertEqual(state["providers"], {})

    def test_thin_history_does_not_reorder(self):
        state = provider_breaker.empty_state()
        provider_breaker.apply_outcome(
            state, "fdroid", True, now=NOW, app="app-a"
        )
        order = providers.provider_order("app-a", health_state=state, now=NOW)
        self.assertEqual(order[1:4], ("apkmirror", "github", "fdroid"))


class MalformedStateTests(unittest.TestCase):
    """P-75: broken inner values sanitize; unknown version raises."""

    def _load(self, payload) -> dict:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            return provider_breaker.load_state(path)

    def test_broken_inner_values_do_not_raise(self):
        state = self._load(
            {
                "version": 1,
                "providers": {
                    "apkmirror": {
                        "consecutive_failures": None,
                        "total_failures": "many",
                        "opened_at": "not-a-time",
                        "failure_apps": "tasker",
                    },
                    "broken": [1, 2],
                },
                "apps": {
                    "app-a": {"providers": ["not", "a", "dict"]},
                    "app-b": {
                        "providers": {
                            "apkmirror": {
                                "failures": True,
                                "successes": -3,
                                "failure_runs": "run-1",
                                "failure_causes": {"provider": None},
                            }
                        }
                    },
                },
                "applied_outcomes": {"k": 42, "ok": "2026-12-15T00:00:00+00:00"},
            }
        )
        entry = state["providers"]["apkmirror"]
        self.assertEqual(entry["consecutive_failures"], 0)
        self.assertEqual(entry["total_failures"], 0)
        self.assertIsNone(entry["opened_at"])
        self.assertEqual(entry["failure_apps"], [])
        self.assertNotIn("broken", state["providers"])
        stats = provider_breaker.app_provider_stats(state, "app-b")["apkmirror"]
        self.assertEqual(stats["failures"], 0)
        self.assertEqual(stats["successes"], 0)
        self.assertEqual(stats["failure_runs"], [])
        self.assertEqual(state["applied_outcomes"], {"ok": "2026-12-15T00:00:00+00:00"})
        # Merging into the sanitized state must not raise either.
        provider_breaker.apply_outcome_records(
            state, [_record("app-b", "apkmirror", False)]
        )

    def test_unknown_version_raises(self):
        with self.assertRaisesRegex(ValueError, "version"):
            self._load({"version": 999, "providers": {}})


class ExclusionAndPathTests(unittest.TestCase):
    """P-85/P-86."""

    def test_final_fallback_routes_respect_exclusions(self):
        # discord excludes aptoide/uptodown: opaque tools barred,
        # fdroid-archive still allowed.
        self.assertEqual(
            download_apks._final_fallback_routes("discord"),
            ("fdroid-archive",),
        )
        # viber excludes uptodown only.
        self.assertEqual(
            download_apks._final_fallback_routes("viber"),
            ("fdroid-archive",),
        )
        # No exclusions: every route allowed.
        self.assertEqual(
            download_apks._final_fallback_routes("youtube"),
            ("justapk", "apkeep", "fdroid-archive"),
        )
        with mock.patch.object(
            providers, "excluded_providers", return_value=("fdroid",)
        ):
            self.assertEqual(
                download_apks._final_fallback_routes("youtube"),
                ("justapk", "apkeep"),
            )

    def test_config_and_health_paths_are_repo_anchored(self):
        self.assertTrue(providers.APPS_DIR.is_absolute())
        self.assertEqual(providers.APPS_DIR.name, "apps")
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            try:
                self.assertIsNotNone(providers.configured_package("youtube"))
                self.assertTrue(
                    providers.provider_config_exists("adguard", "github")
                )
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("PROVIDER_HEALTH_STATE_PATH", None)
                    self.assertEqual(
                        provider_breaker.state_path(),
                        provider_breaker.REPO_ROOT
                        / provider_breaker.STATE_FILENAME,
                    )
            finally:
                os.chdir(previous)


class FallbackVersionTests(unittest.TestCase):
    """P-87: unrestricted fallback version resolution."""

    def test_candidates_win(self):
        self.assertEqual(
            download_apks._resolve_fallback_version(
                "youtube",
                "com.google.android.youtube",
                [VersionCandidate(name="1.2.3")],
            ),
            "1.2.3",
        )

    def test_configured_pin_wins_over_latest(self):
        # gboard's documented APKMirror variant pin: every route
        # aims at the pinned version instead of APKMirror alone
        # grabbing the old pin while others grab latest.
        version = download_apks._resolve_fallback_version(
            "gboard", "com.google.android.inputmethod.latin", []
        )
        self.assertEqual(version, "18.8.3.1022711984-release-arm64-v8a")

    def test_play_current_identity_is_used(self):
        with mock.patch.object(
            download_apks.google_play_metadata,
            "current_release_identity",
            return_value=VersionCandidate(name="9.9.9", code="999"),
        ):
            self.assertEqual(
                download_apks._resolve_fallback_version(
                    "youtube", "com.google.android.youtube", []
                ),
                "9.9.9",
            )

    def test_provider_latest_is_last_resort(self):
        with mock.patch.object(
            download_apks.google_play_metadata,
            "current_release_identity",
            return_value=None,
        ), mock.patch.object(
            providers, "download_priority", return_value=("apkmirror",)
        ), mock.patch.object(
            providers.MODULES["apkmirror"],
            "get_latest_version",
            return_value="8.8.8",
            create=True,
        ):
            self.assertEqual(
                download_apks._resolve_fallback_version(
                    "youtube", "com.google.android.youtube", []
                ),
                "8.8.8",
            )


if __name__ == "__main__":
    unittest.main()


class SignerObservationWiringTest(unittest.TestCase):
    """P-05 call-site wiring (batch 9 registry): app/provider kwargs
    flow to validate_identity once it accepts them, and are dropped
    harmlessly before that change is integrated."""

    def test_kwargs_flow_when_registry_signature_present(self):
        from scripts import stage_shared_base_apk_cache
        from src import aurora_play, downloader

        def validate_with_registry(path, package, candidate=None, *,
                                   signer_app_name=None,
                                   signer_provider=None, **kwargs):
            return None

        modules = (download_apks, downloader, aurora_play,
                   stage_shared_base_apk_cache)
        for module in modules:
            with mock.patch.object(
                module.apk_identity, "validate_identity",
                validate_with_registry,
            ):
                self.assertEqual(
                    module._signer_observation_kwargs("youtube", "apkmirror"),
                    {"signer_app_name": "youtube",
                     "signer_provider": "apkmirror"},
                    module.__name__,
                )

    def test_kwargs_dropped_before_registry_integration(self):
        def validate_without_registry(path, package, candidate=None,
                                      **kwargs):
            return None

        with mock.patch.object(
            download_apks.apk_identity, "validate_identity",
            validate_without_registry,
        ):
            self.assertEqual(
                download_apks._signer_observation_kwargs("youtube", "apkmirror"),
                {},
            )


class DeclaredSkipHealthTests(unittest.TestCase):
    """Issue #1779: declared skip_build apps (paid, no legitimate
    free APK route) failed the weekly provider-health job forever
    because no provider resolves them -- that is the declared
    state, not an outage.  A current, complete skip is reported
    SKIPPED; an incomplete or overdue skip, and any buildable app
    with no working provider, still fail closed."""

    CONFIG = {
        "patch_list": [
            {"app_name": "buildable", "source": "a"},
            {
                "app_name": "paid-skip",
                "source": "b",
                "skip_build": True,
                "skip_reason": "no legitimate free route",
                "review_after": "2027-01-26",
            },
            {
                "app_name": "mixed",
                "source": "c",
                "skip_build": True,
                "skip_reason": "one leg skipped",
                "review_after": "2027-01-26",
            },
            {"app_name": "mixed", "source": "d"},
            {
                "app_name": "disabled",
                "source": "e",
                "enabled": False,
                "skip_reason": "turned off",
                "review_after": "2027-01-26",
            },
        ]
    }

    def _run(self, versions, skips, today=None):
        from datetime import date

        from scripts import provider_health

        def get_latest(app, config):
            return versions.get(app)

        module = mock.Mock()
        module.get_latest_version.side_effect = get_latest
        with (
            mock.patch.object(
                provider_health.providers,
                "download_priority",
                return_value=("apkpure",),
            ),
            mock.patch.object(
                provider_health.providers,
                "load_config",
                return_value={"package": "x"},
            ),
            mock.patch.dict(
                provider_health.providers.MODULES, {"apkpure": module}
            ),
        ):
            return provider_health.run(
                list(versions),
                1,
                6,
                0,
                skips=skips,
                today=today or date(2026, 12, 28),
            )

    def test_declared_skips_require_every_leg_skipped(self):
        from scripts import provider_health

        skips = provider_health.declared_skips(self.CONFIG)
        self.assertEqual(set(skips), {"paid-skip", "disabled"})
        self.assertEqual(skips["paid-skip"]["review_after"], "2027-01-26")

    def test_current_skip_without_provider_is_skipped_not_failed(self):
        from scripts import provider_health

        report = self._run(
            {"buildable": "1.0", "paid-skip": None},
            provider_health.declared_skips(self.CONFIG),
        )
        self.assertTrue(report["healthy"])
        self.assertEqual(
            (report["healthy_apps"], report["total_apps"]), (1, 1)
        )
        self.assertEqual(report["skipped_apps"], 1)
        markdown = provider_health._markdown(report)
        self.assertIn("| paid-skip | SKIPPED |", markdown)
        self.assertIn("no legitimate free route", markdown)

    def test_overdue_skip_review_fails_closed(self):
        from datetime import date

        from scripts import provider_health

        report = self._run(
            {"paid-skip": None},
            provider_health.declared_skips(self.CONFIG),
            today=date(2027, 1, 27),
        )
        self.assertFalse(report["healthy"])
        self.assertIn("review overdue", report["apps"][0]["skip_problem"])
        self.assertIn("| paid-skip | FAILED |", provider_health._markdown(report))

    def test_incomplete_skip_declaration_fails_closed(self):
        for skip in (
            {"skip_reason": None, "review_after": "2027-01-26"},
            {"skip_reason": "reason", "review_after": None},
            {"skip_reason": "reason", "review_after": "soon"},
        ):
            with self.subTest(skip=skip):
                report = self._run({"paid-skip": None}, {"paid-skip": skip})
                self.assertFalse(report["healthy"])

    def test_buildable_app_without_provider_still_fails(self):
        report = self._run({"buildable": None}, {})
        self.assertFalse(report["healthy"])
        self.assertEqual(report["skipped_apps"], 0)

    def test_apk_monitoring_excludes_declared_skips_and_pinned(self):
        from scripts import check_apk_versions

        self.assertEqual(
            check_apk_versions.monitored_apps(
                self.CONFIG["patch_list"], {"buildable"}
            ),
            ["mixed"],
        )
