"""HQ-PORD: per-app provider ordering (さき 2026-12-10 15:29-15:31).

Discriminating cases: Play demoted only on demonstrated per-app
Play failure; Play first with no history; metadata override wins
over history; self-inflicted gate rejections never demote; status
page renders order / last-success / basis counts.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import generate_app_status_md as status
from scripts import generate_release_details as details
from src import provider_breaker, providers


def _state_with(app: str, provider: str, *, failures=0, successes=0) -> dict:
    state = provider_breaker.empty_state()
    for _ in range(failures):
        provider_breaker.apply_outcome(state, provider, False, app=app)
    for _ in range(successes):
        provider_breaker.apply_outcome(state, provider, True, app=app)
    return state


class ProviderOrderTests(unittest.TestCase):
    def test_no_history_play_first_and_nothing_banned(self) -> None:
        order = providers.provider_order("pord-new-app", health_state={})
        self.assertEqual(order[0], "google-play")
        self.assertEqual(order[1:4], ("apkmirror", "github", "fdroid"))
        self.assertEqual(set(order), set(providers.DEFAULT_PROVIDER_ORDER))
        self.assertEqual(len(order), len(set(order)))

    def test_play_failure_history_demotes_play_for_that_app_only(self) -> None:
        state = _state_with("pord-app", "google-play", failures=3)
        order = providers.provider_order("pord-app", health_state=state)
        self.assertNotEqual(order[0], "google-play")
        self.assertIn("google-play", order)  # demoted, never banned
        self.assertLess(order.index("apkmirror"), order.index("google-play"))
        # Another app sharing the same state keeps Play first.
        other = providers.provider_order("pord-other", health_state=state)
        self.assertEqual(other[0], "google-play")

    def test_single_play_failure_does_not_demote(self) -> None:
        state = _state_with("pord-app", "google-play", failures=1)
        self.assertEqual(
            providers.provider_order("pord-app", health_state=state)[0],
            "google-play",
        )

    def test_play_failure_with_success_does_not_demote(self) -> None:
        state = _state_with("pord-app", "google-play", failures=3, successes=1)
        self.assertEqual(
            providers.provider_order("pord-app", health_state=state)[0],
            "google-play",
        )

    def test_history_orders_preferred_trio_by_successes(self) -> None:
        state = _state_with("pord-app", "fdroid", successes=2)
        order = providers.provider_order("pord-app", health_state=state)
        self.assertEqual(order[0], "google-play")
        self.assertLess(order.index("fdroid"), order.index("apkmirror"))

    def test_module_history_reorders_download_priority(self) -> None:
        # PDCA P-03/P-04: download_priority contains only providers
        # that can genuinely be attempted for the app (youtube has
        # no github config), and a demonstrated failure demotes
        # apkmirror behind the non-demoted module chain.  F-Droid
        # is in the chain since PDCA P-06 made it a real,
        # package-addressed download provider: it needs no
        # per-app config, so youtube can genuinely attempt it.
        state = _state_with("youtube", "apkmirror", failures=3)
        with mock.patch.object(
            provider_breaker, "current_state", return_value=state
        ):
            priority = providers.download_priority("youtube")
        self.assertNotIn("github", priority)
        self.assertIn("fdroid", priority)
        self.assertLess(priority.index("apkpure"), priority.index("apkmirror"))

    def test_metadata_override_wins_over_history(self) -> None:
        state = _state_with("pord-app", "google-play", failures=5)
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "pord-app.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.pord",
                        "provider_order": ["apkpure", "google-play"],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                order = providers.provider_order("pord-app", health_state=state)
        self.assertEqual(order[:2], ("apkpure", "google-play"))
        self.assertEqual(set(order), set(providers.DEFAULT_PROVIDER_ORDER))

    def test_unknown_provider_order_entry_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "pord-bad.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.bad",
                        "provider_order": ["gplay"],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                with self.assertRaisesRegex(ValueError, "provider_order"):
                    providers.load_app_metadata("pord-bad")


class SelfInflictedDemotionTests(unittest.TestCase):
    def test_identity_rejections_never_demote_play(self) -> None:
        state = provider_breaker.empty_state()
        records = [
            {
                "provider": "google-play",
                "success": False,
                "cause": "identity",
                "at": f"2026-12-10T00:0{i}:00+00:00",
                "run_id": "1",
                "app": "pord-app",
                "source": "morphe",
            }
            for i in range(5)
        ]
        provider_breaker.apply_outcome_records(state, records)
        order = providers.provider_order("pord-app", health_state=state)
        self.assertEqual(order[0], "google-play")
        stats = provider_breaker.app_provider_stats(state, "pord-app")
        self.assertEqual(stats["google-play"]["failures"], 0)
        self.assertEqual(stats["google-play"]["gate_rejections"], 5)
        # Global breaker untouched either.
        self.assertNotIn("google-play", state["providers"])

    def test_per_app_circuit_does_not_skip_other_apps(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_file = Path(directory) / "s.json"
            state = provider_breaker.empty_state()
            entry = provider_breaker._app_entry(state, "app-a", "apkmirror")
            from datetime import datetime, timezone

            entry["opened_at"] = datetime.now(timezone.utc).isoformat()
            entry["consecutive_failures"] = 3
            provider_breaker.save_state(state, state_file)
            with mock.patch.dict(
                os.environ, {"PROVIDER_HEALTH_STATE_PATH": str(state_file)}
            ):
                provider_breaker.reset_for_tests()
                try:
                    attemptable_a, skipped_a = provider_breaker.filter_chain(
                        ["apkmirror", "apkpure"], app="app-a"
                    )
                    attemptable_b, skipped_b = provider_breaker.filter_chain(
                        ["apkmirror", "apkpure"], app="app-b"
                    )
                finally:
                    provider_breaker.reset_for_tests()
        self.assertEqual(skipped_a, ["apkmirror"])
        self.assertEqual(attemptable_a, ["apkpure"])
        self.assertEqual(skipped_b, [])
        self.assertEqual(attemptable_b, ["apkmirror", "apkpure"])


class VisibilityTests(unittest.TestCase):
    def _health(self) -> dict:
        state = _state_with("status-app", "apkmirror", successes=3, failures=1)
        provider_breaker.apply_outcome(state, "google-play", False, app="status-app")
        provider_breaker.apply_outcome(state, "google-play", False, app="status-app")
        return state

    def test_status_page_renders_order_last_success_and_basis(self) -> None:
        info = status.build_provider_info(["status-app"], self._health())
        page = status.render(
            {},
            [("status-app", "morphe")],
            {},
            "en",
            {},
            provider_info=info,
        )
        self.assertIn("## Provider order", page)
        self.assertIn("APKMirror", page)  # last successful provider
        self.assertIn("Last successful: APKMirror", page)
        self.assertIn("ok 3 / fail 1", page)
        # Play was demoted by its demonstrated failures.
        self.assertLess(page.index("APKMirror →"), page.index("Google Play"))

    def test_release_details_block_renders_where_data_present(self) -> None:
        info = status.build_provider_info(["status-app"], self._health())[
            "status-app"
        ]
        page = details._render_app_index(
            "status-app",
            [{"source": "morphe", "version": "1.0", "applied_patches": []}],
            {},
            info,
        )
        self.assertIn("取得元の順位", page)
        self.assertIn("APKMirror", page)
        # Without data the block is absent (minimal-change guarantee).
        page_plain = details._render_app_index(
            "status-app",
            [{"source": "morphe", "version": "1.0", "applied_patches": []}],
        )
        self.assertNotIn("取得元の順位", page_plain)

    def test_last_successful_provider_helper(self) -> None:
        state = self._health()
        self.assertEqual(
            provider_breaker.last_successful_provider(state, "status-app"),
            "apkmirror",
        )
        self.assertIsNone(
            provider_breaker.last_successful_provider(state, "no-such-app")
        )


if __name__ == "__main__":
    unittest.main()
