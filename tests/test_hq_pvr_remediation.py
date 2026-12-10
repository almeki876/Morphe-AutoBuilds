"""HQ-PVR remediation (Fresh-A A-F5, 2026-12-10, local only).

The Play version resolver used to run under only its own budgets
(per-provider 180 s / total 900 s), applied afresh to every candidate
the download path resolved -- ignoring the download *leg* deadline
HQ-A1 exposed via ``run_budget.leg_deadline_unix()`` /
``DOWNLOAD_LEG_DEADLINE_UNIX``.  One leg could therefore spend
several x 900 s outside the run budget.

Discriminating tests: a fake leg deadline (a mutable holder patched
into ``run_budget.leg_deadline_unix``, which ``leg_remaining()``
consults) shows that

* the second provider in the walk gets a timeout *reduced* by the
  leg time the first provider consumed,
* once the leg budget is exhausted the next provider is never
  started and is recorded as ``budget-exhausted`` (not ``skipped`` /
  a generic failure), and
* with no leg deadline set, behaviour is exactly the old behaviour.
"""

from __future__ import annotations

import os
import threading
import time
import types
import unittest
from unittest.mock import patch

from src import play_version_resolver, providers, run_budget, versioning
from src.versioning import VersionCandidate


class LegDeadlineResolverTests(unittest.TestCase):
    def setUp(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()
        play_version_resolver.clear_resolution_cache()
        metadata = patch(
            "src.google_play_metadata.resolve_candidate_identities",
            side_effect=lambda package, candidates: list(candidates),
        )
        metadata.start()
        self.addCleanup(metadata.stop)
        # Fake leg deadline: None = unset (local/manual run).
        self.holder: dict[str, float | None] = {"deadline": None}
        fake = patch.object(
            run_budget,
            "leg_deadline_unix",
            side_effect=lambda: self.holder["deadline"],
        )
        fake.start()
        self.addCleanup(fake.stop)

    def tearDown(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()
        play_version_resolver.clear_resolution_cache()

    def _install_providers(self, modules) -> None:
        for patcher in (
            patch.object(providers, "MODULES", modules),
            patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", tuple()),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def _candidate() -> VersionCandidate:
        return VersionCandidate(name="9.9.9", raw="9.9.9 (1 patch)")

    # ------------------------------------------------------------------ #
    # run_budget getter
    # ------------------------------------------------------------------ #
    def test_leg_remaining_reflects_fake_deadline(self) -> None:
        self.holder["deadline"] = time.time() + 30
        remaining = run_budget.leg_remaining()
        self.assertIsNotNone(remaining)
        self.assertLessEqual(remaining, 30)
        self.assertGreater(remaining, 25)
        self.holder["deadline"] = time.time() - 5
        self.assertLessEqual(run_budget.leg_remaining(), 0)
        self.holder["deadline"] = None
        self.assertIsNone(run_budget.leg_remaining())

    # ------------------------------------------------------------------ #
    # Reduced timeout for the second candidate/provider
    # ------------------------------------------------------------------ #
    def test_second_provider_timeout_is_reduced_by_leg_consumption(self) -> None:
        gate = threading.Event()
        self.addCleanup(gate.set)
        third_calls: list[str] = []

        def first(package, candidates):
            # Consumes almost all of the leg budget (fake clock jump):
            # only ~1 s of leg time remains for whoever runs next.
            self.holder["deadline"] = time.time() + 1.0
            return [VersionCandidate(name="9.9.9")]  # no-code

        def slow_second(package, candidates):
            gate.wait(30)
            return [VersionCandidate(name="9.9.9", code="222222")]

        def third(package, candidates):
            third_calls.append(package)
            return [VersionCandidate(name="9.9.9", code="333333")]

        self.holder["deadline"] = time.time() + 60
        self._install_providers(
            {
                "first": types.SimpleNamespace(resolve_candidate_identities=first),
                "second": types.SimpleNamespace(resolve_candidate_identities=slow_second),
                "third": types.SimpleNamespace(resolve_candidate_identities=third),
            }
        )
        env = {
            "PLAY_RESOLUTION_PARALLEL": "0",
            "PLAY_RESOLUTION_PROVIDER_TIMEOUT": "30",
            "PLAY_RESOLUTION_TOTAL_TIMEOUT": "900",
        }
        started = time.monotonic()
        with patch.dict(os.environ, env):
            with self.assertRaises(
                play_version_resolver.VersionCodeResolutionError
            ) as raised:
                play_version_resolver.resolve_candidate(
                    "com.example.app", self._candidate()
                )
        elapsed = time.monotonic() - started
        # Without the leg wiring the second provider would have run
        # for its full 30 s provider timeout; capped by the ~1 s of
        # leg time left, the whole walk finishes in a few seconds.
        self.assertLess(elapsed, 10)
        message = str(raised.exception)
        self.assertIn("first: no-code", message)
        self.assertIn("second: timeout", message)
        # Exhaustion then stops the third provider entirely, recorded
        # with the distinct budget-exhaustion outcome.
        self.assertEqual(third_calls, [])
        self.assertIn("third: budget-exhausted", message)
        self.assertNotIn("third: skipped", message)

    # ------------------------------------------------------------------ #
    # Exhaustion stops further resolution
    # ------------------------------------------------------------------ #
    def test_exhausted_leg_starts_no_provider(self) -> None:
        calls: list[str] = []

        def spy(package, candidates):
            calls.append(package)
            return [VersionCandidate(name="9.9.9", code="999001")]

        self.holder["deadline"] = time.time() - 5  # already spent
        self._install_providers(
            {
                "alpha": types.SimpleNamespace(resolve_candidate_identities=spy),
                "beta": types.SimpleNamespace(resolve_candidate_identities=spy),
            }
        )
        with patch.dict(os.environ, {"PLAY_RESOLUTION_PARALLEL": "0"}):
            with self.assertRaises(
                play_version_resolver.VersionCodeResolutionError
            ) as raised:
                play_version_resolver.resolve_candidate(
                    "com.example.app", self._candidate()
                )
        self.assertEqual(calls, [])
        message = str(raised.exception)
        self.assertIn("alpha: budget-exhausted", message)
        self.assertIn("beta: budget-exhausted", message)
        self.assertIn("download leg budget exhausted", message)

    def test_leg_caps_walk_even_when_resolver_total_is_disabled(self) -> None:
        gate = threading.Event()
        self.addCleanup(gate.set)

        def slow(package, candidates):
            gate.wait(30)
            return [VersionCandidate(name="9.9.9", code="111111")]

        self.holder["deadline"] = time.time() + 1.0
        self._install_providers(
            {"slow": types.SimpleNamespace(resolve_candidate_identities=slow)}
        )
        env = {
            "PLAY_RESOLUTION_PARALLEL": "0",
            "PLAY_RESOLUTION_PROVIDER_TIMEOUT": "30",
            "PLAY_RESOLUTION_TOTAL_TIMEOUT": "0",  # resolver bound disabled
        }
        started = time.monotonic()
        with patch.dict(os.environ, env):
            with self.assertRaises(
                play_version_resolver.VersionCodeResolutionError
            ) as raised:
                play_version_resolver.resolve_candidate(
                    "com.example.app", self._candidate()
                )
        # The leg deadline still bounds the walk (~1 s, not 30 s).
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn("slow: timeout", str(raised.exception))

    # ------------------------------------------------------------------ #
    # No leg deadline: unchanged behaviour
    # ------------------------------------------------------------------ #
    def test_unset_leg_deadline_keeps_existing_behaviour(self) -> None:
        gate = threading.Event()
        self.addCleanup(gate.set)

        def slow(package, candidates):
            gate.wait(30)
            return [VersionCandidate(name="9.9.9", code="111111")]

        def fast(package, candidates):
            return [VersionCandidate(name="9.9.9", code="999001")]

        self.holder["deadline"] = None  # unset: local/manual run
        self._install_providers(
            {
                "slow": types.SimpleNamespace(resolve_candidate_identities=slow),
                "fast": types.SimpleNamespace(resolve_candidate_identities=fast),
            }
        )
        env = {
            "PLAY_RESOLUTION_PARALLEL": "0",
            "PLAY_RESOLUTION_PROVIDER_TIMEOUT": "1",
            "PLAY_RESOLUTION_TOTAL_TIMEOUT": "900",
        }
        started = time.monotonic()
        with patch.dict(os.environ, env):
            resolved = play_version_resolver.resolve_candidate(
                "com.example.app", self._candidate()
            )
        # Exactly the pre-existing discipline: the per-provider 1 s
        # timeout isolates the slow provider and the next one wins.
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(resolved.code, "999001")

    def test_unset_leg_deadline_failure_ledger_has_no_budget_exhaustion(self) -> None:
        def no_code(package, candidates):
            return [VersionCandidate(name="8.8.8")]

        self.holder["deadline"] = None
        self._install_providers(
            {"only": types.SimpleNamespace(resolve_candidate_identities=no_code)}
        )
        with patch.dict(os.environ, {"PLAY_RESOLUTION_PARALLEL": "0"}):
            with self.assertRaises(
                play_version_resolver.VersionCodeResolutionError
            ) as raised:
                play_version_resolver.resolve_candidate(
                    "com.example.other",
                    VersionCandidate(name="8.8.8", raw="8.8.8 (1 patch)"),
                )
        message = str(raised.exception)
        self.assertIn("only: no-code", message)
        self.assertNotIn("budget-exhausted", message)
        self.assertNotIn("skipped", message)


if __name__ == "__main__":
    unittest.main()


class LegRemainingEnvTests(unittest.TestCase):
    """The getter against the real env-carried deadline (HQ-A1)."""

    def test_env_deadline_and_unset(self) -> None:
        env = {run_budget.LEG_DEADLINE_ENV: str(time.time() + 30)}
        with patch.dict(os.environ, env):
            os.environ.pop("GITHUB_RUN_ID", None)
            remaining = run_budget.leg_remaining()
        self.assertIsNotNone(remaining)
        self.assertLessEqual(remaining, 30)
        self.assertGreater(remaining, 25)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(run_budget.LEG_DEADLINE_ENV, None)
            os.environ.pop("GITHUB_RUN_ID", None)
            self.assertIsNone(run_budget.leg_remaining())
