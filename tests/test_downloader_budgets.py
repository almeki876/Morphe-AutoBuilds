"""Time-budget discipline for the download chains in src/downloader.py.

The chains previously had no time bounds: one platform could spend tens
of minutes per version candidate (link resolution + full download,
discarded only after the fact) and the non-browser fallback chain could
hang on a stalled tool. These tests pin the DOWNLOAD_PROVIDER_TIMEOUT /
DOWNLOAD_TOTAL_TIMEOUT behaviour: attempts are abandoned at the budget,
the chain moves on, and every attempt's duration lands in the logs /
returned reason so failures stay diagnosable.
"""

from __future__ import annotations

import os
import re
import time
import unittest
from pathlib import Path
from unittest import mock

from src import downloader, run_budget
from src.versioning import VersionCandidate

BUDGET_ENV_KEYS = ("DOWNLOAD_PROVIDER_TIMEOUT", "DOWNLOAD_TOTAL_TIMEOUT")


def _env(**values: str):
    """Patch the budget env vars, restoring the original environment."""
    patched = mock.patch.dict(os.environ, values)
    return patched


def _clear_budget_env() -> None:
    for key in BUDGET_ENV_KEYS:
        os.environ.pop(key, None)


class EnvSecondsTests(unittest.TestCase):
    def test_defaults_match_resolution_phase(self) -> None:
        with mock.patch.dict(os.environ):
            _clear_budget_env()
            self.assertEqual(downloader._attempt_timeout(), 180.0)
            self.assertEqual(downloader._chain_timeout(), 900.0)

    def test_invalid_and_negative_values_fall_back_to_default(self) -> None:
        with _env(DOWNLOAD_PROVIDER_TIMEOUT="not-a-number"):
            self.assertEqual(downloader._attempt_timeout(), 180.0)
        with _env(DOWNLOAD_PROVIDER_TIMEOUT="-5"):
            self.assertEqual(downloader._attempt_timeout(), 180.0)

    def test_zero_disables_bound(self) -> None:
        with _env(DOWNLOAD_PROVIDER_TIMEOUT="0", DOWNLOAD_TOTAL_TIMEOUT="0"):
            self.assertEqual(downloader._attempt_timeout(), 0.0)
            self.assertEqual(downloader._chain_timeout(), 0.0)


class CallWithTimeoutTests(unittest.TestCase):
    def test_returns_value_within_budget(self) -> None:
        self.assertEqual(downloader._call_with_timeout(lambda: 42, 5.0, "x"), 42)

    def test_reraises_attempt_exception(self) -> None:
        def boom() -> None:
            raise ValueError("nope")

        with self.assertRaises(ValueError):
            downloader._call_with_timeout(boom, 5.0, "x")

    def test_abandons_slow_attempt(self) -> None:
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            downloader._call_with_timeout(lambda: time.sleep(5), 0.3, "slow")
        self.assertLess(time.monotonic() - start, 3.0)

    def test_zero_timeout_disables_bound(self) -> None:
        def slow() -> str:
            time.sleep(0.3)
            return "done"

        self.assertEqual(downloader._call_with_timeout(slow, 0.0, "x"), "done")


def _platform_patches(provider_module: mock.Mock):
    config = {
        "name": "budget-app",
        "package": "com.example.budget",
        "cache": False,
    }
    return (
        mock.patch(
            "src.downloader.providers.load_config", return_value=config
        ),
        mock.patch.dict(
            "src.downloader.providers.MODULES", {"apkpure": provider_module}
        ),
        mock.patch(
            "src.downloader.download_resource",
            return_value=Path("budget.apk"),
        ),
        mock.patch(
            "src.downloader.apk_cache.is_valid_apk_archive",
            return_value=True,
        ),
        # The identity/ABI gate is exercised by its own tests; the fake
        # payloads here are not real APKs, so stub the gate out.
        mock.patch("src.downloader.apk_identity.validate_identity"),
        mock.patch(
            "src.downloader.apk_validation.validate_required_abi",
            return_value=frozenset(),
        ),
        mock.patch("src.downloader.provenance.record"),
    )


class DownloadPlatformBudgetTests(unittest.TestCase):
    def _run_platform(self, provider_module, candidates, **env):
        patches = _platform_patches(provider_module)
        with _env(**env):
            for patcher in patches:
                patcher.start()
            try:
                return downloader.download_platform(
                    "budget-app",
                    "apkpure",
                    "cli.jar",
                    "patches.rvp",
                    "arm64-v8a",
                    version_candidates=candidates,
                )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()

    def test_attempt_timeout_moves_to_next_candidate(self) -> None:
        calls: list[str] = []

        def resolver(candidate, app_name, config):
            calls.append(candidate.name)
            if candidate.name == "1.0":
                time.sleep(5)  # stalled provider: must be abandoned
            return "https://example.invalid/budget.apk"

        provider_module = mock.Mock()
        provider_module.get_download_link_for_candidate = resolver
        candidates = [VersionCandidate(name="1.0"), VersionCandidate(name="2.0")]

        start = time.monotonic()
        result = self._run_platform(
            provider_module,
            candidates,
            DOWNLOAD_PROVIDER_TIMEOUT="0.5",
            DOWNLOAD_TOTAL_TIMEOUT="60",
        )
        elapsed = time.monotonic() - start

        self.assertEqual(result.filepath, Path("budget.apk"))
        self.assertEqual(result.version, "2.0")
        self.assertEqual(calls, ["1.0", "2.0"])
        self.assertLess(elapsed, 4.0)

    def test_chain_budget_skips_remaining_candidates(self) -> None:
        calls: list[str] = []

        def resolver(candidate, app_name, config):
            calls.append(candidate.name)
            time.sleep(0.4)
            raise ValueError("no link")

        provider_module = mock.Mock()
        provider_module.get_download_link_for_candidate = resolver
        candidates = [
            VersionCandidate(name="1.0"),
            VersionCandidate(name="2.0"),
            VersionCandidate(name="3.0"),
            VersionCandidate(name="4.0"),
        ]

        # The progress watcher polls every 0.5s by default, which
        # quantizes each 0.4s attempt to ~0.5s and eats the slack;
        # poll faster so attempt durations track the sleep.
        with mock.patch.object(downloader, "_PROGRESS_POLL_SECONDS", 0.05):
            result = self._run_platform(
                provider_module,
                candidates,
                DOWNLOAD_PROVIDER_TIMEOUT="0",
                DOWNLOAD_TOTAL_TIMEOUT="1.44",
            )

        self.assertIsNone(result.filepath)
        # Three 0.4s attempts fit the 1.44s chain budget (an attempt
        # starts only with >=0.25s remaining, i.e. elapsed < 1.19s);
        # the fourth is skipped. The earlier 1.0s/3-candidate shape
        # left only 0.35s of scheduling slack before the second
        # attempt and flaked under CI load (2026-12-12).
        self.assertEqual(calls, ["1.0", "2.0", "3.0"])
        self.assertIn("chain budget exhausted", result.reason or "")

    def test_attempt_durations_recorded_in_reason(self) -> None:
        def resolver(candidate, app_name, config):
            raise ValueError("boom")

        provider_module = mock.Mock()
        provider_module.get_download_link_for_candidate = resolver
        candidates = [VersionCandidate(name="1.0"), VersionCandidate(name="2.0")]

        with mock.patch.dict(os.environ):
            _clear_budget_env()
            result = self._run_platform(provider_module, candidates)

        self.assertIsNone(result.filepath)
        reason = result.reason or ""
        self.assertIn("exhausted 2 compatible version candidate(s) in ", reason)
        # Each failed attempt carries its measured duration.
        self.assertEqual(len(re.findall(r"\(\d+\.\ds\)", reason)), 2)
        self.assertIn("ValueError: boom", reason)

    def test_success_path_unchanged_when_budgets_disabled(self) -> None:
        provider_module = mock.Mock()
        provider_module.get_download_link_for_candidate.return_value = (
            "https://example.invalid/budget.apk"
        )
        candidates = [VersionCandidate(name="3.1")]

        result = self._run_platform(
            provider_module,
            candidates,
            DOWNLOAD_PROVIDER_TIMEOUT="0",
            DOWNLOAD_TOTAL_TIMEOUT="0",
        )

        self.assertEqual(result.filepath, Path("budget.apk"))
        self.assertEqual(result.version, "3.1")
        self.assertIsNone(result.reason)


class ProgressTimeoutTests(unittest.TestCase):
    """download_platform attempts run under a progress budget: progress
    resets the window, a stall (or no payload at all) abandons it."""

    def test_progressing_attempt_runs_past_the_flat_window(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = root / "app.apk.part"

            def progressing() -> str:
                for _ in range(8):
                    with payload.open("ab") as handle:
                        handle.write(b"x" * 1024)
                    time.sleep(0.25)
                return "done"

            start = time.monotonic()
            result = downloader._call_with_progress_timeout(
                progressing, 0.6, "progressing", progress_dir=root
            )
            elapsed = time.monotonic() - start
        self.assertEqual(result, "done")
        # 8 * 0.25s of steady progress completes despite the 0.6s window.
        self.assertGreater(elapsed, 1.5)

    def test_stalled_attempt_is_abandoned(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.apk.part").write_bytes(b"partial")
            start = time.monotonic()
            with self.assertRaises(TimeoutError) as caught:
                downloader._call_with_progress_timeout(
                    lambda: time.sleep(5), 0.5, "stalled", progress_dir=root
                )
            elapsed = time.monotonic() - start
        self.assertLess(elapsed, 3.0)
        self.assertIn("no download progress", str(caught.exception))

    def test_attempt_exception_is_reraised(self) -> None:
        import tempfile

        def boom() -> None:
            raise ValueError("nope")

        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                downloader._call_with_progress_timeout(
                    boom, 5.0, "boom", progress_dir=Path(directory)
                )

    def test_platform_candidates_use_the_progress_budget(self) -> None:
        provider_module = mock.Mock()
        provider_module.get_download_link_for_candidate.return_value = (
            "https://example.invalid/budget.apk"
        )
        seen: list[str] = []
        real = downloader._call_with_progress_timeout

        def spy(fn, timeout, what, progress_dir=None):
            seen.append(what)
            return real(fn, timeout, what, progress_dir)

        with mock.patch.object(
            downloader, "_call_with_progress_timeout", spy
        ):
            result = self._run_platform_dispatch(provider_module)
        self.assertEqual(result.version, "3.1")
        self.assertEqual(len(seen), 1)

    def _run_platform_dispatch(self, provider_module):
        patches = _platform_patches(provider_module)
        with _env(DOWNLOAD_PROVIDER_TIMEOUT="30", DOWNLOAD_TOTAL_TIMEOUT="60"):
            for patcher in patches:
                patcher.start()
            try:
                return downloader.download_platform(
                    "budget-app",
                    "apkpure",
                    "cli.jar",
                    "patches.rvp",
                    "arm64-v8a",
                    version_candidates=[VersionCandidate(name="3.1")],
                )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()


class FallbackChainBudgetTests(unittest.TestCase):
    def test_attempt_timeout_falls_through_to_next_tool(self) -> None:
        def stalled(package, version, output_dir, arch=None):
            time.sleep(5)
            raise AssertionError("must have been abandoned")

        with (
            _env(DOWNLOAD_PROVIDER_TIMEOUT="0.5", DOWNLOAD_TOTAL_TIMEOUT="60"),
            mock.patch(
                "src.downloader.download_with_justapk", side_effect=stalled
            ),
            mock.patch(
                "src.downloader.download_with_apkeep",
                return_value=Path("apkeep.apk"),
            ),
        ):
            start = time.monotonic()
            result = downloader.download_with_fallback_chain(
                "com.example.budget", "1.0", Path(".")
            )
            elapsed = time.monotonic() - start

        self.assertEqual(result, Path("apkeep.apk"))
        self.assertLess(elapsed, 4.0)

    def test_error_summary_carries_durations(self) -> None:
        def fail(*args, **kwargs):
            raise ValueError("broken")

        with (
            mock.patch.dict(os.environ),
            mock.patch("src.downloader.download_with_justapk", side_effect=fail),
            mock.patch("src.downloader.download_with_apkeep", side_effect=fail),
            mock.patch(
                "src.downloader.download_from_fdroid_archive", side_effect=fail
            ),
        ):
            _clear_budget_env()
            with self.assertRaises(RuntimeError) as caught:
                downloader.download_with_fallback_chain(
                    "com.example.budget", "1.0", Path(".")
                )

        message = str(caught.exception)
        for provider in ("justapk", "apkeep", "fdroid-archive"):
            self.assertIn(provider, message)
        self.assertEqual(len(re.findall(r"\(\d+\.\ds\)", message)), 3)


class _SeamResponse:
    """Response stub for the requests seam (utils.cf_aware_get)."""

    def __init__(self, body: bytes, iter_content) -> None:
        self._body = body
        self.status_code = 200
        self.url = "https://example.invalid/budget.apk"
        self.headers = {"content-length": str(len(body))}
        self._iter_content = iter_content

    def raise_for_status(self) -> None:
        pass

    def iter_content(self, chunk_size: int):
        yield from self._iter_content(chunk_size)

    def close(self) -> None:
        pass


class RealDownloadResourceBudgetTests(unittest.TestCase):
    """C3: exercise the REAL download_resource under the progress
    budget, with the source modelled at the requests seam -- the
    platform tests above stub download_resource itself out, so the
    interaction between streaming and the stall detector was never
    covered."""

    def setUp(self) -> None:
        # HQ-H-04: the ETA projection now derives its limit from the
        # run budget, so a deadline leaked by an earlier test module
        # (test_download_apks anchors one and does not reset it)
        # would silently widen these tests' ETA limits.  Isolate.
        run_budget.reset_download_run()

    def tearDown(self) -> None:
        run_budget.reset_download_run()

    def _download(self, root: Path):
        return downloader.download_resource(
            "https://example.invalid/budget.apk",
            name=str(root / "budget.apk"),
            validate_apk=False,
        )

    def test_real_download_with_no_payload_at_all_times_out(self) -> None:
        import tempfile

        body = b"x" * 64

        def stalled(chunk_size: int):
            time.sleep(3)
            yield body

        response = _SeamResponse(body, stalled)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch(
                "src.downloader.utils.cf_aware_get", return_value=response
            ):
                start = time.monotonic()
                with self.assertRaises(TimeoutError):
                    downloader._call_with_progress_timeout(
                        lambda: self._download(root),
                        1.0,
                        "real-stalled",
                        progress_dir=root,
                    )
                self.assertLess(time.monotonic() - start, 2.5)

    def test_slow_trickle_must_eventually_trip_the_stall_budget(self) -> None:
        # HANDOFF (RC-C/C3 fail-open): a source that delivers bytes
        # slower than any usable rate -- but never fully stops -- is
        # treated by _progress_snapshot as "making progress" on every
        # poll, so the stall window resets forever and the budget
        # never fires. The correct contract is that progress this
        # slow over a long window trips the stall/budget error.
        import tempfile

        # The body and chunking are sized so payload actually lands
        # on disk steadily: production writes through a buffered file
        # object, so sub-buffer trickles would be invisible to the
        # snapshot no matter what. 4 KiB every 0.1s flushes ~8 KiB to
        # disk every ~0.2s -- far slower than any usable transfer,
        # yet a disk change inside every 1.0s stall window.
        # AO2-SRC-01: the total is 512 KiB (not 128 KiB) so the
        # trickle is genuinely too slow for the ETA budget under the
        # corrected first-byte rate clock: at 128 KiB the projected
        # remaining time fits the budget and the projection correctly
        # does not trip.
        body = bytes(512 * 1024)

        def trickle(chunk_size: int):
            for offset in range(0, len(body), 4096):
                yield body[offset : offset + 4096]
                time.sleep(0.1)

        response = _SeamResponse(body, trickle)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch(
                "src.downloader.utils.cf_aware_get", return_value=response
            ):
                with self.assertRaises(TimeoutError):
                    downloader._call_with_progress_timeout(
                        lambda: self._download(root),
                        1.0,
                        "real-trickle",
                        progress_dir=root,
                    )

    def test_unrelated_tree_churn_must_not_mask_a_stalled_download(
        self,
    ) -> None:
        # HANDOFF (RC-C/C3): _progress_snapshot counts ANY file change
        # in the shared tree as payload progress. Here the download
        # itself delivers nothing for seconds while an unrelated file
        # in the same tree keeps changing; production mistakes the
        # churn for progress and the stall is never detected. The
        # correct contract is that the stall is detected despite the
        # unrelated churn.
        import tempfile
        import threading

        body = b"y" * 64

        def stalled(chunk_size: int):
            time.sleep(3)
            yield body

        response = _SeamResponse(body, stalled)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stop = threading.Event()

            def churn() -> None:
                unrelated = root / "unrelated.tmp"
                while not stop.is_set():
                    with unrelated.open("ab") as handle:
                        handle.write(b"churn")
                    time.sleep(0.1)

            churner = threading.Thread(target=churn, daemon=True)
            churner.start()
            try:
                with mock.patch(
                    "src.downloader.utils.cf_aware_get",
                    return_value=response,
                ):
                    with self.assertRaises(TimeoutError):
                        downloader._call_with_progress_timeout(
                            lambda: self._download(root),
                            1.0,
                            "real-churn-masked",
                            progress_dir=root,
                        )
            finally:
                stop.set()
                churner.join(timeout=2)


    def test_healthy_download_with_slow_first_byte_is_not_killed(self) -> None:
        # AO2-SRC-01: the ETA projection measured the rate from the call
        # start, so a healthy download with ~1 s first-byte latency was
        # killed although its true ETA fit the budget. The rate clock
        # must start at the first byte.
        import json
        import tempfile

        total = 200_000

        def healthy(root: Path) -> str:
            time.sleep(1.0)  # link resolution / first-byte latency
            part = root / "slow.apk.part"
            (root / "slow.apk.part.meta.json").write_text(
                json.dumps({"total_size": total}), encoding="utf-8"
            )
            with part.open("wb") as handle:
                written = 0
                while written < total:
                    chunk = b"x" * 20_000
                    handle.write(chunk)
                    handle.flush()
                    written += len(chunk)
                    time.sleep(0.1)
            return "done"

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(
                downloader._call_with_progress_timeout(
                    lambda: healthy(root),
                    2.0,
                    "slow-first-byte",
                    progress_dir=root,
                ),
                "done",
            )

    def test_zero_byte_part_known_for_a_window_trips_the_projection(
        self,
    ) -> None:
        # AO2-SRC-01 (reconciled with C3): a part with a negotiated
        # total that produces zero bytes for a full observation window
        # is a genuine zero rate and must trip. Exempting zero-byte
        # parts indefinitely would re-open the churn-masked stall the
        # projection exists to catch; only the latency BEFORE the part
        # appears (link resolution, before headers) is excluded.
        import json
        import tempfile

        total = 100_000

        def delayed(root: Path) -> str:
            part = root / "late.apk.part"
            (root / "late.apk.part.meta.json").write_text(
                json.dumps({"total_size": total}), encoding="utf-8"
            )
            part.write_bytes(b"")  # created, zero bytes so far
            time.sleep(3.0)  # no bytes for far longer than the window
            return "done"

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                downloader._call_with_progress_timeout(
                    lambda: delayed(root),
                    1.0,
                    "zero-byte-part",
                    progress_dir=root,
                )
            self.assertLess(time.monotonic() - start, 2.5)


if __name__ == "__main__":
    unittest.main()
