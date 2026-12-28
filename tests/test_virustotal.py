from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.virustotal_report import parse_cache_entry
from scripts.virustotal import (
    API_BASE,
    MAX_UPLOAD_SIZE,
    SMALL_UPLOAD_LIMIT,
    HashLookup,
    VirusTotalAnalysisTimeout,
    VirusTotalClient,
    VirusTotalError,
)


class FakeResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload
        self.headers: dict[str, str] = {}
        self.text = ""

    def json(self) -> dict:
        return self._payload


class FakeClient(VirusTotalClient):
    def __init__(self, responses: list[FakeResponse], **kwargs):
        kwargs.setdefault("analysis_timeout", 120)
        kwargs.setdefault("initial_poll_delay", 0)
        super().__init__(
            "test-key", request_interval=0, poll_interval=0, max_retries=0, **kwargs
        )
        self.responses = iter(responses)
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, url: str, **kwargs):
        self.calls.append((method, url))
        return next(self.responses)


def report(last_analysis_date: int) -> FakeResponse:
    return FakeResponse(
        200,
        {
            "data": {
                "attributes": {
                    "last_analysis_date": last_analysis_date,
                    "last_analysis_stats": {"malicious": 1, "undetected": 10},
                    "last_analysis_results": {
                        "MaxSecure": {"category": "malicious", "result": "old"}
                    },
                }
            }
        },
    )


def clean_report(last_analysis_date: int | None) -> FakeResponse:
    attributes = {
        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "undetected": 11},
        "last_analysis_results": {},
    }
    if last_analysis_date is not None:
        attributes["last_analysis_date"] = last_analysis_date
    return FakeResponse(200, {"data": {"attributes": attributes}})


class VirusTotalTests(unittest.TestCase):
    def test_hash_lookup_defers_unknown_file_upload(self):
        client = FakeClient(
            [
                FakeResponse(404, {}),
                FakeResponse(200, {"data": {"id": "analysis-upload"}}),
                FakeResponse(
                    200,
                    {
                        "data": {
                            "attributes": {
                                "status": "completed",
                                "date": int(time.time()),
                                "stats": {"malicious": 0, "undetected": 11},
                                "results": {},
                            }
                        }
                    },
                ),
            ]
        )

        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            lookup = client.lookup_hash(Path(stream.name), "d" * 64)
            self.assertEqual(lookup.method, "uploaded")
            self.assertEqual([call[0] for call in client.calls], ["GET"])

            result = client.scan_lookup(Path(stream.name), lookup)

        self.assertEqual(result.method, "uploaded")
        self.assertEqual(
            [call[0] for call in client.calls], ["GET", "POST", "GET"]
        )

    def test_known_hash_lookup_does_not_enter_upload_phase(self):
        client = FakeClient([clean_report(int(time.time()))])

        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            lookup = client.lookup_hash(Path(stream.name), "e" * 64)
            result = client.scan_lookup(Path(stream.name), lookup)

        self.assertEqual(result.method, "hash lookup")
        self.assertEqual([call[0] for call in client.calls], ["GET"])

    def test_stale_hash_queues_reanalysis_and_uses_completed_results(self):
        old_date = int(time.time()) - 91 * 86400
        client = FakeClient(
            [
                report(old_date),
                FakeResponse(200, {"data": {"id": "analysis-1"}}),
                FakeResponse(
                    200,
                    {
                        "data": {
                            "attributes": {
                                "status": "completed",
                                "date": int(time.time()),
                                "stats": {"malicious": 0, "undetected": 11},
                                "results": {},
                            }
                        }
                    },
                ),
            ],
            max_analysis_age_days=90,
        )

        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            analysis_id, stats, engines, method, date, reanalyzed = client.start_analysis(
                Path(stream.name), "a" * 64
            )
            completed_stats, completed_engines, completed_date = client.wait_for_analysis(
                analysis_id or "", "test.apk"
            )

        self.assertEqual(analysis_id, "analysis-1")
        self.assertEqual(stats["malicious"], 1)
        self.assertEqual(engines["MaxSecure"]["category"], "malicious")
        self.assertEqual(method, "reanalyzed")
        self.assertEqual(date, old_date)
        self.assertTrue(reanalyzed)
        self.assertEqual(completed_stats["malicious"], 0)
        self.assertEqual(completed_engines, {})
        self.assertIsInstance(completed_date, int)
        self.assertEqual([call[0] for call in client.calls], ["GET", "POST", "GET"])

    def test_stale_clean_hash_is_reanalyzed(self):
        # C5-01: the expiry applies uniformly — a stale CLEAN verdict
        # expires exactly like a stale malicious one.  The old
        # verdict-conditional rule let a stale "clean" be trusted
        # forever while only detections were refreshed.
        old_date = int(time.time()) - 91 * 86400
        client = FakeClient(
            [
                clean_report(old_date),
                FakeResponse(200, {"data": {"id": "analysis-clean"}}),
            ],
            max_analysis_age_days=90,
        )

        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            analysis_id, stats, engines, method, date, reanalyzed = client.start_analysis(
                Path(stream.name), "c" * 64
            )

        self.assertEqual(analysis_id, "analysis-clean")
        self.assertEqual(stats["malicious"], 0)
        self.assertEqual(engines, {})
        self.assertEqual(method, "reanalyzed")
        self.assertTrue(reanalyzed)
        self.assertEqual(date, old_date)
        self.assertEqual([call[0] for call in client.calls], ["GET", "POST"])

    def test_timeout_cannot_fall_back_to_old_result(self):
        # Audit D2: the "stale fallback" deterministically republished
        # an expired verdict when reanalysis timed out.  It was
        # removed: a timed-out reanalysis of a stale entry is a scan
        # FAILURE (fail closed), never the old verdict.
        client = FakeClient(
            [
                report(int(time.time()) - 91 * 86400),
                FakeResponse(200, {"data": {"id": "analysis-2"}}),
            ],
            max_analysis_age_days=90,
            analysis_timeout=0,
        )
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            with patch("scripts.virustotal.sha256_file", return_value="b" * 64):
                with self.assertRaises(VirusTotalError):
                    client.scan(Path(stream.name))

    def test_adaptive_rate_limiter_speeds_up_only_after_success_window(self):
        client = VirusTotalClient(
            "test-key",
            request_interval=8,
            min_request_interval=2,
            rate_success_window=2,
            poll_interval=0,
            initial_poll_delay=0,
            analysis_timeout=1,
            max_retries=0,
        )
        self.assertEqual(client.current_request_interval, 8)
        client._observe_success()
        self.assertEqual(client.current_request_interval, 8)
        client._observe_success()
        self.assertAlmostEqual(client.current_request_interval, 6.4)

    def test_adaptive_rate_limiter_backs_off_immediately_on_429(self):
        client = VirusTotalClient(
            "test-key",
            request_interval=8,
            min_request_interval=2,
            rate_success_window=1,
            poll_interval=0,
            initial_poll_delay=0,
            analysis_timeout=1,
            max_retries=0,
        )
        client._observe_success()
        self.assertAlmostEqual(client.current_request_interval, 6.4)
        client._observe_rate_limit(20)
        self.assertEqual(client.current_request_interval, 20)


def _sparse_apk(root: Path, size: int, name: str = "big.apk") -> Path:
    path = root / name
    with path.open("wb") as stream:
        stream.truncate(size)
    return path


def _completed_analysis() -> FakeResponse:
    return FakeResponse(
        200,
        {
            "data": {
                "attributes": {
                    "status": "completed",
                    "date": int(time.time()),
                    "stats": {"malicious": 0, "undetected": 11},
                    "results": {},
                }
            }
        },
    )


class LargeUploadUrlTests(unittest.TestCase):
    """RC-D D1: the >32 MiB upload-URL path is the normal path for real
    (~200 MB) APKs, but every old fixture was 0-14 bytes, so only the
    small-file direct POST was ever exercised."""

    def test_large_file_uploads_via_upload_url(self) -> None:
        upload_url = "https://upload.virustotal.com/upload/abc123"
        client = FakeClient(
            [
                FakeResponse(404, {}),
                FakeResponse(200, {"data": upload_url}),
                FakeResponse(200, {"data": {"id": "analysis-big"}}),
                _completed_analysis(),
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            path = _sparse_apk(Path(directory), SMALL_UPLOAD_LIMIT + 1)
            lookup = client.lookup_hash(path, "f" * 64)
            result = client.scan_lookup(path, lookup)

        self.assertEqual(result.method, "uploaded")
        self.assertEqual(result.size, SMALL_UPLOAD_LIMIT + 1)
        self.assertEqual(
            client.calls,
            [
                ("GET", f"{API_BASE}/files/{'f' * 64}"),
                ("GET", f"{API_BASE}/files/upload_url"),
                ("POST", upload_url),
                ("GET", f"{API_BASE}/analyses/analysis-big"),
            ],
        )

    def test_large_file_rejects_invalid_upload_url(self) -> None:
        client = FakeClient(
            [FakeResponse(404, {}), FakeResponse(200, {"data": "not-a-url"})]
        )
        with tempfile.TemporaryDirectory() as directory:
            path = _sparse_apk(Path(directory), SMALL_UPLOAD_LIMIT + 1)
            lookup = client.lookup_hash(path, "f" * 64)
            with self.assertRaises(VirusTotalError):
                client.scan_lookup(path, lookup)
        # The upload must never be attempted against a bogus URL.
        self.assertEqual([method for method, _ in client.calls], ["GET", "GET"])

    def test_oversize_file_rejected_before_any_request(self) -> None:
        client = FakeClient([])
        with tempfile.TemporaryDirectory() as directory:
            path = _sparse_apk(Path(directory), MAX_UPLOAD_SIZE + 1)
            lookup = HashLookup("f" * 64, None, {}, {}, "uploaded", None, False)
            with self.assertRaises(VirusTotalError):
                client.prepare_lookup(path, lookup)
        self.assertEqual(client.calls, [])


class StalenessBoundaryTests(unittest.TestCase):
    """RC-D D3: staleness was tested only at extremes (now vs 91 days,
    malicious-only).  Production rule (C5-01): reanalyze when the date
    is missing OR the age is strictly greater than max_age, regardless
    of the stored verdict — clean verdicts expire too."""

    def _start(self, client: FakeClient, payload: FakeResponse):
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            return client.start_analysis(Path(stream.name), "a" * 64)

    def test_malicious_exactly_at_max_age_is_not_stale(self) -> None:
        # Freeze the clock: the boundary (age == max_age, strict >) is
        # otherwise racy by the milliseconds the test itself consumes.
        now = 1_800_000_000
        date = now - 90 * 86400
        client = FakeClient([report(date)], max_analysis_age_days=90)
        with patch("scripts.virustotal.time.time", return_value=now):
            analysis_id, _s, _e, method, _d, reanalyzed = self._start(
                client, report(date)
            )
        self.assertIsNone(analysis_id)
        self.assertEqual(method, "hash lookup")
        self.assertFalse(reanalyzed)
        self.assertEqual([c[0] for c in client.calls], ["GET"])

    def test_malicious_one_second_past_max_age_is_stale(self) -> None:
        now = 1_800_000_000
        date = now - 90 * 86400 - 1
        client = FakeClient(
            [report(date), FakeResponse(200, {"data": {"id": "re-1"}})],
            max_analysis_age_days=90,
        )
        with patch("scripts.virustotal.time.time", return_value=now):
            analysis_id, _s, _e, method, _d, reanalyzed = self._start(
                client, report(date)
            )
        self.assertEqual(analysis_id, "re-1")
        self.assertEqual(method, "reanalyzed")
        self.assertTrue(reanalyzed)
        self.assertEqual([c[0] for c in client.calls], ["GET", "POST"])

    def test_malicious_missing_date_is_stale(self) -> None:
        payload = report(int(time.time()))
        del payload._payload["data"]["attributes"]["last_analysis_date"]
        client = FakeClient(
            [payload, FakeResponse(200, {"data": {"id": "re-2"}})],
            max_analysis_age_days=90,
        )
        analysis_id, _s, _e, method, _d, reanalyzed = self._start(client, payload)
        self.assertEqual(analysis_id, "re-2")
        self.assertTrue(reanalyzed)

    def test_suspicious_only_old_result_is_reanalyzed(self) -> None:
        # C5-01: suspicious-only results expire under the same rule.
        old = int(time.time()) - 91 * 86400
        payload = FakeResponse(
            200,
            {
                "data": {
                    "attributes": {
                        "last_analysis_date": old,
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 3,
                            "undetected": 8,
                        },
                        "last_analysis_results": {},
                    }
                }
            },
        )
        client = FakeClient(
            [payload, FakeResponse(200, {"data": {"id": "re-3"}})],
            max_analysis_age_days=90,
        )
        analysis_id, _s, _e, method, _d, reanalyzed = self._start(client, payload)
        self.assertEqual(analysis_id, "re-3")
        self.assertEqual(method, "reanalyzed")
        self.assertTrue(reanalyzed)

    def test_clean_exactly_at_max_age_is_not_stale(self) -> None:
        now = 1_800_000_000
        date = now - 90 * 86400
        client = FakeClient([clean_report(date)], max_analysis_age_days=90)
        with patch("scripts.virustotal.time.time", return_value=now):
            analysis_id, _s, _e, method, _d, reanalyzed = self._start(
                client, clean_report(date)
            )
        self.assertIsNone(analysis_id)
        self.assertEqual(method, "hash lookup")
        self.assertFalse(reanalyzed)
        self.assertEqual([c[0] for c in client.calls], ["GET"])

    def test_clean_one_second_past_max_age_is_stale(self) -> None:
        now = 1_800_000_000
        date = now - 90 * 86400 - 1
        client = FakeClient(
            [clean_report(date), FakeResponse(200, {"data": {"id": "re-4"}})],
            max_analysis_age_days=90,
        )
        with patch("scripts.virustotal.time.time", return_value=now):
            analysis_id, _s, _e, method, _d, reanalyzed = self._start(
                client, clean_report(date)
            )
        self.assertEqual(analysis_id, "re-4")
        self.assertEqual(method, "reanalyzed")
        self.assertTrue(reanalyzed)
        self.assertEqual([c[0] for c in client.calls], ["GET", "POST"])

    def test_clean_missing_date_is_stale(self) -> None:
        client = FakeClient(
            [clean_report(None), FakeResponse(200, {"data": {"id": "re-5"}})],
            max_analysis_age_days=90,
        )
        analysis_id, _s, _e, method, _d, reanalyzed = self._start(
            client, clean_report(None)
        )
        self.assertEqual(analysis_id, "re-5")
        self.assertEqual(method, "reanalyzed")
        self.assertTrue(reanalyzed)


def unsafe_report(last_analysis_date: int) -> FakeResponse:
    # Single non-tolerated detection (Swift Backup / Huorong shape):
    # verdict derives "unsafe", never clean-tolerated.
    return FakeResponse(
        200,
        {
            "data": {
                "attributes": {
                    "last_analysis_date": last_analysis_date,
                    "last_analysis_stats": {
                        "malicious": 1, "suspicious": 0,
                        "harmless": 0, "undetected": 60,
                    },
                    "last_analysis_results": {
                        "Huorong": {"category": "malicious",
                                    "result": "Trojan.Generic"},
                    },
                }
            }
        },
    )


class UnsafeFreshnessTests(unittest.TestCase):
    """2026-12-28 (Swift Backup): an unsafe verdict reused from
    cache/record hid a possible vendor retraction, even under a
    1-day expiry cap.  Unsafe is never reused: every scan makes
    a fresh query/re-analysis; clean keeps 90 days;
    still-unsafe after re-analysis stays withheld (verdict
    "unsafe" is not a passing verdict).  No engine is newly
    tolerated."""

    def test_malicious_2_days_old_is_reanalyzed(self) -> None:
        old = int(time.time()) - 2 * 86400
        client = FakeClient(
            [unsafe_report(old),
             FakeResponse(200, {"data": {"id": "re-unsafe"}})],
            max_analysis_age_days=90,
        )
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            lookup = client.lookup_hash(Path(stream.name), "a" * 64)
            prepared = client.prepare_lookup(Path(stream.name), lookup)
        self.assertEqual(lookup.method, "reanalyzed")
        self.assertTrue(lookup.reanalyzed)
        self.assertEqual(prepared.analysis_id, "re-unsafe")
        self.assertEqual([c[0] for c in client.calls], ["GET", "POST"])

    def test_malicious_12_hours_old_is_reanalyzed(self) -> None:
        # Even a 12-hour-old unsafe record is never reused: the
        # lookup must re-upload for a fresh analysis (GET + POST),
        # so a retraction is noticed on this scan, not at expiry.
        recent = int(time.time()) - 12 * 3600
        client = FakeClient(
            [unsafe_report(recent),
             FakeResponse(200, {"data": {"id": "re-recent"}})],
            max_analysis_age_days=90,
        )
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            lookup = client.lookup_hash(Path(stream.name), "b" * 64)
            prepared = client.prepare_lookup(Path(stream.name), lookup)
        self.assertEqual(lookup.method, "reanalyzed")
        self.assertTrue(lookup.reanalyzed)
        self.assertEqual(prepared.analysis_id, "re-recent")
        self.assertEqual([c[0] for c in client.calls], ["GET", "POST"])

    def test_persistent_cache_drops_unsafe_however_recent(self) -> None:
        # The persistent hash cache must never serve an unsafe
        # verdict: dropping it forces a fresh lookup/re-analysis
        # instead of reusing a possibly-retracted detection.
        # Clean entries keep the 90-day window.
        now = time.time()
        sha = "f" * 64

        def entry(verdict: str, age_days: float) -> dict:
            malicious = 1 if verdict == "unsafe" else 0
            return {
                "file": "swift-backup.apk", "sha256": sha, "size": 1,
                "analysis_id": "",
                "malicious": malicious, "suspicious": 0,
                "harmless": 0, "undetected": 60, "timeout": 0,
                "failure": 0, "unsupported": 0, "verdict": verdict,
                "method": "hash lookup",
                "engines": (
                    {"Huorong": {"category": "malicious",
                                 "result": "Trojan.Generic"}}
                    if malicious else {}
                ),
                "permalink": f"https://www.virustotal.com/gui/file/{sha}",
                "last_analysis_date": int(now - age_days * 86400),
                "reanalyzed": False,
            }

        max_age = 90 * 86400
        self.assertIsNone(parse_cache_entry(
            sha, entry("unsafe", 2), now=now, max_age_seconds=max_age))
        self.assertIsNone(parse_cache_entry(
            sha, entry("unsafe", 0.5), now=now, max_age_seconds=max_age))
        self.assertIsNone(parse_cache_entry(
            sha, entry("unsafe", 0), now=now, max_age_seconds=max_age))
        self.assertIsNotNone(parse_cache_entry(
            sha, entry("clean", 30), now=now, max_age_seconds=max_age))

    def test_clean_30_days_old_is_reused(self) -> None:
        old = int(time.time()) - 30 * 86400
        client = FakeClient(
            [clean_report(old)], max_analysis_age_days=90,
        )
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            result = client.scan_lookup(
                Path(stream.name),
                client.lookup_hash(Path(stream.name), "c" * 64),
            )
        self.assertEqual(result.method, "hash lookup")
        self.assertEqual(result.verdict, "clean")
        self.assertEqual([c[0] for c in client.calls], ["GET"])

    def test_reanalysis_still_malicious_stays_unsafe(self) -> None:
        old = int(time.time()) - 2 * 86400
        client = FakeClient(
            [
                unsafe_report(old),
                FakeResponse(200, {"data": {"id": "re-still"}}),
                FakeResponse(
                    200,
                    {
                        "data": {
                            "attributes": {
                                "status": "completed",
                                "date": int(time.time()),
                                "stats": {
                                    "malicious": 1, "suspicious": 0,
                                    "harmless": 0, "undetected": 60,
                                },
                                "results": {
                                    "Huorong": {
                                        "category": "malicious",
                                        "result": "Trojan.Generic",
                                    },
                                },
                            }
                        }
                    },
                ),
            ],
            max_analysis_age_days=90,
        )
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            result = client.scan_lookup(
                Path(stream.name),
                client.lookup_hash(Path(stream.name), "d" * 64),
            )
        self.assertTrue(result.reanalyzed)
        self.assertEqual(result.verdict, "unsafe")
        self.assertNotIn(result.verdict, ("clean", "clean-tolerated"))
        self.assertEqual(
            [c[0] for c in client.calls], ["GET", "POST", "GET"])

    def test_queued_verdict_must_be_newer_than_trigger(self) -> None:
        # 409 path: the unsafe record that triggered reanalysis
        # is not its own completion, however recent.  Only a
        # strictly newer record (or a clean retraction flip)
        # concludes the queued analysis.
        trigger = int(time.time()) - 3600
        client = FakeClient(
            [unsafe_report(trigger), unsafe_report(trigger + 60)],
            max_analysis_age_days=90,
        )
        stats, _engines, date = client.wait_for_file_verdict(
            "e" * 64, "swift-backup.apk", after_date=trigger
        )
        self.assertEqual(date, trigger + 60)
        self.assertEqual(stats.get("malicious"), 1)
        self.assertEqual([c[0] for c in client.calls], ["GET", "GET"])


class FullStatsShapeTests(unittest.TestCase):
    """RC-D D4: fixtures truncated last_analysis_stats to 2-3 fields and
    engines to {category, result}.  Real stats carry the full field set;
    production folds confirmed-timeout into timeout, maps
    type-unsupported, and raises when no engine completed a verdict."""

    def test_full_stats_fields_are_mapped(self) -> None:
        payload = FakeResponse(
            200,
            {
                "data": {
                    "attributes": {
                        "last_analysis_date": int(time.time()),
                        "last_analysis_stats": {
                            "harmless": 5,
                            "malicious": 0,
                            "suspicious": 0,
                            "undetected": 60,
                            "timeout": 2,
                            "confirmed-timeout": 3,
                            "failure": 1,
                            "type-unsupported": 4,
                        },
                        "last_analysis_results": {
                            "Kaspersky": {
                                "category": "undetected",
                                "result": None,
                                "method": "blacklist",
                                "engine_version": "22.0",
                                "engine_update": "20261201",
                            }
                        },
                    }
                }
            },
        )
        client = FakeClient([payload])
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            path = Path(stream.name)
            result = client.scan_lookup(path, client.lookup_hash(path, "e" * 64))
        self.assertEqual(result.harmless, 5)
        self.assertEqual(result.timeout, 5)  # 2 + 3 confirmed-timeout
        self.assertEqual(result.failure, 1)
        self.assertEqual(result.unsupported, 4)
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.engines["Kaspersky"]["method"], "blacklist")
        self.assertEqual(result.engines["Kaspersky"]["engine_version"], "22.0")

    def test_all_timeout_analysis_raises(self) -> None:
        payload = FakeResponse(
            200,
            {
                "data": {
                    "attributes": {
                        "last_analysis_date": int(time.time()),
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 0,
                            "undetected": 0,
                            "timeout": 60,
                        },
                        "last_analysis_results": {},
                    }
                }
            },
        )
        client = FakeClient([payload])
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            path = Path(stream.name)
            with self.assertRaises(VirusTotalError):
                client.scan_lookup(path, client.lookup_hash(path, "e" * 64))


class GlobalDeadlineTests(unittest.TestCase):
    """C5-08: the client honours a global scan deadline, and the
    adaptive rate limiter cannot push the request interval past a
    hard cap (one 429 used to be able to stall a job for ~27 hours).
    """

    def test_wait_for_analysis_past_global_deadline_makes_no_requests(self):
        import time as time_module

        client = FakeClient(
            [],
            global_deadline=time_module.monotonic() - 1,
        )
        with self.assertRaises(VirusTotalAnalysisTimeout):
            client.wait_for_analysis("analysis-1", "test.apk")
        self.assertEqual(client.calls, [])

    def test_wait_for_analysis_tolerates_not_found_until_visible(self):
        # 2026-12-11 live failure: a just-uploaded analysis answered
        # NotFoundError on poll and blocked the whole release.  A 404
        # is not-yet-visible, not a verdict; polling continues and
        # the deadline still fails closed.
        client = FakeClient(
            [
                FakeResponse(404, {"error": {"code": "NotFoundError"}}),
                FakeResponse(
                    200,
                    {
                        "data": {
                            "attributes": {
                                "status": "completed",
                                "date": int(time.time()),
                                "stats": {"malicious": 0, "undetected": 11},
                                "results": {},
                            }
                        }
                    },
                ),
            ]
        )
        stats, engines, date = client.wait_for_analysis("analysis-1", "test.apk")
        self.assertEqual(stats["malicious"], 0)
        self.assertEqual(len(client.calls), 2)

    def test_request_past_global_deadline_is_refused(self):
        import time as time_module

        # The real client's request() checks the deadline before any
        # session use, so no network is touched here.
        client = VirusTotalClient(
            "test-key",
            request_interval=0,
            poll_interval=0,
            max_retries=0,
            analysis_timeout=120,
            global_deadline=time_module.monotonic() - 1,
        )
        with self.assertRaises(VirusTotalError):
            client.request("GET", f"{API_BASE}/files/{'a' * 64}")

    def test_rate_limit_interval_is_capped(self):
        client = FakeClient([])
        client._observe_rate_limit(100000.0)
        self.assertEqual(client._current_request_interval, 600.0)


if __name__ == "__main__":
    unittest.main()
