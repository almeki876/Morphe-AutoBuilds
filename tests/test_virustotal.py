from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.virustotal import (
    API_BASE,
    MAX_UPLOAD_SIZE,
    SMALL_UPLOAD_LIMIT,
    HashLookup,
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

    def test_stale_clean_hash_is_not_reanalyzed(self):
        old_date = int(time.time()) - 91 * 86400
        client = FakeClient(
            [clean_report(old_date)],
            max_analysis_age_days=90,
        )

        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            analysis_id, stats, engines, method, date, reanalyzed = client.start_analysis(
                Path(stream.name), "c" * 64
            )

        self.assertIsNone(analysis_id)
        self.assertEqual(stats["malicious"], 0)
        self.assertEqual(engines, {})
        self.assertEqual(method, "hash lookup")
        self.assertFalse(reanalyzed)
        self.assertEqual(date, old_date)
        self.assertEqual([call[0] for call in client.calls], ["GET"])

    def test_timeout_can_fall_back_to_old_result(self):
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
                result = client.scan(Path(stream.name))

        self.assertEqual(result.method, "stale fallback")
        self.assertFalse(result.reanalyzed)
        self.assertEqual(result.malicious, 1)
        self.assertEqual(result.verdict, "clean")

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
    malicious-only).  Production rule: reanalyze only when malicious > 0
    AND (date missing OR age strictly greater than max_age)."""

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

    def test_suspicious_only_old_result_is_not_reanalyzed(self) -> None:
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
        client = FakeClient([payload], max_analysis_age_days=90)
        analysis_id, _s, _e, method, _d, reanalyzed = self._start(client, payload)
        self.assertIsNone(analysis_id)
        self.assertEqual(method, "hash lookup")
        self.assertFalse(reanalyzed)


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


if __name__ == "__main__":
    unittest.main()
