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
        # Fresh rule: lookup_hash makes NO request (no hash-record
        # adoption); the upload starts in prepare_lookup.
        client = FakeClient(
            [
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
            self.assertEqual(client.calls, [])

            result = client.scan_lookup(Path(stream.name), lookup)

        self.assertEqual(result.method, "uploaded")
        self.assertTrue(result.analysis_id)
        self.assertEqual(
            [call[0] for call in client.calls], ["POST", "GET"]
        )

    def test_known_hash_still_uploads_fresh(self):
        # Fresh rule: even a hash VT already knows (clean record)
        # is uploaded again; the existing record is never adopted
        # and no lookup GET is spent.
        client = FakeClient([
            FakeResponse(200, {"data": {"id": "analysis-known"}}),
            _completed_analysis(),
        ])
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            lookup = client.lookup_hash(Path(stream.name), "e" * 64)
            result = client.scan_lookup(Path(stream.name), lookup)
        self.assertEqual(result.method, "uploaded")
        self.assertEqual(result.analysis_id, "analysis-known")
        self.assertEqual([call[0] for call in client.calls], ["POST", "GET"])

    def test_upload_starts_analysis_and_uses_completed_results(self):
        client = FakeClient([
            FakeResponse(200, {"data": {"id": "analysis-1"}}),
            _completed_analysis(),
        ])
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            analysis_id, stats, engines, method, date, reanalyzed = client.start_analysis(
                Path(stream.name), "a" * 64
            )
            completed_stats, completed_engines, completed_date = client.wait_for_analysis(
                analysis_id or "", "test.apk"
            )
        self.assertEqual(analysis_id, "analysis-1")
        self.assertEqual(stats, {})
        self.assertEqual(engines, {})
        self.assertEqual(method, "uploaded")
        self.assertIsNone(date)
        self.assertFalse(reanalyzed)
        self.assertEqual(completed_stats["malicious"], 0)
        self.assertEqual(completed_engines, {})
        self.assertIsInstance(completed_date, int)
        self.assertEqual([call[0] for call in client.calls], ["POST", "GET"])

    def test_timeout_cannot_fall_back_to_old_result(self):
        # Audit D2: the "stale fallback" deterministically republished
        # an expired verdict when reanalysis timed out.  It was
        # removed: a timed-out reanalysis of a stale entry is a scan
        # FAILURE (fail closed), never the old verdict.
        client = FakeClient(
            [FakeResponse(200, {"data": {"id": "analysis-2"}})],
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
                ("GET", f"{API_BASE}/files/upload_url"),
                ("POST", upload_url),
                ("GET", f"{API_BASE}/analyses/analysis-big"),
            ],
        )

    def test_large_file_rejects_invalid_upload_url(self) -> None:
        client = FakeClient(
            [FakeResponse(200, {"data": "not-a-url"})]
        )
        with tempfile.TemporaryDirectory() as directory:
            path = _sparse_apk(Path(directory), SMALL_UPLOAD_LIMIT + 1)
            lookup = client.lookup_hash(path, "f" * 64)
            with self.assertRaises(VirusTotalError):
                client.scan_lookup(path, lookup)
        # The upload must never be attempted against a bogus URL.
        self.assertEqual([method for method, _ in client.calls], ["GET"])

    def test_oversize_file_rejected_before_any_request(self) -> None:
        client = FakeClient([])
        with tempfile.TemporaryDirectory() as directory:
            path = _sparse_apk(Path(directory), MAX_UPLOAD_SIZE + 1)
            lookup = HashLookup("f" * 64, None, {}, {}, "uploaded", None, False)
            with self.assertRaises(VirusTotalError):
                client.prepare_lookup(path, lookup)
        self.assertEqual(client.calls, [])


def unsafe_report(last_analysis_date: int) -> FakeResponse:
    return FakeResponse(200, {"data": {"attributes": {
        "last_analysis_date": last_analysis_date,
        "last_analysis_stats": {"malicious": 1, "suspicious": 0,
                                "harmless": 0, "undetected": 60},
        "last_analysis_results": {
            "Huorong": {"category": "malicious",
                        "result": "Trojan.Generic"}},
    }}})


class FreshAlwaysUploadTests(unittest.TestCase):
    """Fresh rule (2027-01-01): no existing record is adopted at
    any age or verdict -- reuse limit is zero for clean and unsafe
    alike, and lookup_hash spends no GET.  Every scan uploads."""

    def test_every_age_and_verdict_uploads(self) -> None:
        for label in ("clean-now", "clean-30d", "clean-91d",
                      "unsafe-12h", "unsafe-91d", "missing-date"):
            with self.subTest(label=label):
                client = FakeClient(
                    [FakeResponse(200, {"data": {"id": f"up-{label}"}})])
                with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
                    analysis_id, _s, _e, method, _d, reanalyzed = (
                        client.start_analysis(Path(stream.name), "a" * 64))
                self.assertEqual(analysis_id, f"up-{label}")
                self.assertEqual(method, "uploaded")
                self.assertFalse(reanalyzed)
                self.assertEqual([c[0] for c in client.calls], ["POST"])

    def test_persistent_cache_drops_every_verdict(self) -> None:
        # parse_cache_entry never passes a verdict cache entry:
        # clean, tolerated, unsafe and unknown all drop, however
        # recent, forcing a fresh upload.
        now = time.time()
        sha = "f" * 64
        for verdict in ("clean", "clean-tolerated", "unsafe", "unknown"):
            entry = {
                "file": "app.apk", "sha256": sha, "size": 1,
                "analysis_id": "analysis-old",
                "malicious": 1 if verdict == "unsafe" else 0,
                "suspicious": 0, "harmless": 0, "undetected": 60,
                "timeout": 0, "failure": 0, "unsupported": 0,
                "verdict": verdict, "method": "uploaded",
                "engines": {}, "permalink": "https://example.invalid",
                "last_analysis_date": int(now), "reanalyzed": False,
            }
            self.assertIsNone(parse_cache_entry(
                sha, entry, now=now, max_age_seconds=90 * 86400), verdict)

    def test_upload_still_malicious_stays_unsafe(self) -> None:
        client = FakeClient([
            FakeResponse(200, {"data": {"id": "up-still"}}),
            FakeResponse(200, {"data": {"attributes": {
                "status": "completed", "date": int(time.time()),
                "stats": {"malicious": 1, "suspicious": 0,
                          "harmless": 0, "undetected": 60},
                "results": {"Huorong": {"category": "malicious",
                                        "result": "Trojan.Generic"}},
            }}}),
        ])
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            result = client.scan_lookup(
                Path(stream.name),
                client.lookup_hash(Path(stream.name), "d" * 64),
            )
        self.assertEqual(result.method, "uploaded")
        self.assertEqual(result.verdict, "unsafe")
        self.assertNotIn(result.verdict, ("clean", "clean-tolerated"))
        self.assertEqual([c[0] for c in client.calls], ["POST", "GET"])

    def test_queued_verdict_must_be_newer_than_trigger(self) -> None:
        # 409 path: the unsafe record that triggered reanalysis
        # is not its own completion, however recent.  Only a
        # strictly newer record concludes the queued analysis.
        trigger = int(time.time()) - 3600
        client = FakeClient(
            [unsafe_report(trigger), unsafe_report(trigger + 60)])
        stats, _engines, date = client.wait_for_file_verdict(
            "e" * 64, "swift-backup.apk", after_date=trigger
        )
        self.assertEqual(date, trigger + 60)
        self.assertEqual(stats.get("malicious"), 1)
        self.assertEqual([c[0] for c in client.calls], ["GET", "GET"])


class FullStatsShapeTests(unittest.TestCase):
    """RC-D D4: real completed-analysis stats carry the full field
    set; production folds confirmed-timeout into timeout, maps
    type-unsupported, and raises when no engine completed."""

    def _completed(self, stats, results):
        return FakeResponse(200, {"data": {"attributes": {
            "status": "completed", "date": int(time.time()),
            "stats": stats, "results": results,
        }}})

    def test_full_stats_fields_are_mapped(self) -> None:
        payload = self._completed(
            {"harmless": 5, "malicious": 0, "suspicious": 0,
             "undetected": 60, "timeout": 2, "confirmed-timeout": 3,
             "failure": 1, "type-unsupported": 4},
            {"Kaspersky": {"category": "undetected", "result": None,
                           "method": "blacklist",
                           "engine_version": "22.0",
                           "engine_update": "20261201"}},
        )
        client = FakeClient([
            FakeResponse(200, {"data": {"id": "up-full"}}), payload])
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            path = Path(stream.name)
            result = client.scan_lookup(path, client.lookup_hash(path, "e" * 64))
        self.assertEqual(result.harmless, 5)
        self.assertEqual(result.timeout, 5)
        self.assertEqual(result.failure, 1)
        self.assertEqual(result.unsupported, 4)
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.engines["Kaspersky"]["method"], "blacklist")

    def test_all_timeout_analysis_raises(self) -> None:
        payload = self._completed(
            {"malicious": 0, "suspicious": 0, "harmless": 0,
             "undetected": 0, "timeout": 60}, {})
        client = FakeClient([
            FakeResponse(200, {"data": {"id": "up-timeout"}}), payload])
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

    def test_poll_interval_backs_off(self):
        # Quota care: polling a queued analysis backs off instead
        # of hitting VT at a fixed short interval.
        queued = FakeResponse(200, {"data": {"attributes": {
            "status": "queued"}}})
        client = FakeClient([queued, queued, queued, _completed_analysis()])
        # FakeClient forces poll_interval=0; set it directly.
        client.poll_interval = 10
        delays = []
        with patch("scripts.virustotal.time.sleep",
                   side_effect=lambda s: delays.append(s)):
            client.wait_for_analysis("analysis-1", "test.apk")
        self.assertEqual(delays, [10, 15.0, 22.5])

    def test_rate_limit_interval_is_capped(self):
        client = FakeClient([])
        client._observe_rate_limit(100000.0)
        self.assertEqual(client._current_request_interval, 600.0)


if __name__ == "__main__":
    unittest.main()
