from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from dataclasses import asdict, replace as dc_replace

from scripts.scan_virustotal import (
    CACHE_VERSION,
    ScanTelemetry,
    _cache_payload,
    _load_cache,
    _parse_cache_payload,
    _restore_release_cache,
    _scan_all,
    _write_reports,
)
from scripts.virustotal import HashLookup, ScanResult


def result(name: str, sha256: str, method: str = "hash lookup") -> ScanResult:
    return ScanResult(
        file=name,
        sha256=sha256,
        size=123,
        analysis_id="",
        malicious=0,
        suspicious=0,
        harmless=10,
        undetected=50,
        timeout=0,
        failure=0,
        unsupported=0,
        verdict="clean",
        method=method,
        engines={},
        permalink=f"https://www.virustotal.com/gui/file/{sha256}/detection",
        # Fresh: the cache loader drops analyses older than
        # VT_MAX_ANALYSIS_AGE_DAYS (default 90).
        last_analysis_date=int(time.time()),
        reanalyzed=False,
    )


class FakeResponse:
    def __init__(self, payload: dict):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self) -> bytes:
        return json.dumps(self.payload).encode("utf-8")


class VirusTotalDurableCacheTests(unittest.TestCase):
    def test_cache_payload_round_trip(self) -> None:
        digest = "a" * 64
        payload = _cache_payload({digest: result("sample.apk", digest)})
        self.assertEqual(payload["version"], CACHE_VERSION)
        parsed = _parse_cache_payload(payload)
        self.assertEqual(set(parsed), {digest})
        self.assertEqual(parsed[digest].verdict, "clean")

    def test_fresher_release_entry_replaces_stale_local(self) -> None:
        # C5-13: restore uses the same freshest-wins policy as the
        # report merge.  Local-preference let an 80-day-old local
        # "clean" beat a 5-day-old "unsafe" re-analysis for up to
        # 90 days.
        sha = "a" * 64
        now = int(time.time())
        local = dc_replace(
            result("local.apk", sha, method="local"),
            last_analysis_date=now - 10 * 86400,
        )
        remote = dc_replace(
            result("remote.apk", sha, method="remote"),
            last_analysis_date=now - 1 * 86400,
        )
        cache = {sha: local}
        payload = _cache_payload({sha: remote})

        with patch.dict(os.environ, {"GITHUB_REPOSITORY": "owner/repo"}, clear=False):
            with patch("scripts.scan_virustotal.urlopen", return_value=FakeResponse(payload)):
                _restore_release_cache(cache)

        self.assertEqual(cache[sha].method, "remote")
        self.assertEqual(cache[sha].last_analysis_date, now - 1 * 86400)

    def test_fresher_local_entry_is_kept_and_missing_filled(self) -> None:
        local_sha = "a" * 64
        remote_sha = "b" * 64
        now = int(time.time())
        local = dc_replace(
            result("local.apk", local_sha, method="local"),
            last_analysis_date=now - 1 * 86400,
        )
        stale_remote = dc_replace(
            result("remote-copy.apk", local_sha, method="remote"),
            last_analysis_date=now - 10 * 86400,
        )
        remote = result("remote.apk", remote_sha, method="remote")
        cache = {local_sha: local}
        payload = _cache_payload({local_sha: stale_remote, remote_sha: remote})

        with patch.dict(os.environ, {"GITHUB_REPOSITORY": "owner/repo"}, clear=False):
            with patch("scripts.scan_virustotal.urlopen", return_value=FakeResponse(payload)):
                added = _restore_release_cache(cache)

        self.assertEqual(added, 1)
        self.assertIs(cache[local_sha], local)
        self.assertEqual(cache[remote_sha].method, "remote")

    def test_scan_all_past_deadline_fails_everything_without_polling(self) -> None:
        # C5-08: with the global deadline already exceeded, every
        # cache miss becomes a deadline failure and no analysis is
        # polled — the scan reports failure instead of hanging until
        # the CI job is killed.
        class StubClient:
            def __init__(self) -> None:
                self.finished: list[str] = []

            def lookup_hash(self, _path, sha256):
                return HashLookup(sha256, "analysis-1", {}, {}, "uploaded", None, True)

            def prepare_lookup(self, _path, lookup):
                return lookup

            def finish_lookup(self, path, _lookup):
                self.finished.append(path.name)
                raise AssertionError("must not poll past the deadline")

        client = StubClient()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apks = []
            for name in ("one.apk", "two.apk"):
                apk = root / name
                apk.write_bytes(f"bytes:{name}".encode())
                apks.append(apk)
            results, failures = _scan_all(
                client,
                apks,
                {},
                root / "cache.json",
                deadline=time.monotonic() - 1,
            )
        self.assertEqual(results, [])
        self.assertEqual(len(failures), 2)
        self.assertTrue(all("deadline" in failure for failure in failures))
        self.assertEqual(client.finished, [])

    def test_invalid_release_cache_is_ignored(self) -> None:
        cache = {}
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": "owner/repo"}, clear=False):
            with patch(
                "scripts.scan_virustotal.urlopen",
                return_value=FakeResponse({"version": 999, "results": {}}),
            ):
                self.assertEqual(_restore_release_cache(cache), 0)
        self.assertEqual(cache, {})

    def test_json_report_contains_portable_cache_and_telemetry(self) -> None:
        digest = "c" * 64
        scan_result = result("sample.apk", digest)
        telemetry = ScanTelemetry(
            total_files=1,
            unique_hashes=1,
            cache_hits=1,
            elapsed_seconds=1.25,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            markdown = root / "report.md"
            report_json = root / "report.json"
            _write_reports(
                markdown,
                report_json,
                [scan_result],
                [],
                "Test",
                cache={digest: scan_result},
                telemetry=telemetry,
                client_metrics={"logical_requests": 0},
            )
            payload = json.loads(report_json.read_text(encoding="utf-8"))

        self.assertEqual(payload["cache"]["version"], CACHE_VERSION)
        self.assertIn(digest, payload["cache"]["results"])
        self.assertEqual(payload["telemetry"]["cache_hits"], 1)
        self.assertEqual(payload["api_metrics"]["logical_requests"], 0)


class DurableCacheDropRuleTests(unittest.TestCase):
    """RC-D D2: the loader was only ever fed fresh, self-consistent
    entries, so its two drop rules had zero coverage.  Production
    (_parse_cache_payload) drops (1) entries whose stored verdict
    disagrees with the verdict derived from their own counts/engines,
    and (2) entries stale or dateless past max_age (default 90 days).
    Deleting either rule must fail these tests: rule (1) is what stops
    a poisoned "clean" entry from bypassing scanning entirely."""

    def _payload(self, entries: dict[str, dict]) -> dict:
        return {"version": CACHE_VERSION, "results": entries}

    def _entry(self, name: str, sha: str, **overrides) -> dict:
        return asdict(dc_replace(result(name, sha), **overrides))

    def test_inconsistent_verdict_is_dropped(self) -> None:
        sha = "d" * 64
        entry = self._entry(
            "poisoned.apk",
            sha,
            malicious=1,
            verdict="clean",  # stored string lies; counts derive unsafe
            engines={"Kaspersky": {"category": "malicious", "result": "X"}},
        )
        self.assertEqual(_parse_cache_payload(self._payload({sha: entry})), {})

    def test_inconsistent_in_either_direction_is_dropped(self) -> None:
        sha = "e" * 64
        entry = self._entry(
            "overblocked.apk",
            sha,
            malicious=1,
            verdict="unsafe",  # counts derive clean-tolerated (low-confidence only)
            engines={"MaxSecure": {"category": "malicious", "result": "Y"}},
        )
        self.assertEqual(_parse_cache_payload(self._payload({sha: entry})), {})

    def test_stale_and_dateless_entries_are_dropped(self) -> None:
        stale_sha, dateless_sha = "1" * 64, "2" * 64
        stale = self._entry(
            "stale.apk",
            stale_sha,
            last_analysis_date=int(time.time()) - 91 * 86400,
        )
        dateless = self._entry("dateless.apk", dateless_sha, last_analysis_date=None)
        parsed = _parse_cache_payload(
            self._payload({stale_sha: stale, dateless_sha: dateless})
        )
        self.assertEqual(parsed, {})

    def test_exactly_max_age_is_kept_one_second_more_is_dropped(self) -> None:
        now = 1_800_000_000
        kept_sha, dropped_sha = "3" * 64, "4" * 64
        kept = self._entry(
            "boundary.apk", kept_sha, last_analysis_date=now - 90 * 86400
        )
        dropped = self._entry(
            "past.apk", dropped_sha, last_analysis_date=now - 90 * 86400 - 1
        )
        with patch("scripts.scan_virustotal.time.time", return_value=now):
            parsed = _parse_cache_payload(
                self._payload({kept_sha: kept, dropped_sha: dropped})
            )
        self.assertEqual(set(parsed), {kept_sha})

    def test_unsafe_entry_expires_after_1_day_clean_keeps_90(self) -> None:
        # 2026-12-28 (Swift Backup): a cached unsafe verdict must
        # not be served for the 90-day clean window; dropping it
        # forces re-analysis.  Clean at 30 days and unsafe at
        # 12 hours are still reused.
        now = int(time.time())
        unsafe_old, unsafe_recent, clean_old = (
            "8" * 64, "9" * 64, "a" * 64)
        unsafe = {
            "malicious": 1,
            "verdict": "unsafe",
            "engines": {"Huorong": {"category": "malicious",
                                    "result": "Trojan.Generic"}},
        }
        parsed = _parse_cache_payload(self._payload({
            unsafe_old: self._entry(
                "unsafe-old.apk", unsafe_old,
                last_analysis_date=now - 2 * 86400, **unsafe),
            unsafe_recent: self._entry(
                "unsafe-recent.apk", unsafe_recent,
                last_analysis_date=now - 12 * 3600, **unsafe),
            clean_old: self._entry(
                "clean-old.apk", clean_old,
                last_analysis_date=now - 30 * 86400),
        }))
        self.assertEqual(set(parsed), {unsafe_recent, clean_old})
        self.assertEqual(parsed[unsafe_recent].verdict, "unsafe")

    def test_mixed_payload_keeps_only_the_valid_entry(self) -> None:
        good_sha, bad_sha, old_sha = "5" * 64, "6" * 64, "7" * 64
        good = self._entry("good.apk", good_sha)
        bad = self._entry(
            "bad.apk",
            bad_sha,
            malicious=2,
            verdict="clean",
            engines={"Google": {"category": "malicious", "result": "Z"}},
        )
        old = self._entry(
            "old.apk", old_sha, last_analysis_date=int(time.time()) - 200 * 86400
        )
        with tempfile.TemporaryDirectory() as directory:
            cache_path = Path(directory) / "cache.json"
            cache_path.write_text(
                json.dumps(self._payload({good_sha: good, bad_sha: bad, old_sha: old})),
                encoding="utf-8",
            )
            loaded = _load_cache(cache_path)
        self.assertEqual(set(loaded), {good_sha})
        self.assertEqual(loaded[good_sha].verdict, "clean")


if __name__ == "__main__":
    unittest.main()
