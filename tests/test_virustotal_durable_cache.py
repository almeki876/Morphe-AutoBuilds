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


def result(name: str, sha256: str, method: str = "uploaded") -> ScanResult:
    return ScanResult(
        file=name,
        sha256=sha256,
        size=123,
        analysis_id="analysis-1",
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
    """Fresh rule: durable/release verdict cache is abolished."""

    def test_cache_payload_is_always_empty(self) -> None:
        digest = "a" * 64
        payload = _cache_payload({digest: result("sample.apk", digest)})
        self.assertEqual(payload, {"version": CACHE_VERSION, "results": {}})
        self.assertEqual(_parse_cache_payload(payload), {})

    def test_release_cache_restore_never_fetches_or_merges(self) -> None:
        sha = "a" * 64
        cache = {}
        with patch.dict(os.environ,
                        {"GITHUB_REPOSITORY": "owner/repo",
                         "VT_RELEASE_CACHE": "true"}, clear=False):
            with patch("scripts.scan_virustotal.urlopen",
                       side_effect=AssertionError("must not fetch")):
                self.assertEqual(_restore_release_cache(cache), 0)
        self.assertEqual(cache, {})

    def test_release_cache_restore_disabled_env_also_noop(self) -> None:
        cache = {"a" * 64: result("local.apk", "a" * 64)}
        with patch.dict(os.environ, {"VT_RELEASE_CACHE": "false"},
                        clear=False):
            self.assertEqual(_restore_release_cache(cache), 0)
        self.assertEqual(set(cache), {"a" * 64})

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
        self.assertEqual(_restore_release_cache(cache), 0)
        self.assertEqual(cache, {})

    def test_json_report_empty_cache_pending_and_provenance(self) -> None:
        digest = "c" * 64
        scan_result = result("sample.apk", digest)
        telemetry = ScanTelemetry(
            total_files=1, unique_hashes=1, cache_hits=0,
            elapsed_seconds=1.25)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            markdown = root / "report.md"
            report_json = root / "report.json"
            with patch.dict(os.environ,
                            {"GITHUB_RUN_ID": "1",
                             "GITHUB_RUN_ATTEMPT": "1",
                             "RELEASE_TAG": "2027.01.01.0000"},
                            clear=False):
                _write_reports(
                    markdown, report_json, [scan_result], [], "Test",
                    cache={digest: scan_result}, telemetry=telemetry,
                    client_metrics={"logical_requests": 0},
                    pending_analyses={digest: {
                        "analysis_id": "analysis-1",
                        "first_queued_at": 123}},
                    scan_started_at=456,
                )
            payload = json.loads(report_json.read_text(encoding="utf-8"))
        self.assertEqual(payload["cache"],
                         {"version": CACHE_VERSION, "results": {}})
        self.assertEqual(payload["telemetry"]["cache_hits"], 0)
        self.assertEqual(
            payload["pending_analyses"][digest]["analysis_id"],
            "analysis-1")
        self.assertEqual(payload["provenance"]["scan_started_at"], 456)


class DurableCacheDropRuleTests(unittest.TestCase):
    """Fresh rule: _parse_cache_payload drops EVERY entry --
    inconsistent, stale, boundary-age, clean and good alike --
    because a cached verdict is never same-run evidence."""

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

    def test_boundary_age_entries_are_dropped_too(self) -> None:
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
        self.assertEqual(parsed, {})

    def test_no_entry_is_reused_clean_included(self) -> None:
        # Unsafe and clean alike: never served from cache.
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
        self.assertEqual(parsed, {})

    def test_mixed_payload_keeps_nothing(self) -> None:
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
        self.assertEqual(loaded, {})


if __name__ == "__main__":
    unittest.main()
