from __future__ import annotations

import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from scripts.scan_virustotal import (
    _cache_max_age_seconds,
    _load_cache,
    _save_cache,
    _scan_all,
)
from scripts.virustotal import HashLookup, ScanResult, sha256_file


def _result(path: Path, sha256: str) -> ScanResult:
    return ScanResult(
        file=path.name,
        sha256=sha256,
        size=path.stat().st_size,
        analysis_id="analysis-id",
        malicious=0,
        suspicious=0,
        harmless=10,
        undetected=50,
        timeout=0,
        failure=0,
        unsupported=0,
        verdict="clean",
        method="uploaded",
        engines={},
        permalink=f"https://www.virustotal.com/gui/file/{sha256}",
        last_analysis_date=int(time.time()),
        reanalyzed=False,
    )


class PipelineClient:
    def __init__(self, expected_starts: int):
        self.expected_starts = expected_starts
        self.started: list[str] = []
        self.finished: list[str] = []

    def lookup_hash(self, path: Path, digest: str) -> HashLookup:
        return HashLookup(digest, None, {}, {}, "uploaded", None, False)

    def prepare_lookup(self, path: Path, lookup: HashLookup) -> HashLookup:
        self.started.append(path.name)
        return replace(lookup, analysis_id=f"analysis-{path.name}")

    def finish_lookup(self, path: Path, lookup: HashLookup) -> ScanResult:
        if len(self.started) != self.expected_starts:
            raise AssertionError("polling started before every hash was submitted")
        self.finished.append(path.name)
        return replace(_result(path, lookup.sha256),
                       analysis_id=lookup.analysis_id or "")


class VirusTotalFreshScanTests(unittest.TestCase):
    """Fresh rule: cache never skips VT; same-hash dedupe keeps
    the fresh label + analysis_id; pending IDs write before poll."""

    def test_cache_never_skips_virustotal_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / "first.apk"
            second = root / "second.apk"
            first.write_bytes(b"same-apk-bytes")
            second.write_bytes(b"same-apk-bytes")
            digest = sha256_file(first)
            cache_path = root / "cache" / "hash-results.json"
            _save_cache(cache_path, {digest: _result(first, digest)})
            # Saved/loaded verdict cache is always empty.
            self.assertEqual(_load_cache(cache_path), {})
            pending_seen = []
            client = PipelineClient(expected_starts=1)
            results, failures = _scan_all(
                client, [first, second],
                {digest: _result(first, digest)}, cache_path,
                on_pending=lambda pending: pending_seen.append(
                    (dict(pending), list(client.finished))),
            )
            self.assertEqual(failures, [])
            self.assertEqual([r.file for r in results],
                             ["first.apk", "second.apk"])
            self.assertTrue(all(r.sha256 == digest for r in results))
            methods = {r.file: r.method for r in results}
            self.assertEqual(methods["first.apk"], "uploaded")
            self.assertEqual(methods["second.apk"],
                             "uploaded (same-hash dedupe)")
            self.assertTrue(all(r.analysis_id for r in results))
            # Pending analysis_id+hash was written before polling.
            self.assertTrue(pending_seen)
            pending, finished_at_pending = pending_seen[0]
            self.assertEqual(finished_at_pending, [])
            self.assertEqual(
                pending[digest]["analysis_id"], "analysis-first.apk")

    def test_cache_persists_no_verdict_or_engines(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "sample.apk"
            apk.write_bytes(b"sample")
            digest = sha256_file(apk)
            cache_path = root / "hash-results.json"
            _save_cache(cache_path, {digest: _result(apk, digest)})
            payload = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertEqual(payload, {"version": 1, "results": {}})
            self.assertEqual(_load_cache(cache_path), {})

    def test_all_hashes_are_started_before_any_polling(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / "first.apk"
            second = root / "second.apk"
            first.write_bytes(b"first-unique-apk")
            second.write_bytes(b"second-unique-apk")
            cache_path = root / "cache" / "hash-results.json"
            client = PipelineClient(expected_starts=2)
            with patch.dict("os.environ", {"VT_WORKERS": "2"}):
                results, failures = _scan_all(
                    client, [first, second], {}, cache_path)
            self.assertEqual(failures, [])
            self.assertCountEqual(client.started, ["first.apk", "second.apk"])
            self.assertCountEqual(client.finished, ["first.apk", "second.apk"])
            self.assertEqual(len(results), 2)
            self.assertEqual(_load_cache(cache_path), {})


class CacheMaxAgeSecondsTests(unittest.TestCase):
    """Reuse limit is always zero; no env widens it (fresh rule)."""

    def _age(self, env: dict[str, str]) -> float:
        with patch.dict("os.environ", env, clear=True):
            return _cache_max_age_seconds()

    def test_default_is_zero(self) -> None:
        self.assertEqual(self._age({}), 0.0)

    def test_explicit_days_do_not_widen_reuse(self) -> None:
        self.assertEqual(self._age({"VT_MAX_ANALYSIS_AGE_DAYS": "30"}), 0.0)
        self.assertEqual(self._age({"VT_MAX_ANALYSIS_AGE_DAYS": "2.5"}), 0.0)

    def test_unparsable_is_zero(self) -> None:
        self.assertEqual(self._age({"VT_MAX_ANALYSIS_AGE_DAYS": "soon"}), 0.0)

    def test_negative_and_zero_clamp_to_zero(self) -> None:
        self.assertEqual(self._age({"VT_MAX_ANALYSIS_AGE_DAYS": "-5"}), 0.0)
        self.assertEqual(self._age({"VT_MAX_ANALYSIS_AGE_DAYS": "0"}), 0.0)


if __name__ == "__main__":
    unittest.main()
