"""Unit tests for scripts/merge_virustotal_reports.py."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import unittest

from scripts.merge_virustotal_reports import load_chunk_results, merge_reports


def _provenance(scan_started_at: int | None = None) -> dict:
    """Production chunk provenance, scan start before the rows."""
    return {
        "run_id": "1",
        "run_attempt": "1",
        "release_tag": "2027.01.01.0000",
        "scan_started_at": (
            int(time.time()) - 3600
            if scan_started_at is None
            else scan_started_at
        ),
    }


def _cache_entry(sha: str, file: str = "app.apk", **overrides) -> dict:
    """A full fresh-analysis result row (uploaded + analysis_id)."""
    entry = {
        "file": file,
        "sha256": sha,
        "size": 100,
        "analysis_id": "analysis-row",
        "malicious": 0,
        "suspicious": 0,
        "harmless": 10,
        "undetected": 60,
        "timeout": 0,
        "failure": 0,
        "unsupported": 0,
        "verdict": "clean",
        "method": "uploaded",
        "engines": {},
        "permalink": f"https://www.virustotal.com/gui/file/{sha}",
        "last_analysis_date": int(time.time()),
        "reanalyzed": False,
    }
    entry.update(overrides)
    return entry


class MergeVirusTotalReportsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_empty_directory_returns_empty(self) -> None:
        results, failures, cache = load_chunk_results(self.root)
        self.assertEqual(results, [])
        self.assertEqual(failures, [])
        self.assertEqual(cache, {})

    def test_evidence_window_unsafe_1day_clean_2days(self) -> None:
        # Evidence limit (separate from zero reuse): same-run
        # unsafe rows survive merge for 1 day, clean rows for
        # 2 days; older rows drop with a recorded failure and
        # nothing enters the cache.
        now = int(time.time())
        unsafe = {
            "malicious": 1, "verdict": "unsafe",
            "engines": {"Huorong": {"category": "malicious",
                                    "result": "Trojan.Generic"}},
        }
        rows = [
            _cache_entry("1" * 64, "old-unsafe.apk",
                         last_analysis_date=now - 2 * 86400, **unsafe),
            _cache_entry("2" * 64, "recent-unsafe.apk",
                         last_analysis_date=now - 12 * 3600, **unsafe),
            _cache_entry("3" * 64, "old-clean.apk",
                         last_analysis_date=now - 30 * 86400),
            _cache_entry("4" * 64, "recent-clean.apk",
                         last_analysis_date=now - 86400),
        ]
        chunk = {"results": rows, "failures": [],
                 "provenance": _provenance(now - 2 * 86400),
                 "cache": {"version": 1, "results": {
                     row["sha256"]: row for row in rows}}}
        (self.root / "chunk.json").write_text(
            json.dumps(chunk), encoding="utf-8")
        results, failures, cache = load_chunk_results(self.root)
        self.assertEqual(
            {row["file"] for row in results},
            {"recent-unsafe.apk", "recent-clean.apk"})
        self.assertTrue(any("old-unsafe.apk" in f for f in failures))
        self.assertTrue(any("old-clean.apk" in f for f in failures))
        self.assertEqual(cache, {})

    def test_non_fresh_rows_dropped_with_failure(self) -> None:
        # Hash-lookup, cache-labelled and id-less rows have no
        # fresh-analysis proof: dropped, pair withheld unknown.
        rows = [
            _cache_entry("1" * 64, "lookup.apk", method="hash lookup"),
            _cache_entry("2" * 64, "cache.apk",
                         method="persistent hash cache"),
            _cache_entry("3" * 64, "idless.apk", analysis_id=""),
            _cache_entry("4" * 64, "dedupe.apk",
                         method="uploaded (same-hash dedupe)"),
        ]
        chunk = {"results": rows, "failures": [],
                 "provenance": _provenance()}
        (self.root / "chunk.json").write_text(
            json.dumps(chunk), encoding="utf-8")
        results, failures, cache = load_chunk_results(self.root)
        self.assertEqual([r["file"] for r in results], ["dedupe.apk"])
        for name in ("lookup.apk", "cache.apk", "idless.apk"):
            self.assertTrue(any(name in f for f in failures), name)
        self.assertEqual(cache, {})

    def test_row_dated_before_scan_start_dropped(self) -> None:
        # Judicial negative: method + analysis_id present, but
        # last_analysis_date is before provenance.scan_started_at
        # (previous run's analysis) -> dropped with failure.
        now = int(time.time())
        row = _cache_entry(
            "5" * 64, "previous-run.apk",
            last_analysis_date=now - 7200)
        chunk = {"results": [row], "failures": [],
                 "provenance": _provenance(now - 3600)}
        (self.root / "chunk.json").write_text(
            json.dumps(chunk), encoding="utf-8")
        results, failures, _cache = load_chunk_results(self.root)
        self.assertEqual(results, [])
        self.assertTrue(
            any("previous-run.apk" in f for f in failures), failures)

    def test_row_without_scan_started_at_dropped(self) -> None:
        # Judicial negative: no scan_started_at in provenance ->
        # no scan-start proof -> row withholds even with
        # method + analysis_id + recent date.
        row = _cache_entry("6" * 64, "no-start.apk")
        for provenance in (
            None,
            {"run_id": "1", "run_attempt": "1",
             "release_tag": "2027.01.01.0000"},
        ):
            chunk = {"results": [row], "failures": []}
            if provenance is not None:
                chunk["provenance"] = provenance
            (self.root / "chunk.json").write_text(
                json.dumps(chunk), encoding="utf-8")
            results, failures, _cache = load_chunk_results(self.root)
            self.assertEqual(results, [], provenance)
            self.assertTrue(
                any("no-start.apk" in f for f in failures), failures)

    def test_previous_run_pending_not_merged(self) -> None:
        # Judicial negative: pending first_queued_at before the
        # chunk scan start is a previous run's analysis; it must
        # not reach recovery (recovery reanalyses instead).
        now = int(time.time())
        sha = "7" * 64
        chunk = {
            "results": [], "failures": [],
            "pending_analyses": {sha: {
                "analysis_id": "analysis-previous-run",
                "first_queued_at": now - 86400, "file": "app.apk"}},
            "provenance": _provenance(now - 3600),
        }
        (self.root / "chunk.json").write_text(
            json.dumps(chunk), encoding="utf-8")
        output_json = self.root / "merged.json"
        output_md = self.root / "merged.md"
        # Nothing survives: no report is fabricated from it.
        self.assertEqual(
            merge_reports(self.root, output_json, output_md, "t"), 0)
        self.assertFalse(output_json.exists())

    def test_pending_chunk_merges_for_recovery(self) -> None:
        sha = "9" * 64
        chunk = {
            "results": [], "failures": [],
            "pending_analyses": {sha: {
                "analysis_id": "analysis-pending",
                "first_queued_at": 123, "file": "app.apk"}},
            "provenance": {"run_id": "1", "run_attempt": "1",
                           "release_tag": "2027.01.01.0000",
                           "scan_started_at": 100},
        }
        (self.root / "chunk.json").write_text(
            json.dumps(chunk), encoding="utf-8")
        output_json = self.root / "merged.json"
        output_md = self.root / "merged.md"
        self.assertEqual(
            merge_reports(self.root, output_json, output_md, "t"), 0)
        data = json.loads(output_json.read_text(encoding="utf-8"))
        self.assertEqual(
            data["pending_analyses"][sha]["analysis_id"],
            "analysis-pending")
        self.assertEqual(data["provenance"]["scan_started_at"], 100)

    def test_merge_multiple_chunks_deduplicates(self) -> None:
        # Fixture corrected to production shape (D6 adjudication):
        # dict_to_scan_result / ScanResult consume "timeout" and
        # "unsupported"; the legacy names "confirmed_timeout" /
        # "type_unsupported" used here before are not ScanResult
        # fields and were silently dropped by the merge, so the old
        # fixture encoded non-production rows.  SHA-256 values are
        # now real 64-hex strings and rows carry the full field set.
        sha1 = "a" * 64
        sha2 = "b" * 64
        chunk1 = {
            "results": [
                {
                    "file": "app1.apk",
                    "sha256": sha1,
                    "size": 111,
                    "analysis_id": "analysis-app1",
                    "permalink": f"https://virustotal.com/gui/file/{sha1}",
                    "method": "uploaded",
                    "last_analysis_date": int(time.time()) - 100,
                    "reanalyzed": False,
                    "malicious": 0,
                    "suspicious": 0,
                    "undetected": 70,
                    "harmless": 0,
                    "timeout": 0,
                    "failure": 0,
                    "unsupported": 0,
                    "verdict": "clean",
                    "engines": {},
                }
            ],
            "failures": [],
            "provenance": _provenance(),
            "cache": {
                "version": 1,
                "results": {
                    sha1: _cache_entry(sha1, "app1.apk")
                }
            }
        }
        chunk2 = {
            "results": [
                {
                    "file": "app2.apk",
                    "sha256": sha2,
                    "size": 222,
                    "analysis_id": "analysis-app2",
                    "permalink": f"https://virustotal.com/gui/file/{sha2}",
                    "method": "uploaded",
                    "last_analysis_date": int(time.time()) - 99,
                    "reanalyzed": False,
                    "malicious": 0,
                    "suspicious": 0,
                    "undetected": 72,
                    "harmless": 0,
                    "timeout": 0,
                    "failure": 0,
                    "unsupported": 0,
                    "verdict": "clean",
                    "engines": {},
                }
            ],
            "failures": ["error downloading foo"],
            "provenance": _provenance(),
            "cache": {
                "version": 1,
                "results": {
                    sha2: _cache_entry(sha2, "app2.apk")
                }
            }
        }
        (self.root / "sub1").mkdir()
        (self.root / "sub2").mkdir()
        (self.root / "sub1" / "report.json").write_text(json.dumps(chunk1), encoding="utf-8")
        (self.root / "sub2" / "report.json").write_text(json.dumps(chunk2), encoding="utf-8")

        output_json = self.root / "merged.json"
        output_md = self.root / "merged.md"
        code = merge_reports(self.root, output_json, output_md, "VirusTotal base APK scan results (before patching)")
        self.assertEqual(code, 0)
        self.assertTrue(output_json.is_file())
        self.assertTrue(output_md.is_file())

        data = json.loads(output_json.read_text(encoding="utf-8"))
        self.assertEqual(len(data["results"]), 2)
        self.assertEqual(data["failures"], ["error downloading foo"])
        self.assertEqual(data["cache"]["results"], {})

        md_content = output_md.read_text(encoding="utf-8")
        self.assertIn("app1.apk", md_content)
        self.assertIn("app2.apk", md_content)
        self.assertIn("VirusTotal base APK scan results (before patching)", md_content)

    def test_same_hash_under_different_file_names_both_survive(self) -> None:
        """Regression: one base APK shared by two patch sources.

        Run 45110765179 lost the youtube-music/morphe scan result because
        the merge keyed results by SHA-256 alone: the morphe and
        revanced-anddea jobs scanned the identical base APK under
        different file names, and only the later chunk's name survived, so
        the release gate found no result for the morphe pair and excluded
        YouTube Music as "unknown".
        """
        shared_sha = (
            "a003ac2e673c2979b2268e5acfbfd74f88b93c4b75af5c7d604b3c7fb92768a4"
        )

        def chunk(file_name: str) -> dict:
            return {
                "results": [
                    {
                        "file": file_name,
                        "sha256": shared_sha,
                        "size": 74431248,
                        "analysis_id": "analysis-shared",
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 0,
                        "undetected": 65,
                        "timeout": 0,
                        "failure": 0,
                        "unsupported": 0,
                        "verdict": "clean",
                        "method": "uploaded (same-hash dedupe)",
                        "engines": {},
                        "permalink": (
                            "https://www.virustotal.com/gui/file/"
                            f"{shared_sha}/detection"
                        ),
                        "last_analysis_date": int(time.time()) - 100,
                        "reanalyzed": False,
                    }
                ],
                "failures": [],
                "provenance": _provenance(),
                "cache": {
                    "version": 1,
                    "results": {
                        shared_sha: _cache_entry(shared_sha, file_name)
                    },
                },
            }

        chunks = {
            "vt-report-youtube-music-morphe": "youtube-music-morphe-arm64-v8a.apk",
            "vt-report-youtube-music-revanced-anddea": (
                "youtube-music-revanced-anddea-arm64-v8a.apk"
            ),
        }
        for directory, file_name in chunks.items():
            sub = self.root / directory
            sub.mkdir()
            (sub / "virustotal_base_results.json").write_text(
                json.dumps(chunk(file_name)), encoding="utf-8"
            )

        results, failures, cache = load_chunk_results(self.root)
        self.assertEqual(failures, [])
        self.assertEqual(
            sorted(item["file"] for item in results),
            [
                "youtube-music-morphe-arm64-v8a.apk",
                "youtube-music-revanced-anddea-arm64-v8a.apk",
            ],
        )
        self.assertEqual(cache, {})

        # The release gate matches by "{app}-{source}-" file prefix, so
        # both pairs must resolve as publishable from the merged payload.
        from scripts.virustotal_gate import compute_exclusions

        exclusions = compute_exclusions(
            {"results": results, "failures": failures,
             "provenance": _provenance()},
            [("youtube-music", "morphe"), ("youtube-music", "revanced-anddea")],
        )
        self.assertEqual(exclusions, [])

    def test_all_cache_entries_are_dropped(self) -> None:
        # C3-05/C5-13: the merge applies the scanner loader's
        # validation — incomplete stubs, key mismatches,
        # verdict-inconsistent and expired entries must not be
        # perpetuated into the published cache.
        good_sha = "c" * 64
        stub_sha = "d" * 64
        expired_sha = "e" * 64
        chunk = {
            "results": [],
            "failures": [],
            "provenance": _provenance(),
            "cache": {
                "version": 1,
                "results": {
                    good_sha: _cache_entry(good_sha),
                    stub_sha: {"sha256": stub_sha},
                    expired_sha: _cache_entry(
                        expired_sha,
                        last_analysis_date=int(time.time()) - 200 * 86400,
                    ),
                },
            },
        }
        sub = self.root / "sub1"
        sub.mkdir()
        (sub / "report.json").write_text(json.dumps(chunk), encoding="utf-8")

        _results, _failures, cache = load_chunk_results(self.root)
        self.assertEqual(cache, {})



_NOW = int(time.time())
DEDUP_SHA = (
    "0123456789abcdef0123456789abcdef"
    "0123456789abcdef0123456789abcdef"
)
DEDUP_FILE = "dedupapp-morphe-arm64-v8a.apk"


def _production_result(
    *,
    verdict: str,
    malicious: int,
    suspicious: int,
    last_analysis_date: int,
    analysis_id: str,
) -> dict:
    """A chunk result dict in the exact shape production emits."""
    return {
        "file": DEDUP_FILE,
        "sha256": DEDUP_SHA,
        "size": 424242,
        "analysis_id": analysis_id,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": 20,
        "undetected": 40,
        "timeout": 0,
        "failure": 0,
        "unsupported": 0,
        "verdict": verdict,
        "method": "uploaded",
        "engines": {},
        "permalink": f"https://www.virustotal.com/gui/file/{DEDUP_SHA}",
        "last_analysis_date": last_analysis_date,
        "reanalyzed": False,
    }


class DeduplicationFreshnessTests(unittest.TestCase):
    """D6: same (sha256, file) in two chunks -- freshest date wins.

    load_chunk_results keys results by (sha256, file); on collision
    the entry with the freshest last_analysis_date wins, and ties
    (>=) go to the later-sorted chunk.  Chunk directories are named
    so their sorted order is deterministic: chunk_a before chunk_b.
    """

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _write_chunks(self, first: dict, second: dict) -> None:
        for name, entry in (("chunk_a", first), ("chunk_b", second)):
            sub = self.root / name
            sub.mkdir()
            (sub / "report.json").write_text(
                json.dumps(
                    {"results": [entry], "failures": [],
                     "provenance": _provenance(_NOW - 20000),
                     "cache": {"version": 1, "results": {}}}
                ),
                encoding="utf-8",
            )

    def test_fresher_in_second_chunk_wins(self) -> None:
        # (a) Older "clean" sorts first, fresher "unsafe" second.
        older = _production_result(
            verdict="clean", malicious=0, suspicious=0,
            last_analysis_date=_NOW - 10000, analysis_id="analysis-old",
        )
        fresher = _production_result(
            verdict="unsafe", malicious=3, suspicious=1,
            last_analysis_date=_NOW - 9000, analysis_id="analysis-fresh",
        )
        self._write_chunks(older, fresher)
        results, failures, _cache = load_chunk_results(self.root)
        self.assertEqual(failures, [])
        self.assertEqual(results, [fresher])
        self.assertEqual(results[0]["verdict"], "unsafe")
        self.assertEqual(results[0]["malicious"], 3)
        self.assertEqual(results[0]["suspicious"], 1)
        self.assertEqual(results[0]["last_analysis_date"], _NOW - 9000)
        self.assertEqual(results[0]["analysis_id"], "analysis-fresh")
        self.assertEqual(results[0]["sha256"], DEDUP_SHA)
        self.assertEqual(results[0]["file"], DEDUP_FILE)

    def test_fresher_in_first_chunk_still_wins(self) -> None:
        # (b) Fresher entry in the first-sorted chunk, stale second.
        fresher = _production_result(
            verdict="unsafe", malicious=2, suspicious=0,
            last_analysis_date=_NOW - 8000, analysis_id="analysis-fresh",
        )
        stale = _production_result(
            verdict="clean", malicious=0, suspicious=0,
            last_analysis_date=_NOW - 10000, analysis_id="analysis-stale",
        )
        self._write_chunks(fresher, stale)
        results, failures, _cache = load_chunk_results(self.root)
        self.assertEqual(failures, [])
        self.assertEqual(results, [fresher])
        self.assertEqual(results[0]["verdict"], "unsafe")
        self.assertEqual(results[0]["malicious"], 2)
        self.assertEqual(results[0]["last_analysis_date"], _NOW - 8000)

    def test_equal_dates_later_chunk_wins(self) -> None:
        # (c) Equal last_analysis_date: the >= tie-break gives the
        # win to the later-sorted chunk.
        first = _production_result(
            verdict="clean", malicious=0, suspicious=0,
            last_analysis_date=_NOW - 7000, analysis_id="analysis-first",
        )
        second = _production_result(
            verdict="unsafe", malicious=4, suspicious=0,
            last_analysis_date=_NOW - 7000, analysis_id="analysis-second",
        )
        self._write_chunks(first, second)
        results, failures, _cache = load_chunk_results(self.root)
        self.assertEqual(failures, [])
        self.assertEqual(results, [second])
        self.assertEqual(results[0]["analysis_id"], "analysis-second")
        self.assertEqual(results[0]["verdict"], "unsafe")
        self.assertEqual(results[0]["malicious"], 4)
        self.assertEqual(results[0]["last_analysis_date"], _NOW - 7000)


if __name__ == "__main__":
    unittest.main()
