import json
import tempfile
import time
import unittest
from dataclasses import asdict
from pathlib import Path

from scripts import export_virustotal_cache
from scripts.scan_virustotal import _cache_payload, _parse_cache_payload
from scripts.virustotal_report import ScanResult, derive_verdict


def _scan_result(
    *,
    sha256: str,
    file: str,
    malicious: int,
    suspicious: int,
    engines: dict | None = None,
) -> ScanResult:
    """A real ScanResult with a fresh date and a self-consistent verdict.

    The verdict is computed with production derive_verdict, because
    _parse_cache_payload drops any entry whose stored verdict
    disagrees with its own counts.  Engines contain only detected
    engines (or none): _cache_payload strips non-detected engines,
    which is exactly the shape a portable cache carries.
    """
    engines = engines if engines is not None else {}
    verdict = derive_verdict(
        malicious=malicious,
        suspicious=suspicious,
        harmless=20,
        undetected=40,
        engines=engines,
    )
    return ScanResult(
        file=file,
        sha256=sha256,
        size=987654,
        analysis_id=f"analysis-{sha256[:8]}",
        malicious=malicious,
        suspicious=suspicious,
        harmless=20,
        undetected=40,
        timeout=0,
        failure=0,
        unsupported=0,
        verdict=verdict,
        method="sha256",
        engines=engines,
        permalink=f"https://www.virustotal.com/gui/file/{sha256}",
        last_analysis_date=int(time.time()),
        reanalyzed=False,
    )


SHA_CLEAN = "1" * 64
SHA_UNSAFE = "2" * 64


def _production_cache() -> dict[str, ScanResult]:
    clean = _scan_result(
        sha256=SHA_CLEAN, file="cleanapp-morphe-arm64-v8a.apk",
        malicious=0, suspicious=0,
    )
    unsafe = _scan_result(
        sha256=SHA_UNSAFE, file="badapp-morphe-arm64-v8a.apk",
        malicious=2, suspicious=0,
        engines={
            "Kaspersky": {
                "category": "malicious",
                "result": "Trojan.AndroidOS.Test",
                "method": "blacklist",
                "engine_version": "1.0",
                "engine_update": "20240101",
            }
        },
    )
    assert clean.verdict == "clean", clean.verdict
    assert unsafe.verdict == "unsafe", unsafe.verdict
    return {SHA_CLEAN: clean, SHA_UNSAFE: unsafe}


class ExportVirusTotalCacheTests(unittest.TestCase):
    def test_exports_only_portable_cache(self):
        # Production shape (D7): full ScanResult dicts built via
        # _cache_payload, keyed by real 64-hex SHA-256 -- not the
        # {"verdict": "clean"} stubs keyed "abc"/"def" used before,
        # which no production loader could ever have accepted.
        cache = _production_cache()
        portable = _cache_payload(cache)
        payload = {"title": "scan", "cache": portable}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report.json"
            output = root / "cache.json"
            report.write_text(json.dumps(payload), encoding="utf-8")

            count = export_virustotal_cache.export_cache(report, output)
            exported = json.loads(output.read_text(encoding="utf-8"))

        # Unsafe verdicts are never persisted/exported: every
        # later scan must make a fresh query/re-analysis.
        self.assertEqual(count, 1)
        self.assertEqual(exported, portable)
        self.assertEqual(
            exported,
            {
                "version": 1,
                "results": {SHA_CLEAN: asdict(cache[SHA_CLEAN])},
            },
        )

    def test_exported_cache_round_trips_through_parse_cache_payload(self):
        # The contract the old stub test could not catch violations
        # of: every exported entry must survive the production cache
        # loader (_parse_cache_payload requires all ScanResult
        # fields, sha/key agreement, a self-consistent verdict, and
        # a fresh last_analysis_date).
        cache = _production_cache()
        payload = {"cache": _cache_payload(cache)}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report.json"
            output = root / "cache.json"
            report.write_text(json.dumps(payload), encoding="utf-8")

            count = export_virustotal_cache.export_cache(report, output)
            exported = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(count, 1)
        loaded = _parse_cache_payload(exported)
        self.assertEqual(set(loaded), {SHA_CLEAN})
        self.assertEqual(len(loaded), 1)
        for sha, original in ((SHA_CLEAN, cache[SHA_CLEAN]),):
            parsed = loaded[sha]
            self.assertEqual(parsed, original)
            self.assertEqual(asdict(parsed), asdict(original))
            self.assertEqual(parsed.verdict, original.verdict)
            self.assertEqual(parsed.malicious, original.malicious)
            self.assertEqual(parsed.suspicious, original.suspicious)
            self.assertEqual(parsed.last_analysis_date, original.last_analysis_date)

    def test_invalid_and_expired_entries_are_filtered_out(self):
        # C3-05/C5-13: the export is re-uploaded as the next release's
        # cache asset, so it applies the loader's validation instead
        # of perpetuating entries no loader would accept.
        cache = _production_cache()
        portable = _cache_payload(cache)
        stale = _scan_result(
            sha256="3" * 64, file="oldapp-morphe-arm64-v8a.apk",
            malicious=0, suspicious=0,
        )
        stale_entry = asdict(stale)
        stale_entry["last_analysis_date"] = int(time.time()) - 200 * 86400
        portable["results"]["3" * 64] = stale_entry
        portable["results"]["4" * 64] = {"sha256": "4" * 64}  # stub
        payload = {"cache": portable}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report.json"
            output = root / "cache.json"
            report.write_text(json.dumps(payload), encoding="utf-8")

            count = export_virustotal_cache.export_cache(report, output)
            exported = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(count, 1)
        self.assertEqual(set(exported["results"]), {SHA_CLEAN})

    def test_rejects_missing_results_map(self):
        with self.assertRaisesRegex(ValueError, "results map"):
            export_virustotal_cache.portable_cache({"cache": {"version": 1}})

    def test_rejects_unknown_cache_version(self):
        with self.assertRaisesRegex(ValueError, "v1 portable cache"):
            export_virustotal_cache.portable_cache(
                {"cache": {"version": 2, "results": {}}}
            )


if __name__ == "__main__":
    unittest.main()
