import contextlib
import io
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
    """Fresh rule: export never carries a verdict, whatever the
    report contains; the empty v1 shape is kept for asset handling."""

    def _export(self, payload):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report.json"
            output = root / "cache.json"
            report.write_text(json.dumps(payload), encoding="utf-8")
            count = export_virustotal_cache.export_cache(report, output)
            exported = json.loads(output.read_text(encoding="utf-8"))
        return count, exported

    def test_exports_no_verdicts(self):
        cache = _production_cache()
        payload = {"title": "scan", "cache": _cache_payload(cache)}
        count, exported = self._export(payload)
        self.assertEqual(count, 0)
        self.assertEqual(exported, {"version": 1, "results": {}})

    def test_stale_report_entries_are_dropped(self):
        # A stale report still carrying cache entries (clean,
        # unsafe, expired, stub) exports none of them.
        cache = _production_cache()
        results = {sha: asdict(r) for sha, r in cache.items()}
        results["3" * 64] = {"sha256": "3" * 64}
        count, exported = self._export(
            {"cache": {"version": 1, "results": results}})
        self.assertEqual(count, 0)
        self.assertEqual(exported, {"version": 1, "results": {}})
        self.assertEqual(_parse_cache_payload(exported), {})

    def test_missing_cache_exports_empty(self):
        count, exported = self._export({"results": []})
        self.assertEqual(count, 0)
        self.assertEqual(exported, {"version": 1, "results": {}})

    def test_portable_cache_always_empty(self):
        # cache without results is a malformed payload: empty
        # export, but with a warning, never silent.
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            exported = export_virustotal_cache.portable_cache(
                {"cache": {"version": 1}})
        self.assertEqual(exported, {"version": 1, "results": {}})
        self.assertIn("::warning::", stderr.getvalue())
        self.assertIn("invalid VirusTotal report payload",
                      stderr.getvalue())

    def test_portable_cache_ignores_unknown_version(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            exported = export_virustotal_cache.portable_cache(
                {"cache": {"version": 2, "results": {"x": {}}}})
        self.assertEqual(exported, {"version": 1, "results": {}})
        self.assertIn("::warning::", stderr.getvalue())

    def test_portable_cache_invalid_payload_warns(self):
        for payload in (
            ["not", "an", "object"],
            {"results": {"not": "a list"}},
            {"cache": "not-an-object"},
            {"cache": {"version": 1, "results": []}},
        ):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                exported = export_virustotal_cache.portable_cache(payload)
            self.assertEqual(
                exported, {"version": 1, "results": {}}, payload)
            self.assertIn("::warning::", stderr.getvalue(), payload)

    def test_portable_cache_valid_payload_no_warning(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            exported = export_virustotal_cache.portable_cache(
                {"results": [], "failures": [],
                 "cache": {"version": 1, "results": {}}})
        self.assertEqual(exported, {"version": 1, "results": {}})
        self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
