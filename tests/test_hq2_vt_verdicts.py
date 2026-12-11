"""HQ2 fault injection: VT verdict contradictions must fail closed.

Emergency HQ 2026-12-11 P0 #3-#6 + P1 #19-#22.  Each test injects
the exact contradiction the report verified in code (engine
detection with zero counts, float/bool counts, unparseable merge
results, broken chunks, future-dated clean, missing/mixed
provenance, partial manifests, cached unknown, prune over-delete,
optional run_attempt) and asserts the pair is withheld / the
evidence is rejected — never a passing verdict.  The AhnLab-V3
sole generic-PUP tolerance is pinned as preserved.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import create_release, merge_virustotal_reports, scan_virustotal
from scripts import virustotal_gate
from scripts.virustotal import VirusTotalClient
from scripts.virustotal_report import derive_verdict, parse_cache_entry

NOW = int(time.time())
PROVENANCE = {"run_id": "42", "run_attempt": "1", "release_tag": "2026-test"}


def _result(file="youtube-morphe-arm64-v8a.apk", sha="a" * 64, **over):
    item = {
        "file": file,
        "sha256": sha,
        "size": 100,
        "analysis_id": "analysis-1",
        "malicious": 0,
        "suspicious": 0,
        "harmless": 10,
        "undetected": 60,
        "timeout": 0,
        "failure": 0,
        "unsupported": 0,
        "verdict": "clean",
        "method": "hash lookup",
        "engines": {},
        "permalink": f"https://www.virustotal.com/gui/file/{sha}",
        "last_analysis_date": NOW - 60,
        "reanalyzed": False,
    }
    item.update(over)
    return item


def _chunk(root: Path, name: str, payload) -> None:
    sub = root / name
    sub.mkdir(parents=True, exist_ok=True)
    text = payload if isinstance(payload, str) else json.dumps(payload)
    (sub / "report.json").write_text(text, encoding="utf-8")


class DeriveVerdictContradictionTests(unittest.TestCase):
    def test_engine_detection_with_zero_counts_is_unsafe(self):
        verdict = derive_verdict(
            malicious=0, suspicious=0, harmless=0, undetected=70,
            engines={"Evil": {"category": "malicious", "result": "Trojan"}},
        )
        self.assertEqual(verdict, "unsafe")

    def test_suspicious_engine_with_zero_counts_is_unsafe(self):
        verdict = derive_verdict(
            malicious=0, suspicious=0, harmless=0, undetected=70,
            engines={"Evil": {"category": "suspicious", "result": "x"}},
        )
        self.assertEqual(verdict, "unsafe")

    def test_float_bool_negative_string_counts_are_unknown(self):
        base = dict(suspicious=0, harmless=0, undetected=70, engines={})
        for bad in (0.9, 1.0, True, False, -1, "0", None):
            with self.subTest(malicious=bad):
                self.assertEqual(
                    derive_verdict(malicious=bad, **base), "unknown"
                )
        # Negative suspicious cancelling a malicious count.
        self.assertEqual(
            derive_verdict(
                malicious=1, suspicious=-1, harmless=0, undetected=70,
                engines={},
            ),
            "unknown",
        )

    def test_gate_float_and_bool_counts_are_unknown(self):
        for over in (
            {"malicious": 0.9},
            {"malicious": True},
            {"undetected": True, "harmless": 10},
            {"malicious": "0"},
            {"suspicious": -1, "malicious": 1},
        ):
            with self.subTest(over=over):
                self.assertEqual(
                    virustotal_gate._effective_verdict(_result(**over)),
                    "unknown",
                )
        missing = _result()
        del missing["malicious"]
        self.assertEqual(virustotal_gate._effective_verdict(missing), "unknown")

    def test_malformed_engine_entry_is_unknown(self):
        for engines in (
            {"Evil": "malicious"},
            {"Evil": {}},
            {"Evil": {"category": "weird"}},
            "not-a-dict",
        ):
            with self.subTest(engines=engines):
                self.assertEqual(
                    derive_verdict(
                        malicious=0, suspicious=0, harmless=0,
                        undetected=70, engines=engines,
                    ),
                    "unknown",
                )

    def test_ahnlab_sole_generic_pup_still_tolerated(self):
        engines = {
            "AhnLab-V3": {
                "category": "malicious",
                "result": "PUP/Android.Malct.1228668",
            }
        }
        self.assertEqual(
            derive_verdict(
                malicious=1, suspicious=0, harmless=0, undetected=70,
                engines=engines,
            ),
            "clean-tolerated",
        )
        # ...but with zero counts it is a contradiction, not clean,
        # and a non-PUP AhnLab detection still blocks.
        self.assertEqual(
            derive_verdict(
                malicious=0, suspicious=0, harmless=0, undetected=70,
                engines=engines,
            ),
            "unsafe",
        )
        engines["AhnLab-V3"]["result"] = "Trojan/Android.X"
        self.assertEqual(
            derive_verdict(
                malicious=1, suspicious=0, harmless=0, undetected=70,
                engines=engines,
            ),
            "unsafe",
        )

    def test_live_stats_strictness(self):
        self.assertIsNone(
            VirusTotalClient._strict_stats({"malicious": 0.9, "undetected": 70})
        )
        self.assertIsNone(
            VirusTotalClient._strict_stats({"malicious": True, "undetected": 70})
        )
        self.assertEqual(
            VirusTotalClient._strict_stats({"malicious": 0, "undetected": 70}),
            {"malicious": 0, "undetected": 70},
        )


class MergeFaultInjectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_unparseable_result_recorded_as_failure_not_in_payload(self):
        bad = _result(malicious=0.9)
        _chunk(self.root, "a", {
            "results": [bad], "failures": [], "provenance": PROVENANCE,
        })
        results, failures, _cache = merge_virustotal_reports.load_chunk_results(
            self.root
        )
        self.assertEqual(results, [])
        self.assertTrue(
            any(f.startswith("youtube-morphe-arm64-v8a.apk:") for f in failures),
            failures,
        )
        out_json, out_md = self.root / "out.json", self.root / "out.md"
        merge_virustotal_reports.merge_reports(
            self.root, out_json, out_md, "title"
        )
        payload = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(payload["results"], [])
        self.assertTrue(payload["failures"])
        # The gate withholds the pair on that failure.
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("youtube", "morphe")]
        )
        self.assertEqual(len(exclusions), 1)

    def test_broken_chunk_recorded_and_voids_provenance(self):
        _chunk(self.root, "a", {
            "results": [_result()], "failures": [], "provenance": PROVENANCE,
        })
        _chunk(self.root, "b", "{not json")
        results, failures, _cache = merge_virustotal_reports.load_chunk_results(
            self.root
        )
        self.assertEqual(len(results), 1)
        self.assertTrue(any("unreadable" in f for f in failures), failures)
        self.assertIsNone(
            merge_virustotal_reports.load_chunk_provenance(self.root)
        )

    def test_future_dated_clean_does_not_beat_malicious(self):
        future_clean = _result(last_analysis_date=NOW + 10**7)
        malicious = _result(
            malicious=5, undetected=55, verdict="unsafe",
            last_analysis_date=NOW - 30,
        )
        _chunk(self.root, "a", {
            "results": [future_clean], "failures": [],
            "provenance": PROVENANCE,
        })
        _chunk(self.root, "b", {
            "results": [malicious], "failures": [], "provenance": PROVENANCE,
        })
        results, failures, _cache = merge_virustotal_reports.load_chunk_results(
            self.root
        )
        self.assertEqual([r["verdict"] for r in results], ["unsafe"])
        self.assertTrue(failures)

    def test_fresher_clean_does_not_erase_malicious_same_bytes(self):
        malicious = _result(
            malicious=5, undetected=55, verdict="unsafe",
            last_analysis_date=NOW - 3600,
        )
        clean = _result(last_analysis_date=NOW - 60)
        _chunk(self.root, "a", {
            "results": [malicious], "failures": [], "provenance": PROVENANCE,
        })
        _chunk(self.root, "b", {
            "results": [clean], "failures": [], "provenance": PROVENANCE,
        })
        results, _failures, _cache = merge_virustotal_reports.load_chunk_results(
            self.root
        )
        self.assertEqual([r["verdict"] for r in results], ["unsafe"])

    def test_expired_result_rejected_with_failure(self):
        _chunk(self.root, "a", {
            "results": [_result(last_analysis_date=NOW - 200 * 86400)],
            "failures": [], "provenance": PROVENANCE,
        })
        results, failures, _cache = merge_virustotal_reports.load_chunk_results(
            self.root
        )
        self.assertEqual(results, [])
        self.assertTrue(failures)

    def test_missing_or_mixed_provenance_voids_consensus(self):
        _chunk(self.root, "a", {
            "results": [_result()], "failures": [], "provenance": PROVENANCE,
        })
        _chunk(self.root, "b", {"results": [], "failures": []})
        self.assertIsNone(
            merge_virustotal_reports.load_chunk_provenance(self.root)
        )
        # Mixed attempt.
        with tempfile.TemporaryDirectory() as other:
            root = Path(other)
            _chunk(root, "a", {
                "results": [], "failures": [], "provenance": PROVENANCE,
            })
            _chunk(root, "b", {
                "results": [], "failures": [],
                "provenance": {**PROVENANCE, "run_attempt": "2"},
            })
            self.assertIsNone(
                merge_virustotal_reports.load_chunk_provenance(root)
            )
        # Partial provenance.
        with tempfile.TemporaryDirectory() as other:
            root = Path(other)
            _chunk(root, "a", {
                "results": [], "failures": [],
                "provenance": {"run_id": "42", "release_tag": "2026-test"},
            })
            self.assertIsNone(
                merge_virustotal_reports.load_chunk_provenance(root)
            )

    def test_cache_only_file_does_not_void_provenance(self):
        _chunk(self.root, "a", {
            "results": [_result()], "failures": [], "provenance": PROVENANCE,
        })
        (self.root / "virustotal-cache-v1.json").write_text(
            json.dumps({"version": 1, "results": {}}), encoding="utf-8"
        )
        self.assertEqual(
            merge_virustotal_reports.load_chunk_provenance(self.root),
            PROVENANCE,
        )


class GateProvenanceManifestTests(unittest.TestCase):
    def _enforce(self, root: Path, payload, *, manifests=None):
        report_root = root / "build-results"
        report_root.mkdir(parents=True, exist_ok=True)
        (report_root / "youtube-morphe.json").write_text(
            json.dumps(
                {"app_name": "youtube", "source": "morphe", "status": "success"}
            ),
            encoding="utf-8",
        )
        artifact = root / "all-apks" / "apk-youtube-morphe"
        artifact.mkdir(parents=True, exist_ok=True)
        (artifact / "YouTube.apk").write_bytes(b"apk")
        release_dir = root / "release-apks"
        release_dir.mkdir(parents=True, exist_ok=True)
        (release_dir / "YouTube.apk").write_bytes(b"apk")
        vt_report = root / "vt.json"
        vt_report.write_text(json.dumps(payload), encoding="utf-8")
        base_inputs = root / "base-apk-inputs"
        if manifests is not None:
            for index, manifest in enumerate(manifests):
                sub = base_inputs / f"leg-{index}"
                sub.mkdir(parents=True, exist_ok=True)
                text = (
                    manifest if isinstance(manifest, str)
                    else json.dumps(manifest)
                )
                (sub / "manifest.json").write_text(text, encoding="utf-8")
        with mock.patch.dict(os.environ, {}, clear=False):
            for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "EXPECTED_MATRIX"):
                os.environ.pop(key, None)
            return virustotal_gate.enforce_release_gate(
                vt_report=vt_report,
                artifact_root=root / "all-apks",
                report_root=report_root,
                release_dir=release_dir,
                exclusions_path=root / "exclusions.json",
                release_tag="2026-test",
                base_inputs_root=base_inputs,
            ), release_dir

    def _manifest(self, **over):
        manifest = {
            "app_name": "youtube",
            "source": "morphe",
            "path": "youtube-morphe-arm64-v8a.apk",
            "sha256": "a" * 64,
        }
        manifest.update(over)
        return manifest

    def _payload(self, **over):
        payload = {
            "results": [_result()],
            "failures": [],
            "provenance": dict(PROVENANCE),
        }
        payload.update(over)
        return payload

    def test_complete_evidence_passes(self):
        with tempfile.TemporaryDirectory() as td:
            exclusions, release_dir = self._enforce(
                Path(td), self._payload(), manifests=[self._manifest()]
            )
            self.assertEqual(exclusions, [])
            self.assertTrue((release_dir / "YouTube.apk").exists())

    def test_missing_provenance_withholds(self):
        payload = self._payload()
        del payload["provenance"]
        with tempfile.TemporaryDirectory() as td:
            exclusions, release_dir = self._enforce(
                Path(td), payload, manifests=[self._manifest()]
            )
            self.assertEqual(len(exclusions), 1)
            self.assertFalse((release_dir / "YouTube.apk").exists())

    def test_partial_provenance_withholds(self):
        payload = self._payload(
            provenance={"run_id": "42", "release_tag": "2026-test"}
        )
        with tempfile.TemporaryDirectory() as td:
            exclusions, _ = self._enforce(
                Path(td), payload, manifests=[self._manifest()]
            )
            self.assertEqual(len(exclusions), 1)

    def test_missing_base_inputs_root_withholds(self):
        with tempfile.TemporaryDirectory() as td:
            exclusions, release_dir = self._enforce(
                Path(td), self._payload(), manifests=None
            )
            self.assertEqual(len(exclusions), 1)
            self.assertFalse((release_dir / "YouTube.apk").exists())

    def test_hashless_manifest_withholds(self):
        manifest = self._manifest()
        del manifest["sha256"]
        with tempfile.TemporaryDirectory() as td:
            exclusions, _ = self._enforce(
                Path(td), self._payload(), manifests=[manifest]
            )
            self.assertEqual(len(exclusions), 1)

    def test_broken_sibling_manifest_withholds(self):
        # One valid manifest + one unreadable sibling: the sibling
        # file must not be hidden by the valid clean result.
        with tempfile.TemporaryDirectory() as td:
            exclusions, _ = self._enforce(
                Path(td), self._payload(),
                manifests=[self._manifest(), "{broken"],
            )
            self.assertEqual(len(exclusions), 1)

    def test_unscanned_sibling_file_withholds(self):
        sibling = self._manifest(
            path="youtube-morphe-armeabi-v7a.apk", sha256="b" * 64
        )
        with tempfile.TemporaryDirectory() as td:
            exclusions, _ = self._enforce(
                Path(td), self._payload(),
                manifests=[self._manifest(), sibling],
            )
            self.assertEqual(len(exclusions), 1)
            self.assertIn("armeabi-v7a", exclusions[0].reason)

    def test_future_dated_gate_result_is_unknown(self):
        item = _result(last_analysis_date=NOW + 10**7)
        self.assertEqual(virustotal_gate._effective_verdict(item), "unknown")


class UnknownCacheTests(unittest.TestCase):
    def test_parse_cache_entry_rejects_unknown(self):
        entry = _result(
            undetected=2, harmless=0, verdict="unknown",
        )
        self.assertIsNone(
            parse_cache_entry(
                "a" * 64, entry, now=time.time(),
                max_age_seconds=90 * 86400,
            )
        )

    def test_cache_payload_excludes_unknown(self):
        from scripts.virustotal_report import ScanResult

        def make(verdict, sha):
            return ScanResult(
                file="a.apk", sha256=sha, size=1, analysis_id="",
                malicious=0, suspicious=0, harmless=10, undetected=60,
                timeout=0, failure=0, unsupported=0, verdict=verdict,
                method="hash lookup", engines={}, permalink="",
                last_analysis_date=NOW, reanalyzed=False,
            )

        payload = scan_virustotal._cache_payload(
            {"a" * 64: make("unknown", "a" * 64),
             "b" * 64: make("clean", "b" * 64)}
        )
        self.assertEqual(list(payload["results"]), ["b" * 64])


class PruneOverDeleteTests(unittest.TestCase):
    def test_youtube_exclusion_does_not_prune_youtube_music(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            release = root / "release-apks"
            release.mkdir()
            for name in (
                "youtube-arm64-v8a-morphe-v1.apk",
                "youtube-music-arm64-v8a-morphe-v1.apk",
                "youtube-music-arm64-v8a-youtube-v1.apk",
            ):
                (release / name).write_bytes(b"apk")
            exclusion = virustotal_gate.Exclusion(
                app_name="youtube", source="morphe",
                verdict="unsafe", reason="x",
            )
            virustotal_gate._prune_excluded(
                [exclusion],
                artifact_root=root / "all-apks",
                release_dir=release,
            )
            self.assertEqual(
                sorted(p.name for p in release.glob("*.apk")),
                [
                    "youtube-music-arm64-v8a-morphe-v1.apk",
                    "youtube-music-arm64-v8a-youtube-v1.apk",
                ],
            )
            self.assertEqual(
                exclusion.apk_files, ["youtube-arm64-v8a-morphe-v1.apk"]
            )


class FinalRunAttemptTests(unittest.TestCase):
    def _load(self, provenance):
        payload = {"results": [], "failures": [], "provenance": provenance}
        with (
            mock.patch.object(
                create_release.draft_release, "list_asset_names",
                return_value=[create_release.VT_FINAL_REPORT.name],
            ),
            mock.patch.object(
                create_release.draft_release, "download_asset",
                return_value=None,
            ),
            mock.patch.object(
                create_release.virustotal_gate, "load_final_report",
                return_value=payload,
            ),
            mock.patch.dict(
                os.environ,
                {"GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "2"},
            ),
        ):
            return create_release._load_final_scan(
                "2026-test", "owner/repo", scan_enabled=True
            )

    def test_missing_run_attempt_untrusted(self):
        result = self._load({"run_id": "42", "release_tag": "2026-test"})
        self.assertEqual(result["results"], [])
        self.assertTrue(result["failures"])

    def test_stale_run_attempt_untrusted(self):
        result = self._load(
            {"run_id": "42", "run_attempt": "1", "release_tag": "2026-test"}
        )
        self.assertEqual(result["results"], [])
        self.assertTrue(result["failures"])

    def test_current_run_attempt_trusted(self):
        result = self._load(
            {"run_id": "42", "run_attempt": "2", "release_tag": "2026-test"}
        )
        self.assertEqual(result["failures"], [])


if __name__ == "__main__":
    unittest.main()
