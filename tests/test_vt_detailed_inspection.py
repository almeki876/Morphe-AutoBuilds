"""Detailed inspection before tolerating AhnLab-V3-only PUP.

Owner instruction 2026-12-11: when a patched APK trips the sole
AhnLab-V3 generic PUP detection, inspect in detail before tolerating
— base vs patched, every other engine, detection name/category —
record the evidence, and withhold unless it is an isolated generic
PUP with a clean base and no corroboration.
"""

import hashlib
import tempfile
import unittest
from pathlib import Path

from scripts import virustotal_gate
from scripts.virustotal_report import inspect_tolerated_pup


def _item(filename, *, malicious=0, suspicious=0, undetected=65,
          harmless=5, failure=0, timeout=0, engines=None, sha="a" * 64):
    return {
        "file": filename,
        "sha256": sha,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "timeout": timeout,
        "failure": failure,
        "engines": engines or {},
        "permalink": "https://www.virustotal.com/gui/file/" + sha,
    }


AHNLAB = {
    "AhnLab-V3": {
        "category": "malicious",
        "result": "PUP/Android.Malct.1228668",
    }
}


def _final(**kw):
    return _item(
        "youtube-arm64-v8a-morphe-v1.apk",
        malicious=1, engines=dict(AHNLAB), **kw,
    )


def _base(**kw):
    return _item("youtube-morphe-arm64-v8a.apk", **kw)


class InspectToleratedPupTests(unittest.TestCase):
    def test_isolated_pup_clean_base_tolerated_with_evidence(self):
        evidence = inspect_tolerated_pup(_final(), [_base()])
        self.assertTrue(evidence["tolerated"])
        self.assertEqual(evidence["engine"], "AhnLab-V3")
        self.assertEqual(
            evidence["detection"], "PUP/Android.Malct.1228668")
        self.assertEqual(evidence["base_verdicts"], ["clean"])
        self.assertEqual(evidence["other_engines_detecting"], [])
        self.assertGreaterEqual(evidence["engines_completed"], 30)

    def test_dirty_base_withholds(self):
        base = _base(malicious=1, engines=dict(AHNLAB))
        evidence = inspect_tolerated_pup(_final(), [base])
        self.assertFalse(evidence["tolerated"])
        self.assertTrue(evidence["failed_checks"])

    def test_missing_base_evidence_withholds(self):
        evidence = inspect_tolerated_pup(_final(), [])
        self.assertFalse(evidence["tolerated"])

    def test_few_completed_engines_withholds(self):
        evidence = inspect_tolerated_pup(
            _final(undetected=5, harmless=0), [_base()])
        self.assertFalse(evidence["tolerated"])

    def test_non_pup_detection_withholds(self):
        final = _item(
            "youtube-arm64-v8a-morphe-v1.apk", malicious=1,
            engines={"AhnLab-V3": {
                "category": "malicious",
                "result": "Trojan/Android.Agent",
            }},
        )
        self.assertFalse(inspect_tolerated_pup(final, [_base()])["tolerated"])


class FinalGateInspectionTests(unittest.TestCase):
    def _run_gate(self, base_payload):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "apk-youtube-morphe"
            artifact.mkdir(parents=True)
            name = "youtube-arm64-v8a-morphe-v1.apk"
            data = b"patched-bytes"
            (artifact / name).write_bytes(data)
            sha = hashlib.sha256(data).hexdigest()
            final = _final(sha=sha)
            final["verdict"] = "clean-tolerated"
            inspections = []
            exclusions = virustotal_gate.compute_final_exclusions(
                {"results": [final], "failures": []},
                [("youtube", "morphe")],
                artifact_root=root,
                base_payload=base_payload,
                inspections_out=inspections,
            )
            return exclusions, inspections

    def test_gate_publishes_after_passing_inspection(self):
        exclusions, inspections = self._run_gate(
            {"results": [_base()]})
        self.assertEqual(exclusions, [])
        self.assertEqual(len(inspections), 1)
        self.assertTrue(inspections[0]["tolerated"])

    def test_gate_withholds_when_inspection_fails(self):
        exclusions, inspections = self._run_gate(None)
        self.assertEqual(len(exclusions), 1)
        self.assertIn("Detailed inspection", exclusions[0].reason)
        self.assertFalse(inspections[0]["tolerated"])


if __name__ == "__main__":
    unittest.main()
