"""2026-12-11 silent no-publish: all five targeted legs withheld by a
sole AhnLab-V3 generic PUP detection; CIR job green, nothing published.
"""
import unittest
from pathlib import Path

from scripts.virustotal_report import derive_verdict, tolerated_engines

ROOT = Path(__file__).resolve().parent.parent


def verdict(engine, result):
    return derive_verdict(
        malicious=1, suspicious=0, harmless=0, undetected=62,
        engines={engine: {"category": "malicious", "result": result}},
        failure=0, timeout=3,
    )


class AhnLabPupTest(unittest.TestCase):
    def test_sole_ahnlab_pup_is_clean_tolerated(self):
        self.assertEqual(
            verdict("AhnLab-V3", "PUP/Android.Malct.1228668"),
            "clean-tolerated",
        )

    def test_ahnlab_non_pup_still_blocks(self):
        self.assertEqual(
            verdict("AhnLab-V3", "Trojan/Android.Agent"), "unsafe")

    def test_other_engine_pup_still_blocks(self):
        self.assertEqual(verdict("Avast", "PUP/Android.X"), "unsafe")

    def test_tolerated_engines_names_ahnlab_pup(self):
        engines = {"AhnLab-V3": {"category": "malicious",
                                  "result": "PUP/Android.Malct.1"}}
        self.assertEqual(tolerated_engines(engines), ["AhnLab-V3"])


class LoudNoPublishTest(unittest.TestCase):
    def test_create_release_never_skips_publication_cleanly(self):
        src = (ROOT / "scripts/create_release.py").read_text()
        self.assertNotIn("skipping publication cleanly", src)
        self.assertIn("Failing loudly instead of", src)

    def test_workflow_fails_when_built_legs_publish_nothing(self):
        src = (ROOT / ".github/workflows/build.yml").read_text()
        self.assertIn("Fail if Built Legs Published Nothing", src)


if __name__ == "__main__":
    unittest.main()
