"""Stale-verdict re-upload (Prime Video Android TV, 2026-12-25).

POST /analyse stayed 409 AlreadyExistsError for 5+ hours across five
builds and never produced a fresh verdict or an analysis ID.  The leg
client now re-uploads the file itself for stale/inconclusive records;
recovery surfaces submission-history diagnostics and persists pending
analysis IDs + first-queued times across runs.
"""
from __future__ import annotations

import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from scripts import recover_virustotal_results as recover_module
from tests.test_recover_virustotal_results import (
    SHA_BRAVE, FakeLookup, _attributes, _manifest,
)
from tests.test_virustotal import FakeClient, FakeResponse, clean_report


class LegReuploadTests(unittest.TestCase):
    """Fresh rule: the leg client always uploads the file itself;
    no hash-record GET, no POST /analyse, no adopted verdict."""

    def test_uploads_without_hash_lookup(self):
        client = FakeClient([
            FakeResponse(200, {"data": {"id": "analysis-1"}}),
        ])
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            lookup = client.lookup_hash(Path(stream.name), "a" * 64)
            self.assertEqual(client.calls, [])
            prepared = client.prepare_lookup(Path(stream.name), lookup)
        self.assertEqual(prepared.analysis_id, "analysis-1")
        self.assertEqual(prepared.method, "uploaded")
        self.assertTrue(
            any(url.endswith("/files") for _m, url in client.calls))
        self.assertFalse(
            any("/files/" in url for _m, url in client.calls))

    def test_fresh_existing_verdict_still_uploads(self):
        client = FakeClient([
            FakeResponse(200, {"data": {"id": "analysis-fresh"}}),
            FakeResponse(200, {"data": {"attributes": {
                "status": "completed", "date": int(time.time()),
                "stats": {"malicious": 0, "suspicious": 0,
                          "undetected": 11},
                "results": {},
            }}}),
        ])
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            result = client.scan_lookup(
                Path(stream.name),
                client.lookup_hash(Path(stream.name), "b" * 64))
        self.assertEqual(result.method, "uploaded")
        self.assertEqual(result.analysis_id, "analysis-fresh")
        self.assertEqual([c[0] for c in client.calls], ["POST", "GET"])


class RecoveryPersistTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.report = root / "virustotal_base_results.json"
        self.markdown = root / "virustotal_base_results.md"
        self.base_inputs = root / "base-apk-inputs"
        _manifest(self.base_inputs, "brave", "dh6k",
                  "brave-dh6k-arm64-v8a.apks", SHA_BRAVE)
        # Production merged report: provenance with this run's
        # scan start, before the pending analysis is queued.
        self.report.write_text(
            json.dumps({
                "results": [], "failures": [],
                "provenance": {
                    "run_id": "1", "run_attempt": "1",
                    "release_tag": "2026-test",
                    "scan_started_at": int(time.time()) - 3600,
                },
            }),
            encoding="utf-8")

    def _recover(self, fake, budget=5.0):
        now = [1000.0]
        return recover_module.recover(
            self.report, self.markdown, self.base_inputs,
            api_key="test-key", budget_seconds=budget,
            stale_budget_seconds=budget, request_interval=0,
            title="t", lookup_factory=lambda: fake,
            clock=lambda: now[0],
            sleeper=lambda s: now.__setitem__(0, now[0] + s),
            wall_clock=time.time)

    def test_pending_analysis_id_persisted_and_resumed(self):
        stale = _attributes(
            last_analysis_date=int(time.time()) - 97 * 86400,
            size=21849734, times_submitted=3, last_submission_date=123)

        class Queued(FakeLookup):
            def lookup(self, sha256):
                return stale

            def reanalyze(self, sha256):
                self.reanalyzed.append(sha256)
                return "analysis-pending"

            def analysis(self, analysis_id):
                return {"status": "queued"}

        fake = Queued({})
        self.assertEqual(self._recover(fake), 0)
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        record = payload["pending_analyses"][SHA_BRAVE]
        self.assertEqual(record["analysis_id"], "analysis-pending")
        self.assertGreater(record["first_queued_at"], 0)

        # A later recovery pass in the SAME run resumes the
        # persisted ID without re-POSTing (first_queued_at is
        # at/after scan_started_at; a previous run's pending
        # would be dropped and reanalysed instead).
        class Resumed(FakeLookup):
            def analysis(self, analysis_id):
                assert analysis_id == "analysis-pending"
                return {"status": "completed", "date": int(time.time()),
                        "stats": {"malicious": 0, "suspicious": 0,
                                  "harmless": 0, "undetected": 66,
                                  "timeout": 0, "failure": 0,
                                  "type-unsupported": 8},
                        "results": {}}

        fake2 = Resumed({SHA_BRAVE: [_attributes()]})
        self.assertEqual(self._recover(fake2, budget=60.0), 1)
        self.assertEqual(fake2.reanalyzed, [])
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertNotIn(SHA_BRAVE, payload.get("pending_analyses") or {})

    def test_inconclusive_reason_surfaces_submission_history(self):
        reason = recover_module._inconclusive_reason(
            _attributes(last_analysis_date=1, size=10,
                        times_submitted=2, last_submission_date=99),
            now=time.time(), max_age=90 * 86400)
        for field in ("size=10", "times_submitted=2",
                      "last_submission_date=99", "last_analysis_date=1"):
            self.assertIn(field, reason)


if __name__ == "__main__":
    unittest.main()
