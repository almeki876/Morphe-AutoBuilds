"""409 AlreadyExistsError handling (Prime Video Android TV, 2026-12-25).

A stale verdict (>90 days) needs a fresh analysis.  Two legs sharing
one base APK hash both POSTed /analyse; VT queued one and answered
409 AlreadyExistsError to the other.  Both clients treated 409 as a
generic failure, burned their attempt caps, and withheld the pair as
a silent "unknown" after the 600s recovery budget.  These tests pin:
409 = analysis already queued (poll, do not fail, do not burn
attempts), same-hash dedupe, the stale-only budget extension, and
exclusion reasons that distinguish 409/quota/stale/no-verdict.
"""

from __future__ import annotations

import concurrent.futures
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError

from scripts import recover_virustotal_results as recover_module
from scripts import virustotal_gate
from scripts.virustotal import HashLookup, VirusTotalClient, VirusTotalError
from tests.test_recover_virustotal_results import (
    SHA_BRAVE,
    FakeLookup,
    _attributes,
    _manifest,
)
from tests.test_virustotal import FakeClient, FakeResponse, clean_report

REPO_ROOT = Path(__file__).resolve().parents[1]
ALREADY_EXISTS = {
    "error": {
        "code": "AlreadyExistsError",
        "message": "The resource already exists.",
    }
}


class LegClient409Tests(unittest.TestCase):
    def test_stale_verdict_reuploads_file_instead_of_analyse_post(self):
        # 2026-12-25 PDCA: POST /analyse stayed 409-queued 5+ hours
        # with no analysis ID.  A stale verdict now re-uploads the
        # file itself; the upload returns an ID to poll.
        client = FakeClient(
            [
                FakeResponse(200, {"data": {"id": "analysis-reupload"}}),
                FakeResponse(200, {"data": {"attributes": {
                    "status": "completed",
                    "date": int(time.time()),
                    "stats": {"malicious": 0, "suspicious": 0,
                              "undetected": 66},
                    "results": {},
                }}}),
            ],
        )
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            result = client.scan_lookup(
                Path(stream.name),
                client.lookup_hash(Path(stream.name), "a" * 64),
            )
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.method, "uploaded")
        self.assertEqual(result.analysis_id, "analysis-reupload")
        self.assertEqual(
            client.calls,
            [
                ("POST", "https://www.virustotal.com/api/v3/files"),
                ("GET", "https://www.virustotal.com/api/v3/analyses/analysis-reupload"),
            ],
        )
        self.assertFalse(
            any(url.endswith("/analyse") for _m, url in client.calls)
        )

    def test_same_hash_lookup_is_deduped(self):
        # Same-hash legs share one fresh upload (quota care).
        client = FakeClient([])
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            first = client.lookup_hash(Path(stream.name), "b" * 64)
            second = client.lookup_hash(Path(stream.name), "b" * 64)
        self.assertIs(first, second)
        self.assertEqual(client.calls, [])

    def test_same_hash_concurrent_prepare_uploads_once(self):
        # Quota care: concurrent prepare_lookup for one hash must
        # upload once and share the analysis_id, even when both
        # threads miss the lookup cache.  Different hashes still
        # upload separately.
        client = FakeClient(
            [
                FakeResponse(200, {"data": {"id": "analysis-shared"}}),
                FakeResponse(200, {"data": {"id": "analysis-other"}}),
            ],
        )
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            path = Path(stream.name)
            lookup = HashLookup(
                "d" * 64, None, {}, {}, "uploaded", None, False)
            with concurrent.futures.ThreadPoolExecutor(4) as pool:
                prepared = list(pool.map(
                    lambda _i: client.prepare_lookup(path, lookup),
                    range(4),
                ))
            other = client.prepare_lookup(
                path,
                HashLookup("e" * 64, None, {}, {}, "uploaded",
                           None, False),
            )
        self.assertEqual(
            {item.analysis_id for item in prepared},
            {"analysis-shared"})
        self.assertEqual(other.analysis_id, "analysis-other")
        posts = [call for call in client.calls if call[0] == "POST"]
        self.assertEqual(len(posts), 2)

    def test_409_timeout_names_the_category_and_never_reuses_stale(self):
        client = FakeClient([], analysis_timeout=0)
        lookup = HashLookup(
            "c" * 64,
            None,
            {"malicious": 0, "undetected": 60},
            {},
            "reanalyzed",
            int(time.time()) - 97 * 86400,
            True,
        )
        with tempfile.NamedTemporaryFile(suffix=".apk") as stream:
            with self.assertRaises(VirusTotalError) as caught:
                client.finish_lookup(Path(stream.name), lookup)
        self.assertIn("analysis-queued-409", str(caught.exception))


class Recovery409Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.report = self.root / "virustotal_base_results.json"
        self.markdown = self.root / "virustotal_base_results.md"
        self.base_inputs = self.root / "base-apk-inputs"
        _manifest(
            self.base_inputs, "brave", "dh6k",
            "brave-dh6k-arm64-v8a.apks", SHA_BRAVE,
        )
        self.report.write_text(
            json.dumps({"results": [], "failures": []}),
            encoding="utf-8",
        )

    def _recover(self, fake, *, budget=60.0, stale_budget=1800.0,
                 clock=None, sleeper=None):
        return recover_module.recover(
            self.report,
            self.markdown,
            self.base_inputs,
            api_key="test-key",
            budget_seconds=budget,
            stale_budget_seconds=stale_budget,
            request_interval=0,
            title="VirusTotal base APK scan results (before patching)",
            lookup_factory=lambda: fake,
            clock=clock or time.monotonic,
            sleeper=sleeper or (lambda _seconds: None),
        )

    def test_409_queued_then_fresh_record_recovers_via_followup_id(self):
        # 409-queued analysis completes (record newer than
        # baseline) but carries no analysis_id; recovery requests
        # one follow-up reanalysis, polls it by ID, and only then
        # adopts -- gate fresh proof requires the ID.
        stale = _attributes(
            last_analysis_date=int(time.time()) - 97 * 86400
        )

        class QueuedLookup(FakeLookup):
            def reanalyze(self, sha256):
                self.reanalyzed.append(sha256)
                if len(self.reanalyzed) == 1:
                    return None  # 409: already queued
                return "analysis-followup"

            def analysis(self, analysis_id):
                return {"status": "completed", "date": int(time.time()),
                        "stats": {"malicious": 0, "suspicious": 0,
                                  "harmless": 0, "undetected": 66,
                                  "timeout": 0, "failure": 0,
                                  "type-unsupported": 8},
                        "results": {}}

        fake = QueuedLookup({SHA_BRAVE: [stale, _attributes()]})
        appended = self._recover(fake)
        self.assertEqual(appended, 1)
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE, SHA_BRAVE])
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertTrue(payload["results"][0]["reanalyzed"])
        self.assertEqual(
            payload["results"][0]["analysis_id"], "analysis-followup")
        self.assertEqual(
            payload["results"][0]["method"],
            "reanalyzed (recovered at release gate)")

    def test_409_idless_fresh_record_withholds_fail_closed(self):
        stale = _attributes(
            last_analysis_date=int(time.time()) - 97 * 86400
        )

        class QueuedLookup(FakeLookup):
            def reanalyze(self, sha256):
                self.reanalyzed.append(sha256)
                return None

        fake = QueuedLookup({SHA_BRAVE: [stale, _attributes()]})
        now = [1000.0]
        appended = self._recover(
            fake, budget=10.0, stale_budget=200.0,
            clock=lambda: now[0],
            sleeper=lambda s: now.__setitem__(0, now[0] + s),
        )
        self.assertEqual(appended, 0)
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(payload["results"], [])
        notes = payload.get("recovery_notes") or []
        self.assertTrue(any("no-fresh-proof" in n for n in notes), notes)

    def test_stale_409_extends_budget_and_reason_is_recorded(self):
        stale = _attributes(
            last_analysis_date=int(time.time()) - 97 * 86400
        )

        class QueuedLookup(FakeLookup):
            def lookup(self, sha256):
                self.calls.append(sha256)
                return stale

            def reanalyze(self, sha256):
                self.reanalyzed.append(sha256)
                return None

        fake = QueuedLookup({})
        now = [1000.0]

        def sleeper(seconds):
            now[0] += seconds

        appended = self._recover(
            fake,
            budget=10.0,
            stale_budget=100.0,
            clock=lambda: now[0],
            sleeper=sleeper,
        )
        self.assertEqual(appended, 0)
        # The normal 10s budget was extended for the stale case...
        self.assertGreater(now[0], 1010.0)
        # ...with one reanalysis request for the hash (dedupe).
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE])
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        notes = payload.get("recovery_notes") or []
        self.assertTrue(
            any("analysis-queued-409" in note for note in notes), notes
        )
        exclusions = virustotal_gate.compute_exclusions(
            payload,
            [("brave", "dh6k")],
            expected_files=virustotal_gate.expected_base_files(
                self.base_inputs
            ),
            expected_hashes=virustotal_gate.expected_base_hashes(
                self.base_inputs
            ),
        )
        self.assertEqual(len(exclusions), 1)
        self.assertIn("analysis-queued-409", exclusions[0].reason)

    def test_quota_error_reason_is_distinguished(self):
        class QuotaLookup(FakeLookup):
            def lookup(self, sha256):
                raise recover_module.VirusTotalApiError(
                    429, "QuotaExceededError", "quota exceeded", "lookup"
                )

        fake = QuotaLookup({})
        now = [2000.0]
        appended = self._recover(
            fake,
            budget=5.0,
            clock=lambda: now[0],
            sleeper=lambda seconds: now.__setitem__(0, now[0] + seconds),
        )
        self.assertEqual(appended, 0)
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        notes = payload.get("recovery_notes") or []
        self.assertTrue(any(note.split(": ", 1)[-1].startswith("quota:")
                            for note in notes), notes)

    def test_lookup_client_409_returns_none_with_code_logged(self):
        body = json.dumps(ALREADY_EXISTS).encode()

        def opener(request, timeout=None):
            raise HTTPError(
                request.full_url, 409, "Conflict", {}, io.BytesIO(body)
            )

        client = recover_module.VirusTotalLookup(
            "test-key", request_interval=0, opener=opener
        )
        self.assertIsNone(client.reanalyze(SHA_BRAVE))

    def test_lookup_client_error_preserves_code_and_message(self):
        body = json.dumps(
            {"error": {"code": "QuotaExceededError",
                       "message": "quota exceeded"}}
        ).encode()

        def opener(request, timeout=None):
            raise HTTPError(
                request.full_url, 429, "Too Many", {}, io.BytesIO(body)
            )

        client = recover_module.VirusTotalLookup(
            "test-key", request_interval=0, opener=opener,
            sleeper=lambda _seconds: None,
        )
        with self.assertRaises(
            recover_module.VirusTotalApiError
        ) as caught:
            client.lookup(SHA_BRAVE)
        self.assertTrue(caught.exception.is_quota)
        self.assertIn("QuotaExceededError", str(caught.exception))
        self.assertIn("quota exceeded", str(caught.exception))


class WorkflowBudgetWiringTests(unittest.TestCase):
    def test_recovery_steps_allow_the_extended_stale_budget(self):
        workflow = (
            REPO_ROOT / ".github" / "workflows" / "build.yml"
        ).read_text(encoding="utf-8")
        self.assertEqual(
            workflow.count("VT_RECOVERY_STALE_BUDGET_SECONDS: '1800'"), 2
        )
        self.assertEqual(
            workflow.count("VT_RECOVERY_BUDGET_SECONDS: '600'"), 2
        )
        self.assertEqual(
            recover_module.STALE_RECOVERY_BUDGET_SECONDS, 1800.0
        )


if __name__ == "__main__":
    unittest.main()
