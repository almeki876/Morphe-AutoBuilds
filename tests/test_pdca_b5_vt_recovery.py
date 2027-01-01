"""PDCA batch 5 regressions: VT recovery, gate freshness, evidence.

Covers P-30 (recovery drop-outs), P-88 (gate freshness defence in
depth), P-89 (tolerated-inspection evidence scope/content), and
P-63 telemetry (daily VT API consumption ledger).  Fail-closed
behaviour is asserted alongside every recovery improvement.
"""

import contextlib
import datetime
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError

from scripts import recover_virustotal_results as recover_module
from scripts import virustotal_gate
from scripts.virustotal_report import record_vt_api_usage

SHA_BRAVE = "b" * 64
SHA_TASKER = "c" * 64
BRAVE_FILE = "brave-dh6k-arm64-v8a.apks"
TASKER_FILE = "tasker-heval-arm64-v8a.apk"


def _manifest(root: Path, app: str, source: str, name: str, sha: str) -> None:
    directory = root / f"{app}-{source}"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "manifest.json").write_text(
        json.dumps(
            {
                "app_name": app,
                "source": source,
                "arch": "arm64-v8a",
                "version": "1.0",
                "path": f"base-apk-input/{name}",
                "sha256": sha,
            }
        ),
        encoding="utf-8",
    )


def _attributes(**overrides):
    attributes = {
        "size": 12345,
        "last_analysis_date": int(time.time()) - 60,
        "last_analysis_stats": {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 60,
            "timeout": 0,
            "confirmed-timeout": 0,
            "failure": 0,
            "type-unsupported": 4,
        },
        "last_analysis_results": {
            "EngineA": {"category": "undetected", "result": None},
        },
    }
    attributes.update(overrides)
    return attributes


def _analysis(undetected=60):
    return {
        "status": "completed",
        "date": int(time.time()) - 30,
        "stats": {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": undetected,
            "timeout": 0,
            "confirmed-timeout": 0,
            "failure": 0,
            "type-unsupported": 4,
        },
        "results": {
            "EngineA": {"category": "undetected", "result": None},
        },
    }


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += max(0.0, seconds)


class FakeLookup:
    """Queue-driven fake; list responses pop, exceptions raise."""

    def __init__(self, responses=None, analyses=None, reanalyze_results=None):
        self.responses = responses or {}
        self.analyses = analyses or {}
        self.reanalyze_results = list(reanalyze_results or [])
        self.calls = []
        self.reanalyzed = []
        self.analysis_calls = []
        self.request_count = 0
        self.deadline = None

    def set_deadline(self, deadline):
        self.deadline = deadline

    @staticmethod
    def _next(value):
        if isinstance(value, list):
            value = value.pop(0) if value else None
        if isinstance(value, BaseException):
            raise value
        return value

    def lookup(self, sha256):
        self.calls.append(sha256)
        self.request_count += 1
        return self._next(self.responses.get(sha256))

    def reanalyze(self, sha256):
        self.reanalyzed.append(sha256)
        self.request_count += 1
        if self.reanalyze_results:
            return self._next(self.reanalyze_results.pop(0))
        return f"analysis-{len(self.reanalyzed)}"

    def analysis(self, analysis_id):
        self.analysis_calls.append(analysis_id)
        self.request_count += 1
        if analysis_id not in self.analyses:
            # Fresh rule: recovery always reanalyses; by default
            # that analysis completes clean.
            return _analysis()
        return self._next(self.analyses.get(analysis_id))


class RecoverHarness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.report = self.root / "virustotal_base_results.json"
        self.markdown = self.root / "virustotal_base_results.md"
        self.base_inputs = self.root / "base-apk-inputs"
        _manifest(self.base_inputs, "brave", "dh6k", BRAVE_FILE, SHA_BRAVE)
        self.clock = FakeClock()

    def _write_report(self, results, failures=None):
        self.report.write_text(
            json.dumps(
                {
                    "results": results,
                    "failures": failures or [],
                    "cache": {"version": 1, "results": {}},
                    "provenance": {
                        "run_id": "1",
                        "run_attempt": "1",
                        "release_tag": "2026-test",
                        "scan_started_at": int(time.time()) - 3600,
                    },
                }
            ),
            encoding="utf-8",
        )

    def _recover(self, fake, budget=600.0, **kwargs):
        return recover_module.recover(
            self.report,
            self.markdown,
            self.base_inputs,
            api_key="test-key",
            budget_seconds=budget,
            request_interval=0,
            title="t",
            lookup_factory=lambda: fake,
            clock=self.clock,
            sleeper=self.clock.sleep,
            **kwargs,
        )

    def _payload(self):
        return json.loads(self.report.read_text(encoding="utf-8"))


class UnknownEntryRecoveryTests(RecoverHarness):
    def test_unknown_entry_is_recovered_and_replaced(self):
        # P-30/H-03: an unknown entry used to count as recorded, so
        # recovery never ran.  The recovered conclusive entry must
        # replace it, not sit beside it (the gate withholds on any
        # non-clean duplicate).
        self._write_report(
            [
                {
                    "file": BRAVE_FILE,
                    "sha256": SHA_BRAVE,
                    "size": 1,
                    "analysis_id": "",
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 3,
                    "timeout": 0,
                    "failure": 0,
                    "unsupported": 0,
                    "verdict": "unknown",
                    "method": "hash lookup",
                    "engines": {},
                    "permalink": "https://www.virustotal.com/gui/file/" + SHA_BRAVE,
                    "last_analysis_date": int(time.time()) - 120,
                    "reanalyzed": False,
                }
            ]
        )
        fake = FakeLookup({SHA_BRAVE: _attributes()})
        self.assertEqual(self._recover(fake), 1)
        entries = [
            item for item in self._payload()["results"]
            if item["file"] == BRAVE_FILE
        ]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["verdict"], "clean")
        exclusions = virustotal_gate.compute_exclusions(
            self._payload(),
            [("brave", "dh6k")],
            expected_files=virustotal_gate.expected_base_files(self.base_inputs),
            expected_hashes=virustotal_gate.expected_base_hashes(self.base_inputs),
        )
        self.assertEqual(exclusions, [])

    def test_fresh_unknown_stats_request_reanalysis(self):
        # A-M12: a completed-but-unknown verdict is inconclusive;
        # recovery must request a fresh analysis instead of
        # appending unknown and stopping.
        unknown = _attributes(
            last_analysis_stats={
                "malicious": 0, "suspicious": 0, "harmless": 0,
                "undetected": 3, "timeout": 0, "confirmed-timeout": 0,
                "failure": 0, "type-unsupported": 0,
            }
        )
        self._write_report([])
        fake = FakeLookup(
            {SHA_BRAVE: [unknown, unknown]},
            analyses={"analysis-1": [_analysis()]},
        )
        self.assertEqual(self._recover(fake), 1)
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE])

    def test_failure_substring_does_not_suppress_recovery(self):
        # P-30/H-04: "x<file>.bak: boom" names another file.
        self._write_report([], failures=[f"x{BRAVE_FILE}.bak: boom"])
        fake = FakeLookup({SHA_BRAVE: _attributes()})
        self.assertEqual(self._recover(fake), 1)
        self.assertEqual(fake.calls, [SHA_BRAVE])

    def test_strict_failure_still_suppresses_recovery(self):
        self._write_report([], failures=[f"{BRAVE_FILE}: scan failed"])
        fake = FakeLookup({SHA_BRAVE: _attributes()})
        self.assertEqual(self._recover(fake), 0)
        self.assertEqual(fake.calls, [])


class RetryTests(RecoverHarness):
    def test_404_is_retried_within_budget(self):
        self._write_report([])
        fake = FakeLookup({SHA_BRAVE: [None, None, _attributes()]})
        self.assertEqual(self._recover(fake), 1)
        self.assertEqual(len(fake.calls), 3)

    def test_404_gives_up_at_cap_fail_closed(self):
        self._write_report([])
        fake = FakeLookup({SHA_BRAVE: None})
        self.assertEqual(self._recover(fake), 0)
        self.assertEqual(
            len(fake.calls), recover_module.MAX_NOT_FOUND_ATTEMPTS
        )
        self.assertEqual(self._payload()["results"], [])

    def test_failed_reanalysis_request_is_retried(self):
        # A-M11: one transient reanalysis failure used to end
        # recovery for the whole budget.
        stale = _attributes(
            last_analysis_date=int(time.time()) - 200 * 86400
        )
        self._write_report([])
        fake = FakeLookup(
            {SHA_BRAVE: stale},
            analyses={"analysis-2": [_analysis()]},
            reanalyze_results=[
                RuntimeError("VirusTotal reanalysis HTTP 429"),
                "analysis-2",
            ],
        )
        self.assertEqual(self._recover(fake), 1)
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE, SHA_BRAVE])

    def test_completed_inconclusive_analysis_re_requests(self):
        stale = _attributes(
            last_analysis_date=int(time.time()) - 200 * 86400
        )
        self._write_report([])
        fake = FakeLookup(
            {SHA_BRAVE: stale},
            analyses={
                "analysis-1": [_analysis(undetected=3)],
                "analysis-2": [_analysis()],
            },
        )
        self.assertEqual(self._recover(fake), 1)
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE, SHA_BRAVE])


class BudgetTests(RecoverHarness):
    def test_zero_budget_makes_no_requests(self):
        # A-M10: the deadline check used to require a prior recovery,
        # so budget 0 still queried every pending hash once.
        self._write_report([])
        fake = FakeLookup({SHA_BRAVE: _attributes()})
        self.assertEqual(self._recover(fake, budget=0), 0)
        self.assertEqual(fake.calls, [])

    def test_recovered_entry_written_before_later_failure(self):
        # Incremental write-back: a kill after the first recovery
        # must not lose it.
        _manifest(
            self.base_inputs, "tasker", "heval", TASKER_FILE, SHA_TASKER
        )
        self._write_report([])

        class Kill(BaseException):
            pass

        # Fresh rule: both lookups/reanalyses happen before the
        # analysis polls; kill on the second poll, after the
        # first recovered entry was written back.
        fake = FakeLookup(
            {
                SHA_BRAVE: _attributes(),
                SHA_TASKER: _attributes(),
            },
            analyses={
                "analysis-1": [_analysis()],
                "analysis-2": [Kill()],
            },
        )
        with self.assertRaises(Kill):
            self._recover(fake)
        files = {item["file"] for item in self._payload()["results"]}
        self.assertEqual(files, {BRAVE_FILE})

    def test_client_caps_waits_by_deadline(self):
        sleeps = []
        clock = FakeClock()
        clock.now = 100.0

        def opener(request, timeout=None):
            raise HTTPError(
                request.full_url, 429, "rate", {"Retry-After": "300"}, None
            )

        client = recover_module.VirusTotalLookup(
            "key",
            request_interval=8,
            opener=opener,
            sleeper=sleeps.append,
            clock=clock,
            deadline=130.0,
        )
        with self.assertRaises(RuntimeError):
            client.lookup(SHA_BRAVE)
        # Retry-After 300s is capped by the 30s remaining budget.
        self.assertEqual(sleeps, [30.0])
        self.assertEqual(client.request_count, 1)

    def test_client_refuses_request_after_deadline(self):
        clock = FakeClock()
        clock.now = 200.0
        client = recover_module.VirusTotalLookup(
            "key",
            request_interval=0,
            opener=lambda *a, **k: self.fail("must not request"),
            sleeper=lambda _s: None,
            clock=clock,
            deadline=100.0,
        )
        with self.assertRaises(RuntimeError):
            client.lookup(SHA_BRAVE)
        self.assertEqual(client.request_count, 0)

    def test_corrupt_report_is_preserved_not_overwritten(self):
        self.report.write_text("{not json", encoding="utf-8")
        fake = FakeLookup({SHA_BRAVE: _attributes()})
        appended = self._recover(
            fake,
            provenance={
                "run_id": "1",
                "run_attempt": "1",
                "release_tag": "2026-test",
            },
        )
        self.assertEqual(appended, 1)
        preserved = self.root / (self.report.name + ".corrupt")
        self.assertEqual(preserved.read_text(encoding="utf-8"), "{not json")


class GateFreshnessTests(unittest.TestCase):
    def _item(self, **overrides):
        item = {
            "file": BRAVE_FILE,
            "sha256": SHA_BRAVE,
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 60,
            "failure": 0,
            "timeout": 0,
            "engines": {},
            "method": "uploaded",
            "analysis_id": "analysis-1",
            "last_analysis_date": int(time.time()) - 60,
        }
        item.update(overrides)
        return item

    def test_fresh_clean_passes(self):
        self.assertEqual(
            virustotal_gate.effective_verdict(
                self._item(), int(time.time()) - 3600),
            "clean",
        )

    def test_stale_clean_is_unknown(self):
        item = self._item(
            last_analysis_date=int(time.time()) - 200 * 86400
        )
        self.assertEqual(
            virustotal_gate.effective_verdict(item), "unknown"
        )
        exclusions = virustotal_gate.compute_exclusions(
            {"results": [item], "failures": []}, [("brave", "dh6k")]
        )
        self.assertEqual(len(exclusions), 1)

    def test_dateless_clean_is_unknown(self):
        item = self._item()
        del item["last_analysis_date"]
        self.assertEqual(
            virustotal_gate.effective_verdict(item), "unknown"
        )
        item = self._item(last_analysis_date=None)
        self.assertEqual(
            virustotal_gate.effective_verdict(item), "unknown"
        )


class InspectionEvidenceGapTests(unittest.TestCase):
    def _tolerated(self, filename=BRAVE_FILE, sha=SHA_BRAVE):
        return {
            "file": filename,
            "sha256": sha,
            "malicious": 1,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 65,
            "failure": 0,
            "timeout": 0,
            "engines": {
                "AhnLab-V3": {
                    "category": "malicious",
                    "result": "PUP/Android.Malct.1228668",
                }
            },
            "method": "uploaded",
            "analysis_id": "analysis-1",
            "last_analysis_date": int(time.time()) - 60,
        }

    def _evidence(self, **overrides):
        item = {
            "gate": "base",
            "file": BRAVE_FILE,
            "sha256": SHA_BRAVE,
            "tolerated": True,
            "failed_checks": [],
        }
        item.update(overrides)
        return {"release_tag": "2026-test", "inspections": [item]}

    def _gaps(self, report, evidence, shipping=(("brave", "dh6k"),)):
        # Production merged reports carry scan-start provenance;
        # tolerated rows date 60s ago, after this scan start.
        report = {
            **report,
            "provenance": {
                "scan_started_at": int(time.time()) - 3600},
        }
        return virustotal_gate.inspection_evidence_gaps(
            report,
            evidence,
            release_tag="2026-test",
            shipping_pairs=list(shipping),
        )

    def test_valid_evidence_for_shipping_pair(self):
        report = {"results": [self._tolerated()]}
        self.assertEqual(self._gaps(report, self._evidence()), [])

    def test_non_shipping_tolerated_entry_needs_no_evidence(self):
        # P-89: a tolerated entry for a pair that does not ship
        # must not stop the whole release.
        report = {"results": [self._tolerated()]}
        self.assertEqual(
            self._gaps(report, None, shipping=(("tasker", "heval"),)),
            [],
        )

    def test_missing_evidence_for_shipping_pair_is_a_gap(self):
        report = {"results": [self._tolerated()]}
        self.assertEqual(
            self._gaps(report, None), [(BRAVE_FILE, SHA_BRAVE)]
        )

    def test_failed_inspection_record_is_not_evidence(self):
        # P-89: presence alone used to satisfy the check even when
        # the record documented a failed inspection.
        report = {"results": [self._tolerated()]}
        evidence = self._evidence(
            tolerated=False, failed_checks=["too few engines"]
        )
        self.assertEqual(
            self._gaps(report, evidence), [(BRAVE_FILE, SHA_BRAVE)]
        )
        evidence = self._evidence(failed_checks=["too few engines"])
        self.assertEqual(
            self._gaps(report, evidence), [(BRAVE_FILE, SHA_BRAVE)]
        )
        evidence = self._evidence()
        del evidence["inspections"][0]["tolerated"]
        self.assertEqual(
            self._gaps(report, evidence), [(BRAVE_FILE, SHA_BRAVE)]
        )

    def test_foreign_tag_evidence_is_not_evidence(self):
        report = {"results": [self._tolerated()]}
        evidence = self._evidence()
        evidence["release_tag"] = "other"
        self.assertEqual(
            self._gaps(report, evidence), [(BRAVE_FILE, SHA_BRAVE)]
        )


class UsageLedgerTests(RecoverHarness):
    def test_daily_ledger_accumulates_and_warns(self):
        path = self.root / "usage.json"
        first = record_vt_api_usage(
            path, 399, source="scan", day="2026-12-15", threshold=400
        )
        self.assertFalse(first["over_threshold"])
        second = record_vt_api_usage(
            path, 1, source="recovery", day="2026-12-15", threshold=400
        )
        self.assertEqual(second["total"], 400)
        self.assertTrue(second["over_threshold"])
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            payload["days"]["2026-12-15"]["by_source"],
            {"scan": 399, "recovery": 1},
        )

    def test_ledger_prunes_old_days_and_rejects_corruption(self):
        path = self.root / "usage.json"
        record_vt_api_usage(path, 5, source="scan", day="2026-01-01")
        record_vt_api_usage(path, 5, source="scan", day="2026-12-15")
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertNotIn("2026-01-01", payload["days"])
        path.write_text("{broken", encoding="utf-8")
        with self.assertRaises(ValueError):
            record_vt_api_usage(path, 1, source="scan", day="2026-12-15")

    def test_recovery_records_usage_and_warns_over_threshold(self):
        today = datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%d")
        usage = self.root / "usage.json"
        # Fresh recovery spends lookup + reanalyse + poll = 3.
        record_vt_api_usage(
            usage, 397, source="scan", day=today, threshold=400
        )
        self._write_report([])
        fake = FakeLookup({SHA_BRAVE: _attributes()})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(self._recover(fake, usage_path=usage), 1)
        payload = json.loads(usage.read_text(encoding="utf-8"))
        self.assertEqual(payload["days"][today]["total"], 400)
        self.assertIn("daily API consumption", out.getvalue())


if __name__ == "__main__":
    unittest.main()
