"""Gate-time VirusTotal verdict recovery (scripts/recover_virustotal_results).

The per-leg scan wait is capped in the download job; a fresh hash's
analysis that finishes server-side during the build legs must be
recovered by hash lookup in create-release instead of withholding the
pair as unknown.  Anything still inconclusive stays missing so the
gate keeps failing closed.
"""

import contextlib
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import recover_virustotal_results as recover_module
from scripts import virustotal_gate

SHA_BRAVE = "b" * 64
SHA_TASKER = "c" * 64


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
            "timeout": 1,
            "confirmed-timeout": 2,
            "failure": 0,
            "type-unsupported": 4,
        },
        "last_analysis_results": {
            "EngineA": {"category": "undetected", "result": None},
        },
    }
    attributes.update(overrides)
    return attributes


def _analysis(status="completed"):
    return {
        "status": status,
        "date": int(time.time()) - 30,
        "stats": {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 60,
            "timeout": 1,
            "confirmed-timeout": 2,
            "failure": 0,
            "type-unsupported": 4,
        },
        "results": {
            "EngineA": {"category": "undetected", "result": None},
        },
    }


class FakeLookup:
    def __init__(self, responses, analyses=None):
        self.responses = responses
        self.analyses = analyses or {}
        self.calls = []
        self.reanalyzed = []
        self.analysis_calls = []

    def lookup(self, sha256):
        self.calls.append(sha256)
        response = self.responses.get(sha256)
        if isinstance(response, list):
            return response.pop(0) if response else None
        return response

    def reanalyze(self, sha256):
        self.reanalyzed.append(sha256)
        return f"analysis-{sha256[:12]}"

    def analysis(self, analysis_id):
        self.analysis_calls.append(analysis_id)
        response = self.analyses.get(analysis_id)
        if isinstance(response, list):
            return response.pop(0) if response else None
        return response


class RecoverVirusTotalResultsTests(unittest.TestCase):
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
        _manifest(
            self.base_inputs, "tasker", "heval",
            "tasker-heval-arm64-v8a.apk", SHA_TASKER,
        )
        self.report.write_text(
            json.dumps(
                {
                    "results": [
                        {
                            "file": "tasker-heval-arm64-v8a.apk",
                            "sha256": SHA_TASKER,
                            "size": 999,
                            "analysis_id": "analysis-tasker",
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 0,
                            "undetected": 60,
                            "timeout": 0,
                            "failure": 0,
                            "unsupported": 0,
                            "verdict": "clean",
                            "method": "uploaded",
                            "engines": {},
                            "permalink": "https://www.virustotal.com/gui/file/" + SHA_TASKER,
                            "last_analysis_date": int(time.time()) - 120,
                            "reanalyzed": False,
                        }
                    ],
                    "failures": [],
                    "cache": {"version": 1, "results": {}},
                    "provenance": {
                        "run_id": "1",
                        "run_attempt": "1",
                        "release_tag": "2026.12.14.1712",
                        # Tasker row dates 120s ago; scan started
                        # before it (production chunk shape).
                        "scan_started_at": int(time.time()) - 3600,
                    },
                }
            ),
            encoding="utf-8",
        )

    def _recover(self, fake, budget=60.0):
        now = [1000.0]
        return recover_module.recover(
            self.report,
            self.markdown,
            self.base_inputs,
            api_key="test-key",
            budget_seconds=budget,
            stale_budget_seconds=budget,
            request_interval=0,
            title="VirusTotal base APK scan results (before patching)",
            lookup_factory=lambda: fake,
            clock=lambda: now[0],
            sleeper=lambda s: now.__setitem__(0, now[0] + s),
        )

    def test_recovers_missing_verdict_and_gate_passes(self):
        # Fresh rule: the first hash lookup is never adopted;
        # recovery reanalyses first and adopts the completed
        # analysis_id poll.
        fake = FakeLookup(
            {SHA_BRAVE: _attributes()},
            analyses={f"analysis-{SHA_BRAVE[:12]}": _analysis()},
        )
        appended = self._recover(fake)
        self.assertEqual(appended, 1)
        self.assertEqual(fake.calls, [SHA_BRAVE])
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE])
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        files = {item["file"]: item for item in payload["results"]}
        self.assertEqual(files["brave-dh6k-arm64-v8a.apks"]["verdict"], "clean")
        self.assertEqual(files["brave-dh6k-arm64-v8a.apks"]["timeout"], 3)
        self.assertEqual(files["brave-dh6k-arm64-v8a.apks"]["unsupported"], 4)
        self.assertEqual(payload["cache"]["results"], {})
        self.assertTrue(self.markdown.is_file())
        exclusions = virustotal_gate.compute_exclusions(
            payload,
            [("brave", "dh6k"), ("tasker", "heval")],
            expected_files=virustotal_gate.expected_base_files(self.base_inputs),
            expected_hashes=virustotal_gate.expected_base_hashes(self.base_inputs),
        )
        self.assertEqual(exclusions, [])

    def _with_pending(self, *, first_queued_at, analysis_id):
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        payload["pending_analyses"] = {
            SHA_BRAVE: {
                "analysis_id": analysis_id,
                "first_queued_at": first_queued_at,
                "file": "brave-dh6k-arm64-v8a.apks",
            }
        }
        self.report.write_text(json.dumps(payload), encoding="utf-8")
        return payload["provenance"]["scan_started_at"]

    def test_previous_run_pending_reanalyses_instead_of_polling(self):
        # Judicial negative: pending analysis_id queued BEFORE
        # this run's scan start is a previous run's analysis.  It
        # must not be seeded/polled; recovery reanalyses fresh.
        scan_started_at = self._with_pending(
            first_queued_at=int(time.time()) - 86400,
            analysis_id="analysis-previous-run",
        )
        self.assertLess(
            int(time.time()) - 86400, scan_started_at)
        fake = FakeLookup(
            {SHA_BRAVE: _attributes()},
            analyses={
                "analysis-previous-run": _analysis(),
                f"analysis-{SHA_BRAVE[:12]}": _analysis(),
            },
        )
        appended = self._recover(fake)
        self.assertEqual(appended, 1)
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE])
        self.assertNotIn("analysis-previous-run", fake.analysis_calls)
        self.assertEqual(
            fake.analysis_calls, [f"analysis-{SHA_BRAVE[:12]}"])

    def test_same_run_pending_is_polled_without_reanalysis(self):
        # Pending queued after this run's scan start (download
        # leg uploaded, then was terminated): poll it, no new
        # reanalysis request spent.
        self._with_pending(
            first_queued_at=int(time.time()) - 1800,
            analysis_id="analysis-this-run",
        )
        fake = FakeLookup(
            {SHA_BRAVE: _attributes()},
            analyses={"analysis-this-run": _analysis()},
        )
        appended = self._recover(fake)
        self.assertEqual(appended, 1)
        self.assertEqual(fake.reanalyzed, [])
        self.assertEqual(fake.analysis_calls, ["analysis-this-run"])
        self.assertEqual(fake.calls, [])

    def test_unknown_hash_stays_missing_fail_closed(self):
        fake = FakeLookup({SHA_BRAVE: None})
        appended = self._recover(fake)
        self.assertEqual(appended, 0)
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(len(payload["results"]), 1)

    def test_queued_analysis_polls_until_conclusive(self):
        queued = _attributes(
            last_analysis_stats={
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "timeout": 0,
                "confirmed-timeout": 0,
                "failure": 0,
                "type-unsupported": 0,
            }
        )
        fake = FakeLookup(
            {SHA_BRAVE: [queued, _attributes()]},
            analyses={f"analysis-{SHA_BRAVE[:12]}": _analysis()},
        )
        appended = self._recover(fake)
        self.assertEqual(appended, 1)
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE])

    def test_stale_analysis_requests_reanalysis(self):
        stale = _attributes(last_analysis_date=int(time.time()) - 200 * 86400)
        analysis_id = f"analysis-{SHA_BRAVE[:12]}"
        fake = FakeLookup(
            {SHA_BRAVE: [stale]},
            {analysis_id: [_analysis("queued"), _analysis()]},
        )
        appended = self._recover(fake, budget=600.0)
        self.assertEqual(appended, 1)
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE])
        self.assertEqual(fake.analysis_calls, [analysis_id, analysis_id])
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        entry = [
            item for item in payload["results"]
            if item["file"] == "brave-dh6k-arm64-v8a.apks"
        ][0]
        self.assertTrue(entry["reanalyzed"])
        self.assertEqual(entry["analysis_id"], analysis_id)
        self.assertEqual(entry["timeout"], 3)
        self.assertEqual(entry["unsupported"], 4)

    def test_malicious_verdict_is_recorded_not_hidden(self):
        malicious = _attributes(
            last_analysis_stats={
                "malicious": 5,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 55,
                "timeout": 0,
                "confirmed-timeout": 0,
                "failure": 0,
                "type-unsupported": 0,
            },
            last_analysis_results={
                "EngineA": {"category": "malicious", "result": "Trojan.X"},
            },
        )
        # Unsafe records are never reused: recovery re-analyses,
        # and the completed fresh analysis (still malicious) is
        # what gets recorded and withheld.
        completed = _analysis()
        completed["stats"] = dict(malicious["last_analysis_stats"])
        completed["results"] = dict(malicious["last_analysis_results"])
        fake = FakeLookup(
            {SHA_BRAVE: malicious},
            analyses={f"analysis-{SHA_BRAVE[:12]}": completed},
        )
        appended = self._recover(fake)
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE])
        self.assertEqual(appended, 1)
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        entry = [
            item for item in payload["results"]
            if item["file"] == "brave-dh6k-arm64-v8a.apks"
        ][0]
        self.assertNotEqual(entry["verdict"], "clean")
        exclusions = virustotal_gate.compute_exclusions(
            payload,
            [("brave", "dh6k")],
            expected_files=virustotal_gate.expected_base_files(self.base_inputs),
            expected_hashes=virustotal_gate.expected_base_hashes(self.base_inputs),
        )
        self.assertEqual(len(exclusions), 1)

    def test_no_api_key_skips_without_touching_report(self):
        before = self.report.read_text(encoding="utf-8")
        appended = recover_module.recover(
            self.report,
            self.markdown,
            self.base_inputs,
            api_key="",
            budget_seconds=60,
            request_interval=0,
            title="t",
            lookup_factory=lambda: self.fail("must not build a client"),
            sleeper=lambda _seconds: None,
        )
        self.assertEqual(appended, 0)
        self.assertEqual(self.report.read_text(encoding="utf-8"), before)

    def test_missing_report_recovers_from_manifests_alone(self):
        # Single-leg case: the scan wait was cut off, no chunk
        # survived the merge, and merge_virustotal_reports deleted
        # the consolidated report.  Recovery must start from the
        # manifests instead of skipping.
        self.report.unlink()
        fake = FakeLookup(
            {SHA_BRAVE: _attributes(), SHA_TASKER: _attributes()},
            analyses={
                f"analysis-{SHA_BRAVE[:12]}": _analysis(),
                f"analysis-{SHA_TASKER[:12]}": _analysis(),
            },
        )
        appended = recover_module.recover(
            self.report,
            self.markdown,
            self.base_inputs,
            api_key="test-key",
            budget_seconds=60,
            request_interval=0,
            title="t",
            lookup_factory=lambda: fake,
            sleeper=lambda _seconds: None,
            provenance={
                "run_id": "42",
                "run_attempt": "1",
                "release_tag": "2026.12.14.2200",
            },
        )
        self.assertEqual(appended, 2)
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(
            payload["provenance"]["release_tag"], "2026.12.14.2200"
        )
        self.assertTrue(self.markdown.is_file())
        with mock.patch.dict(
            os.environ,
            {"GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "1"},
        ):
            self.assertFalse(
                virustotal_gate.provenance_mismatch(
                    payload, "2026.12.14.2200"
                )
            )
        exclusions = virustotal_gate.compute_exclusions(
            payload,
            [("brave", "dh6k"), ("tasker", "heval")],
            expected_files=virustotal_gate.expected_base_files(
                self.base_inputs
            ),
            expected_hashes=virustotal_gate.expected_base_hashes(
                self.base_inputs
            ),
        )
        self.assertEqual(exclusions, [])

    def test_missing_report_unknown_hash_stays_withheld(self):
        self.report.unlink()
        fake = FakeLookup({SHA_BRAVE: None, SHA_TASKER: None})
        appended = recover_module.recover(
            self.report,
            self.markdown,
            self.base_inputs,
            api_key="test-key",
            budget_seconds=60,
            request_interval=0,
            title="t",
            lookup_factory=lambda: fake,
            sleeper=lambda _seconds: None,
            provenance={
                "run_id": "42",
                "run_attempt": "1",
                "release_tag": "2026.12.14.2200",
            },
        )
        self.assertEqual(appended, 0)
        # A truthful empty report is left behind; the gate still
        # withholds every pair (fail-closed).
        payload = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(payload["results"], [])
        exclusions = virustotal_gate.compute_exclusions(
            payload,
            [("brave", "dh6k"), ("tasker", "heval")],
            expected_files=virustotal_gate.expected_base_files(
                self.base_inputs
            ),
            expected_hashes=virustotal_gate.expected_base_hashes(
                self.base_inputs
            ),
        )
        self.assertEqual(len(exclusions), 2)

    def test_missing_report_and_manifests_skips_without_writing(self):
        self.report.unlink()
        appended = recover_module.recover(
            self.report,
            self.markdown,
            self.root / "no-such-base-inputs",
            api_key="test-key",
            budget_seconds=60,
            request_interval=0,
            title="t",
            lookup_factory=lambda: self.fail("must not build a client"),
            sleeper=lambda _seconds: None,
        )
        self.assertEqual(appended, 0)
        self.assertFalse(self.report.exists())


    def test_record_without_analysis_stats_requests_analysis(self):
        # A record without stats/date never becomes conclusive by
        # polling the file record alone.  Recovery must request an
        # analysis for such a record, then poll that analysis.
        no_stats = _attributes()
        del no_stats["last_analysis_stats"]
        del no_stats["last_analysis_date"]
        analysis_id = f"analysis-{SHA_BRAVE[:12]}"
        fake = FakeLookup(
            {SHA_BRAVE: [no_stats]},
            {analysis_id: [_analysis()]},
        )
        appended = self._recover(fake)
        self.assertEqual(fake.reanalyzed, [SHA_BRAVE])
        self.assertEqual(fake.analysis_calls, [analysis_id])
        self.assertEqual(appended, 1)

    def test_queued_analysis_reason_is_logged(self):
        queued = _attributes(
            last_analysis_stats={
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "timeout": 0,
                "confirmed-timeout": 0,
                "failure": 0,
                "type-unsupported": 0,
            }
        )
        fake = FakeLookup(
            {SHA_BRAVE: [queued, _attributes()]},
            analyses={f"analysis-{SHA_BRAVE[:12]}": _analysis()},
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            appended = self._recover(fake)
        self.assertEqual(appended, 1)
        self.assertIn("analysis queued or running", out.getvalue())
        self.assertIn(SHA_BRAVE, out.getvalue())


class UnsafeFreshnessRecoveryTests(unittest.TestCase):
    """No record is reused in recovery (fresh rule): unsafe and
    clean alike need proof of the fresh analysis (completed
    analysis ID or a record newer than the baseline), within
    the evidence window."""

    def _attrs(self, age_seconds: int, malicious: int):
        return _attributes(
            last_analysis_date=int(time.time()) - age_seconds,
            last_analysis_stats={
                "malicious": malicious, "suspicious": 0,
                "harmless": 0, "undetected": 60, "timeout": 0,
                "confirmed-timeout": 0, "failure": 0,
                "type-unsupported": 0,
            },
            last_analysis_results=(
                {"Huorong": {"category": "malicious",
                             "result": "Trojan.Generic"}}
                if malicious else
                {"EngineA": {"category": "undetected", "result": None}}
            ),
        )

    def test_stale_unsafe_rejected_and_needs_reanalysis(self) -> None:
        now = time.time()
        max_age = recover_module.EVIDENCE_MAX_ANALYSIS_AGE_SECONDS
        stale = self._attrs(2 * 86400, 1)
        self.assertIsNone(recover_module._entry_for(
            "swift-backup.apk", SHA_BRAVE, stale,
            now=now, max_age=max_age, reanalyzed=False))
        self.assertTrue(recover_module._needs_reanalysis(
            stale, now=now, max_age=max_age))
        recent = self._attrs(12 * 3600, 1)
        self.assertIsNone(recover_module._entry_for(
            "swift-backup.apk", SHA_BRAVE, recent,
            now=now, max_age=max_age, reanalyzed=False))
        self.assertTrue(recover_module._needs_reanalysis(
            recent, now=now, max_age=max_age))
        # The triggering record is not its own completion...
        baseline = recent["last_analysis_date"]
        self.assertIsNone(recover_module._entry_for(
            "swift-backup.apk", SHA_BRAVE, recent,
            now=now, max_age=max_age, reanalyzed=True,
            baseline_date=baseline))
        # ...but a newer record, or a completed requested
        # analysis, proves the fresh verdict.
        newer = self._attrs(12 * 3600 - 60, 1)
        entry = recover_module._entry_for(
            "swift-backup.apk", SHA_BRAVE, newer,
            now=now, max_age=max_age, reanalyzed=True,
            baseline_date=baseline)
        self.assertIsNotNone(entry)
        self.assertEqual(entry["verdict"], "unsafe")
        entry = recover_module._entry_for(
            "swift-backup.apk", SHA_BRAVE, recent,
            now=now, max_age=max_age, reanalyzed=True,
            analysis_id="analysis-1")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["verdict"], "unsafe")
        old_clean = self._attrs(30 * 86400, 0)
        self.assertIsNone(recover_module._entry_for(
            "app.apk", SHA_TASKER, old_clean,
            now=now, max_age=max_age, reanalyzed=True,
            analysis_id="analysis-1"))
        recent_clean = self._attrs(3600, 0)
        self.assertIsNone(recover_module._entry_for(
            "app.apk", SHA_TASKER, recent_clean,
            now=now, max_age=max_age, reanalyzed=False))
        entry = recover_module._entry_for(
            "app.apk", SHA_TASKER, recent_clean,
            now=now, max_age=max_age, reanalyzed=True,
            analysis_id="analysis-1")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["verdict"], "clean")
        self.assertEqual(
            entry["method"], "reanalyzed (recovered at release gate)")



if __name__ == "__main__":
    unittest.main()
