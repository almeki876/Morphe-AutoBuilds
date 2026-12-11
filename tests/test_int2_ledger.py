"""Integration ledger 2026-12-11 (wt-int2): publish-blocking items.

C-1/D-H2 scale fixture (list-call counting), C-2 write-side
rate-limit waits + quota check, C-4 shared read deadline, A-3
VT_REPORT upload inside create_release, A-4 published-unverified,
B-4 detailed inspection on all tolerated paths, B-7 exclusion
reporting surfaces, E-2 resume-from-draft wiring.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import create_release, draft_release, virustotal_gate


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class ReconcileScaleTests(unittest.TestCase):
    """C-1/D-H2: 224-asset draft reconciles with O(1) listings."""

    def test_224_apks_one_listing_per_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            apks = []
            records = []
            for i in range(224):
                path = root / f"App{i:03d}.apk"
                data = f"apk-{i}".encode()
                path.write_bytes(data)
                apks.append(path)
                records.append((path.name, _digest(data)))
            list_mock = mock.Mock(return_value=records)
            with mock.patch.object(
                draft_release, "list_asset_records", list_mock
            ), mock.patch.object(
                draft_release, "upload_asset"
            ) as upload, mock.patch.object(
                draft_release, "upload_assets",
                side_effect=lambda t, r, items: [
                    upload(t, r, p) or (n or p.name) for p, n in items
                ],
            ), mock.patch.object(
                draft_release, "delete_assets", return_value=[]
            ):
                surviving = create_release._reconcile_draft(
                    "tag", "o/r", apks
                )
                self.assertEqual(len(surviving), 224)
                # One listing for sync+proof of all 224 APKs (the
                # old per-APK shape listed ~224 times here).
                self.assertEqual(list_mock.call_count, 1)
                upload.assert_not_called()
                surviving = create_release._reconcile_draft(
                    "tag", "o/r", apks, verify_only=True
                )
                self.assertEqual(len(surviving), 224)
                # Second reconcile = single-list verification.
                self.assertEqual(list_mock.call_count, 2)

    def test_sync_failure_excludes_only_that_leg(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            good = root / "Good.apk"; good.write_bytes(b"good")
            bad = root / "Bad.apk"; bad.write_bytes(b"bad")
            records = [("Good.apk", _digest(b"good")),
                       ("Bad.apk", _digest(b"stale"))]
            def upload(_tag, _repo, path):
                raise RuntimeError("upload stalled")
            with mock.patch.object(
                draft_release, "list_asset_records", return_value=records
            ), mock.patch.object(
                draft_release, "upload_asset", side_effect=upload
            ), mock.patch.object(
                draft_release, "upload_assets",
                side_effect=lambda t, r, items: [
                    upload(t, r, p) or (n or p.name) for p, n in items
                ],
            ), mock.patch.object(
                draft_release, "delete_assets", return_value=["Bad.apk"]
            ) as delete, mock.patch.object(
                create_release, "SHA256SUMS", root / "SHA256SUMS.txt"
            ), mock.patch.object(
                create_release, "_upload_best_effort", return_value=True
            ):
                surviving = create_release._reconcile_draft(
                    "tag", "o/r", [good, bad]
                )
            self.assertEqual([p.name for p in surviving], ["Good.apk"])
            delete.assert_called_once_with("tag", "o/r", ["Bad.apk"])


class WriteRateLimitTests(unittest.TestCase):
    """C-2: publish/delete wait out rate limits; quota pre-check."""

    def test_delete_waits_out_rate_limit(self) -> None:
        limited = subprocess.CalledProcessError(
            1, ["gh"], stderr="API rate limit exceeded"
        )
        with mock.patch.dict(
            os.environ, {"DRAFT_READ_BUDGET_SECONDS": "3300"}
        ), mock.patch.object(
            draft_release, "run", side_effect=[limited, limited, mock.Mock()]
        ) as run_mock, mock.patch.object(draft_release.time, "sleep"):
            draft_release.delete_asset("tag", "o/r", "x.apk")
        self.assertEqual(run_mock.call_count, 3)

    def test_publish_waits_out_rate_limit(self) -> None:
        infos = iter([
            {"isDraft": True, "assets": []},
            {"isDraft": True, "assets": []},
            {"isDraft": False, "assets": []},
            {"isDraft": False, "assets": []},
        ])
        edits = []
        def fake_run(command, **_kwargs):
            if command[:2] == ["gh", "api"]:
                return mock.Mock(
                    returncode=0,
                    stdout=json.dumps({"resources": {"core": {
                        "remaining": 100, "reset": 0}}}),
                    stderr="",
                )
            edits.append(command)
            if len(edits) == 1:
                raise subprocess.CalledProcessError(
                    1, command, stderr="API rate limit exceeded"
                )
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.dict(
            os.environ, {"DRAFT_READ_BUDGET_SECONDS": "3300"}
        ), mock.patch.object(
            draft_release, "release_info",
            side_effect=lambda *_a, **_k: next(infos),
        ), mock.patch.object(
            draft_release, "run", side_effect=fake_run
        ), mock.patch.object(draft_release.time, "sleep"):
            draft_release.publish_draft(
                "tag", "o/r", title="t", notes_file=Path("n.md"),
                acknowledged=True, expected_target="",
            )
        self.assertEqual(len(edits), 2)

    def test_quota_exhausted_waits_until_reset(self) -> None:
        payload = json.dumps({"resources": {"core": {
            "remaining": 0, "reset": time.time() + 120}}})
        with mock.patch.object(
            draft_release, "run",
            return_value=mock.Mock(returncode=0, stdout=payload, stderr=""),
        ), mock.patch.object(draft_release.time, "sleep") as sleep:
            draft_release.wait_for_rate_quota(budget=3300)
        sleep.assert_called_once()
        self.assertGreater(sleep.call_args.args[0], 100)

    def test_quota_reset_beyond_budget_raises_resumable(self) -> None:
        payload = json.dumps({"resources": {"core": {
            "remaining": 0, "reset": time.time() + 7200}}})
        with mock.patch.object(
            draft_release, "run",
            return_value=mock.Mock(returncode=0, stdout=payload, stderr=""),
        ), mock.patch.object(draft_release.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "resumable"):
                draft_release.wait_for_rate_quota(budget=600)

    def test_quota_check_failure_does_not_block(self) -> None:
        with mock.patch.object(
            draft_release, "run",
            return_value=mock.Mock(returncode=1, stdout="", stderr="boom"),
        ):
            draft_release.wait_for_rate_quota(budget=600)  # no raise


class SharedReadDeadlineTests(unittest.TestCase):
    """C-4: an explicitly raised read budget is shared, not re-armed."""

    def test_shared_deadline_across_reads(self) -> None:
        draft_release._SHARED_READ_DEADLINE = None
        try:
            with mock.patch.dict(
                os.environ, {"DRAFT_READ_BUDGET_SECONDS": "3300"}
            ):
                first = draft_release._read_deadline(3300.0)
                second = draft_release._read_deadline(3300.0)
            self.assertEqual(first, second)
        finally:
            draft_release._SHARED_READ_DEADLINE = None


class PublishedUnverifiedTests(unittest.TestCase):
    """A-4: public-but-unverified is distinct and keeps published."""

    def test_verify_mismatch_raises_published_unverified(self) -> None:
        infos = iter([
            {"isDraft": True, "assets": []},
            {"isDraft": False, "assets": []},
            {"isDraft": False, "assets": []},
        ])
        def fake_run(command, **_kwargs):
            if command[:2] == ["gh", "api"]:
                return mock.Mock(
                    returncode=0,
                    stdout=json.dumps({"resources": {"core": {
                        "remaining": 100, "reset": 0}}}),
                    stderr="",
                )
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(
            draft_release, "release_info",
            side_effect=lambda *_a, **_k: next(infos),
        ), mock.patch.object(
            draft_release, "run", side_effect=fake_run
        ), mock.patch.object(
            draft_release, "list_asset_names",
            return_value=["App.apk", "Stray.apk"],
        ):
            with self.assertRaises(
                draft_release.PublishedUnverifiedError
            ):
                draft_release.publish_draft(
                    "tag", "o/r", title="t", notes_file=Path("n.md"),
                    acknowledged=True, expected_target="",
                    expected_asset_names={"App.apk"},
                )

    def test_published_output_records_unverified(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "out"
            with mock.patch.dict(
                os.environ, {"GITHUB_OUTPUT": str(output)}
            ):
                create_release._write_published_output(
                    True, verified=False
                )
            text = output.read_text(encoding="utf-8")
        self.assertIn("published=true", text)
        self.assertIn("published_verified=false", text)


def _vt_item(filename, engine=None, result="PUP/Android.Generic", **kw):
    engines = {}
    if engine:
        engines = {engine: {"category": "malicious", "result": result}}
    return {
        "file": filename,
        "sha256": kw.get("sha", "a" * 64),
        "malicious": 1 if engine else 0,
        "suspicious": 0,
        "harmless": 5,
        "undetected": kw.get("undetected", 65),
        "timeout": 0,
        "failure": 0,
        "engines": engines,
        "permalink": "https://www.virustotal.com/gui/file/" + "a" * 64,
    }


class ToleratedInspectionAllPathsTests(unittest.TestCase):
    """B-4: base+final, AhnLab/MaxSecure/Gridinsoft, evidence kept."""

    PAIR = [("gateapp", "morphe")]

    def test_base_gate_maxsecure_generic_tolerated_with_evidence(self):
        inspections = []
        item = _vt_item("gateapp-morphe-arm64-v8a.apk", "MaxSecure")
        exclusions = virustotal_gate.compute_exclusions(
            {"results": [item], "failures": []}, self.PAIR,
            inspections_out=inspections,
        )
        self.assertEqual(exclusions, [])
        self.assertEqual(len(inspections), 1)
        self.assertTrue(inspections[0]["tolerated"])
        self.assertEqual(inspections[0]["gate"], "base")
        self.assertEqual(inspections[0]["engine"], "MaxSecure")

    def test_base_gate_non_generic_detection_withheld(self):
        inspections = []
        item = _vt_item(
            "gateapp-morphe-arm64-v8a.apk", "Gridinsoft",
            result="Trojan.Android.Agent",
        )
        exclusions = virustotal_gate.compute_exclusions(
            {"results": [item], "failures": []}, self.PAIR,
            inspections_out=inspections,
        )
        self.assertEqual(len(exclusions), 1)
        self.assertIn("Detailed inspection", exclusions[0].reason)
        self.assertFalse(inspections[0]["tolerated"])

    def test_base_gate_few_completed_engines_withheld(self):
        item = _vt_item(
            "gateapp-morphe-arm64-v8a.apk", "AhnLab-V3", undetected=5
        )
        item["harmless"] = 0
        exclusions = virustotal_gate.compute_exclusions(
            {"results": [item], "failures": []}, self.PAIR,
            inspections_out=[],
        )
        self.assertEqual(len(exclusions), 1)

    def test_final_gate_gridinsoft_clean_base_tolerated(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            artifact = root / "apk-gateapp-morphe"
            artifact.mkdir(parents=True)
            data = b"patched"
            (artifact / "gateapp-arm64-v8a-morphe-v1.apk").write_bytes(data)
            final = _vt_item(
                "gateapp-arm64-v8a-morphe-v1.apk", "Gridinsoft",
                sha=hashlib.sha256(data).hexdigest(),
            )
            base = _vt_item("gateapp-morphe-arm64-v8a.apk")
            inspections = []
            exclusions = virustotal_gate.compute_final_exclusions(
                {"results": [final], "failures": []}, self.PAIR,
                artifact_root=root,
                base_payload={"results": [base]},
                inspections_out=inspections,
            )
        self.assertEqual(exclusions, [])
        self.assertEqual(inspections[0]["gate"], "final")
        self.assertTrue(inspections[0]["tolerated"])

    def test_inspections_file_merges_base_and_final(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "virustotal_inspections.json"
            virustotal_gate._write_inspections(
                path,
                [{"gate": "base", "file": "a.apk", "sha256": "1"}],
                release_tag="tag",
            )
            virustotal_gate._write_inspections(
                path,
                [{"gate": "final", "file": "b.apk", "sha256": "2"}],
                release_tag="tag", merge_existing=True,
            )
            payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            {i["gate"] for i in payload["inspections"]},
            {"base", "final"},
        )


class ExclusionReportSurfacesTests(unittest.TestCase):
    """B-7: filing failure raises instead of warning."""

    def test_report_failure_raises(self) -> None:
        from scripts import report_virustotal_exclusions
        with mock.patch.dict(
            os.environ, {"GITHUB_ACTIONS": "true"}
        ), mock.patch.object(
            report_virustotal_exclusions, "report",
            side_effect=RuntimeError("gh issue create failed"),
        ):
            with self.assertRaises(
                create_release.ExclusionReportError
            ):
                create_release._report_exclusions()


class ResumeDraftWiringTests(unittest.TestCase):
    """E-2: resume input/job wiring + provenance rule."""

    def test_workflow_resume_job_structure(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("resume_draft_tag:", workflow)
        self.assertIn("resume-draft-release:", workflow)
        resume = workflow.split("resume-draft-release:", 1)[1].split(
            "\n  persist-successful-state:", 1
        )[0]
        self.assertIn("MORPHE_RESUME_DRAFT", resume)
        self.assertIn("draft_release collect", resume)
        self.assertIn("scripts.create_release", resume)
        # No build/download/scan matrix in the resume job.
        self.assertNotIn("download-apps", resume)
        self.assertNotIn("build-apps", resume)
        # Normal pipeline is gated off on a resume dispatch.
        self.assertIn(
            "if: ${{ github.event.inputs.resume_draft_tag == '' }}",
            workflow,
        )
        self.assertIn('DRAFT_READ_BUDGET_SECONDS: "3300"', workflow)

    def test_resume_provenance_accepts_original_run(self) -> None:
        payload = {"provenance": {
            "release_tag": "2026.12.11.0000",
            "run_id": "111",
            "run_attempt": "1",
        }}
        env = {
            "GITHUB_RUN_ID": "222",
            "GITHUB_RUN_ATTEMPT": "1",
            "MORPHE_RESUME_DRAFT": "1",
        }
        with mock.patch.dict(os.environ, env):
            self.assertFalse(
                virustotal_gate._provenance_mismatch(
                    payload, "2026.12.11.0000"
                )
            )
            # Wrong tag still mismatches even on resume.
            self.assertTrue(
                virustotal_gate._provenance_mismatch(
                    payload, "2026.12.11.9999"
                )
            )
        env["MORPHE_RESUME_DRAFT"] = "0"
        with mock.patch.dict(os.environ, env):
            self.assertTrue(
                virustotal_gate._provenance_mismatch(
                    payload, "2026.12.11.0000"
                )
            )


class VtReportUploadWiringTests(unittest.TestCase):
    """A-3: create_release uploads VT_REPORT itself before verify."""

    def test_vt_report_uploaded_before_verification(self) -> None:
        source = Path("scripts/create_release.py").read_text(
            encoding="utf-8"
        )
        upload_at = source.index("integrity_uploads.append(VT_REPORT)")
        batch_at = source.index(
            "_upload_best_effort_many(tag, repository, integrity_uploads)"
        )
        self.assertLess(upload_at, batch_at)
        verify_at = source.index("verified_names = verify_ready_to_publish(")
        self.assertLess(upload_at, verify_at)
        self.assertIn("VT_REPORT.name: VT_REPORT", source)
        self.assertIn("integrity_files[VT_INSPECTIONS.name] = VT_INSPECTIONS", source)


if __name__ == "__main__":
    unittest.main()
