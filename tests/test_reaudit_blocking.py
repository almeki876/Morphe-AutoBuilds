"""Re-audit blocking orders 2026-12-11: B-1..B-5, E-B1/E-B2, C-low.

B-1 final-gate duplicate hash candidates: ALL inspected, tolerated
heavier than clean.  B-2 generic-PUP shape anchored, concrete
names rejected.  B-3 inspection evidence: prior merge tag-checked,
corrupt prior withholds; tolerated without tag-matched evidence
blocks publish.  B-4 stale known-extra assets deleted in reconcile
/ refused by exact-set verify.  B-5 exclusion reporter strict
load.  E-B1 operations dispatch rate-limit headroom deferral.
E-B2 resume requires verify_mode=full.  C-low resume input via env.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    create_release,
    draft_release,
    report_virustotal_exclusions,
    virustotal_gate,
)

ROOT = Path(__file__).resolve().parents[1]
PAIR = [("gateapp", "morphe")]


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


def _final_tree(root: Path) -> tuple[str, str]:
    artifact = root / "apk-gateapp-morphe"
    artifact.mkdir(parents=True)
    data = b"patched"
    name = "gateapp-arm64-v8a-morphe-v1.apk"
    (artifact / name).write_bytes(data)
    return name, hashlib.sha256(data).hexdigest()


class FinalDuplicateCandidateTests(unittest.TestCase):
    """B-1: [clean, tolerated] must inspect the tolerated entry."""

    def _run(self, root, items, base):
        inspections = []
        exclusions = virustotal_gate.compute_final_exclusions(
            {"results": items, "failures": []}, PAIR,
            artifact_root=root,
            base_payload={"results": [base]} if base else None,
            inspections_out=inspections,
        )
        return exclusions, inspections

    def test_clean_then_tolerated_is_inspected_and_ships(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            name, sha = _final_tree(root)
            clean = _vt_item(name, sha=sha)
            tolerated = _vt_item(name, "Gridinsoft", sha=sha)
            base = _vt_item("gateapp-morphe-arm64-v8a.apk")
            exclusions, inspections = self._run(
                root, [clean, tolerated], base
            )
        self.assertEqual(exclusions, [])
        self.assertEqual(len(inspections), 1)
        self.assertTrue(inspections[0]["tolerated"])
        self.assertEqual(inspections[0]["engine"], "Gridinsoft")

    def test_clean_then_uninspectable_tolerated_withholds(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            name, sha = _final_tree(root)
            clean = _vt_item(name, sha=sha)
            tolerated = _vt_item(name, "Gridinsoft", sha=sha)
            # No base evidence: inspection cannot confirm the
            # tolerated detection, so the pair withholds even
            # though a clean duplicate exists.
            exclusions, inspections = self._run(
                root, [clean, tolerated], None
            )
        self.assertEqual(len(exclusions), 1)
        self.assertIn("Detailed inspection", exclusions[0].reason)
        self.assertEqual(len(inspections), 1)
        self.assertFalse(inspections[0]["tolerated"])

    def test_tolerated_then_clean_also_inspected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            name, sha = _final_tree(root)
            clean = _vt_item(name, sha=sha)
            tolerated = _vt_item(name, "MaxSecure", sha=sha)
            exclusions, inspections = self._run(
                root, [tolerated, clean], None
            )
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(len(inspections), 1)


class GenericPupAnchorTests(unittest.TestCase):
    """B-2: concrete names wearing PUP/PUA are never tolerated."""

    def _base_gate(self, engine, result):
        inspections = []
        item = _vt_item(
            "gateapp-morphe-arm64-v8a.apk", engine, result=result
        )
        exclusions = virustotal_gate.compute_exclusions(
            {"results": [item], "failures": []}, PAIR,
            inspections_out=inspections,
        )
        return exclusions, inspections

    def test_concrete_names_with_pup_token_withheld(self):
        cases = [
            ("MaxSecure", "Trojan.PUP.Dropper"),
            ("Gridinsoft", "NotPUA.Backdoor"),
            ("MaxSecure", "PUA/Trojan.Dropper"),
            ("AhnLab-V3", "PUP/Trojan.Dropper"),
            ("Gridinsoft", "Android.PUP.Generic"),
        ]
        for engine, result in cases:
            with self.subTest(engine=engine, result=result):
                exclusions, inspections = self._base_gate(engine, result)
                self.assertEqual(len(exclusions), 1)
                self.assertEqual(len(inspections), 1)
                self.assertFalse(inspections[0]["tolerated"])

    def test_anchored_generic_names_still_tolerated(self):
        for engine, result in [
            ("MaxSecure", "PUP/Android.Generic"),
            ("Gridinsoft", "PUA.Android.Generic"),
            ("AhnLab-V3", "PUP/Android.Malct.1228668"),
        ]:
            with self.subTest(engine=engine, result=result):
                exclusions, inspections = self._base_gate(engine, result)
                self.assertEqual(exclusions, [])
                self.assertTrue(inspections[0]["tolerated"])


class InspectionEvidenceTests(unittest.TestCase):
    """B-3: prior merge strict; tolerated needs tag-matched evidence."""

    def test_prior_merge_corrupt_raises(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "virustotal_inspections.json"
            path.write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(virustotal_gate.InspectionsError):
                virustotal_gate._write_inspections(
                    path, [], release_tag="tag", merge_existing=True
                )

    def test_prior_merge_foreign_tag_raises(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "virustotal_inspections.json"
            virustotal_gate._write_inspections(
                path,
                [{"gate": "base", "file": "a.apk", "sha256": "1"}],
                release_tag="other-tag",
            )
            with self.assertRaisesRegex(
                virustotal_gate.InspectionsError, "other-tag"
            ):
                virustotal_gate._write_inspections(
                    path, [], release_tag="tag", merge_existing=True
                )

    def test_corrupt_prior_withholds_every_pair_at_final_gate(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            name, sha = _final_tree(root)
            release_dir = root / "release-apks"
            release_dir.mkdir()
            (release_dir / name).write_bytes(b"patched")
            inspections_path = root / "virustotal_inspections.json"
            inspections_path.write_text("{corrupt", encoding="utf-8")
            exclusions_path = root / "virustotal_exclusions.json"
            merged = virustotal_gate.enforce_final_gate(
                final_payload={
                    "results": [_vt_item(name, sha=sha)],
                    "failures": [],
                },
                artifact_root=root,
                report_root=root / "build-results",
                release_dir=release_dir,
                exclusions_path=exclusions_path,
                release_tag="tag",
                pairs=PAIR,
                inspections_path=inspections_path,
            )
            self.assertEqual(
                [(e.app_name, e.source) for e in merged], PAIR
            )
            self.assertFalse((release_dir / name).exists())
            recorded = json.loads(
                exclusions_path.read_text(encoding="utf-8")
            )
            self.assertEqual(len(recorded["exclusions"]), 1)

    def _evidence_setup(self, root: Path, inspections_text):
        report = root / "virustotal_base_results.json"
        item = _vt_item("gateapp-morphe-arm64-v8a.apk", "MaxSecure")
        report.write_text(
            json.dumps({"results": [item], "failures": []}),
            encoding="utf-8",
        )
        inspections = root / "virustotal_inspections.json"
        if inspections_text is not None:
            inspections.write_text(inspections_text, encoding="utf-8")
        return mock.patch.multiple(
            create_release,
            VT_REPORT=report,
            VT_INSPECTIONS=inspections,
        ), item

    def test_tolerated_without_evidence_file_blocks_publish(self):
        with tempfile.TemporaryDirectory() as d:
            patches, _item = self._evidence_setup(Path(d), None)
            with patches, self.assertRaisesRegex(
                RuntimeError, "inspection"
            ):
                create_release._require_inspection_evidence(
                    "tag", final_payload=None
                )

    def test_tolerated_with_foreign_tag_evidence_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            patches, item = self._evidence_setup(root, None)
            (root / "virustotal_inspections.json").write_text(
                json.dumps({
                    "release_tag": "other",
                    "inspections": [{
                        "file": item["file"],
                        "sha256": item["sha256"],
                    }],
                }),
                encoding="utf-8",
            )
            with patches, self.assertRaises(RuntimeError):
                create_release._require_inspection_evidence(
                    "tag", final_payload=None
                )

    def test_tolerated_with_tag_matched_evidence_passes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            patches, item = self._evidence_setup(root, None)
            (root / "virustotal_inspections.json").write_text(
                json.dumps({
                    "release_tag": "tag",
                    "inspections": [{
                        "file": item["file"],
                        "sha256": item["sha256"],
                        "tolerated": True,
                    }],
                }),
                encoding="utf-8",
            )
            with patches:
                create_release._require_inspection_evidence(
                    "tag", final_payload=None
                )  # no raise

    def test_no_tolerated_no_evidence_needed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            report = root / "virustotal_base_results.json"
            report.write_text(
                json.dumps({
                    "results": [_vt_item("gateapp-morphe-x.apk")],
                    "failures": [],
                }),
                encoding="utf-8",
            )
            with mock.patch.multiple(
                create_release,
                VT_REPORT=report,
                VT_INSPECTIONS=root / "missing.json",
            ):
                create_release._require_inspection_evidence(
                    "tag", final_payload=None
                )  # no raise


class StaleKnownExtraTests(unittest.TestCase):
    """B-4: integrity-set-external known extras do not ship."""

    def test_reconcile_deletes_stale_known_extras(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            apk = root / "App.apk"
            apk.write_bytes(b"app")
            records = [
                ("App.apk", "sha256:" + hashlib.sha256(b"app").hexdigest()),
                ("virustotal_inspections.json", "sha256:" + "0" * 64),
                ("virustotal_final_results.json", "sha256:" + "0" * 64),
                ("virustotal_final_results.md", "sha256:" + "0" * 64),
                ("SHA256SUMS.txt", "sha256:" + "0" * 64),
            ]
            with mock.patch.object(
                draft_release, "list_asset_records",
                return_value=records,
            ), mock.patch.object(
                draft_release, "delete_assets", return_value=[]
            ) as delete:
                surviving = create_release._reconcile_draft(
                    "tag", "o/r", [apk],
                    allowed_extras={"SHA256SUMS.txt"},
                )
            self.assertEqual([p.name for p in surviving], ["App.apk"])
            deleted = delete.call_args.args[2]
            self.assertEqual(
                sorted(deleted),
                [
                    "virustotal_final_results.json",
                    "virustotal_final_results.md",
                    "virustotal_inspections.json",
                ],
            )

    def test_exact_set_verify_refuses_stale_known_extra(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            sums = root / "SHA256SUMS.txt"
            sums.write_text("sums", encoding="utf-8")
            digest = "sha256:" + hashlib.sha256(b"sums").hexdigest()
            records = [
                ("App.apk", ""),
                ("SHA256SUMS.txt", digest),
                ("virustotal_inspections.json", "sha256:" + "0" * 64),
            ]
            with mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(
                draft_release, "list_asset_records",
                return_value=records,
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "virustotal_inspections"
                ):
                    create_release.verify_ready_to_publish(
                        "tag", "o/r", {"App.apk"},
                        integrity_files={"SHA256SUMS.txt": sums},
                    )
                # Explicitly allowed extras pass the exact set.
                create_release.verify_ready_to_publish(
                    "tag", "o/r", {"App.apk"},
                    integrity_files={"SHA256SUMS.txt": sums},
                    allowed_extras={
                        "SHA256SUMS.txt",
                        "virustotal_inspections.json",
                    },
                )


class ExclusionReporterStrictTests(unittest.TestCase):
    """B-5: corrupt/missing expected exclusions turn the job red."""

    def _write(self, root: Path, payload) -> Path:
        path = root / "virustotal_exclusions.json"
        path.write_text(
            payload if isinstance(payload, str) else json.dumps(payload),
            encoding="utf-8",
        )
        return path

    def test_missing_when_count_expected_raises(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(
                report_virustotal_exclusions.ExclusionReportError
            ):
                report_virustotal_exclusions.report(
                    Path(d) / "missing.json",
                    expected_tag="tag", expected_count=1,
                )

    def test_corrupt_raises_even_without_expectations(self):
        with tempfile.TemporaryDirectory() as d:
            path = self._write(Path(d), "{corrupt")
            with self.assertRaises(
                report_virustotal_exclusions.ExclusionReportError
            ):
                report_virustotal_exclusions.report(path)

    def test_tag_and_count_mismatch_raise(self):
        payload = {
            "version": 1,
            "release_tag": "tag",
            "exclusions": [{
                "app_name": "youtube", "source": "morphe",
                "verdict": "malicious", "reason": "x",
            }],
        }
        with tempfile.TemporaryDirectory() as d:
            path = self._write(Path(d), payload)
            with self.assertRaises(
                report_virustotal_exclusions.ExclusionReportError
            ):
                report_virustotal_exclusions.report(
                    path, dry_run=True, expected_tag="other"
                )
            with self.assertRaises(
                report_virustotal_exclusions.ExclusionReportError
            ):
                report_virustotal_exclusions.report(
                    path, dry_run=True,
                    expected_tag="tag", expected_count=2,
                )

    def test_valid_zero_and_missing_unexpected_stay_green(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = self._write(root, {
                "version": 1, "release_tag": "tag", "exclusions": [],
            })
            self.assertEqual(
                report_virustotal_exclusions.report(
                    path, expected_tag="tag", expected_count=0
                ),
                0,
            )
            self.assertEqual(
                report_virustotal_exclusions.report(
                    root / "missing.json"
                ),
                0,
            )

    def test_main_propagates_strict_failure(self):
        with tempfile.TemporaryDirectory() as d:
            path = self._write(Path(d), "{corrupt")
            argv = [
                "report_virustotal_exclusions.py",
                "--file", str(path),
                "--expected-tag", "tag",
                "--expected-count", "1",
            ]
            with mock.patch.object(
                report_virustotal_exclusions.sys, "argv", argv
            ), self.assertRaises(
                report_virustotal_exclusions.ExclusionReportError
            ):
                report_virustotal_exclusions.main()

    def test_create_release_threads_tag_and_count(self):
        with mock.patch.dict(
            os.environ, {"GITHUB_ACTIONS": "true"}
        ), mock.patch.object(
            report_virustotal_exclusions, "report",
            side_effect=(
                report_virustotal_exclusions.ExclusionReportError(
                    "missing"
                )
            ),
        ) as report_mock:
            with self.assertRaises(create_release.ExclusionReportError):
                create_release._report_exclusions("tag", 3)
        report_mock.assert_called_once_with(
            create_release.EXCLUSIONS_PATH,
            expected_tag="tag",
            expected_count=3,
        )


def _step_run_script(workflow: Path, step_name: str) -> str:
    lines = workflow.read_text(encoding="utf-8").splitlines()
    start = next(
        i for i, line in enumerate(lines)
        if line.strip() == f"- name: {step_name}"
    )
    run_at = next(
        i for i in range(start, len(lines))
        if lines[i].strip() == "run: |"
    )
    indent = len(lines[run_at]) - len(lines[run_at].lstrip()) + 2
    script = []
    for line in lines[run_at + 1:]:
        if line.strip() and not line.startswith(" " * indent):
            break
        script.append(line[indent:] if line.strip() else "")
    return "\n".join(script) + "\n"


class OperationsDispatchHeadroomTests(unittest.TestCase):
    """E-B1: low rate-limit headroom defers dispatch, exit 0."""

    def _dispatch(self, root: Path, remaining: str):
        script = _step_run_script(
            ROOT / ".github/workflows/operations.yml",
            "Start Build for Detected Updates",
        )
        bindir = root / "bin"
        bindir.mkdir(parents=True)
        gh = bindir / "gh"
        gh.write_text(
            "#!/bin/bash\n"
            'if [ "$1 $2" = "api rate_limit" ]; then\n'
            '  if [ "$FAKE_REMAINING" = "FAIL" ]; then exit 1; fi\n'
            '  printf \'{"resources":{"core":{"remaining":%s,"limit":5000}}}\n\' "$FAKE_REMAINING"; exit 0\n'
            "fi\n"
            'if [ "$1 $2" = "run list" ]; then echo "[]"; exit 0; fi\n'
            'if [ "$1 $2" = "workflow run" ]; then '
            'touch "$MARKER"; exit 0; fi\n'
            "exit 1\n",
            encoding="utf-8",
        )
        gh.chmod(0o755)
        scripts_dir = root / ".github" / "scripts"
        scripts_dir.mkdir(parents=True)
        shutil.copy(
            ROOT / ".github/scripts/dispatch_coverage.py", scripts_dir
        )
        (root / "scripts").mkdir()
        shutil.copy(
            ROOT / "scripts/check_dispatch_quota.py", root / "scripts"
        )
        output = root / "github-output"
        output.write_text("", encoding="utf-8")
        env = {
            **os.environ,
            "PATH": f"{bindir}:{os.environ['PATH']}",
            "FAKE_REMAINING": remaining,
            "MARKER": str(root / "dispatched.marker"),
            "GITHUB_OUTPUT": str(output),
            "UPDATED_SOURCES": "morphe",
            "UPDATED_APPS": "",
            "APK_UPDATED_APPS": "[]",
            "SOURCE_TAGS": "{}",
            "REPOSITORY": "o/r",
        }
        result = subprocess.run(
            ["bash", "-c", script],
            cwd=root, env=env, text=True,
            capture_output=True, timeout=60,
        )
        return result, output.read_text(encoding="utf-8"), root

    def test_low_headroom_defers_without_failing(self):
        with tempfile.TemporaryDirectory() as d:
            result, output, root = self._dispatch(Path(d), "10")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((root / "dispatched.marker").exists())
            self.assertIn("dispatched=false", output)
            self.assertIn("dispatch_deferred=true", output)
            self.assertIn("deferring dispatch", result.stdout)

    def test_ample_headroom_dispatches(self):
        with tempfile.TemporaryDirectory() as d:
            result, output, root = self._dispatch(Path(d), "4000")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / "dispatched.marker").exists())
            self.assertIn("dispatched=true", output)

    def test_unreadable_headroom_does_not_defer(self):
        with tempfile.TemporaryDirectory() as d:
            result, output, root = self._dispatch(Path(d), "FAIL")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / "dispatched.marker").exists())
            self.assertIn("dispatched=true", output)


class ResumeWorkflowTests(unittest.TestCase):
    """E-B2 verify_mode=full; C-low resume input via env var."""

    @classmethod
    def setUpClass(cls):
        cls.workflow = (
            ROOT / ".github/workflows/build.yml"
        ).read_text(encoding="utf-8")
        cls.resume = cls.workflow.split(
            "resume-draft-release:", 1
        )[1].split("\n  persist-successful-state:", 1)[0]

    def test_resume_requires_full_verify_mode(self):
        self.assertIn(
            "github.event.inputs.resume_draft_tag != '' && "
            "github.event.inputs.verify_mode == 'full'",
            self.resume,
        )

    def test_resume_input_documents_final_vt_scan(self):
        inputs = self.workflow.split("resume_draft_tag:", 1)[1]
        description = inputs.split("description:", 1)[1].split(
            "\n", 1
        )[0]
        self.assertIn("final_vt_scan", description)
        self.assertIn("verify_mode=full", description)

    def test_resume_input_not_shell_expanded(self):
        script = _step_run_script(
            ROOT / ".github/workflows/build.yml",
            "Fail if Nothing Publishable Was Collected",
        )
        self.assertNotIn("${{", script)
        self.assertIn("$RESUME_DRAFT_TAG", script)
        self.assertIn(
            "RESUME_DRAFT_TAG: "
            "${{ github.event.inputs.resume_draft_tag }}",
            self.resume,
        )

    def test_resume_tag_value_is_not_executed(self):
        script = _step_run_script(
            ROOT / ".github/workflows/build.yml",
            "Fail if Nothing Publishable Was Collected",
        )
        with tempfile.TemporaryDirectory() as d:
            marker = Path(d) / "pwned"
            env = {
                **os.environ,
                "RESUME_DRAFT_TAG": f"$(touch {marker})",
                "SKIP_RELEASE": "true",
                "EXCLUDED_PAIRS": "[]",
            }
            result = subprocess.run(
                ["bash", "-c", script],
                cwd=d, env=env, text=True,
                capture_output=True, timeout=60,
            )
            self.assertEqual(result.returncode, 1)
            self.assertFalse(marker.exists())
            self.assertIn("$(touch", result.stdout)


if __name__ == "__main__":
    unittest.main()
