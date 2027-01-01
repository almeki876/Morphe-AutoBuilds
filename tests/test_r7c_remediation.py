"""R7-C remediation tests (audit round 7, Auditor C).

RC7-01: a tolerated single low-confidence VirusTotal detection is a
distinct passing verdict (``clean-tolerated``), never plain "clean" /
"No detections", and it propagates to the report label and the
release-details verdict columns while still passing the gate.

RC7-02: the Ubuntu runner is pinned to ``ubuntu-24.04`` in every
workflow, and apksigner/zipalign resolve only from the pinned
build-tools version (36.0.0) — never from PATH or the highest
installed version directory.  The resolved version is recorded in
the build report and in the resolve step's tool_versions output.

RC7-03: the tool-manifest log tails that reach a public surface
(step summary + public Issue) pass through src/redaction.py.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

from scripts import virustotal_gate
from scripts.generate_release_details import (
    _render_variant_index,
    _render_vt_page,
)
from scripts.virustotal_report import (
    ScanResult,
    TOLERATED_VERDICT,
    derive_verdict,
    is_passing_verdict,
    markdown_report,
    parse_cache_entry,
    verdict_label,
)
from src import apk_identity, utils

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
NOW = int(time.time())


def _result(*, verdict: str, malicious: int, engines: dict) -> ScanResult:
    return ScanResult(
        file="app.apk",
        sha256="a" * 64,
        size=1234,
        analysis_id="analysis-1",
        malicious=malicious,
        suspicious=0,
        harmless=30,
        undetected=40,
        timeout=0,
        failure=0,
        unsupported=0,
        verdict=verdict,
        method="uploaded",
        engines=engines,
        permalink="https://www.virustotal.com/gui/file/abc",
        last_analysis_date=NOW,
        reanalyzed=False,
    )


def _cache_entry(*, verdict: str, malicious: int, engines: dict) -> dict:
    return {
        "file": "app.apk",
        "sha256": "a" * 64,
        "size": 1234,
        "analysis_id": "analysis-1",
        "malicious": malicious,
        "suspicious": 0,
        "harmless": 30,
        "undetected": 40,
        "timeout": 0,
        "failure": 0,
        "unsupported": 0,
        "verdict": verdict,
        "method": "uploaded",
        "engines": engines,
        "permalink": "https://www.virustotal.com/gui/file/abc",
        "last_analysis_date": NOW,
        "reanalyzed": False,
    }


class ToleratedVerdictTests(unittest.TestCase):
    def test_derive_returns_distinct_tolerated_verdict(self) -> None:
        self.assertEqual(
            derive_verdict(
                malicious=1,
                suspicious=0,
                harmless=30,
                undetected=40,
                engines={"MaxSecure": {"category": "malicious"}},
            ),
            TOLERATED_VERDICT,
        )
        self.assertEqual(
            derive_verdict(
                malicious=1,
                suspicious=0,
                harmless=30,
                undetected=40,
                engines={"Gridinsoft": {"category": "malicious"}},
            ),
            TOLERATED_VERDICT,
        )

    def test_plain_clean_still_clean_and_major_still_unsafe(self) -> None:
        self.assertEqual(
            derive_verdict(
                malicious=0,
                suspicious=0,
                harmless=30,
                undetected=40,
                engines={},
            ),
            "clean",
        )
        self.assertEqual(
            derive_verdict(
                malicious=1,
                suspicious=0,
                harmless=30,
                undetected=40,
                engines={"Kaspersky": {"category": "malicious"}},
            ),
            "unsafe",
        )

    def test_label_never_says_no_detections_for_tolerated(self) -> None:
        tolerated = _result(
            verdict=TOLERATED_VERDICT,
            malicious=1,
            engines={"MaxSecure": {"category": "malicious"}},
        )
        label = verdict_label(tolerated)
        self.assertIn("tolerated", label)
        self.assertIn("MaxSecure", label)
        self.assertNotIn("No detections", label)
        self.assertEqual(
            verdict_label(_result(verdict="clean", malicious=0, engines={})),
            "No detections",
        )
        self.assertEqual(
            verdict_label(
                _result(
                    verdict="unsafe",
                    malicious=2,
                    engines={"Kaspersky": {"category": "malicious"}},
                )
            ),
            "Blocked",
        )

    def test_markdown_report_row_agrees_with_malicious_count(self) -> None:
        tolerated = _result(
            verdict=TOLERATED_VERDICT,
            malicious=1,
            engines={"MaxSecure": {"category": "malicious"}},
        )
        report = markdown_report([tolerated])
        row = next(line for line in report.splitlines() if "app.apk" in line)
        self.assertIn("tolerated (MaxSecure)", row)
        self.assertNotIn("No detections", row)
        # The Malicious column still shows 1 next to the label.
        self.assertIn("| 1 | 0 |", row)

    def test_old_stored_clean_tolerated_entry_is_dropped(self) -> None:
        # Pre-RC7-01 cache entries stored "clean" for this shape.  The
        # re-derived verdict now differs, so the entry must not be
        # trusted — it is dropped and the file is re-scanned.
        old = _cache_entry(
            verdict="clean",
            malicious=1,
            engines={"MaxSecure": {"category": "malicious"}},
        )
        self.assertIsNone(
            parse_cache_entry(
                "a" * 64, old, now=float(NOW), max_age_seconds=90 * 86400
            )
        )
        new = _cache_entry(
            verdict=TOLERATED_VERDICT,
            malicious=1,
            engines={"MaxSecure": {"category": "malicious"}},
        )
        # Fresh rule: even the new-shape entry is not cached.
        self.assertIsNone(
            parse_cache_entry(
                "a" * 64, new, now=float(NOW), max_age_seconds=90 * 86400
            )
        )

    def test_gate_passes_tolerated_pair(self) -> None:
        row = {
            "file": "gateapp-morphe-arm64-v8a.apk",
            "sha256": "b" * 64,
            "malicious": 1,
            "suspicious": 0,
            "harmless": 30,
            "undetected": 40,
            "timeout": 0,
            "failure": 0,
            "verdict": TOLERATED_VERDICT,
            "method": "uploaded",
            "analysis_id": "analysis-1",
            "engines": {"MaxSecure": {"category": "malicious", "result": "PUP/Android.Generic"}},
            "permalink": "https://www.virustotal.com/gui/file/bbb",
            "last_analysis_date": NOW,
        }
        self.assertEqual(
            virustotal_gate._effective_verdict(
                row, NOW - 3600), TOLERATED_VERDICT
        )
        self.assertEqual(
            virustotal_gate.compute_exclusions(
                {"results": [row], "failures": [],
                 "provenance": {"scan_started_at": NOW - 3600}},
                [("gateapp", "morphe")],
            ),
            [],
        )


class ReleaseDetailsVerdictTests(unittest.TestCase):
    def _item(self, *, verdict: str, malicious: int, engines: dict) -> dict:
        return {
            "file": "app-morphe-arm64-v8a.apk",
            "sha256": "c" * 64,
            "malicious": malicious,
            "suspicious": 0,
            "method": "uploaded",
            "permalink": "https://www.virustotal.com/gui/file/ccc",
            "verdict": verdict,
            "engines": engines,
        }

    def test_vt_page_shows_tolerated_state_not_plain_clean(self) -> None:
        page = _render_vt_page(
            "app",
            [
                self._item(
                    verdict=TOLERATED_VERDICT,
                    malicious=1,
                    engines={"MaxSecure": {"category": "malicious"}},
                )
            ],
            {},
        )
        self.assertIn("tolerated (MaxSecure)", page)
        self.assertNotIn("**結果:** ✅ Clean\n", page)
        self.assertIn("| 1 | 0 |", page)

    def test_vt_page_plain_clean_is_unchanged(self) -> None:
        page = _render_vt_page(
            "app",
            [self._item(verdict="clean", malicious=0, engines={})],
            {},
        )
        self.assertIn("- **結果:** ✅ Clean", page)
        self.assertNotIn("tolerated", page)

    def test_variant_index_shows_tolerated_state(self) -> None:
        report = {"source": "morphe", "version": "1.0", "applied_patches": []}
        index = _render_variant_index(
            "app",
            report,
            None,
            [
                self._item(
                    verdict=TOLERATED_VERDICT,
                    malicious=1,
                    engines={"Gridinsoft": {"category": "malicious"}},
                )
            ],
        )
        self.assertIn("tolerated (Gridinsoft)", index)


class RunnerAndBuildToolsPinTests(unittest.TestCase):
    def test_all_workflows_pin_ubuntu_24_04(self) -> None:
        files = sorted(WORKFLOWS.glob("*.yml"))
        self.assertGreaterEqual(len(files), 4)
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("ubuntu-latest", text, path.name)
            doc = yaml.safe_load(text)
            runs_on = {
                job.get("runs-on")
                for job in (doc.get("jobs") or {}).values()
                if isinstance(job, dict)
            }
            self.assertEqual(
                runs_on, {"ubuntu-24.04"}, f"{path.name}: {runs_on}"
            )

    def _install_fake_sdk(self, directory: Path, versions: list[str]) -> Path:
        sdk = directory / "sdk"
        for version in versions:
            tools = sdk / "build-tools" / version
            tools.mkdir(parents=True)
            for name in ("apksigner", "zipalign"):
                (tools / name).write_text("#!/bin/sh\n", encoding="utf-8")
        return sdk

    def test_finders_resolve_only_the_pinned_version(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sdk = self._install_fake_sdk(
                root, ["35.0.0", "36.0.0", "37.0.0"]
            )
            with (
                mock.patch.object(
                    apk_identity, "_sdk_roots", return_value=[sdk]
                ),
                mock.patch.dict(
                    os.environ, {"ANDROID_HOME": str(sdk)}, clear=False
                ),
                # A decoy on PATH must not win over the pinned SDK dir.
                mock.patch(
                    "src.apk_identity.shutil.which",
                    return_value="/decoy/apksigner",
                ),
                mock.patch(
                    "src.utils.shutil.which", return_value="/decoy/apksigner"
                ),
            ):
                expected_signer = str(
                    sdk / "build-tools" / "36.0.0" / "apksigner"
                )
                expected_align = str(
                    sdk / "build-tools" / "36.0.0" / "zipalign"
                )
                self.assertEqual(
                    apk_identity.find_apksigner(), expected_signer
                )
                self.assertEqual(utils.find_apksigner(), expected_signer)
                self.assertEqual(utils.find_zipalign(), expected_align)

    def test_finders_fail_closed_without_the_pinned_version(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sdk = self._install_fake_sdk(root, ["35.0.0", "37.0.0"])
            with (
                mock.patch.object(
                    apk_identity, "_sdk_roots", return_value=[sdk]
                ),
                mock.patch.dict(
                    os.environ, {"ANDROID_HOME": str(sdk)}, clear=False
                ),
            ):
                self.assertIsNone(apk_identity.find_apksigner())
                self.assertIsNone(utils.find_apksigner())
                self.assertIsNone(utils.find_zipalign())

    def test_pinned_version_is_36_0_0(self) -> None:
        self.assertEqual(apk_identity.PINNED_BUILD_TOOLS_VERSION, "36.0.0")


class BuildToolsVersionRecordingTests(unittest.TestCase):
    def test_resolve_step_records_build_tools_without_busting_cache_key(
        self,
    ) -> None:
        from scripts import resolve_build_tools as rbt

        resolved = {"morphe": "v2.6.3"}
        pins = {"Morphe CLI": "v2.6.3"}
        expected_key = rbt.cache_key(
            "", rbt.key_material(resolved, dict(pins))
        )
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github-output"
            output.touch()
            with (
                mock.patch.object(
                    rbt, "resolve_all", return_value=dict(resolved)
                ),
                mock.patch.object(
                    rbt, "tool_pins", return_value=dict(pins)
                ),
                mock.patch.dict(
                    os.environ,
                    {"GITHUB_OUTPUT": str(output), "CONFIG_HASH": ""},
                    clear=False,
                ),
            ):
                self.assertEqual(rbt.main(), 0)
            values = dict(
                line.split("=", 1)
                for line in output.read_text(encoding="utf-8").splitlines()
                if "=" in line
            )
            self.assertEqual(values["cache-key"], expected_key)
            tool_versions = json.loads(values["tool_versions"])
            self.assertEqual(tool_versions["build-tools"], "36.0.0")
            self.assertEqual(tool_versions["Morphe CLI"], "v2.6.3")

    def test_build_report_records_build_tools_version(self) -> None:
        from src.__main__ import PatchConfig, _write_build_report

        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory)
            old = Path.cwd()
            os.chdir(cwd)
            try:
                _write_build_report(
                    "testapp",
                    "morphe",
                    "1.0",
                    "morphe",
                    [],
                    [],
                    PatchConfig("testapp", "morphe"),
                    "success",
                )
                report = json.loads(
                    (
                        cwd / "build-metadata" / "build-report.json"
                    ).read_text(encoding="utf-8")
                )
            finally:
                os.chdir(old)
        self.assertEqual(report["build_tools_version"], "36.0.0")


class ToolManifestRedactionTests(unittest.TestCase):
    def test_operations_log_tails_pass_through_redaction(self) -> None:
        text = (WORKFLOWS / "operations.yml").read_text(encoding="utf-8")
        doc = yaml.safe_load(text)
        job = doc["jobs"]["update-tool-manifest"]
        steps = {
            step.get("name"): step.get("run", "")
            for step in job["steps"]
            if isinstance(step, dict)
        }
        for name in (
            "Report Tool Manifest Check",
            "Open or Update Tool Manifest Verification Issue",
        ):
            self.assertIn(name, steps)
            self.assertIn("python3 src/redaction.py", steps[name])
        # No bare (unfiltered) tail of the manifest log may remain in
        # the file: every such tail must sit in a redaction pipeline.
        for line in text.splitlines():
            if "tail -n" in line and "update-tool-manifest.log" in line:
                self.assertIn("redaction.py", line, line)

    def test_redacted_pipeline_masks_a_token(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "update-tool-manifest.log"
            token = "ghp_" + "x" * 36
            log.write_text(
                "version 1.2.3 digest abcdef\n"
                f"leaked token {token}\n"
                "Authorization: Bearer hunter2-secret\n",
                encoding="utf-8",
            )
            script = (
                "{ tail -n 80 "
                + str(log)
                + " 2>/dev/null || echo \"(no update log captured)\"; } "
                "| python3 src/redaction.py"
            )
            proc = subprocess.run(
                ["bash", "-c", script],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn(token, proc.stdout)
            self.assertNotIn("hunter2-secret", proc.stdout)
            self.assertIn("version 1.2.3 digest abcdef", proc.stdout)


if __name__ == "__main__":
    unittest.main()
