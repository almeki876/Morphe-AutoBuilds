"""Tests for the round-4 audit remediation R4-C (workflow seams).

RC4-01 (High): in build-apps, third-party patch code (Build APK)
shares a job -- and the runner's step-environment files
($GITHUB_PATH / $GITHUB_ENV) -- with the token-bearing upload
steps.  Patch code can append a directory to $GITHUB_PATH to
shadow the `python3` / `gh` binaries those steps resolve, or write
PYTHONPATH / LD_PRELOAD via $GITHUB_ENV to swap modules under the
pristine scripts.  The fix is structural: the upload steps move to
a separate job on fresh runners, the build leg hands its outputs
over as a short-lived artifact, and build-apps drops to
contents: read.  These tests lock that structure.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
BUILD_YML = ROOT / ".github/workflows/build.yml"

UPLOAD_ARTIFACT = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
DOWNLOAD_ARTIFACT = (
    "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093"
)
ARTIFACT_NAME = "build-output-${{ matrix.app_name }}-${{ matrix.source }}"
PROBE_GATE = "github.event.inputs.verify_mode != 'download-probe'"


def _steps(job: dict) -> list[dict]:
    return job.get("steps", [])


def _step(job: dict, name: str) -> dict:
    for step in _steps(job):
        if step.get("name") == name:
            return step
    raise AssertionError(f"step {name!r} not found")


class BuildAppsDemotionTests(unittest.TestCase):
    """The build leg keeps no post-build token and no upload steps.

    Its contents: write exists solely so the pre-patch collect step
    can SEE the transfer draft (drafts are hidden from read-only
    tokens); the write-token upload steps stay in the separate
    upload-build-outputs job.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = yaml.safe_load(BUILD_YML.read_text(encoding="utf-8"))
        cls.job = cls.build["jobs"]["build-apps"]
        cls.steps = _steps(cls.job)
        cls.build_apk_index = next(
            i for i, s in enumerate(cls.steps) if s.get("id") == "build-apk"
        )

    def test_build_apps_permissions_are_minimal(self) -> None:
        # contents: write is required to see the transfer draft
        # (run 48546205637); nothing broader may creep in.
        self.assertEqual(
            self.job["permissions"], {"actions": "read", "contents": "write"}
        )

    def test_token_only_in_pre_patch_collect_step(self) -> None:
        # The write-capable token may appear only before patch code
        # executes, and only in the collect step that needs to see
        # the draft.  Any other token-bearing step reopens RC4-01.
        allowed = {
            "Download Tools on Cache Miss",
            "Collect Base APK Input and Download Result",
            "Mirror Probe Download Result",
            # A5 re-run guard (2026-12-27): runs before any patch
            # code, only on re-runs, and needs the token to see
            # whether the release is still a draft.
            "Refuse Re-run Against Published Release",
        }
        seen = set()
        for step in self.steps[: self.build_apk_index]:
            blob = json.dumps(step)
            if any(m in blob for m in ("GH_TOKEN", "GITHUB_TOKEN", "github.token")):
                seen.add(step.get("name"))
        self.assertEqual(seen, allowed)

    def test_no_token_after_patch_execution(self) -> None:
        # After Build APK, no step may reference any token: the
        # environment pollution RC4-01 describes must have nothing
        # left to hijack in this job.
        for step in self.steps[self.build_apk_index + 1 :]:
            blob = json.dumps(step)
            for marker in ("GH_TOKEN", "GITHUB_TOKEN", "github.token"):
                self.assertNotIn(marker, blob, step.get("name"))

    def test_no_script_execution_after_patch_execution(self) -> None:
        # The only post-build steps are the handover manifest writer
        # (inline shell, no file execution) and the artifact upload
        # action; neither runs workspace code.
        for step in self.steps[self.build_apk_index + 1 :]:
            run = str(step.get("run", ""))
            self.assertNotIn("scripts/", run, step.get("name"))
            self.assertNotIn("-m src", run, step.get("name"))

    def test_handover_manifest_carries_step_outcomes(self) -> None:
        step = _step(self.job, "Write Build Handover Manifest")
        self.assertEqual(step["if"], "always()")
        env = step["env"]
        self.assertEqual(env["STAGE_OUTCOME"], "${{ steps.stage-input.outcome }}")
        self.assertEqual(env["BUILD_OUTCOME"], "${{ steps.build-apk.outcome }}")
        self.assertIn("stage_outcome=", step["run"])
        self.assertIn("build_status=", step["run"])
        self.assertIn("build-handover.txt", step["run"])

    def test_handover_upload_is_pinned_and_short_lived(self) -> None:
        step = _step(self.job, "Upload Build Outputs for Handover")
        self.assertEqual(step["uses"], UPLOAD_ARTIFACT)
        self.assertIn("always()", step["if"])
        self.assertIn(PROBE_GATE, step["if"])
        config = step["with"]
        self.assertEqual(config["name"], ARTIFACT_NAME)
        self.assertEqual(config["retention-days"], 1)
        self.assertEqual(config["compression-level"], 0)
        for path in ("build-handover.txt", "build.log", "build-metadata/", "*.apk"):
            self.assertIn(path, config["path"])


class UploadBuildOutputsTests(unittest.TestCase):
    """The upload job: fresh runner, write token, pristine scripts."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = yaml.safe_load(BUILD_YML.read_text(encoding="utf-8"))
        cls.job = cls.build["jobs"]["upload-build-outputs"]
        cls.steps = _steps(cls.job)

    def test_job_shape(self) -> None:
        self.assertEqual(self.job["permissions"], {"contents": "write"})
        self.assertIn("timeout-minutes", self.job)
        self.assertEqual(self.job["strategy"]["fail-fast"], False)
        matrix = self.job["strategy"]["matrix"]["include"]
        self.assertIn("needs.prepare-matrix.outputs.matrix", matrix)
        self.assertIn("build-apps", self.job["needs"])
        self.assertIn("!cancelled()", self.job["if"])
        self.assertIn(PROBE_GATE, self.job["if"])

    def test_download_matches_the_leg_upload(self) -> None:
        step = _step(self.job, "Download Build Output")
        self.assertEqual(step["uses"], DOWNLOAD_ARTIFACT)
        self.assertEqual(step["id"], "download-output")
        self.assertEqual(step["with"]["name"], ARTIFACT_NAME)
        # A missing artifact (dead leg) must skip, not fail.
        self.assertIs(step["continue-on-error"], True)

    def test_handover_gates_the_token_steps(self) -> None:
        for name in ("Record Build Result", "Upload Build Result",
                     "Upload APK to Draft Release", "Archive Job Logs"):
            step = _step(self.job, name)
            blob = json.dumps(step)
            self.assertIn("download-output", blob, name)

    def test_upload_apk_keeps_implicit_success_gate(self) -> None:
        # When Record Build Result fails (artifact-contract
        # violation), the implicit success() gate must still keep
        # the APK off the draft: the step must NOT use always().
        step = _step(self.job, "Upload APK to Draft Release")
        self.assertNotIn("always()", step["if"])
        self.assertIn("steps.handover.outputs.build_status == 'success'",
                      step["if"])

    def test_upload_build_result_runs_despite_record_failure(self) -> None:
        step = _step(self.job, "Upload Build Result")
        self.assertIn("always()", step["if"])


class DownstreamOrderingTests(unittest.TestCase):
    """Consumers of the uploaded draft state wait for the uploads."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = yaml.safe_load(BUILD_YML.read_text(encoding="utf-8"))

    def test_draft_consumers_need_the_upload_job(self) -> None:
        for job in (
            "create-release",
            "report-build-failures",
            "update-base-apk-cache",
            "report-run-summary",
            "handle-build-failure",
        ):
            self.assertIn(
                "upload-build-outputs", self.build["jobs"][job]["needs"], job
            )


if __name__ == "__main__":
    unittest.main()
