"""HQ batch 4 (2026-12-11 emergency list #11,#12,#13,#15,#16,#18):
silent-green failures must surface.

#11 check-apks crash published nothing yet went green (fallback wrote
    skip_release to its own outputs; the fail step required the crashed
    step's empty output to be 'true').
#12 create_release with zero APKs and zero exclusions exited 0.
#13 resume path never wrote published=true; downstream read empty as
    published (published != 'false').
#15 release-notes final VT report fetched by tag from a draft (404),
    silently falling back to the base scan.
#16 post-publish step failure stranded state/report behind
    result == 'success' gates.
#18 scan-final-apks critical steps all continue-on-error, job green.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from scripts import create_release, draft_release

ROOT = Path(__file__).resolve().parent.parent
BUILD = yaml.safe_load(
    (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
)


def _step(job_name: str, step_name: str) -> dict:
    for step in BUILD["jobs"][job_name]["steps"]:
        if step.get("name") == step_name:
            return step
    raise AssertionError(f"{job_name}: step {step_name!r} not found")


class CheckApksCrashTests(unittest.TestCase):
    def test_effective_skip_release_falls_back_to_fallback_step(self):
        outputs = BUILD["jobs"]["create-release"]["outputs"]
        self.assertIn("steps.check-apks.outputs.skip_release", outputs["skip_release"])
        self.assertIn(
            "steps.check-fallback.outputs.skip_release", outputs["skip_release"]
        )

    def test_fail_step_fires_on_check_crash(self):
        step = _step("create-release", "Fail if Built Legs Published Nothing")
        self.assertIn("steps.check-apks.outcome == 'failure'", step["if"])
        # Missing/unrecognisable skip_release must also fail, not pass.
        self.assertIn("steps.check-apks.outputs.skip_release != 'true'", step["if"])
        self.assertIn("steps.check-apks.outputs.skip_release != 'false'", step["if"])


class ZeroApkCreateReleaseTests(unittest.TestCase):
    def test_zero_apks_zero_exclusions_raises_and_writes_unpublished(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "github_output"
            patches = [
                mock.patch.object(
                    create_release.draft_release, "release_info",
                    return_value={"isDraft": True},
                ),
                mock.patch.object(
                    create_release.draft_release, "list_asset_names",
                    return_value=[],
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "remove_transfer_assets", return_value=[],
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "remove_incomplete_assets", return_value=[],
                ),
                mock.patch.object(create_release, "_final_scan_enabled",
                                  return_value=False),
                mock.patch.object(create_release, "_load_final_scan",
                                  return_value=None),
                mock.patch.object(
                    create_release.virustotal_gate, "enforce_release_gate",
                    return_value=[],
                ),
                mock.patch.object(create_release, "RELEASE_DIR", root),
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}),
            ]
            for patch in patches:
                patch.start()
            try:
                with self.assertRaisesRegex(RuntimeError, "No publishable APKs"):
                    create_release.create_release("t", "o/r")
            finally:
                for patch in patches:
                    patch.stop()
            self.assertIn("published=false", output.read_text(encoding="utf-8"))


class ResumePublishedTests(unittest.TestCase):
    def test_resume_writes_published_true(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github_output"
            with (
                mock.patch.object(
                    create_release.draft_release, "release_info",
                    return_value={"isDraft": False},
                ),
                mock.patch.object(
                    create_release, "resume_published_release"
                ) as resume,
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}),
            ):
                create_release.create_release("t", "o/r")
            resume.assert_called_once_with("t", "o/r")
            self.assertIn("published=true", output.read_text(encoding="utf-8"))

    def test_downstream_requires_published_true_not_not_false(self):
        for job_name, job in BUILD["jobs"].items():
            self.assertNotIn(
                "published != 'false'", str(job.get("if", "")), job_name
            )
        for job_name in ("persist-successful-state",
                         "report-partial-patch-failures"):
            condition = BUILD["jobs"][job_name]["if"]
            self.assertIn(
                "needs.create-release.outputs.published == 'true'",
                condition, job_name,
            )
            # #16: a post-publish step failure must not strand these.
            self.assertNotIn(
                "needs.create-release.result == 'success'", condition, job_name
            )


class PostPublishTests(unittest.TestCase):
    def test_display_summary_is_continue_on_error(self):
        step = _step("create-release", "Display Release Summary")
        self.assertIs(step.get("continue-on-error"), True)


class ScanFinalAggregateTests(unittest.TestCase):
    CRITICAL = {
        "Require VirusTotal API Key": "vt-key",
        "Collect Final APKs from Draft Release": "collect-final-apks",
        "Require At Least One Final APK": "require-final-apk",
        "Scan Final APKs with VirusTotal": "scan-final",
        "Require Final Scan Results": "require-scan-results",
        "Upload Final VirusTotal Results to Draft Release":
            "upload-final-results",
    }

    def test_aggregate_step_checks_every_critical_outcome(self):
        for name, step_id in self.CRITICAL.items():
            self.assertEqual(_step("scan-final-apks", name).get("id"), step_id)
        aggregate = _step("scan-final-apks", "Fail if Final Scan Steps Failed")
        self.assertNotEqual(aggregate.get("continue-on-error"), True)
        env = " ".join(str(value) for value in aggregate["env"].values())
        for step_id in self.CRITICAL.values():
            self.assertIn(f"steps.{step_id}.outcome", env)
        self.assertIn("exit 1", aggregate["run"])
        # Aggregate runs after the upload step it judges.
        names = [s.get("name") for s in BUILD["jobs"]["scan-final-apks"]["steps"]]
        self.assertGreater(
            names.index("Fail if Final Scan Steps Failed"),
            names.index("Upload Final VirusTotal Results to Draft Release"),
        )


class FinalReportFetchTests(unittest.TestCase):
    def test_workflow_fetches_by_id_not_by_tag(self):
        step = _step("create-release", "Download Final VirusTotal Report")
        self.assertIn("scripts.draft_release download-asset", step["run"])
        self.assertIn("virustotal_final_results.json", step["run"])
        self.assertNotIn("gh release download", step["run"])

    def _run_cli(self, *, names, download_side_effect=None):
        env = {"RELEASE_TAG": "t", "GITHUB_REPOSITORY": "o/r"}
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(draft_release, "list_asset_names",
                              return_value=names),
            mock.patch.object(draft_release, "download_asset",
                              side_effect=download_side_effect) as download,
        ):
            code = draft_release.main(
                ["download-asset", "virustotal_final_results.json", "--optional"]
            )
        return code, download

    def test_optional_absent_asset_is_warning_exit_zero(self):
        code, download = self._run_cli(names=["app.apk"])
        self.assertEqual(code, 0)
        download.assert_not_called()

    def test_present_asset_download_failure_exits_nonzero(self):
        code, _ = self._run_cli(
            names=["virustotal_final_results.json"],
            download_side_effect=RuntimeError("boom"),
        )
        self.assertEqual(code, 1)

    def test_present_asset_downloads_by_id_path(self):
        code, download = self._run_cli(names=["virustotal_final_results.json"])
        self.assertEqual(code, 0)
        download.assert_called_once_with(
            "t", "o/r", "virustotal_final_results.json",
            Path("virustotal_final_results.json"),
        )


if __name__ == "__main__":
    unittest.main()
