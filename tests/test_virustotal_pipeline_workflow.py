from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


BUILD_JOB_ORDER = [
    "download-tools",
    "tripwire",
    "prepare-matrix",
    "prepare-release-tag",
    "ensure-draft-release",
    "download-apps",
    "build-apps",
    "upload-build-outputs",
    "report-build-failures",
    "report-partial-patch-failures",
    "update-base-apk-cache",
    "check-build-viability",
    "create-release",
    "resume-draft-release",
    "persist-successful-state",
    "persist-provider-health",
    "close-resolved-issues",
    "handle-build-failure",
    "report-run-summary",
    "refresh-search-site",
]


def _build_job_block(workflow: str, job: str) -> str:
    """One job's block, bounded by the NEXT job key at the same indent.

    Mirrors the helper in test_build_workflow_scripts.py.  An
    unbounded split (everything after ``create-release:``) would pass
    even if the asserted steps lived in a later job (A5).
    """
    index = BUILD_JOB_ORDER.index(job)
    block = workflow.split(f"\n  {job}:", 1)[1]
    if index + 1 < len(BUILD_JOB_ORDER):
        block = block.split(f"\n  {BUILD_JOB_ORDER[index + 1]}:", 1)[0]
    return block


class VirusTotalPipelineWorkflowTests(unittest.TestCase):
    def test_build_runs_in_parallel_with_virustotal_and_release_waits_for_both(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")

        build_section = _build_job_block(workflow, "build-apps")
        download_section = _build_job_block(workflow, "download-apps")
        release_section = _build_job_block(workflow, "create-release")

        self.assertIn(
            "needs: [download-tools, prepare-matrix, prepare-release-tag, ensure-draft-release]",
            download_section,
        )
        self.assertIn(
            "needs: [download-tools, prepare-matrix, prepare-release-tag, ensure-draft-release, download-apps]",
            build_section,
        )
        self.assertNotIn("scan-base-apks", download_section.split("steps:", 1)[0])
        # AC-01: the base scan runs in the download legs, in parallel
        # with nothing else in that leg; the release waits for the
        # build legs.  Patched APKs are not VT-inspected, so there
        # is no final-scan job to wait for.
        self.assertIn("Start Concurrent VirusTotal Base APK Scan", download_section)
        self.assertIn("Wait for Concurrent VirusTotal Scan", download_section)
        self.assertIn(
            "needs: [download-tools, prepare-matrix, prepare-release-tag, ensure-draft-release, build-apps, upload-build-outputs, check-build-viability]",
            release_section,
        )
        self.assertIn("needs.build-apps.result != 'skipped'", release_section)
        self.assertIn("Consolidate VirusTotal Reports", release_section)

    def test_create_release_attaches_portable_vt_cache(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        release_section = _build_job_block(workflow, "create-release")
        release_script = Path("scripts/create_release.py").read_text(encoding="utf-8")

        self.assertIn("python3 -m scripts.create_release", release_section)
        self.assertIn("RELEASE_TAG", release_section)
        self.assertIn("GITHUB_REPOSITORY", release_section)
        self.assertIn("export_cache", release_script)
        self.assertIn("virustotal_base_results.json", release_script)
        self.assertIn("virustotal-cache-v1.json", release_script)
        # Uploads are delegated to draft_release.upload_asset, which is
        # where the idempotent --clobber flag now lives (create_release
        # itself no longer shells out to gh directly).
        self.assertIn("draft_release.upload_asset", release_script)
        # AO-X-18b: scope the --clobber assertion to the upload path's
        # own source.  A whole-file substring also matches the
        # unrelated "--clobber" in download_asset, so it passed even
        # if uploads lost the flag.
        draft_release_script = Path("scripts/draft_release.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(draft_release_script)
        upload_file_fn = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "_upload_files"
        )
        upload_segment = ast.get_source_segment(draft_release_script, upload_file_fn)
        self.assertIn('"--clobber"', upload_segment)
        self.assertIn('"gh", "release", "upload"', upload_segment)
        self.assertFalse(Path(".github/workflows/publish-virustotal-cache.yml").exists())

    def test_no_vt_cache_restore_save_and_pending_chunk_uploads(self) -> None:
        # Fresh rule (2027-01-01): no VT hash-cache restore/save,
        # release cache disabled, and the pending vt-report chunk
        # uploads even when the scan was terminated at the cap.
        workflow = Path(".github/workflows/build.yml").read_text(
            encoding="utf-8")
        self.assertNotIn("Restore VirusTotal Hash Cache", workflow)
        self.assertNotIn("Save VirusTotal Hash Cache", workflow)
        self.assertNotIn("virustotal-hash-v1", workflow)
        self.assertNotIn("VT_MAX_ANALYSIS_AGE_DAYS", workflow)
        self.assertIn("VT_RELEASE_CACHE: 'false'", workflow)
        download_section = _build_job_block(workflow, "download-apps")
        self.assertIn(
            "if [ -f vt-results/virustotal_base_results.json ]; then",
            download_section)
        self.assertNotIn(
            'VT_COMPLETED" = "true" ] && [ -f vt-results',
            download_section)

    def test_merge_reports_runs_without_installed_dependencies(self) -> None:
        """Regression test for run 45084059347.

        The Create Integrated Release job sets up Python with
        ``install-dependencies: 'false'``, so ``curl-cffi`` is not
        installed there. ``merge_virustotal_reports.py`` used to import
        ``ScanResult``/``markdown_report`` from ``scripts.virustotal``,
        whose top-level ``curl_cffi`` import made the consolidate step
        fail with ``ModuleNotFoundError: No module named 'curl_cffi'``.
        The report types now live in the standard-library-only
        ``scripts.virustotal_report`` module, so the merge must run even
        when ``curl_cffi`` cannot be imported at all.
        """
        root = Path(__file__).resolve().parents[1]
        blocker = textwrap.dedent(
            """
            import sys


            class _BlockCurlCffi:
                def find_module(self, name, path=None):
                    if name == "curl_cffi" or name.startswith("curl_cffi."):
                        return self
                    return None

                def load_module(self, name):
                    raise ImportError(f"blocked in test: {name}")


            sys.meta_path.insert(0, _BlockCurlCffi())
            """
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sitecustomize_dir = tmp_path / "blocker"
            sitecustomize_dir.mkdir()
            (sitecustomize_dir / "sitecustomize.py").write_text(
                blocker, encoding="utf-8"
            )
            empty_dir = tmp_path / "vt-chunks"
            empty_dir.mkdir()
            env = dict(os.environ)
            env["PYTHONPATH"] = os.pathsep.join(
                [str(sitecustomize_dir), str(root)]
            )
            result = subprocess.run(
                [
                    sys.executable,
                    "scripts/merge_virustotal_reports.py",
                    "--directory",
                    str(empty_dir),
                    "--output-json",
                    str(tmp_path / "out.json"),
                    "--output-markdown",
                    str(tmp_path / "out.md"),
                ],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(
                result.returncode,
                0,
                f"merge failed without curl_cffi: {result.stderr}",
            )
            self.assertIn("skipping consolidated report", result.stdout)

    def test_successful_state_job_closes_resolved_issues_in_primary_workflow(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        persist = workflow.split("  persist-successful-state:\n", 1)[1].split(
            "  handle-build-failure:\n", 1
        )[0]
        self.assertIn("issues: write", persist)
        self.assertIn("close_resolved_build_issues.py", persist)
        self.assertFalse(Path(".github/workflows/close-resolved-build-issues.yml").exists())


if __name__ == "__main__":
    unittest.main()
