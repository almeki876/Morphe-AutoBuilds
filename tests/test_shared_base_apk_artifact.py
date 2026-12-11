from __future__ import annotations

import unittest
from pathlib import Path


class SharedBaseApkArtifactTests(unittest.TestCase):
    def test_download_uploads_original_apk_only_once(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        # AC-01: the upload lives in the download-apps legs.
        build_section = workflow.split("  download-apps:\n", 1)[1].split(
            "  build-apps:\n", 1
        )[0]

        # Base APK uploads once, as the unbundled asset riding the
        # leg-meta bundle invocation.
        self.assertEqual(build_section.count("--asset-glob 'base-input="), 4)
        self.assertNotIn("draft_release upload --kind base-input", build_section)
        self.assertNotIn("base-scan-", build_section)
        self.assertNotIn("base-apk-cache-out/*", build_section)

    def test_build_and_vt_reuse_shared_input_artifact(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        build_section = workflow.split("  download-apps:\n", 1)[1].split(
            "  build-apps:\n", 1
        )[0]
        release_section = workflow.split("  create-release:\n", 1)[1].split(
            "  persist-successful-state:\n", 1
        )[0]

        self.assertIn("python3 -m scripts.scan_virustotal", build_section)
        self.assertIn("--directory base-apk-input", build_section)
        # LEG-02 + API reduction: the VT report chunk travels
        # inside the leg's single leg-meta bundle asset.
        self.assertIn("--bundle leg-meta.tar", build_section)
        self.assertIn("'vt-report=vt-results/*'", build_section)
        self.assertIn("draft_release collect", release_section)
        self.assertIn("python3 scripts/merge_virustotal_reports.py", release_section)

    def test_cache_promotion_reuses_shared_inputs_after_successful_builds(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        cache_section = workflow.split("  update-base-apk-cache:\n", 1)[1].split(
            "  create-release:\n", 1
        )[0]

        self.assertIn(
            "needs: [prepare-release-tag, build-apps, upload-build-outputs]",
            cache_section,
        )
        self.assertIn("draft_release collect --root . --only base-inputs", cache_section)
        self.assertIn("pattern: leg-status-*", cache_section)  # status-only artifacts; base APKs stay draft
        self.assertIn("python3 -m scripts.stage_shared_base_apk_cache", cache_section)
        self.assertIn("BASE_APK_CACHE_DIR: base-apk-cache-in", cache_section)


if __name__ == "__main__":
    unittest.main()
