"""Hybrid handoff: build-status via 1-day artifacts, APKs stay draft."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import collect_leg_artifacts  # noqa: E402


def make_leg(base: Path, app: str, source: str, files: dict[str, str]):
    leg = base / f"leg-status-{app}-{source}"
    (leg / "build-status").mkdir(parents=True)
    (leg / "leg-manifest.txt").write_text(f"app={app}\nsource={source}\n")
    for name, body in files.items():
        (leg / "build-status" / name).write_text(body)
    return leg


class CollectLegArtifactsTest(unittest.TestCase):
    def test_merges_status_into_build_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, root = Path(tmp) / "leg-artifacts", Path(tmp) / "root"
            make_leg(base, "youtube-music", "morphe", {"a.json": "{}"})
            make_leg(base, "threads", "durgesh0505", {"b.txt": "ok"})
            counts = collect_leg_artifacts.collect(base, root)
            self.assertEqual(counts["legs"], 2)
            self.assertEqual(counts["status_files"], 2)
            self.assertTrue((root / "build-results" / "a.json").is_file())
            self.assertTrue((root / "build-results" / "b.txt").is_file())

    def test_missing_dir_is_fail_soft(self):
        with tempfile.TemporaryDirectory() as tmp:
            counts = collect_leg_artifacts.collect(
                Path(tmp) / "nope", Path(tmp) / "root"
            )
            self.assertEqual(counts["legs"], 0)

    def test_leg_without_manifest_skipped_not_fatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, root = Path(tmp) / "leg-artifacts", Path(tmp) / "root"
            leg = base / "leg-status-x-y"
            (leg / "build-status").mkdir(parents=True)
            (leg / "build-status" / "a.json").write_text("{}")
            counts = collect_leg_artifacts.collect(base, root)
            self.assertEqual(counts["skipped"], 1)
            self.assertFalse((root / "build-results").exists())

    def test_workflow_keeps_apks_on_draft_and_status_on_artifact(self):
        yml = (ROOT / ".github" / "workflows" / "build.yml").read_text()
        self.assertIn("name: leg-status-${{ matrix.app_name }}-${{ matrix.source }}", yml)
        self.assertIn("pattern: leg-status-*", yml)
        # APK upload still targets the draft release (quota
        # evidence), riding the build-status bundle upload under
        # its plain name so resume-from-draft can attribute it.
        self.assertIn("--bundle build-status.tar", yml)
        self.assertIn("--entry-glob 'build-status=build-status/*'", yml)
        self.assertIn("--plain-asset-glob '*.apk'", yml)
        # Tail collects that fetch APKs must also fetch build-results:
        # without the build-status records collect cannot attribute
        # plain APK assets to (app, source), every APK lands in
        # unattributed/, and the VirusTotal gate cannot prune the
        # pairs it excludes (recovery run 48714391838 published
        # ungated).  Status still arrives via artifact as well; the
        # draft copy is the attribution source of truth.
        for line in yml.splitlines():
            if "draft_release collect" in line and "--only" in line:
                if "apks" in line:
                    self.assertIn("build-results", line)


if __name__ == "__main__":
    unittest.main()
