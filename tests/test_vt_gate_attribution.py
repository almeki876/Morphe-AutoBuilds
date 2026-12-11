"""Fault injection for the 2026-12-11 VT-gate attribution failure.

Recovery run 48714391838 published 2026.12.11.1338 with the final
VirusTotal gate displaying all 8 pairs excluded yet excluding none:
both tail collects omitted build-results from --only, so collect
landed every APK in all-apks/unattributed/, release_apk_names found
no apk-<app>-<source>/ dir, exclusions carried empty apk_files, and
_prune_excluded deleted nothing.  These tests pin the three layers:
collect attribution from on-disk status reports, pattern-prune when
attribution fails, and the unattributed sweep (never publish an APK
no gated pair claims).
"""
import json
import tempfile
import unittest
from pathlib import Path

from scripts import draft_release, virustotal_gate


class StatusDirAttributionTests(unittest.TestCase):
    def test_owners_from_preexisting_status_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "build-results"
            status.mkdir()
            (status / "youtube-music-lavinhoque33.json").write_text(
                json.dumps({
                    "app_name": "youtube-music",
                    "source": "lavinhoque33",
                    "status": "success",
                    "output_apks": [
                        "youtube-music-arm64-v8a-lavinhoque33-v9.15.51.apk"
                    ],
                }),
                encoding="utf-8",
            )
            owners, sources = {}, {}
            draft_release._owners_from_status_dir(status, owners, sources)
            self.assertEqual(
                owners["youtube-music-arm64-v8a-lavinhoque33-v9.15.51.apk"],
                ("youtube-music", "lavinhoque33"),
            )

    def test_missing_status_dir_is_noop(self):
        owners, sources = {}, {}
        draft_release._owners_from_status_dir(
            Path("/nonexistent-build-results"), owners, sources
        )
        self.assertEqual(owners, {})


class PruneFallbackTests(unittest.TestCase):
    def test_empty_apk_files_prunes_by_shipped_name_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = root / "release-apks"
            release.mkdir()
            target = release / "youtube-music-arm64-v8a-morphe-v9.15.51.apk"
            target.write_bytes(b"apk")
            keep = release / "tiktok-arm64-v8a-icysymmetra-v47.4.3.apk"
            keep.write_bytes(b"apk")
            exclusion = virustotal_gate.Exclusion(
                app_name="youtube-music",
                source="morphe",
                verdict="unknown",
                reason="No final APK was found for this app",
            )
            virustotal_gate._prune_excluded(
                [exclusion],
                artifact_root=root / "all-apks",
                release_dir=release,
            )
            self.assertFalse(target.exists())
            self.assertTrue(keep.exists())
            # Display matches action: the record names what was pruned.
            self.assertEqual(exclusion.apk_files, [target.name])


class UnattributedSweepTests(unittest.TestCase):
    def test_base_gate_never_publishes_unattributed_apk(self):
        # Patched APKs are not VT-inspected; the base gate's sweep
        # is what keeps an unattributed APK out of the release.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = root / "release-apks"
            release.mkdir()
            stray = release / "youtube-music-arm64-v8a-morphe-v9.15.51.apk"
            stray.write_bytes(b"apk")
            exclusions = virustotal_gate.enforce_release_gate(
                vt_report=root / "virustotal_base_results.json",
                artifact_root=root / "all-apks",
                report_root=root / "build-results",
                release_dir=release,
                exclusions_path=root / "virustotal_exclusions.json",
                pairs=[("youtube-music", "morphe")],
            )
            self.assertEqual(len(exclusions), 1)
            self.assertFalse(stray.exists())

    def test_sweep_keeps_claimed_apks(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp) / "release-apks"
            release.mkdir()
            claimed = release / "tiktok-arm64-v8a-icysymmetra-v47.4.3.apk"
            claimed.write_bytes(b"apk")
            stray = release / "mystery.apk"
            stray.write_bytes(b"apk")
            pruned = virustotal_gate._sweep_unattributed(
                release, {claimed.name}
            )
            self.assertEqual(pruned, ["mystery.apk"])
            self.assertTrue(claimed.exists())
            self.assertFalse(stray.exists())


class WorkflowCollectTests(unittest.TestCase):
    def test_both_tail_collects_include_build_results(self):
        workflow = (
            Path(__file__).resolve().parent.parent
            / ".github" / "workflows" / "build.yml"
        ).read_text(encoding="utf-8")
        collect_lines = [
            line for line in workflow.splitlines()
            if "draft_release collect" in line
        ]
        self.assertTrue(collect_lines)
        for line in collect_lines:
            if "--only" in line and "apks" in line:
                self.assertIn(
                    "build-results", line,
                    f"tail collect without build-results: {line.strip()}",
                )


if __name__ == "__main__":
    unittest.main()
