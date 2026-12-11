"""G2 remediation regression tests (RC-A/RC-C/RC-E scripts side).

Production shapes throughout: the Discord version string contains
spaces ("351.11 - Stable"), so recorded names and GitHub-stored
asset names differ; state files can be missing or corrupt; a gh
failure is not the same thing as a missing release.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    check_release_assets,
    create_release,
    draft_release,
    prepare_release_assets,
    save_successful_state,
    update_patch_bundle_cache,
    virustotal_gate,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SPACED = "discord-arm64-v8a-venus-v351.11 - Stable.apk"
STORED = "discord-arm64-v8a-venus-v351.11.-.Stable.apk"


class _Cwd:
    def __init__(self, path: Path) -> None:
        self.path = path

    def __enter__(self) -> Path:
        self.old = Path.cwd()
        os.chdir(self.path)
        return self.path

    def __exit__(self, *exc: object) -> None:
        os.chdir(self.old)


# ---------------------------------------------------------------------------
# create_release verify: canonicalized comparisons (run-#12 publish leg)
# ---------------------------------------------------------------------------


class CreateReleaseVerifyCanonicalTests(unittest.TestCase):
    def _verify(self, asset_names: list[str], keep: set[str]) -> None:
        info = {"isDraft": True, "assets": []}
        with (
            mock.patch.object(
                create_release.draft_release, "release_info", return_value=info
            ),
            mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                return_value=[(name, "") for name in asset_names],
            ),
        ):
            create_release.verify_ready_to_publish("tag", "owner/repo", keep)

    def test_spaced_keep_name_matches_stored_asset(self) -> None:
        # Local record has spaces; the draft holds the sanitized name.
        self._verify([STORED], {SPACED})

    def test_withheld_stored_asset_is_detected_as_leaked(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "outside the"):
            self._verify([STORED, "kept.apk"], {"kept.apk"})

    def test_unexpected_asset_blocks_publish(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "Unexpected non-APK"):
            self._verify(["App.apk", "mystery.bin"], {"App.apk"})


class CreateReleaseSnapshotTests(unittest.TestCase):
    def test_snapshot_assembled_in_ci(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reports = root / "build-results"
            reports.mkdir()
            (reports / "a.json").write_text("{}", encoding="utf-8")
            exclusions = root / "virustotal_exclusions.json"
            exclusions.write_text("{}", encoding="utf-8")
            target = root / "persist-inputs"
            with (
                mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}),
                mock.patch.object(create_release, "REPORT_ROOT", reports),
                mock.patch.object(create_release, "EXCLUSIONS_PATH", exclusions),
                mock.patch.object(
                    create_release, "BASE_INPUTS_DIR", root / "no-base"
                ),
                mock.patch.object(create_release, "PERSIST_INPUTS_DIR", target),
            ):
                create_release.snapshot_persist_inputs()
            self.assertTrue((target / "build-results" / "a.json").is_file())
            self.assertTrue((target / "virustotal_exclusions.json").is_file())


# ---------------------------------------------------------------------------
# draft_release: gh failure != absence (A1-F02); listing cross-check (A1-F01)
# ---------------------------------------------------------------------------


class ReleaseInfoDistinctionTests(unittest.TestCase):
    def _run_result(self, returncode: int, stderr: str) -> mock.Mock:
        result = mock.Mock()
        result.returncode = returncode
        result.stderr = stderr
        result.stdout = ""
        return result

    def test_not_found_returns_none(self) -> None:
        with mock.patch.object(
            draft_release, "run", return_value=self._run_result(1, "release not found")
        ):
            self.assertIsNone(draft_release.release_info("t", "o/r"))

    def test_rate_limit_raises(self) -> None:
        with mock.patch.object(
            draft_release,
            "run",
            return_value=self._run_result(1, "API rate limit exceeded"),
        ), mock.patch.object(draft_release.time, "sleep"):
            with self.assertRaises(draft_release.ReleaseInfoError):
                draft_release.release_info("t", "o/r")

    def test_listing_mismatch_raises(self) -> None:
        info = {"isDraft": True, "assets": [{"name": "a.apk"}]}
        with (
            mock.patch.object(draft_release, "release_info", return_value=info),
            mock.patch.object(
                draft_release,
                "_paginated_asset_table",
                return_value=[
                    {"id": 1, "name": "a.apk", "digest": "",
                     "state": "uploaded", "size": 1},
                    {"id": 2, "name": "withheld.apk", "digest": "",
                     "state": "uploaded", "size": 1},
                ],
            ),
        ):
            with self.assertRaises(draft_release.ReleaseInfoError):
                draft_release.list_asset_names("t", "o/r")


# ---------------------------------------------------------------------------
# Rebuild collect: published-asset exclusions + archive fallback (E-ARCH-1/2)
# ---------------------------------------------------------------------------


class RebuildCollectTests(unittest.TestCase):
    def test_archive_fallback_restores_build_reports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            developer = (
                root / "release-details" / "2026.01.01.0000" / "apps"
                / "twitch" / "variants" / "morphe" / "developer"
            )
            developer.mkdir(parents=True)
            (developer / "build-report.json").write_text(
                json.dumps(
                    {"app_name": "twitch", "source": "morphe", "status": "success"}
                ),
                encoding="utf-8",
            )
            (developer / "build-status.txt").write_text(
                "status=success\n", encoding="utf-8"
            )
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=[]
            ):
                collected = draft_release.collect_assets(
                    "2026.01.01.0000", "o/r", root, layout="details"
                )
            restored = root / "details-input" / "build" / "twitch-morphe.json"
            self.assertTrue(restored.is_file())
            self.assertIn(restored, collected["build-results"])
            self.assertTrue(
                (root / "details-input" / "build" / "twitch-morphe-build.txt").is_file()
            )

    def test_exclusions_asset_is_fetched_in_details_layout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def fake_download(_tag, _repo, name, destination):
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text("{}", encoding="utf-8")

            with (
                mock.patch.object(
                    draft_release,
                    "list_asset_names",
                    return_value=["virustotal_exclusions.json"],
                ),
                mock.patch.object(
                    draft_release, "download_asset", side_effect=fake_download
                ),
            ):
                draft_release.collect_assets("t", "o/r", root, layout="details")
            self.assertTrue((root / "virustotal_exclusions.json").is_file())


# ---------------------------------------------------------------------------
# virustotal_gate: count poisoning (V-A1) and strict exclusions (V-A2)
# ---------------------------------------------------------------------------


class GateCountPoisonTests(unittest.TestCase):
    def test_unparseable_malicious_count_cannot_derive_clean(self) -> None:
        payload = {
            "results": [
                {
                    "file": "youtube-morphe-arm64-v8a.apk",
                    "malicious": "x",
                    "suspicious": 0,
                    "harmless": 40,
                    "undetected": 20,
                    "engines": {},
                }
            ],
            "failures": [],
        }
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("youtube", "morphe")]
        )
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "unknown")


class StrictExclusionsTests(unittest.TestCase):
    def test_missing_file_raises_in_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(virustotal_gate.ExclusionsError):
                virustotal_gate.load_exclusions(
                    Path(directory) / "nope.json", strict=True
                )

    def test_corrupt_file_raises_in_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "e.json"
            path.write_text("{broken", encoding="utf-8")
            with self.assertRaises(virustotal_gate.ExclusionsError):
                virustotal_gate.load_exclusions(path, strict=True)
            # Lenient mode (display paths) still tolerates it.
            self.assertEqual(virustotal_gate.load_exclusions(path), [])

    def test_tag_mismatch_raises_in_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "e.json"
            virustotal_gate.write_exclusions(
                path, [], release_tag="2026.01.01.0000"
            )
            with self.assertRaises(virustotal_gate.ExclusionsError):
                virustotal_gate.load_exclusions(
                    path, expected_tag="2026.12.09.1102", strict=True
                )


class WithheldPairsStrictTests(unittest.TestCase):
    def test_missing_exclusions_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory, _Cwd(Path(directory)):
            with self.assertRaises(virustotal_gate.ExclusionsError):
                save_successful_state.withheld_pairs(
                    root=Path(directory) / "build-results"
                )

    def test_valid_exclusions_return_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as directory, _Cwd(Path(directory)):
            virustotal_gate.write_exclusions(
                Path(directory) / "virustotal_exclusions.json",
                [
                    virustotal_gate.Exclusion(
                        app_name="youtube",
                        source="morphe",
                        verdict="malicious",
                        reason="r",
                    )
                ],
            )
            pairs = save_successful_state.withheld_pairs(
                root=Path(directory) / "build-results"
            )
            self.assertEqual(pairs, {("youtube", "morphe")})


# ---------------------------------------------------------------------------
# prepare/check fail-closed mains (R-A5, R-A6)
# ---------------------------------------------------------------------------


class PrepareMainFailClosedTests(unittest.TestCase):
    def test_reports_present_but_no_success_collects_none(self) -> None:
        with tempfile.TemporaryDirectory() as directory, _Cwd(Path(directory)):
            root = Path(directory)
            (root / "build-results").mkdir()
            (root / "build-results" / "x.json").write_text(
                json.dumps({"status": "failure"}), encoding="utf-8"
            )
            (root / "all-apks").mkdir()
            (root / "all-apks" / "Stray.apk").write_bytes(b"apk")
            self.assertEqual(prepare_release_assets.main(), 0)
            self.assertFalse(
                (root / "release-apks" / "Stray.apk").exists()
            )


class CheckMainFailClosedTests(unittest.TestCase):
    def test_missing_expected_matrix_prunes_unproven(self) -> None:
        with tempfile.TemporaryDirectory() as directory, _Cwd(Path(directory)):
            root = Path(directory)
            (root / "release-apks").mkdir()
            (root / "release-apks" / "App.apk").write_bytes(b"apk")
            output = root / "github-output.txt"
            env = {"GITHUB_OUTPUT": str(output)}
            with mock.patch.dict(os.environ, env, clear=True):
                code = check_release_assets.main()
            # No matrix and no reports: nothing is proven, the APK
            # is pruned and the release skips cleanly.
            self.assertEqual(code, 0)
            self.assertIn("skip_release=true", output.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# State readers/writers fail closed (V-A6, V-A13)
# ---------------------------------------------------------------------------


class SaveApkVersionsStateTests(unittest.TestCase):
    def _run_script(self, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "save_apk_versions.py")],
            cwd=cwd,
            env={**os.environ, **env},
            capture_output=True,
            text=True,
        )

    def test_corrupt_last_tags_is_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / "last-tags.json"
            state.write_text("{corrupt", encoding="utf-8")
            (root / "my-patch-config.json").write_text(
                '{"patch_list": []}', encoding="utf-8"
            )
            result = self._run_script(root, {})
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(state.read_text(encoding="utf-8"), "{corrupt")

    def test_unparseable_skip_list_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "last-tags.json").write_text("{}", encoding="utf-8")
            (root / "my-patch-config.json").write_text(
                '{"patch_list": []}', encoding="utf-8"
            )
            result = self._run_script(root, {"APK_VERSION_SKIP_APPS": "not-json"})
            self.assertNotEqual(result.returncode, 0)


class UpdateBundleCacheStateTests(unittest.TestCase):
    def test_corrupt_last_tags_raises(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "last-tags.json"
            path.write_text("{corrupt", encoding="utf-8")
            with mock.patch.object(update_patch_bundle_cache, "STATE_FILE", path):
                with self.assertRaises(RuntimeError):
                    update_patch_bundle_cache._read_last_tags()


if __name__ == "__main__":
    unittest.main()
