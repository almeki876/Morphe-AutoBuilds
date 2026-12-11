"""R7-A regression tests (third-party audit round 7, Auditor A).

Written as plain unittest TestCases so the module runs under BOTH
pytest and ``unittest discover`` (the CI runner).  Orders covered:
A7-01..A7-11.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import check_push_tree as push_tree
from scripts import draft_release, record_build_status, record_download_status
from scripts import save_successful_state
from scripts import validate_repository
from scripts import stage_shared_base_apk_cache as stage_shared
from src import apk_cache, aurora_play, providers
from src.versioning import (
    VersionCandidate,
    classify_release_change,
    parse_candidate,
)

ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------- A7-02
class ClassifyReleaseChangeTests(unittest.TestCase):
    def test_code_only_hotfix_is_an_update(self) -> None:
        # The pre-fix comparison was name-string only, so this case
        # was UNCHANGED forever.
        prev = parse_candidate("88600 (8.8.6)")
        cur = VersionCandidate(name="8.8.6", code="88601")
        self.assertIsNotNone(prev)
        self.assertEqual(classify_release_change(prev, cur), "updated")

    def test_code_qualified_state_round_trips(self) -> None:
        cur = VersionCandidate(name="8.8.6", code="88601")
        parsed = parse_candidate(cur.describe())
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.name, "8.8.6")
        self.assertEqual(parsed.code, "88601")
        self.assertEqual(classify_release_change(parsed, cur), "unchanged")

    def test_same_name_same_code_is_unchanged(self) -> None:
        prev = parse_candidate("88600 (8.8.6)")
        cur = VersionCandidate(name="8.8.6", code="88600")
        self.assertEqual(classify_release_change(prev, cur), "unchanged")

    def test_legacy_name_only_record_does_not_mass_rebuild(self) -> None:
        # Migration compat: a legacy record with no code must not turn
        # into a spurious update the first time a code is recorded.
        prev = parse_candidate("8.8.6")
        cur = VersionCandidate(name="8.8.6", code="88600")
        self.assertEqual(classify_release_change(prev, cur), "unchanged")

    def test_name_change_is_an_update(self) -> None:
        prev = parse_candidate("8.8.6")
        cur = VersionCandidate(name="8.8.7", code="88600")
        self.assertEqual(classify_release_change(prev, cur), "updated")

    def test_code_decrease_is_a_downgrade_not_an_update(self) -> None:
        prev = parse_candidate("88601 (8.8.6)")
        cur = VersionCandidate(name="8.8.6", code="88600")
        self.assertEqual(classify_release_change(prev, cur), "downgrade")

    def test_name_change_with_lower_code_is_a_downgrade(self) -> None:
        prev = parse_candidate("88601 (8.8.6)")
        cur = VersionCandidate(name="8.8.5", code="88600")
        self.assertEqual(classify_release_change(prev, cur), "downgrade")

    def test_no_previous_record_is_an_update(self) -> None:
        cur = VersionCandidate(name="8.8.6", code="88600")
        self.assertEqual(classify_release_change(None, cur), "updated")

    def test_name_only_source_cannot_claim_a_code_change(self) -> None:
        prev = parse_candidate("88600 (8.8.6)")
        cur = parse_candidate("8.8.6")
        self.assertIsNotNone(cur)
        assert cur is not None
        self.assertEqual(classify_release_change(prev, cur), "unchanged")

    def test_display_fragment_is_not_a_code_claim(self) -> None:
        # Google News: "931240252 (5.161.0.931240252)" is a fragment,
        # not a code; the real code attaches later and must compare
        # against the code-less record without a false downgrade.
        prev = parse_candidate("931240252 (5.161.0.931240252)")
        self.assertIsNotNone(prev)
        assert prev is not None
        self.assertIsNone(prev.code)
        cur = VersionCandidate(name="5.161.0.931240252", code="2022244226")
        self.assertEqual(classify_release_change(prev, cur), "unchanged")


class SuccessfulApkVersionsTests(unittest.TestCase):
    def _manifest(self, root: Path, app: str, source: str, version: str,
                  version_code: str | None) -> None:
        directory = root / f"{app}-{source}"
        directory.mkdir(parents=True)
        manifest = {"app_name": app, "source": source, "version": version}
        if version_code is not None:
            manifest["version_code"] = version_code
        (directory / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )

    def test_records_code_qualified_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._manifest(root, "myapp", "src", "8.8.6", "88601")
            result = save_successful_state.successful_apk_versions(
                root, {"myapp"}, set()
            )
            self.assertEqual(result, {"myapp": "88601 (8.8.6)"})

    def test_without_code_records_bare_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._manifest(root, "myapp", "src", "8.8.6", None)
            result = save_successful_state.successful_apk_versions(
                root, {"myapp"}, set()
            )
            self.assertEqual(result, {"myapp": "8.8.6"})

    def test_version_order_key_uses_name_not_code(self) -> None:
        # A code-qualified hotfix must not outrank a newer name.
        self.assertGreater(
            save_successful_state._version_order_key("88600 (8.8.6)"),
            save_successful_state._version_order_key("8.8.5"),
        )
        self.assertLess(
            save_successful_state._version_order_key("88600 (8.8.6)"),
            save_successful_state._version_order_key("8.8.7"),
        )
        self.assertEqual(
            save_successful_state._version_order_key("88600 (8.8.6)"),
            save_successful_state._version_order_key("8.8.6"),
        )


# ------------------------------------------------------------- A7-01
class StageSharedArchTests(unittest.TestCase):
    def test_arch_from_manifest_is_staged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            inputs = base / "inputs"
            results = base / "results"
            cache_dir = base / "cache"
            app_dir = inputs / "myapp-testsrc"
            app_dir.mkdir(parents=True)
            apk_path = app_dir / "base.apk"
            with zipfile.ZipFile(apk_path, "w") as archive:
                archive.writestr("AndroidManifest.xml", "<manifest/>")
            (app_dir / "manifest.json").write_text(json.dumps({
                "app_name": "myapp",
                "source": "testsrc",
                "arch": "arm64-v8a",
                "version": "8.8.6",
                "path": "base.apk",
            }), encoding="utf-8")
            results.mkdir()
            (results / "build.json").write_text(json.dumps({
                "status": "success", "app_name": "myapp", "source": "testsrc",
            }), encoding="utf-8")
            with (
                mock.patch.object(stage_shared, "INPUT_ROOT", inputs),
                mock.patch.object(stage_shared, "BUILD_RESULT_ROOT", results),
                mock.patch.object(apk_cache, "CACHE_DIR", cache_dir),
                mock.patch.object(
                    providers, "configured_package",
                    return_value="com.example.myapp",
                ),
                mock.patch.object(
                    providers, "require_japanese", return_value=False
                ),
                mock.patch.object(
                    providers, "signing_cert_sha256", return_value=None
                ),
                mock.patch.object(
                    stage_shared.apk_identity, "validate_identity"
                ),
            ):
                self.assertEqual(stage_shared.main(), 0)
            staged = list(cache_dir.iterdir())
            self.assertEqual(len(staged), 1)
            # Pre-fix staging dropped the arch, so the profile segment
            # was missing and arch-specific restores refused the asset.
            self.assertIn("-arm64-v8a-", staged[0].name)


# ------------------------------------------------------------- A7-03
class AtomicWriteTests(unittest.TestCase):
    def test_record_build_status_atomic_write(self) -> None:
        # A7-03's local helper was superseded by the shared
        # src.atomic_write.write_text_atomic (R7-B-10); the test now
        # exercises the shared implementation through the module.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.txt"
            path.write_text("old\n", encoding="utf-8")
            record_build_status.write_text_atomic(path, "new\n")
            self.assertEqual(path.read_text(encoding="utf-8"), "new\n")
            self.assertFalse(Path(str(path) + ".part").exists())
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_record_download_status_atomic_write(self) -> None:
        # Same shared-helper migration as above (R7-B-10).
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.txt"
            record_download_status.write_text_atomic(path, "body\n")
            self.assertEqual(path.read_text(encoding="utf-8"), "body\n")
            self.assertFalse(
                (Path(tmp) / ".status.txt.part").exists()
            )


# ------------------------------------------------------------- A7-04
class GooglePlayEnabledTests(unittest.TestCase):
    def test_adguard_disabled_via_metadata(self) -> None:
        self.assertFalse(providers.google_play_enabled("adguard"))
        self.assertFalse(
            aurora_play.google_play_enabled("com.adguard.android")
        )

    def test_other_apps_enabled(self) -> None:
        self.assertTrue(providers.google_play_enabled("bitwarden"))
        self.assertTrue(
            aurora_play.google_play_enabled("com.x8bit.bitwarden")
        )

    def test_unknown_package_keeps_default(self) -> None:
        self.assertTrue(
            aurora_play.google_play_enabled("com.example.unknown")
        )

    def test_no_hardcoded_package_set_remains(self) -> None:
        text = (ROOT / "src" / "aurora_play.py").read_text(encoding="utf-8")
        self.assertNotIn("GITHUB_ONLY_PACKAGES", text)
        self.assertNotIn("com.adguard.android", text)


# ------------------------------------------------------------- A7-05
class CacheTagLiteralTests(unittest.TestCase):
    def test_no_v2_cache_tag_literals_in_build_yml(self) -> None:
        text = (ROOT / ".github" / "workflows" / "build.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("base-apk-cache-v2", text)
        self.assertIn("base-apk-cache-v4-ja-jp-px9a-split", text)


# ------------------------------------------------------------- A7-06
class PatchOutputPreDeleteTests(unittest.TestCase):
    def test_output_apk_unlinked_before_cli_runs(self) -> None:
        text = (ROOT / "src" / "__main__.py").read_text(encoding="utf-8")
        anchor = text.index("result_file.unlink(missing_ok=True)")
        patch_call = text.index("_patch_morphe(", anchor)
        segment = text[anchor:patch_call]
        self.assertIn("output_apk.unlink(missing_ok=True)", segment)


# ------------------------------------------------------------- A7-07
class DeliverableNameCollisionTests(unittest.TestCase):
    def test_sanitized_source_collision_is_an_error(self) -> None:
        # "foo bar" sanitizes to "foo-bar": the two sources would
        # produce the same deliverable filename in one run.
        validation = validate_repository.Validation()
        validate_repository._validate_deliverable_names(
            {("myapp", "foo-bar"), ("myapp", "foo bar")}, validation
        )
        self.assertTrue(
            any("collision" in error for error in validation.errors),
            validation.errors,
        )

    def test_distinct_triples_pass(self) -> None:
        validation = validate_repository.Validation()
        validate_repository._validate_deliverable_names(
            {("myapp", "foo-bar"), ("myapp", "other")}, validation
        )
        self.assertEqual(validation.errors, [])


# ------------------------------------------------------------- A7-08
class HoodlesResidueTests(unittest.TestCase):
    def test_no_hoo_dles_in_label_maps_or_state(self) -> None:
        for relative in (
            "scripts/prepare_matrix.py",
            "scripts/release_notes.py",
            "scripts/generate_direct_download_md.py",
            "scripts/release_metadata.py",
            "last-tags.json",
        ):
            text = (ROOT / relative).read_text(encoding="utf-8")
            self.assertNotIn("hoo-dles", text, relative)


# ------------------------------------------------------------- A7-09
class PublishGateTests(unittest.TestCase):
    def _run_publish(self, argv: list[str]) -> int:
        env = {
            "RELEASE_TAG": "2026.12.10.0000",
            "GITHUB_REPOSITORY": "almeki876/Morphe-AutoBuilds",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch.object(
                draft_release, "publish_draft"
            ) as publish:
                try:
                    return draft_release.main(argv)
                except SystemExit as error:
                    self.assertEqual(error.code, 2)
                    publish.assert_not_called()
                    return 2

    def test_publish_without_flag_refuses(self) -> None:
        self.assertEqual(
            self._run_publish([
                "publish", "--title", "t", "--notes-file", "n.md",
            ]),
            2,
        )

    def test_publish_with_flag_proceeds(self) -> None:
        env = {
            "RELEASE_TAG": "2026.12.10.0000",
            "GITHUB_REPOSITORY": "almeki876/Morphe-AutoBuilds",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch.object(
                draft_release, "publish_draft"
            ) as publish, mock.patch.object(
                # HQ-C-09: standalone publish now strips transfer
                # assets and re-verifies like the workflow path.
                draft_release, "remove_transfer_assets", return_value=[]
            ), mock.patch.object(
                draft_release, "remove_incomplete_assets", return_value=[]
            ), mock.patch.object(
                draft_release, "list_asset_names", return_value=["app.apk"]
            ), mock.patch(
                "scripts.create_release.verify_ready_to_publish"
            ):
                result = draft_release.main([
                    "publish", "--title", "t", "--notes-file", "n.md",
                    "--i-understand-gates-are-skipped",
                ])
        self.assertEqual(result, 0)
        publish.assert_called_once()


# ------------------------------------------------------------- A7-10
class DraftTargetTests(unittest.TestCase):
    def test_ensure_draft_binds_tag_to_build_commit(self) -> None:
        seen: list[list[str]] = []

        def fake_run(command: list[str], *, check: bool = True):
            seen.append(command)
            return subprocess.CompletedProcess(
                command, 0, stdout="", stderr=""
            )

        info = {"isDraft": True, "tagName": "2026.12.10.0000", "assets": []}
        with (
            mock.patch.dict(
                os.environ,
                {"GITHUB_SHA": "deadbeef" * 5},
                clear=False,
            ),
            mock.patch.object(draft_release, "run", side_effect=fake_run),
            mock.patch.object(
                draft_release, "release_info",
                side_effect=[None, info],
            ),
        ):
            draft_release.ensure_draft(
                "2026.12.10.0000", "almeki876/Morphe-AutoBuilds",
                title="t",
            )
        create = next(
            cmd for cmd in seen if cmd[:3] == ["gh", "release", "create"]
        )
        self.assertIn("--target", create)
        self.assertEqual(
            create[create.index("--target") + 1], "deadbeef" * 5
        )


# ------------------------------------------------------------- A7-11
class PushTreeGuardTests(unittest.TestCase):
    def test_clean_tree_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(push_tree.main(["--tree", tmp]), 0)

    def test_release_details_archive_passes(self) -> None:
        # A7-11 originally flagged a stale candidate tree carrying
        # the pre-cleanup archive; the pipeline itself regenerates
        # and commits release-details on every publish, so its
        # presence is legitimate state, not a leak.
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "release-details" / "x").mkdir(parents=True)
            self.assertEqual(push_tree.main(["--tree", tmp]), 0)

    def test_persist_inputs_blocks_push(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "persist-inputs").mkdir()
            self.assertEqual(push_tree.main(["--tree", tmp]), 1)


if __name__ == "__main__":
    unittest.main()
