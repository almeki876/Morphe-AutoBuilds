"""PDCA batch 1 regressions: state, versionCode floors, persist.

Covers P-01 (floor advancement read a layout no producer writes),
P-02 (release-excluded legs advanced recorded state), P-32
(non-object state JSON read as empty), P-33 (name-only anchor
ordering), P-36 (bool / >INT_MAX floors), P-70 (floor identity
declaration), P-76 (bare-name anchors / legacy writer) and P-92
(dead state entries).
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

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts import save_successful_state as state  # noqa: E402
from src import version_code_floor  # noqa: E402


def _report(root: Path, app: str, source: str, **fields) -> None:
    payload = {"app_name": app, "source": source, "status": "success"}
    payload.update(fields)
    (root / f"{app}-{source}.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )


def _txt(root: Path, app: str, source: str, status: str = "success") -> None:
    (root / f"{app}-{source}-build.txt").write_text(
        f"app={app}\nsource={source}\nstatus={status}\n\n", encoding="utf-8"
    )


class FloorAdvanceTests(unittest.TestCase):
    def test_real_flat_layout_advances(self) -> None:
        # P-01 inversion: this exact layout returned False and left
        # the registry unchanged before the fix.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "build-results"
            root.mkdir()
            _report(
                root, "adguard", "rushiranpise",
                output_package="com.adguard.android",
                output_version_code=99999999,
            )
            floors = Path(tmp) / "floors.json"
            floors.write_text(json.dumps({"com.adguard.android": 1}))
            self.assertTrue(
                state._advance_version_code_floors(
                    root, floors, withheld=set(), excluded=set()
                )
            )
            self.assertEqual(
                json.loads(floors.read_text()),
                {"com.adguard.android": 99999999},
            )

    def test_unshipped_legs_do_not_advance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "build-results"
            root.mkdir()
            cases = {
                "withheld": {},
                "excluded": {},
                "partial": {"lifecycle_status": "success_partial"},
                "notapplied": {"fully_applied": False},
                "failed": {"status": "failure"},
                "boolcode": {"output_version_code": True},
                "bigcode": {"output_version_code": 2147483648},
            }
            for app, extra in cases.items():
                fields = {
                    "output_package": f"com.{app}",
                    "output_version_code": 500,
                }
                fields.update(extra)
                _report(root, app, "src", **fields)
            floors = Path(tmp) / "floors.json"
            floors.write_text("{}")
            changed = state._advance_version_code_floors(
                root,
                floors,
                withheld={("withheld", "src")},
                excluded={("excluded", "src")},
            )
            self.assertFalse(changed)
            self.assertEqual(json.loads(floors.read_text()), {})

    def test_withheld_lookup_failure_blocks_advance(self) -> None:
        # A-M9: unknown withheld set must not advance anything.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "build-results"
            root.mkdir()
            _report(
                root, "adguard", "rushiranpise",
                output_package="com.adguard.android",
                output_version_code=99999999,
            )
            floors = Path(tmp) / "floors.json"
            floors.write_text(json.dumps({"com.adguard.android": 1}))
            with (
                mock.patch.object(state, "_RECORDED_WITHHELD", None),
                mock.patch.object(state, "_RECORDED_EXCLUDED", set()),
                mock.patch.object(
                    state,
                    "withheld_pairs",
                    side_effect=RuntimeError("snapshot incomplete"),
                ),
            ):
                self.assertFalse(
                    state._advance_version_code_floors(root, floors)
                )
            self.assertEqual(
                json.loads(floors.read_text()),
                {"com.adguard.android": 1},
            )

    def test_repair_from_release_details(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            details = Path(tmp) / "release-details" / "2026.01.01.0000"
            report_dir = details / "apps" / "brave" / "variants" / "dh6k" / "developer"
            report_dir.mkdir(parents=True)
            (report_dir / "build-report.json").write_text(
                json.dumps(
                    {
                        "app_name": "brave",
                        "source": "dh6k",
                        "status": "success",
                        "output_package": "com.brave.browser",
                        "output_version_code": 430106304,
                    }
                )
            )
            floors = Path(tmp) / "floors.json"
            floors.write_text(json.dumps({"com.brave.browser": 430006204}))
            # Reaudit-2 M-1: repair imports only tags proven
            # published (the archive is committed pre-publish).
            self.assertTrue(
                state.repair_floors_from_release_details(
                    Path(tmp) / "release-details",
                    floors,
                    published_tags={"2026.01.01.0000"},
                )
            )
            self.assertEqual(
                json.loads(floors.read_text()),
                {"com.brave.browser": 430106304},
            )
            self.assertFalse(
                state.repair_floors_from_release_details(
                    Path(tmp) / "release-details",
                    floors,
                    published_tags={"2026.01.01.0000"},
                )
            )


class ExcludedLegPersistTests(unittest.TestCase):
    def _tree(self, tmp: str) -> Path:
        root = Path(tmp)
        for app in ("good", "lost"):
            _txt(root, app, "src")
        _report(root, "good", "src")
        # The release gate's downgrade: JSON failure, txt success.
        _report(
            root, "lost", "src",
            status="failure", error_category="upload_incomplete",
        )
        return root

    def test_excluded_leg_is_failed_not_successful(self) -> None:
        # P-02 inversion: outcomes were (set(), set()) and both
        # apps counted successful before the fix.
        with tempfile.TemporaryDirectory() as tmp:
            root = self._tree(tmp)
            self.assertEqual(state.excluded_pairs(root), {("lost", "src")})
            failed_sources, failed_apps = state.build_outcomes(root)
            self.assertEqual(failed_sources, {"src"})
            self.assertEqual(failed_apps, {"lost"})
            successful_sources, successful_apps = state.successful_builds(root)
            self.assertEqual(successful_sources, set())
            self.assertEqual(successful_apps, {"good"})

    def test_excluded_leg_state_does_not_advance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._tree(tmp)
            failed_sources, failed_apps = state.build_outcomes(root)
            successful_sources, successful_apps = state.successful_builds(root)
            recorded = {"src": "v1"}
            state.advance_successful_source_tags(
                recorded, {"src": "v2"}, successful_sources, failed_sources
            )
            self.assertEqual(recorded, {"src": "v1"})
            inputs = Path(tmp) / "inputs"
            for app, version in (("good", "2.0"), ("lost", "2.0")):
                folder = inputs / app
                folder.mkdir(parents=True)
                (folder / "manifest.json").write_text(
                    json.dumps(
                        {"app_name": app, "source": "src", "version": version}
                    )
                )
            versions = state.successful_apk_versions(
                inputs,
                successful_apps | {"lost"},
                failed_apps,
                state.excluded_pairs(root),
            )
            self.assertEqual(versions, {"good": "2.0"})

    def test_unreported_and_corrupt_legs_are_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _txt(root, "good", "src")
            _report(root, "good", "src")
            _txt(root, "unreported", "src")
            _txt(root, "corrupt", "src")
            (root / "corrupt-src.json").write_text("{not json")
            self.assertEqual(
                state.excluded_pairs(root),
                {("unreported", "src"), ("corrupt", "src")},
            )

    def test_explicit_excluded_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _txt(root, "lost", "src")
            _report(root, "lost", "src")
            (root / "excluded-pairs.json").write_text(
                json.dumps([{"app_name": "lost", "source": "src"}])
            )
            self.assertEqual(state.excluded_pairs(root), {("lost", "src")})
            (root / "excluded-pairs.json").write_text("{corrupt")
            with self.assertRaises(RuntimeError):
                state.excluded_pairs(root)


class NonObjectStateTests(unittest.TestCase):
    def test_save_reader_rejects_non_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "last-tags.json"
            for payload in ("[]", '"x"', "123", "null", ""):
                path.write_text(payload)
                with self.assertRaises(RuntimeError, msg=payload):
                    state._read_state(path)

    def test_check_readers_reject_non_object(self) -> None:
        from scripts import check_apk_versions, check_upstream_sources

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "last-tags.json").write_text("[]")
            previous = os.getcwd()
            os.chdir(root)
            try:
                with self.assertRaises(SystemExit):
                    check_apk_versions.load_last_tags()
                with mock.patch.object(
                    check_upstream_sources, "STATE_FILE", root / "last-tags.json"
                ):
                    with self.assertRaises(SystemExit):
                        check_upstream_sources.main()
            finally:
                os.chdir(previous)


class AnchorOrderingTests(unittest.TestCase):
    def test_concurrent_merge_keeps_higher_code(self) -> None:
        # P-33 inversion: this merged to "100 (1.0)" before the fix.
        merged = state._merge_concurrent_state(
            {"apk_x": "50 (1.0)"},
            {"apk_x": "200 (1.0)"},
            {"apk_x": "100 (1.0)"},
        )
        self.assertEqual(merged, {"apk_x": "200 (1.0)"})
        merged = state._merge_concurrent_state(
            {"apk_x": "50 (1.0)"},
            {"apk_x": "100 (1.0)"},
            {"apk_x": "200 (1.0)"},
        )
        self.assertEqual(merged, {"apk_x": "200 (1.0)"})

    def test_divergent_sources_pick_higher_code_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for source, code in (("a", "99"), ("b", "200"), ("c", "100")):
                folder = root / source
                folder.mkdir()
                (folder / "manifest.json").write_text(
                    json.dumps(
                        {
                            "app_name": "x",
                            "source": source,
                            "version": "1.0",
                            "version_code": code,
                        }
                    )
                )
            self.assertEqual(
                state.successful_apk_versions(root, {"x"}, set()),
                {"x": "200 (1.0)"},
            )


class FloorRegistryValidationTests(unittest.TestCase):
    def test_bool_and_over_int_max_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "floors.json"
            for payload in (
                {"a.b": True},
                {"a.b": 2147483648},
                {"a.b": 0},
                {"a.b": -1},
                {"": 10},
            ):
                path.write_text(json.dumps(payload))
                with self.assertRaises(
                    version_code_floor.VersionCodeFloorError, msg=str(payload)
                ):
                    version_code_floor.load_floors(path)
            path.write_text(json.dumps({"a.b": 2147483647}))
            self.assertEqual(
                version_code_floor.load_floors(path), {"a.b": 2147483647}
            )

    def test_merge_rejects_invalid_published(self) -> None:
        with self.assertRaises(version_code_floor.VersionCodeFloorError):
            version_code_floor.merge_floors({}, {"a.b": True})
        with self.assertRaises(version_code_floor.VersionCodeFloorError):
            version_code_floor.merge_floors({}, {"a.b": 99999999999})


class FloorIdentityDeclarationTests(unittest.TestCase):
    def test_floor_declared_only_when_gate_can_produce_it(self) -> None:
        from src.__main__ import PatchConfig, _declared_output_identity

        config = PatchConfig(app_name="adguard", source="rushiranpise")
        _, codes = _declared_output_identity(
            "com.adguard.android", "rushiranpise", config, "10330100"
        )
        # Derive from the registry: the floor advances as newer
        # AdGuard builds publish (42421001 -> 42423001, 2026-12-26).
        floor = str(version_code_floor.load_floors()["com.adguard.android"])
        self.assertIn(floor, codes)
        _, codes = _declared_output_identity(
            "com.adguard.android", "rushiranpise", config, "50000000"
        )
        self.assertNotIn(floor, codes)

    def test_corrupt_registry_propagates(self) -> None:
        from src import __main__ as main_module

        with mock.patch.object(
            main_module.version_code_floor,
            "load_floors",
            side_effect=version_code_floor.VersionCodeFloorError("corrupt"),
        ):
            with self.assertRaises(
                version_code_floor.VersionCodeFloorError
            ):
                main_module._declared_output_identity(
                    "com.adguard.android",
                    "rushiranpise",
                    main_module.PatchConfig(
                        app_name="adguard", source="rushiranpise"
                    ),
                )


class BareAnchorAndDeadStateTests(unittest.TestCase):
    def test_bare_name_never_overwrites_qualified_anchor(self) -> None:
        # P-76: the legacy writer's guard key includes the code.
        self.assertLess(
            state._monotonic_key("1.0"), state._monotonic_key("100 (1.0)")
        )
        from src.versioning import VersionCandidate

        self.assertEqual(
            VersionCandidate(name="1.0", code="100").describe(), "100 (1.0)"
        )

    def test_legacy_writer_rejects_non_object_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "last-tags.json").write_text("[]")
            (root / "my-patch-config.json").write_text('{"patch_list": []}')
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "save_apk_versions.py")],
                cwd=root,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "last-tags.json").read_text(), "[]")

    def test_validator_flags_dead_keys_and_bare_anchors(self) -> None:
        from scripts import validate_repository

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sources").mkdir()
            (root / "sources" / "src.json").write_text(
                json.dumps([{"name": "src"}])
            )
            (root / "my-patch-config.json").write_text(
                json.dumps(
                    {"patch_list": [{"app_name": "good", "source": "src"}]}
                )
            )
            (root / "last-tags.json").write_text(
                json.dumps(
                    {
                        "src": "v1",
                        "apk_good": "1.0",
                        "tosox": "v1.7.1",
                        "apk_removed": "2.0",
                    }
                )
            )
            result = validate_repository.Validation()
            with mock.patch.object(validate_repository, "ROOT", root):
                validate_repository._validate_state(result)
            self.assertTrue(
                any("last-tags.json.tosox" in e for e in result.errors),
                result.errors,
            )
            self.assertTrue(
                any("last-tags.json.apk_removed" in e for e in result.errors),
                result.errors,
            )
            self.assertTrue(
                any("bare-name apk anchor" in w for w in result.warnings),
                result.warnings,
            )

    def test_committed_state_has_no_dead_keys(self) -> None:
        from scripts import validate_repository

        result = validate_repository.Validation()
        validate_repository._validate_state(result)
        self.assertEqual(result.errors, [])


if __name__ == "__main__":
    unittest.main()
