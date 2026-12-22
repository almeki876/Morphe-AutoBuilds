import json
import os
import tempfile
import unittest
from pathlib import Path
from src.__main__ import (
    PatchConfig,
    PatchFailureParser,
    PatchOption,
    _build_patch_flags,
    _load_patch_config,
    _read_patch_result,
    _semantic_patch_failure,
    _selected_patch_options,
    _write_build_report,
)


class PatchResultGatingTests(unittest.TestCase):
    def test_github_requires_its_supported_pitch_black_theme_patch(self) -> None:
        # Fix K (2026-12-09): github moved from hoo-dles to amfakh; the
        # AMOLED-equivalent patch there is named "Pitch black".
        config = _load_patch_config("github", "amfakh")

        self.assertEqual(config.force_enable, ["Pitch black"])
        self.assertEqual(config.required, ["Pitch black"])

    def test_patch_events_do_not_depend_on_localized_log_level(self) -> None:
        parser = PatchFailureParser()
        parser("情報: Applying 2 patches...\n")
        parser("情報: Applied: Working patch\n")
        parser("重大: FAILED: Broken patch\n")

        self.assertEqual(parser.applying_count, 2)
        self.assertEqual(parser.applied_result(), ["Working patch"])
        self.assertEqual(parser.result(), ["Broken patch"])

    def test_option_does_not_enable_non_default_patch(self) -> None:
        config = PatchConfig(
            app_name="youtube",
            source="revanced-anddea",
            options=[PatchOption("Option only", "color", "blue")],
        )
        with tempfile.TemporaryDirectory() as directory:
            tools_dir = Path(directory)
            source_dir = tools_dir / "revanced-anddea"
            source_dir.mkdir()
            (source_dir / "patches-list.json").write_text(
                json.dumps(
                    {
                        "patches": [
                            {
                                "name": "Default patch",
                                "use": True,
                                "compatiblePackages": [
                                    {"packageName": "com.google.android.youtube"}
                                ],
                            },
                            {
                                "name": "Option only",
                                "use": False,
                                "compatiblePackages": [
                                    {"packageName": "com.google.android.youtube"}
                                ],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            enables, _ = _build_patch_flags(
                "youtube", "revanced-anddea", "v5plus", config, tools_dir
            )

        self.assertEqual(enables, ["-e", "Default patch"])
        self.assertEqual(_selected_patch_options(config.options, enables), [])

    def test_force_enable_still_selects_non_default_patch_and_its_options(self) -> None:
        option = PatchOption("Forced patch", "name", "value")
        config = PatchConfig(
            app_name="youtube",
            source="revanced-anddea",
            options=[option],
            force_enable=["Forced patch"],
        )
        with tempfile.TemporaryDirectory() as directory:
            tools_dir = Path(directory)
            source_dir = tools_dir / "revanced-anddea"
            source_dir.mkdir()
            (source_dir / "patches-list.json").write_text(
                json.dumps(
                    {
                        "patches": [
                            {
                                "name": "Forced patch",
                                "use": False,
                                "compatiblePackages": [
                                    {"packageName": "com.google.android.youtube"}
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            enables, _ = _build_patch_flags(
                "youtube", "revanced-anddea", "v5plus", config, tools_dir
            )

        self.assertEqual(enables, ["-e", "Forced patch"])
        self.assertEqual(_selected_patch_options(config.options, enables), [option])

    def _flags_for_patches(self, patches: list, config: PatchConfig | None = None):
        config = config or PatchConfig(
            app_name="youtube", source="revanced-anddea"
        )
        with tempfile.TemporaryDirectory() as directory:
            tools_dir = Path(directory)
            source_dir = tools_dir / "revanced-anddea"
            source_dir.mkdir()
            (source_dir / "patches-list.json").write_text(
                json.dumps({"version": "1.0", "patches": patches}),
                encoding="utf-8",
            )
            return _build_patch_flags(
                "youtube", "revanced-anddea", "v5plus", config, tools_dir
            )

    def test_dict_form_compatible_packages_selects_matching_patch(self) -> None:
        # RC-D E2: the production bundle shape.  In real patches-list.json
        # files compatiblePackages is a DICT keyed by package name (117 of
        # 123 patches in the reference bundle) or null (6 of 123); the
        # list-of-dicts form used by the older fixtures is the minority.
        # The dict branch of _build_patch_flags must select on key
        # membership, exactly like the list branch selects on packageName.
        enables, _ = self._flags_for_patches(
            [
                {
                    "name": "Dict match",
                    "use": True,
                    "compatiblePackages": {
                        "com.google.android.youtube": ["19.0", "20.0"]
                    },
                },
                {
                    "name": "Dict mismatch",
                    "use": True,
                    "compatiblePackages": {
                        "com.google.android.apps.youtube.music": None
                    },
                },
                {"name": "Null compat", "use": True, "compatiblePackages": None},
                {
                    "name": "List form",
                    "use": True,
                    "compatiblePackages": [
                        {"packageName": "com.google.android.youtube"}
                    ],
                },
            ]
        )
        self.assertEqual(
            enables, ["-e", "Dict match", "-e", "Null compat", "-e", "List form"]
        )

    def test_dict_form_force_enable_and_disable(self) -> None:
        # Dict-form patches must obey the same force_enable / disable
        # rules as list-form ones; a regression in the dict branch would
        # otherwise throw into the broad except and silently fall back to
        # txt/force-enable selection, changing which patches ship.
        config = PatchConfig(
            app_name="youtube",
            source="revanced-anddea",
            force_enable=["Forced dict"],
            disable=["Disabled dict"],
        )
        enables, disables = self._flags_for_patches(
            [
                {
                    "name": "Forced dict",
                    "use": False,
                    "compatiblePackages": {
                        "com.google.android.youtube": ["20.0"]
                    },
                },
                {
                    "name": "Disabled dict",
                    "use": True,
                    "compatiblePackages": {
                        "com.google.android.youtube": ["20.0"]
                    },
                },
            ],
            config,
        )
        self.assertEqual(enables, ["-e", "Forced dict"])
        self.assertEqual(disables, ["-d", "Disabled dict"])

    def test_option_only_patch_is_not_a_requested_feature(self) -> None:
        config = PatchConfig(
            app_name="example",
            source="source",
            options=[PatchOption("Optional patch", "mode", "custom")],
        )
        old_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            os.chdir(directory)
            try:
                _write_build_report(
                    "example",
                    "source",
                    "1.0",
                    "source",
                    ["-e", "Default patch"],
                    [],
                    config,
                    "success",
                    applied_patches=["Default patch"],
                    applying_count=1,
                )
                report = json.loads(
                    Path("build-metadata/build-report.json").read_text(encoding="utf-8")
                )
            finally:
                os.chdir(old_cwd)

        self.assertEqual(report["requested_patches"], [])
        self.assertEqual(report["feature_failures"], [])
        self.assertEqual(report["lifecycle_status"], "success_full")
        self.assertTrue(report["fully_applied"])

    def test_requested_eight_applying_zero_is_partial(self) -> None:
        parser = PatchFailureParser()
        parser("INFO: Applying 0 patches...\n")
        requested = [f"Patch {index}" for index in range(8)]
        report = self._report(requested, parser)
        self.assertEqual(report["applying_count"], 0)
        self.assertEqual(report["applied_patches"], [])
        self.assertEqual(len(report["feature_failures"]), 8)
        self.assertEqual(report["lifecycle_status"], "success_partial")
        self.assertFalse(report["fully_applied"])

    def test_requested_seven_applied_five_records_two_missing(self) -> None:
        parser = PatchFailureParser()
        parser("INFO: Applying 5 patches...\n")
        requested = [f"Patch {index}" for index in range(7)]
        for name in requested[:5]:
            parser(f"INFO: Applied: {name}\n")
        report = self._report(requested, parser)
        self.assertEqual(report["applied_patches"], requested[:5])
        self.assertEqual(
            [item["name"] for item in report["feature_failures"]],
            requested[5:],
        )
        self.assertEqual(report["lifecycle_status"], "success_partial")

    def test_required_patch_missing_from_actual_applied_is_failure(self) -> None:
        parser = PatchFailureParser()
        parser("INFO: Applying 1 patches...\n")
        parser("INFO: Applied: Optional Patch\n")
        required = ["Required Patch"]
        self.assertEqual(
            [name for name in required if name not in parser.applied_result()],
            required,
        )

    def test_required_patch_present_in_actual_applied_is_satisfied(self) -> None:
        parser = PatchFailureParser()
        parser("INFO: Applying 1 patches...\n")
        parser("INFO: Applied: Required Patch\n")
        required = ["Required Patch"]
        self.assertEqual(
            [name for name in required if name not in parser.applied_result()],
            [],
        )

    def test_failed_patch_parsing_is_preserved(self) -> None:
        parser = PatchFailureParser()
        parser("SEVERE: FAILED: Broken Patch\n")
        self.assertEqual(parser.result(), ["Broken Patch"])

    def test_run_build_rejects_any_cli_reported_patch_failure(self) -> None:
        failure = _semantic_patch_failure(
            ["Broken Patch"], [], ["Working Patch"], 2
        )
        self.assertIsNotNone(failure)
        self.assertEqual(failure[0], "PATCH_APPLY_FAILED")
        self.assertIn("Broken Patch", failure[1])

    def test_run_build_rejects_applied_count_mismatch(self) -> None:
        failure = _semantic_patch_failure([], [], ["Only Patch"], 2)
        self.assertIsNotNone(failure)
        self.assertEqual(failure[0], "PATCH_APPLY_FAILED")
        self.assertIn("announced 2 patch(es)", failure[1])

    def _report(self, requested: list[str], parser: PatchFailureParser) -> dict:
        config = PatchConfig(
            app_name="example",
            source="source",
            force_enable=requested,
        )
        enables = []
        for name in requested:
            enables.extend(["-e", name])
        old_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            os.chdir(directory)
            try:
                _write_build_report(
                    "example",
                    "source",
                    "1.0",
                    "source",
                    enables,
                    [],
                    config,
                    "success",
                    failed_patches=parser.result(),
                    applied_patches=parser.applied_result(),
                    applying_count=parser.applying_count,
                )
                return json.loads(
                    Path("build-metadata/build-report.json").read_text(encoding="utf-8")
                )
            finally:
                os.chdir(old_cwd)


class SelectedPatchGatingTests(unittest.TestCase):
    def test_selected_patch_silently_skipped_is_excluded_not_failure(self) -> None:
        # Selected via -e, absent from both applied and failed: the CLI
        # skipped it (version check / dependency pruning).  A
        # dynamically selected patch is recorded as an exclusion and
        # the build continues (YouTube Music / Morphe, 2026-12-22);
        # it must not drop the whole app.
        failure = _semantic_patch_failure(
            [],
            [],
            ["Applied patch"],
            None,
            None,
            selected_patches=["Applied patch", "Skipped patch"],
        )
        self.assertIsNone(failure)

    def test_skipped_required_patch_still_fails(self) -> None:
        failure = _semantic_patch_failure(
            [],
            ["Skipped patch"],
            ["Applied patch"],
            None,
            None,
            selected_patches=["Applied patch", "Skipped patch"],
        )
        self.assertIsNotNone(failure)
        self.assertIn("Skipped patch", failure[1])

    def test_skipped_requested_patch_still_fails(self) -> None:
        failure = _semantic_patch_failure(
            [],
            [],
            ["Applied patch"],
            None,
            None,
            selected_patches=["Applied patch", "Skipped patch"],
            requested_patches=["Skipped patch"],
        )
        self.assertIsNotNone(failure)
        self.assertIn("Skipped patch", failure[1])

    def test_count_difference_explained_by_skip_passes(self) -> None:
        # Announced count includes the skipped patch.
        self.assertIsNone(
            _semantic_patch_failure(
                [],
                [],
                ["Applied patch"],
                2,
                None,
                selected_patches=["Applied patch", "Skipped patch"],
            )
        )
        # Announced count already excludes the skipped patch.
        self.assertIsNone(
            _semantic_patch_failure(
                [],
                [],
                ["Applied patch"],
                1,
                None,
                selected_patches=["Applied patch", "Skipped patch"],
            )
        )

    def test_selected_patch_reported_failed_is_not_double_counted(self) -> None:
        failure = _semantic_patch_failure(
            ["Broken patch"],
            [],
            ["Applied patch"],
            None,
            {"Broken patch": "boom"},
            selected_patches=["Applied patch", "Broken patch"],
        )
        self.assertIsNotNone(failure)
        self.assertNotIn("silently skipped", failure[1])

    def test_skipped_patch_recorded_as_exclusion_in_report(self) -> None:
        config = PatchConfig(app_name="example", source="source")
        old_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            os.chdir(directory)
            try:
                _write_build_report(
                    "example",
                    "source",
                    "1.0",
                    "source",
                    ["-e", "Applied patch", "-e", "Skipped patch"],
                    [],
                    config,
                    "success",
                    failed_patches=[],
                    applied_patches=["Applied patch"],
                    applying_count=2,
                )
                report = json.loads(
                    Path("build-metadata/build-report.json").read_text(
                        encoding="utf-8"
                    )
                )
            finally:
                os.chdir(old_cwd)
        self.assertEqual(report["skipped_patches"], ["Skipped patch"])
        self.assertEqual(report["lifecycle_status"], "success_full")
        self.assertTrue(report["fully_applied"])
        # Recorded for the release record, but report-only for issue
        # lifecycle and not partial (see lifecycle assertions above).
        self.assertEqual(
            [item["name"] for item in report["feature_failures"]],
            ["Skipped patch"],
        )
        excluded = {item["name"]: item["reason"] for item in report["excluded_patches"]}
        self.assertIn("[runtime-skipped]", excluded["Skipped patch"])

    def test_all_selected_applied_passes(self) -> None:
        failure = _semantic_patch_failure(
            [],
            [],
            ["A", "B"],
            None,
            None,
            selected_patches=["A", "B"],
        )
        self.assertIsNone(failure)


class ReportedSuccessTests(unittest.TestCase):
    def test_missing_success_key_is_not_a_failure(self) -> None:
        # AO-SRC-04: a CLI variant whose result file omits the
        # top-level success field but lists applied patches and no
        # failures must parse as success (derived signals rule).
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            path.write_text(
                json.dumps(
                    {
                        "appliedPatches": [{"name": "A"}],
                        "failedPatches": [],
                        "stepResults": [{"step": "PATCHING", "success": True}],
                    }
                )
            )
            result = _read_patch_result(path)
        self.assertIsNotNone(result)
        self.assertTrue(result.reported_success)
        self.assertTrue(result.success)

    def test_output_apks_merge_across_arch_iterations(self) -> None:
        # AO-X-13: the fixed build-report path is rewritten per arch;
        # the first arch's recorded outputs must survive the second
        # arch's report.
        config = PatchConfig(app_name="example", source="source")
        old_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            os.chdir(directory)
            try:
                _write_build_report(
                    "example", "source", "1.0", "source", [], [], config,
                    "success", applied_patches=[], applying_count=0,
                    output_apks=["app-arm64.apk"],
                )
                _write_build_report(
                    "example", "source", "1.0", "source", [], [], config,
                    "success", applied_patches=[], applying_count=0,
                    output_apks=["app-universal.apk"],
                )
                report = json.loads(
                    Path("build-metadata/build-report.json").read_text(
                        encoding="utf-8"
                    )
                )
            finally:
                os.chdir(old_cwd)
        self.assertEqual(
            report["output_apks"], ["app-arm64.apk", "app-universal.apk"]
        )

    def test_cli_failure_verdict_is_preserved(self) -> None:
        # success=false with no failed patches/steps (e.g. a failed
        # REBUILDING step): the raw verdict must survive parsing so
        # run_build can gate on it instead of dropping it.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            path.write_text(
                json.dumps(
                    {
                        "success": False,
                        "appliedPatches": [{"name": "A"}],
                        "failedPatches": [],
                        "stepResults": [],
                    }
                )
            )
            result = _read_patch_result(path)
        self.assertIsNotNone(result)
        self.assertFalse(result.reported_success)
        self.assertFalse(result.success)
        self.assertEqual(result.failed, {})
        self.assertEqual(result.failed_steps, [])


if __name__ == "__main__":
    unittest.main()
