import tempfile
import unittest
from pathlib import Path

from scripts import record_build_status as status


class RecordBuildStatusTests(unittest.TestCase):
    def test_runtime_patch_outcomes_capture_skips_and_unsupported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "build.log"
            log.write_text(
                "\n".join(
                    [
                        "INFO: Skipping disabled: Default patch (default disabled)",
                        "INFO: Skipping disabled: User choice (disabled by runtime policy)",
                        'WARN: “Old patch” is not supported in this version. Requires newer APK',
                        'WARN: “Old patch” is not supported in this version. Requires newer APK',
                    ]
                ),
                encoding="utf-8",
            )

            self.assertEqual(
                status.runtime_patch_outcomes(log),
                [
                    {
                        "name": "Default patch",
                        "category": "runtime-skipped-default",
                        "reason": "default disabled",
                    },
                    {
                        "name": "User choice",
                        "category": "runtime-skipped",
                        "reason": "disabled by runtime policy",
                    },
                    {
                        "name": "Old patch",
                        "category": "unsupported",
                        "reason": "not supported in this APK version. Requires newer APK",
                    },
                ],
            )

    def test_enrich_report_preserves_exclusions_and_adds_runtime_statuses(self) -> None:
        report = {
            "app_name": "example",
            "source": "source",
            "status": "success",
            "lifecycle_status": "success_partial",
            "applied_patches": ["Applied patch"],
            "feature_failures": [
                {"name": "Configured exclusion", "reason": "disabled by config"}
            ],
            "excluded_patches": [
                {"name": "Upstream exclusion", "reason": "not selected"}
            ],
            "failed_patches": ["Broken patch"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "build.log"
            log.write_text(
                "INFO: Skipping disabled: Runtime patch (default disabled)\n"
                'WARN: "Unsupported patch" is not supported in this version.\n',
                encoding="utf-8",
            )
            enriched = status.enrich_report(report, log)

        failures = {
            (item["name"], item["reason"])
            for item in enriched["feature_failures"]
        }
        self.assertIn(("Configured exclusion", "disabled by config"), failures)
        self.assertIn(("Upstream exclusion", "not selected"), failures)
        self.assertIn(
            (
                "Runtime patch",
                "[runtime-skipped-default] default disabled",
            ),
            failures,
        )
        self.assertIn(
            (
                "Unsupported patch",
                "[unsupported] not supported in this APK version",
            ),
            failures,
        )
        self.assertIn(
            ("Broken patch", "[failed] CLI reported patch application failure"),
            failures,
        )
        self.assertEqual(enriched["applied_patches"], ["Applied patch"])
        self.assertEqual(report["feature_failures"], [
            {"name": "Configured exclusion", "reason": "disabled by config"}
        ])

    def test_output_apk_candidates_selects_only_signed_outputs(self) -> None:
        import os
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                for name in (
                    "myapp-arm64-v8a-mysrc-v1.apk",
                    "myapp-arm64-v8a-patch-v1.apk",
                    "cached-myapp-v1.apk",
                    "base-myapp.apk",
                    "otherapp-arm64-v8a-mysrc-v1.apk",
                ):
                    Path(name).write_bytes(b"dummy")
                self.assertEqual(
                    [p.name for p in status.output_apk_candidates("myapp")],
                    ["myapp-arm64-v8a-mysrc-v1.apk"],
                )
            finally:
                os.chdir(orig_cwd)

    def test_validate_anddea_output_ignores_cached_and_intermediate_apks(self) -> None:
        import os
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                # Place an unpatched base APK (which lacks Anddea custom icon assets)
                Path("cached-youtube-v21.13.164.apk").write_bytes(b"dummy")
                Path("youtube-arm64-v8a-patch-v21.13.164.apk").write_bytes(b"dummy")

                # Because only cached and patch-v APKs exist and no final APK exists:
                errors = status.validate_anddea_output("youtube", "revanced-anddea")
                self.assertEqual(errors, ["Anddea YouTube validation found no output APK"])
            finally:
                os.chdir(orig_cwd)


class AnsiEscapeTests(unittest.TestCase):
    """2026-12-28: patch CLI ANSI styling in log lines was
    persisted into build-report feature_failures and published
    verbatim in catalog excludedPatches reasons."""

    def test_runtime_patch_outcomes_strip_ansi(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "build.log"
            log.write_text(
                'WARN: "Disable PiP notification" is not supported '
                "in this version. Use YouTube versions up to 20.51. "
                "\x1b[3mpatch\x1b[0m\x1b[2m=\x1b[0m"
                "rvx-patches/app.morphe.patches.youtube.general."
                "components.layoutComponentsPatch\n"
                "INFO: Skipping disabled: \x1b[1mDefault patch\x1b[0m "
                "(default disabled)\n",
                encoding="utf-8",
            )
            outcomes = status.runtime_patch_outcomes(log)
        self.assertEqual(
            outcomes,
            [
                {
                    "name": "Disable PiP notification",
                    "category": "unsupported",
                    "reason": (
                        "not supported in this APK version. "
                        "Use YouTube versions up to 20.51. "
                        "patch=rvx-patches/app.morphe.patches.youtube."
                        "general.components.layoutComponentsPatch"
                    ),
                },
                {
                    "name": "Default patch",
                    "category": "runtime-skipped-default",
                    "reason": "default disabled",
                },
            ],
        )

    def test_enrich_report_strips_ansi_from_existing_entries(self) -> None:
        report = {
            "feature_failures": [{
                "name": "\x1b[3mOld patch\x1b[0m",
                "reason": "[unsupported] \x1b[2mdetail\x1b[0m",
            }],
            "excluded_patches": [],
            "failed_patches": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "build.log"
            log.write_text("", encoding="utf-8")
            enriched = status.enrich_report(report, log)
        self.assertEqual(
            enriched["feature_failures"],
            [{"name": "Old patch", "reason": "[unsupported] detail"}],
        )


if __name__ == "__main__":
    unittest.main()
