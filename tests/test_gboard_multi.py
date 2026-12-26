import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src import gboard_multi


class GboardMultiSourceTests(unittest.TestCase):
    def _prepare_matrix(
        self, expect_failure: bool = False, **environment: str
    ) -> list[dict]:
        with tempfile.NamedTemporaryFile(mode="r+", delete=False) as output:
            output_path = output.name
        self.addCleanup(lambda: Path(output_path).unlink(missing_ok=True))

        env = os.environ.copy()
        env.update(
            {
                "GITHUB_OUTPUT": output_path,
                "BUILD_ALL_SOURCES": "false",
                "UPDATED_SOURCES": "",
                "UPDATED_APPS": "",
                "APK_UPDATED_APPS": "[]",
                **environment,
            }
        )
        result = subprocess.run(
            [sys.executable, "scripts/prepare_matrix.py"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if expect_failure:
            self.assertNotEqual(result.returncode, 0, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        line = Path(output_path).read_text(encoding="utf-8").strip()
        self.assertTrue(line.startswith("matrix="))
        return json.loads(line.removeprefix("matrix="))

    def test_conflicting_supplemental_patches_are_suppressed(self):
        self.assertEqual(
            gboard_multi._effective_selection("adobo"),
            {"Enable Undo feature"},
        )
        self.assertEqual(
            gboard_multi._effective_selection("morning-entree"),
            # "Always incognito mode" was removed from force_enable: the
            # patch fails on Gboard 18.8.3 (upstream Morning-Entree lag).
            {
                "Block tracking and analytics",
                "Disable telemetry & federated learning",
                "Remove promotional banners",
            },
        )
        self.assertNotIn(
            "App Name & ID",
            gboard_multi._effective_selection("rambler-enhancements"),
        )
        self.assertEqual(
            gboard_multi._effective_selection("gboard-tweaks"),
            {"SwipeSelection", "Favemoji"},
        )
        self.assertNotIn(
            "Encarnian Frosted Glass",
            gboard_multi._effective_selection("encarnian"),
        )

    def test_restrict_bundle_disables_everything_except_requested(self):
        entry = {
            "patches": {
                "Wanted": {"enabled": False, "options": {}},
                "Default extra": {"enabled": True, "options": {}},
            }
        }
        gboard_multi._restrict_bundle(entry, {"Wanted"}, "example")
        self.assertTrue(entry["patches"]["Wanted"]["enabled"])
        self.assertFalse(entry["patches"]["Default extra"]["enabled"])

    def test_restrict_bundle_fails_when_requested_patch_disappears(self):
        entry = {"patches": {"Still here": {"enabled": True}}}
        with self.assertRaisesRegex(RuntimeError, "no longer exist"):
            gboard_multi._restrict_bundle(entry, {"Removed"}, "example")

    def test_patch_command_loads_six_bundles_without_global_exclusive(self):
        command = [
            "java", "-Xmx6g", "-jar", "morphe.jar", "patch",
            "--force", "--continue-on-error",
            "-p", "jason.mpp",
            "--out=out.apk", "--bytecode-mode=STRIP_FAST",
            "--exclusive", "-e", "Some Jason patch",
            "input.apk",
        ]
        with mock.patch.dict(
            os.environ, {"APP_NAME": "gboard", "SOURCE": "jason"}, clear=False
        ), mock.patch.object(
            gboard_multi,
            "_find_bundle",
            side_effect=lambda source: Path(f"tools/{source}/{source}.mpp"),
        ), mock.patch.object(
            gboard_multi,
            "_create_options_file",
            return_value=Path("/tmp/gboard-options.json"),
        ):
            rewritten = gboard_multi.prepare_morphe_command(command)

        self.assertNotIn("--exclusive", rewritten)
        normalized = [value.replace("\\", "/") for value in rewritten]
        self.assertIn("tools/adobo/adobo.mpp", normalized)
        self.assertIn("tools/morning-entree/morning-entree.mpp", normalized)
        self.assertEqual(rewritten.count("-p"), 6)
        options_index = rewritten.index("--options-file")
        self.assertEqual(
            rewritten[options_index + 1].replace("\\", "/"),
            "/tmp/gboard-options.json",
        )
        self.assertEqual(rewritten[-1], "input.apk")

    def test_adobo_update_collapses_to_one_integrated_gboard_matrix_item(self):
        matrix = self._prepare_matrix(UPDATED_SOURCES="adobo")
        gboard_items = [item for item in matrix if item.get("app_name") == "gboard"]
        self.assertEqual(len(gboard_items), 1)
        self.assertEqual(gboard_items[0]["source"], "jason")
        self.assertEqual(
            gboard_items[0]["patch_sources"],
            [
                "jason", "adobo", "morning-entree",
                "rambler-enhancements", "gboard-tweaks", "encarnian",
            ],
        )

    def test_gboard_app_update_builds_four_legs(self):
        matrix = self._prepare_matrix(UPDATED_APPS="gboard")
        gboard_items = [item for item in matrix if item.get("app_name") == "gboard"]
        self.assertEqual(
            [item["source"] for item in gboard_items],
            ["pixelboard", "panta", "gboard-samsung", "jason"],
        )
        integrated = gboard_items[-1]
        self.assertEqual(len(integrated["patch_sources"]), 6)

    def test_leg_identities_are_distinct_and_fixed(self):
        identities = gboard_multi.GBOARD_LEG_IDENTITIES
        self.assertEqual(
            set(identities), {"jason", "pixelboard", "panta", "gboard-samsung"}
        )
        self.assertEqual(len({package for package, _ in identities.values()}), 4)
        self.assertEqual(len({label for _, label in identities.values()}), 4)
        entry = {"patches": {"Package Rename": {"enabled": False, "options": {}}}}
        gboard_multi._pin_jason_identity(entry)
        rename = entry["patches"]["Package Rename"]
        self.assertTrue(rename["enabled"])
        self.assertEqual(
            rename["options"]["package_name"],
            "dev.jason.com.google.android.inputmethod.latin",
        )
        self.assertEqual(rename["options"]["app_display_name"], "GboardWu")

    def test_apk_update_builds_only_that_app(self):
        matrix = self._prepare_matrix(UPDATED_APPS="amazon-shopping")
        self.assertTrue(matrix)
        self.assertEqual(
            {item["app_name"] for item in matrix},
            {"amazon-shopping"},
        )

    def test_anddea_update_builds_only_anddea_targets(self):
        matrix = self._prepare_matrix(UPDATED_SOURCES="revanced-anddea")
        self.assertTrue(matrix)
        self.assertEqual(
            {item["source"] for item in matrix},
            {"revanced-anddea"},
        )

    def test_source_and_apk_updates_are_combined_without_expanding_apk_source(self):
        matrix = self._prepare_matrix(
            UPDATED_SOURCES="revanced-anddea",
            UPDATED_APPS="amazon-shopping",
        )
        selected = {(item["app_name"], item["source"]) for item in matrix}
        self.assertIn(("amazon-shopping", "rushiranpise"), selected)
        self.assertTrue(
            all(
                source == "revanced-anddea" or app == "amazon-shopping"
                for app, source in selected
            )
        )

    def test_unresolved_sources_are_excluded_from_matrix(self):
        matrix = self._prepare_matrix(
            BUILD_ALL_SOURCES="true",
            RESOLVED_SOURCES=json.dumps({"revanced-anddea": "v1.0.0"}),
        )
        self.assertTrue(matrix)
        self.assertTrue(all(item["source"] == "revanced-anddea" for item in matrix))

    def test_gboard_excluded_if_any_sub_source_unresolved(self):
        # P-59: jason was requested and its only target (gboard) is
        # excluded, so the empty matrix must fail instead of ending
        # green with nothing published.
        matrix = self._prepare_matrix(
            expect_failure=True,
            UPDATED_SOURCES="jason",
            RESOLVED_SOURCES=json.dumps({"jason": "v1.0", "adobo": "v1.0"}),
        )
        self.assertFalse(any(item["app_name"] == "gboard" for item in matrix))


if __name__ == "__main__":
    unittest.main()


class MiFitnessMultiSourceTests(unittest.TestCase):
    def test_mi_fitness_selections_are_disjoint_nine_patches(self):
        beyonder = gboard_multi._effective_selection("callmebeyonder", "mi-fitness")
        d3vv3 = gboard_multi._effective_selection("d3vv3", "mi-fitness")
        self.assertEqual(len(beyonder), 5)
        self.assertEqual(len(d3vv3), 4)
        self.assertFalse(beyonder & d3vv3)

    def test_mi_fitness_command_loads_both_bundles(self):
        command = [
            "java", "-jar", "morphe.jar", "patch",
            "--force", "--continue-on-error",
            "-p", "patches-1.46.0.mpp",
            "--out=out.apk", "--exclusive",
            "-e", "Fix login",
            "input.apk",
        ]
        with mock.patch.dict(
            os.environ,
            {"APP_NAME": "mi-fitness", "SOURCE": "callmebeyonder"},
            clear=False,
        ), mock.patch.object(
            gboard_multi,
            "_find_bundle",
            side_effect=lambda source: Path(f"tools/{source}/{source}.mpp"),
        ), mock.patch.object(
            gboard_multi,
            "_create_options_file",
            return_value=Path("/tmp/mi-fitness-options.json"),
        ):
            rewritten = gboard_multi.prepare_morphe_command(command)
        self.assertEqual(rewritten.count("-p"), 2)
        self.assertNotIn("--exclusive", rewritten)
        self.assertNotIn("--continue-on-error", rewritten)
        normalized = [value.replace("\\", "/") for value in rewritten]
        self.assertIn("tools/d3vv3/d3vv3.mpp", normalized)
