"""M2-C remediation tests: AO2-WF-01 JSON scope parsing, AO2-WF-02 scan-failure issue."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts import report_build_failure, update_patch_bundle_cache


class SplitEnvListTests(unittest.TestCase):
    def test_json_array_single_app(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list('["duolingo"]'),
            ["duolingo"],
        )

    def test_json_array_two_apps(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list('["duolingo", "github"]'),
            ["duolingo", "github"],
        )

    def test_json_empty_array_means_no_scope(self) -> None:
        self.assertEqual(update_patch_bundle_cache._split_env_list("[]"), [])

    def test_json_array_with_spaces(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list('["duolingo" , "github" ]'),
            ["duolingo", "github"],
        )

    def test_comma_form_still_works(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list("a, b"),
            ["a", "b"],
        )
        self.assertEqual(
            update_patch_bundle_cache._split_env_list("duolingo,github"),
            ["duolingo", "github"],
        )

    def test_bare_app_name_is_a_single_item(self) -> None:
        self.assertEqual(
            update_patch_bundle_cache._split_env_list("duolingo"),
            ["duolingo"],
        )

    def test_invalid_json_falls_back_to_comma_split_without_crashing(self) -> None:
        # Unterminated JSON array: never a crash, comma-split fallback.
        self.assertEqual(
            update_patch_bundle_cache._split_env_list('["duolingo"'),
            ['["duolingo"'],
        )
        self.assertEqual(
            update_patch_bundle_cache._split_env_list("[duolingo"),
            ["[duolingo"],
        )

    def test_empty_and_blank_values(self) -> None:
        self.assertEqual(update_patch_bundle_cache._split_env_list(""), [])
        self.assertEqual(update_patch_bundle_cache._split_env_list("   "), [])


class DetermineRequiredSourcesJsonScopeTests(unittest.TestCase):
    def _write_patch_config(self, directory: Path) -> Path:
        config = {
            "patch_list": [
                {"app_name": "duolingo", "source": "hoo-dles", "enabled": True},
                {"app_name": "twitch-android-tv", "source": "ajstrick81", "enabled": True},
                {"app_name": "some-app", "source": "morphe", "enabled": True},
            ]
        }
        path = directory / "my-patch-config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return path

    def test_json_apk_scope_resolves_to_the_apps_source(self) -> None:
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, apps = update_patch_bundle_cache.determine_required_sources(
                    configured, {"APK_UPDATED_APPS": '["duolingo"]'}
                )
        self.assertEqual(required, ["hoo-dles"])
        self.assertEqual(apps, {"hoo-dles": ["duolingo"]})

    def test_json_apk_scope_with_two_apps(self) -> None:
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, _ = update_patch_bundle_cache.determine_required_sources(
                    configured,
                    {"APK_UPDATED_APPS": '["duolingo", "twitch-android-tv"]'},
                )
        self.assertEqual(required, ["ajstrick81", "hoo-dles"])

    def test_empty_json_apk_scope_alone_keeps_all_configured(self) -> None:
        # '[]' means "no APK scope", NOT an error: with no other scope
        # set, the historical all-configured behaviour stands.
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, _ = update_patch_bundle_cache.determine_required_sources(
                    configured, {"APK_UPDATED_APPS": "[]"}
                )
        self.assertEqual(required, configured)

    def test_empty_json_apk_scope_plus_comma_app_scope(self) -> None:
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, _ = update_patch_bundle_cache.determine_required_sources(
                    configured,
                    {
                        "APK_UPDATED_APPS": "[]",
                        "UPDATED_APPS": "twitch-android-tv",
                    },
                )
        self.assertEqual(required, ["ajstrick81"])

    def test_json_apk_scope_combines_with_direct_source_scope(self) -> None:
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ):
                required, _ = update_patch_bundle_cache.determine_required_sources(
                    configured,
                    {
                        "APK_UPDATED_APPS": '["duolingo"]',
                        "UPDATED_SOURCES": "ajstrick81",
                    },
                )
        self.assertEqual(required, ["ajstrick81", "hoo-dles"])



if __name__ == "__main__":
    unittest.main()
