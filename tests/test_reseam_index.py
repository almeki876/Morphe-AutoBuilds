from __future__ import annotations

import unittest

from src import reseam_index


def _index():
    return {
        "bundle": {
            "name": "rvx-patches", "author": "anddea",
            "public_key": reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY,
        },
        "releases": [
            {
                "version": "5.0.0", "prerelease": False,
                "download_url": "https://example.com/v5.0.0/rvx-patches.reseam",
                "patches": [
                    {"name": "Theme", "id": "x.theme", "enabled_by_default": True,
                     "hidden": False, "options": [{"key": "darkThemeColor"}],
                     "compatibility": {"kind": "packages", "packages": [
                         {"package": "com.google.android.youtube",
                          "versions": ["21.45.90", "21.13.164"]}]}},
                    {"name": "Custom branding for YouTube",
                     "id": "x.branding", "enabled_by_default": False,
                     "hidden": False,
                     "options": [{"key": "customName"}],
                     "compatibility": {"kind": "packages", "packages": [
                         {"package": "com.google.android.youtube",
                          "versions": ["21.45.90"]}]}},
                ],
            },
            {
                "version": "5.1.0-dev.1", "prerelease": True,
                "download_url": "https://example.com/v5.1.0-dev.1/rvx-patches.reseam",
                "patches": [],
            },
        ],
    }


class ReseamIndexTests(unittest.TestCase):
    def test_publishing_is_on_no_silent_hold(self) -> None:
        self.assertTrue(reseam_index.PUBLISHING_ENABLED)

    def test_parse_and_latest_stable(self) -> None:
        data = reseam_index.parse_index(
            _index(),
            expected_public_key=reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY,
        )
        release = reseam_index.latest_stable_release(data)
        self.assertEqual(release["version"], "5.0.0")
        self.assertEqual(
            reseam_index.compatible_versions(
                release, "com.google.android.youtube"),
            ["21.45.90", "21.13.164"],
        )

    def test_signer_mismatch_fails_closed(self) -> None:
        data = _index()
        data["bundle"]["public_key"] = "0" * 64
        with self.assertRaises(reseam_index.ReseamIndexError):
            reseam_index.parse_index(
                data,
                expected_public_key=reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY,
            )

    def test_non_reseam_download_url_fails_closed(self) -> None:
        data = _index()
        data["releases"][0]["download_url"] = "https://example.com/x.mpp"
        with self.assertRaises(reseam_index.ReseamIndexError):
            reseam_index.parse_index(
                data,
                expected_public_key=reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY,
            )

    def test_option_mapping_rename_and_unmapped_visible(self) -> None:
        release = reseam_index.latest_stable_release(_index())
        result = reseam_index.map_options(
            [
                {"patch": "Theme", "key": "darkThemeBackgroundColor",
                 "value": "@android:color/black"},
                {"patch": "Custom branding for YouTube",
                 "key": "customName", "value": "RVA"},
                {"patch": "Translations for YouTube",
                 "key": "selectedTranslations", "value": "ja"},
            ],
            release, "com.google.android.youtube",
        )
        self.assertEqual(len(result["mapped"]), 2)
        self.assertEqual(result["mapped"][0]["key"], "darkThemeColor")
        self.assertIsNotNone(result["mapped"][0]["renamed_from"])
        self.assertEqual(len(result["unmapped"]), 1)
        self.assertEqual(result["unmapped"][0]["key"], "selectedTranslations")

    def test_to_patches_list_shape(self) -> None:
        data = reseam_index.parse_index(
            _index(),
            expected_public_key=reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY,
        )
        converted = reseam_index.to_patches_list(
            data, reseam_index.latest_stable_release(data)
        )
        self.assertEqual(converted["version"], "5.0.0")
        theme = converted["patches"][0]
        self.assertTrue(theme["use"])
        self.assertEqual(
            theme["compatiblePackages"],
            {"com.google.android.youtube": ["21.45.90", "21.13.164"]},
        )
        self.assertFalse(converted["patches"][1]["use"])

    def test_partition_disables_excludes_upstream_removals(self) -> None:
        release = reseam_index.latest_stable_release(_index())
        refs, excluded = reseam_index.partition_disables(
            ["Theme", "Enable compact dialog"],
            release, "com.google.android.youtube", "rvx-patches",
        )
        self.assertEqual(refs, ["rvx-patches/x.theme"])
        self.assertEqual(excluded, ["Enable compact dialog"])

    def test_partition_disables_ambiguous_fails_closed(self) -> None:
        release = reseam_index.latest_stable_release(_index())
        release["patches"].append(dict(release["patches"][0]))
        with self.assertRaises(reseam_index.ReseamIndexError):
            reseam_index.partition_disables(
                ["Theme"], release,
                "com.google.android.youtube", "rvx-patches",
            )

    def test_option_exclusions_cover_known_removals(self) -> None:
        for key in (
            ("Translations for YouTube", "customTranslations"),
            ("Translations for YouTube", "selectedTranslations"),
            ("Translations for YouTube Music", "customTranslations"),
            ("Translations for YouTube Music", "selectedTranslations"),
            ("Dark theme", "materialYou"),
        ):
            self.assertIn(key, reseam_index.OPTION_EXCLUSIONS)


class ReseamKindIsolationTests(unittest.TestCase):
    def test_reseam_bundle_never_reaches_java_cli_launch(self) -> None:
        from src import cli_launch

        self.assertNotIn(".reseam", cli_launch.BUNDLE_SUFFIXES)

    def test_patch_reseam_command_shape(self) -> None:
        import json
        import tempfile
        from pathlib import Path
        from unittest import mock

        from src import __main__ as build_main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "reseam-linux-x64"
            cli.write_bytes(b"cli")
            bundle = root / "rvx-patches.reseam"
            bundle.write_bytes(b"bundle")
            (root / "patches.json").write_text(
                json.dumps(_index()), encoding="utf-8"
            )
            captured = {}

            def fake_run(cmd, **kwargs):
                captured["cmd"] = cmd

            applied = []
            with mock.patch.object(
                build_main.utils, "run_process", fake_run
            ):
                build_main._patch_reseam(
                    cli, bundle, root / "in.apk", root / "out.apk",
                    ["-e", "Theme"], [],
                    [build_main.PatchOption(
                        patch="Theme",
                        key="darkThemeBackgroundColor",
                        value="@android:color/black",
                    )],
                    "youtube", "revanced-anddea",
                    applied.append,
                )
            cmd = captured["cmd"]
            self.assertIn("--preset", cmd)
            self.assertIn("none", cmd)
            self.assertIn("--trust", cmd)
            self.assertIn(reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY, cmd)
            self.assertIn("rvx-patches/x.theme", cmd)
            self.assertIn(
                "Theme.darkThemeColor=@android:color/black", cmd
            )
            self.assertNotIn("--leave-out-failed", cmd)
            self.assertEqual(applied, ["Applied: Theme"])


if __name__ == "__main__":
    unittest.main()
