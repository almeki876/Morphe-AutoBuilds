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
                    {"name": "Theme", "options": [{"key": "darkThemeColor"}],
                     "compatibility": {"kind": "packages", "packages": [
                         {"package": "com.google.android.youtube",
                          "versions": ["21.45.90", "21.13.164"]}]}},
                    {"name": "Custom branding for YouTube",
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
    def test_publishing_gate_is_closed(self) -> None:
        self.assertFalse(reseam_index.PUBLISHING_ENABLED)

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


if __name__ == "__main__":
    unittest.main()
