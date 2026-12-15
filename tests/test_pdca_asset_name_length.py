"""Asset-name length bound (Build All Apps run 49548484216).

Update Base APK Cache died with Errno 36: a v3 asset name plus its
".origin.json" sidecar exceeded the 255-byte filename limit.
Staging now writes v4 names whose field caps bound the total, so
name + sidecar and the ".<name>.part" staging temp always fit.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from src import apk_cache

DIGEST = (
    "17590c471de7f15c65a97bf0c8653699f5189940cc12688e9583b5ecc14d8a59"
)
LEGACY_V3 = (
    "baseapk-v3--p_Y29tLmdvb2dsZS5hbmRyb2lkLmFwcHMucmVjb3JkZXI"
    "--v_NC4yLjIwMjYxMTIyLjEwMzY2MzkzMDQ--c_42458413"
    "--a_1Z29vZ2xlLXJlY29yZGVy--" + DIGEST
    + "--dp_aurora-google-play-arm64-v8a-generic-v1.apks"
)


def _fits(name: str) -> bool:
    return (
        len(name.encode()) < 255
        and len((name + ".origin.json").encode()) < 255
        and len(f".{name}.part".encode()) < 255
    )


class AssetNameLengthTests(unittest.TestCase):
    def test_reported_google_recorder_case_fits_and_roundtrips(self):
        name = apk_cache.make_asset_name(
            "com.google.android.apps.recorder",
            "4.2.20261122.103639304",
            "42458413",
            "google-recorder",
            DIGEST,
            apk_cache.delivery_profile("aurora-google-play", "arm64-v8a"),
            ".apks",
        )
        self.assertTrue(_fits(name), name)
        self.assertEqual(
            apk_cache.parse_asset_name(name),
            (
                "com.google.android.apps.recorder",
                "4.2.20261122.103639304",
                DIGEST[:32],
                ".apks",
            ),
        )
        self.assertEqual(
            apk_cache.parse_asset_identity(name),
            {"app_name": "google-recorder", "version_code": "42458413"},
        )

    def test_worst_realistic_case_fits_uncapped(self):
        # Longest configured package (48), longest app (22), longest
        # provider profile, a long decorated version name, max code.
        package = "mp3videoconverter.videotomp3.videotomp3converter"
        version = "1.0.0-beta.1+build.20261215.9999"
        name = apk_cache.make_asset_name(
            package,
            version,
            "2147483647",
            "prime-video-android-tv",
            DIGEST,
            apk_cache.delivery_profile("aurora-google-play", "arm64-v8a"),
            ".apks",
        )
        self.assertTrue(_fits(name), name)
        self.assertNotIn("~h", name)  # nothing was capped
        parsed = apk_cache.parse_asset_name(name)
        self.assertEqual(parsed[0], package)
        self.assertEqual(parsed[1], version)
        self.assertEqual(
            apk_cache.parse_asset_identity(name)["app_name"],
            "prime-video-android-tv",
        )

    def test_extreme_fields_still_fit_and_discriminate(self):
        package = "com." + "x" * 120
        version = "9" * 80
        profile = apk_cache.delivery_profile("p" * 60, "arm64-v8a")
        names = {}
        for app in ("sibling-" + "y" * 80 + "-phone", "sibling-" + "y" * 80 + "-tv"):
            name = apk_cache.make_asset_name(
                package, version, "2147483647", app, DIGEST, profile, ".apks"
            )
            self.assertTrue(_fits(name), name)
            self.assertLessEqual(
                len(name.encode()), apk_cache.MAX_ASSET_NAME_BYTES
            )
            self.assertIsNotNone(apk_cache.parse_asset_name(name))
            names[app] = name
        # Sibling discrimination survives capping (hash suffix), and
        # the identity check accepts only the matching sibling.
        phone, tv = names.values()
        self.assertNotEqual(phone, tv)
        phone_app, tv_app = names.keys()
        self.assertTrue(
            apk_cache._identity_name_usable(
                phone, package=package, app_name=phone_app
            )
        )
        self.assertFalse(
            apk_cache._identity_name_usable(
                phone, package=package, app_name=tv_app
            )
        )
        # Restore/evict prefix lookup finds the capped name.
        self.assertTrue(
            any(
                phone.startswith(prefix)
                for prefix in apk_cache._asset_prefixes(package, version)
            )
        )

    def test_legacy_v3_name_still_parses(self):
        parsed = apk_cache.parse_asset_name(LEGACY_V3)
        self.assertEqual(parsed[0], "com.google.android.apps.recorder")
        self.assertEqual(parsed[2], DIGEST)  # full digest for v3
        self.assertEqual(parsed[3], ".apks")
        self.assertEqual(
            apk_cache.parse_asset_identity(LEGACY_V3),
            {"app_name": "google-recorder", "version_code": "42458413"},
        )
        self.assertEqual(
            apk_cache._asset_profile(LEGACY_V3),
            "aurora-google-play-arm64-v8a-generic-v1",
        )

    def test_legacy_v2_name_still_parses(self):
        name = (
            apk_cache._asset_prefix("com.example.app", "1.0")
            + DIGEST
            + "--dp_apkmirror-generic-v1.apk"
        )
        self.assertEqual(
            apk_cache.parse_asset_name(name),
            ("com.example.app", "1.0", DIGEST, ".apk"),
        )
        self.assertIsNone(apk_cache.parse_asset_identity(name))

    def test_v4_digest_prefix_is_128_bit_and_checked(self):
        name = apk_cache.make_asset_name(
            "com.example.app",
            "1.0",
            "100",
            "example",
            DIGEST,
            apk_cache.delivery_profile("apkmirror", "arm64-v8a"),
            ".apk",
        )
        parsed = apk_cache.parse_asset_name(name)
        self.assertEqual(len(parsed[2]), 32)  # 128 bits
        self.assertTrue(DIGEST.startswith(parsed[2]))
        # GitHub-digest poison filter: matching full digest passes,
        # a contradicting one is rejected.
        rows = [
            {"name": name, "url": "u", "state": "uploaded",
             "digest": f"sha256:{DIGEST}", "size": 10},
            {"name": name, "url": "u", "state": "uploaded",
             "digest": "sha256:" + "0" * 64, "size": 10},
        ]
        # The contradicting row records a rejection under CACHE_DIR;
        # keep that write out of the working tree (tree guard).
        with tempfile.TemporaryDirectory() as temp:
            old = apk_cache.CACHE_DIR
            apk_cache.CACHE_DIR = Path(temp)
            try:
                filtered = apk_cache._filter_asset_rows(rows)
            finally:
                apk_cache.CACHE_DIR = old
        self.assertEqual(filtered, [(name, "u")])


class StagedNameLengthTests(unittest.TestCase):
    def test_stage_worst_case_and_sidecar_fit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "base.apks"
            with zipfile.ZipFile(source, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
            old = apk_cache.CACHE_DIR
            apk_cache.CACHE_DIR = root / "cache"
            try:
                staged = apk_cache.stage(
                    source,
                    "mp3videoconverter.videotomp3.videotomp3converter",
                    "1.0.0-beta.1+build.20261215.9999",
                    "aurora-google-play",
                    arch="arm64-v8a",
                    app_name="prime-video-android-tv",
                    version_code="2147483647",
                )
            finally:
                apk_cache.CACHE_DIR = old
            self.assertIsNotNone(staged)
            self.assertTrue(_fits(staged.name), staged.name)
            sidecar = staged.with_name(staged.name + ".origin.json")
            sidecar.write_text("{}", encoding="utf-8")  # must not Errno 36
            self.assertTrue(apk_cache.validate_asset(staged))
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            self.assertTrue(
                digest.startswith(apk_cache.parse_asset_name(staged.name)[2])
            )


if __name__ == "__main__":
    unittest.main()
