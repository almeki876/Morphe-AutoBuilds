"""PDCA P-06: F-Droid as a real main-chain download provider.

F-Droid was declared in the preferred trio and published in the app
status order while no download route existed (0/81 apps attempted).
These tests pin the implemented route: exact-version resolution from
the index (main repository, then Archive), arch-aware build picking,
the declared order matching the attempted order, AndroidAPKsFree's
withdrawal from the download declaration (identity-only), and the
provider-aware signer pin that keeps a developer pin from rejecting
an F-Droid rebuild.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import fdroid_resolver, providers
from src.versioning import VersionCandidate


PACKAGE = "org.example.foss"
MAIN_URL = fdroid_resolver.MAIN_INDEX_URL
ARCHIVE_URL = fdroid_resolver.ARCHIVE_INDEX_URL
CONFIG = {"name": "example", "package": PACKAGE, "version": ""}


def _index(package: str, builds: list[dict]) -> dict:
    """Build an index-v2 shaped payload from build dicts."""
    versions = {}
    for build in builds:
        code = build["code"]
        manifest = {"versionName": build["name"], "versionCode": code}
        if build.get("nativecode"):
            manifest["nativecode"] = build["nativecode"]
        entry = {
            "manifest": manifest,
            "file": {
                "name": build.get("file", f"/{package}_{code}.apk"),
                "sha256": "ab" * 32,
                "size": 1234,
            },
        }
        if build.get("signer"):
            entry["signer"] = {"sha256": build["signer"]}
        versions[str(code)] = entry
    return {"repo": {"name": "F-Droid"}, "packages": {package: {"versions": versions}}}


class _FakeResponse:
    def __init__(self, payload: object, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code

    def json(self) -> object:
        return self._payload


class FdroidDownloadProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        fdroid_resolver._INDEX_CACHE.clear()
        self.addCleanup(fdroid_resolver._INDEX_CACHE.clear)

    def _patch_index(self, payloads: dict[str, object], calls: list[str]):
        def fake_get(url: str, **kwargs: object) -> _FakeResponse:
            calls.append(url)
            return _FakeResponse(payloads[url])

        return patch(
            "src.fdroid_resolver.utils.cf_aware_get", side_effect=fake_get
        )

    def test_exact_version_resolves_from_main_index(self):
        calls: list[str] = []
        payloads = {
            MAIN_URL: _index(
                PACKAGE,
                [
                    {"name": "1.2.3", "code": 123},
                    {"name": "1.2.4", "code": 124, "signer": ["cd" * 32]},
                ],
            )
        }
        with self._patch_index(payloads, calls):
            url = fdroid_resolver.get_download_link("1.2.4", "example", CONFIG)
        self.assertEqual(url, f"https://f-droid.org/repo/{PACKAGE}_124.apk")
        self.assertEqual(calls, [MAIN_URL])

    def test_rotated_version_resolves_from_archive_index(self):
        calls: list[str] = []
        payloads = {
            MAIN_URL: _index(PACKAGE, [{"name": "2.0.0", "code": 200}]),
            ARCHIVE_URL: _index(PACKAGE, [{"name": "1.0.0", "code": 100}]),
        }
        with self._patch_index(payloads, calls):
            url = fdroid_resolver.get_download_link("1.0.0", "example", CONFIG)
        self.assertEqual(url, f"https://f-droid.org/archive/{PACKAGE}_100.apk")
        self.assertEqual(calls, [MAIN_URL, ARCHIVE_URL])

    def test_candidate_code_must_match_exactly(self):
        payloads = {
            MAIN_URL: _index(PACKAGE, [{"name": "1.0.0", "code": 100}]),
            ARCHIVE_URL: _index(PACKAGE, [{"name": "1.0.0", "code": 100}]),
        }
        candidate = VersionCandidate(name="1.0.0", code="999")
        with self._patch_index(payloads, []):
            with self.assertRaises(ValueError):
                fdroid_resolver.get_download_link_for_candidate(
                    candidate, "example", CONFIG
                )

    def test_missing_version_raises_with_reason(self):
        payloads = {
            MAIN_URL: _index("org.other.app", [{"name": "1.0.0", "code": 100}]),
            ARCHIVE_URL: _index("org.other.app", [{"name": "1.0.0", "code": 100}]),
        }
        with self._patch_index(payloads, []):
            with self.assertRaises(ValueError):
                fdroid_resolver.get_download_link("1.0.0", "example", CONFIG)
            self.assertIsNone(fdroid_resolver.get_latest_version("example", CONFIG))

    def test_latest_version_is_highest_code(self):
        payloads = {
            MAIN_URL: _index(
                PACKAGE,
                [{"name": "1.9.0", "code": 190}, {"name": "2.0.0", "code": 200}],
            )
        }
        with self._patch_index(payloads, []):
            self.assertEqual(
                fdroid_resolver.get_latest_version("example", CONFIG), "2.0.0"
            )

    def test_arch_picks_serving_build_and_rejects_wrong_abi_only(self):
        payloads = {
            MAIN_URL: _index(
                PACKAGE,
                [
                    {
                        "name": "1.0.0",
                        "code": 101,
                        "nativecode": ["armeabi-v7a"],
                        "file": f"/{PACKAGE}_101.apk",
                    },
                    {
                        "name": "1.0.0",
                        "code": 102,
                        "nativecode": ["arm64-v8a"],
                        "file": f"/{PACKAGE}_102.apk",
                    },
                ],
            ),
            ARCHIVE_URL: _index(PACKAGE, []),
        }
        candidate = VersionCandidate(name="1.0.0")
        with self._patch_index(payloads, []):
            url = fdroid_resolver.get_download_link_for_candidate(
                candidate, "example", CONFIG, required_arch="armeabi-v7a"
            )
            self.assertTrue(url.endswith(f"{PACKAGE}_101.apk"))
            with self.assertRaises(ValueError):
                fdroid_resolver.get_download_link_for_candidate(
                    candidate, "example", CONFIG, required_arch="x86_64"
                )


class ProviderDeclarationTests(unittest.TestCase):
    def test_fdroid_is_a_real_download_route(self):
        self.assertIn("fdroid", providers.MODULES)
        self.assertIn("fdroid", providers.AUTO_CONFIG_PROVIDERS)
        module = providers.MODULES["fdroid"]
        self.assertTrue(callable(module.get_download_link))
        self.assertTrue(callable(module.get_latest_version))
        self.assertTrue(callable(module.get_download_link_for_candidate))
        # Declared preferred order keeps Play first, then the trio.
        self.assertEqual(
            providers.DEFAULT_PROVIDER_ORDER[:4],
            ("google-play", "apkmirror", "github", "fdroid"),
        )

    def test_androidapksfree_is_identity_only(self):
        self.assertNotIn("androidapksfree", providers.MODULES)
        self.assertNotIn("androidapksfree", providers.DEFAULT_PROVIDER_ORDER)
        self.assertIn("androidapksfree", providers.IDENTITY_ONLY_MODULES)
        self.assertIn("androidapksfree", providers.identity_resolution_order())
        self.assertNotIn("androidapksfree", providers.download_priority("youtube"))

    def test_fdroid_config_is_derived_from_package(self):
        config = providers.load_config("youtube", "fdroid")
        self.assertIsNotNone(config)
        self.assertEqual(config["package"], "com.google.android.youtube")
        self.assertIsNone(providers.load_config("youtube", "androidapksfree"))


class SignerPinProviderTests(unittest.TestCase):
    def _metadata_dir(self, metadata: dict) -> tempfile.TemporaryDirectory:
        tmp = tempfile.TemporaryDirectory()
        Path(tmp.name, "pinned-example.json").write_text(
            json.dumps(metadata), encoding="utf-8"
        )
        return tmp

    def test_developer_pin_does_not_gate_fdroid_route(self):
        developer = "aa" * 32
        with self._metadata_dir(
            {"package": PACKAGE, "signing_cert_sha256": developer}
        ) as tmp:
            with patch.object(providers, "APP_METADATA_DIR", Path(tmp)):
                self.assertEqual(
                    providers.signing_cert_sha256("pinned-example"), developer
                )
                self.assertEqual(
                    providers.signing_cert_sha256("pinned-example", "apkmirror"),
                    developer,
                )
                self.assertIsNone(
                    providers.signing_cert_sha256("pinned-example", "fdroid")
                )
                self.assertIsNone(
                    providers.signing_cert_sha256(
                        "pinned-example", "fdroid-archive"
                    )
                )

    def test_fdroid_pin_applies_only_to_fdroid_route(self):
        developer = "aa" * 32
        fdroid = "bb" * 32
        with self._metadata_dir(
            {
                "package": PACKAGE,
                "signing_cert_sha256": developer,
                "fdroid_signing_cert_sha256": fdroid,
            }
        ) as tmp:
            with patch.object(providers, "APP_METADATA_DIR", Path(tmp)):
                self.assertEqual(
                    providers.signing_cert_sha256("pinned-example", "fdroid"),
                    fdroid,
                )
                self.assertEqual(
                    providers.signing_cert_sha256("pinned-example"), developer
                )

    def test_invalid_fdroid_pin_is_rejected(self):
        with self._metadata_dir(
            {"package": PACKAGE, "fdroid_signing_cert_sha256": "not-a-digest"}
        ) as tmp:
            with patch.object(providers, "APP_METADATA_DIR", Path(tmp)):
                with self.assertRaises(ValueError):
                    providers.load_app_metadata("pinned-example")


if __name__ == "__main__":
    unittest.main()
