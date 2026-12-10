"""Shelved-items fixes (2026-12-11): signer pin sets, threads/disney
download routes, F-Droid index caching, dynamic Morphe selection."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src import apkmirror, apkpure, fdroid_resolver, providers
from src.__main__ import PatchConfig, _build_patch_flags, _semantic_patch_failure
from src.apk_identity import ApkIdentityError, verify_signing_cert
from src.versioning import VersionCandidate

OLD = "c0d9fe65ae0c2d761da830418cf3b68f6d23c349d912bcaba9c2b1174d99cf04"
NEW = "17252b7592d07940b07994c5d7b26d267930b2736753412670867a4f15983071"
EXTRA = "ab" * 32


class PinSetTests(unittest.TestCase):
    def _verify(self, cert_sets, pin):
        with mock.patch(
            "src.apk_identity.read_signing_certs", return_value=cert_sets
        ):
            verify_signing_cert(Path("app.apk"), pin)

    def test_rotated_two_signer_file_accepted(self) -> None:
        # yahoo-transit: genuine v3.1 rotation carries old+new together.
        self._verify([{OLD, NEW}], (OLD, NEW))

    def test_subset_rejected(self) -> None:
        with self.assertRaises(ApkIdentityError):
            self._verify([{NEW}], (OLD, NEW))
        with self.assertRaises(ApkIdentityError):
            self._verify([{OLD}], (OLD, NEW))

    def test_superset_rejected(self) -> None:
        with self.assertRaises(ApkIdentityError):
            self._verify([{OLD, NEW, EXTRA}], (OLD, NEW))

    def test_single_pin_behavior_unchanged(self) -> None:
        self._verify([{OLD}], OLD)
        with self.assertRaises(ApkIdentityError):
            self._verify([{OLD, NEW}], OLD)

    def test_yahoo_transit_metadata_pin_set(self) -> None:
        self.assertEqual(providers.signing_cert_sha256("yahoo-transit"), (OLD, NEW))

    def test_smartnews_pin_is_bundle_variant_key(self) -> None:
        self.assertEqual(
            providers.signing_cert_sha256("smartnews"),
            "867abbf06837d164a35e376c2e16f08381346e7f916b029ac53a45c36d744883",
        )

    def test_metadata_list_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            cases = {
                "good": [OLD, NEW],
                "empty": [],
                "duplicate": [OLD, OLD],
                "bad-entry": [OLD, "xyz"],
            }
            for name, pin in cases.items():
                (metadata_dir / f"{name}.json").write_text(
                    json.dumps(
                        {
                            "package": "com.example.app",
                            "signing_cert_sha256": pin,
                        }
                    ),
                    encoding="utf-8",
                )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                self.assertEqual(
                    providers.signing_cert_sha256("good"), (OLD, NEW)
                )
                for name in ("empty", "duplicate", "bad-entry"):
                    with self.assertRaisesRegex(
                        ValueError, "signing_cert_sha256"
                    ):
                        providers.load_app_metadata(name)


class ApkmirrorProbeTests(unittest.TestCase):
    def test_deterministic_probe_not_suppressed_by_discovery_block(self) -> None:
        config = {
            "org": "instagram",
            "name": "threads",
            "package": "com.instagram.barcelona",
        }
        release_url = (
            "https://www.apkmirror.com/apk/instagram/threads/"
            "threads-434-0-0-41-74-release/"
        )
        with (
            mock.patch.object(apkmirror, "_DISCOVERY_BLOCKED", True),
            mock.patch(
                "src.apkmirror._discovery_page", return_value=None
            ),
            mock.patch(
                "src.apkmirror._validated_release_url",
                return_value=release_url,
            ) as probe,
        ):
            self.assertEqual(
                apkmirror._discover_release(
                    "434.0.0.41.74", "threads", config
                ),
                release_url,
            )
        probe.assert_called()


class CmsAlternateCodesTests(unittest.TestCase):
    def _row(self, code: str) -> dict:
        return {
            "package_name": "com.instagram.barcelona",
            "version_name": "434.0.0.41.74",
            "version_code": code,
        }

    def test_cms_multi_code_resolves_with_alternates(self) -> None:
        rows = [self._row("510406925"), self._row("510406911"), self._row("510406928")]
        with (
            mock.patch("src.apkpure._history_entries", return_value=[]),
            mock.patch("src.apkpure._cms_history_entries", return_value=rows),
            mock.patch("src.apkpure._detail_identity", return_value=None),
        ):
            resolved = apkpure.resolve_candidate_identities(
                "com.instagram.barcelona",
                [VersionCandidate(name="434.0.0.41.74")],
            )
        self.assertEqual(resolved[0].code, "510406911")
        self.assertEqual(
            resolved[0].alternate_codes, ("510406925", "510406928")
        )

    def test_alternate_code_is_not_an_identity_claim(self) -> None:
        candidate = VersionCandidate(
            name="434.0.0.41.74",
            code="510406911",
            alternate_codes=("510406925",),
        )
        self.assertTrue(candidate.matches("434.0.0.41.74", "510406911"))
        self.assertFalse(candidate.matches("434.0.0.41.74", "510406925"))
        self.assertFalse(
            candidate.matches_strict("434.0.0.41.74", "510406925")
        )


class FdroidCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        fdroid_resolver._INDEX_CACHE.clear()
        self.addCleanup(fdroid_resolver._INDEX_CACHE.clear)

    def test_absent_package_fetches_each_index_once_per_process(self) -> None:
        calls: list[str] = []

        def fake_get(url: str, **kwargs: object):
            calls.append(url)
            response = mock.Mock(status_code=200)
            response.json.return_value = {"packages": {}}
            return response

        candidates = [VersionCandidate(name="434.0.0.41.74")]
        with mock.patch(
            "src.fdroid_resolver.utils.cf_aware_get", side_effect=fake_get
        ):
            for _ in range(3):
                fdroid_resolver.resolve_candidate_identities(
                    "com.instagram.barcelona", candidates
                )
        self.assertEqual(
            calls,
            [fdroid_resolver.MAIN_INDEX_URL, fdroid_resolver.ARCHIVE_INDEX_URL],
        )

    def test_index_failure_is_cached(self) -> None:
        calls: list[str] = []

        def fake_get(url: str, **kwargs: object):
            calls.append(url)
            raise TimeoutError("slow index")

        with mock.patch(
            "src.fdroid_resolver.utils.cf_aware_get", side_effect=fake_get
        ):
            for _ in range(2):
                fdroid_resolver.resolve_candidate_identities(
                    "com.example.absent", [VersionCandidate(name="1.0")]
                )
        self.assertEqual(len(calls), 2)


class DynamicMorpheSelectionTests(unittest.TestCase):
    def test_morphe_patches_list_is_fetched(self) -> None:
        from scripts import download_all_tools

        self.assertEqual(
            download_all_tools.PATCHES_LIST_FILES["morphe"],
            "patches-list.json",
        )

    def test_stale_txt_allowlists_deleted(self) -> None:
        self.assertFalse(Path("patches/youtube-morphe.txt").exists())
        self.assertFalse(Path("patches/youtube-music-morphe.txt").exists())

    def test_youtube_morphe_selects_dynamically(self) -> None:
        config = PatchConfig(app_name="youtube", source="morphe")
        with tempfile.TemporaryDirectory() as directory:
            tools_dir = Path(directory)
            source_dir = tools_dir / "morphe"
            source_dir.mkdir()
            (source_dir / "patches-list.json").write_text(
                json.dumps(
                    {
                        "version": "2.6.0-dev.9",
                        "patches": [
                            {
                                "name": "DeArrow",
                                "use": True,
                                "compatiblePackages": {
                                    "com.google.android.youtube": ["21.23.492"]
                                },
                            },
                            {
                                "name": "Clone app",
                                "use": False,
                                "compatiblePackages": None,
                            },
                            {
                                "name": "Music only",
                                "use": True,
                                "compatiblePackages": {
                                    "com.google.android.apps.youtube.music": []
                                },
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            enables, disables = _build_patch_flags(
                "youtube", "morphe", "morphe", config, tools_dir
            )
        self.assertEqual(enables, ["-e", "DeArrow"])
        self.assertEqual(disables, [])

    def test_semantic_gate_is_case_insensitive(self) -> None:
        result = _semantic_patch_failure(
            failed_patches=[],
            required_patches=["Save to watch later"],
            applied_patches=["Save to Watch later"],
            applying_count=1,
            selected_patches=["Save to watch later"],
        )
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
