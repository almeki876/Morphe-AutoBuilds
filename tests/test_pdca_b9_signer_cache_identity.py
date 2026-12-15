"""PDCA batch 9 regressions: P-05 signer TOFU, P-28 cache siblings,
P-54 different-distribution identity votes.

Saki's P-05 ruling (2026-12-15): confirmed signers are enforced,
but signer checking must not obstruct normal builds -- a first
observation only records, a provider change alone is never a
signer change, and only a different signer from the same concrete
provider holds the leg.
"""

from __future__ import annotations

import json
import os
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import apk_cache, apk_identity, providers, versioning
from src.apk_identity import ApkIdentity, ApkIdentityError
from src.apk_language import JapaneseResourceInspection, JapaneseResourceStatus
from src.versioning import VersionCandidate

CERT_A = "a" * 64
CERT_B = "b" * 64


class SignerObservationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.registry = Path(self._tmp.name) / "signer-observations.json"

    def record(self, app, provider, cert, today="2026-12-15"):
        return apk_identity.record_signer_observation(
            app, provider, (cert,), path=self.registry, today=today
        )

    def test_first_observation_records_without_stopping(self) -> None:
        decision = self.record("example", "apkmirror", CERT_A)
        self.assertEqual(decision.action, "first-observation")
        data = json.loads(self.registry.read_text())
        entry = data["apps"]["example"]["providers"]["apkmirror"]
        self.assertEqual(entry["signer_sha256"], [CERT_A])
        self.assertEqual(entry["first_seen"], "2026-12-15")

    def test_same_provider_change_stops_and_never_overwrites(self) -> None:
        self.record("example", "apkmirror", CERT_A)
        decision = self.record("example", "apkmirror", CERT_B, "2026-12-16")
        self.assertEqual(decision.action, "change")
        data = json.loads(self.registry.read_text())
        entry = data["apps"]["example"]["providers"]["apkmirror"]
        self.assertEqual(entry["signer_sha256"], [CERT_A])
        self.assertEqual(len(data["changes"]), 1)
        self.assertEqual(data["changes"][0]["observed_signer_sha256"], [CERT_B])
        # Repeated attempts keep stopping (no silent adoption).
        again = self.record("example", "apkmirror", CERT_B, "2026-12-17")
        self.assertEqual(again.action, "change")

    def test_provider_change_alone_is_not_a_signer_change(self) -> None:
        # Play carries the developer signer, F-Droid rebuilds carry
        # the F-Droid signer: both first observations record.
        self.assertEqual(
            self.record("example", "google-play", CERT_A).action,
            "first-observation",
        )
        self.assertEqual(
            self.record("example", "fdroid", CERT_B).action,
            "first-observation",
        )
        # Each provider then matches its own recorded signer.
        self.assertEqual(
            self.record("example", "fdroid", CERT_B).action, "match"
        )
        self.assertEqual(
            self.record("example", "aurora-google-play", CERT_A).action,
            "match",
        )

    def test_same_signer_new_provider_is_recorded_as_match(self) -> None:
        self.record("example", "google-play", CERT_A)
        decision = self.record("example", "apkmirror", CERT_A)
        self.assertEqual(decision.action, "match-new-provider")

    def test_unknown_origin_seed_mismatch_does_not_stop(self) -> None:
        # Seeded from a pre-sidecar cache restore: origin unknown,
        # so a different signer from a concrete provider records
        # instead of stopping (it may be another distribution).
        self.record("example", "unknown", CERT_A)
        decision = self.record("example", "fdroid", CERT_B)
        self.assertEqual(decision.action, "first-observation")
        # From then on the concrete provider is change-checked.
        self.assertEqual(
            self.record("example", "fdroid", CERT_A).action, "change"
        )

    def test_corrupt_registry_fails_closed(self) -> None:
        self.registry.write_text("{not json")
        with self.assertRaises(ApkIdentityError):
            apk_identity.load_signer_registry(self.registry)

    def _validate(self, cert, *, pin=None):
        with (
            mock.patch.object(
                apk_identity, "verify_signer_present", return_value=(cert,)
            ),
            mock.patch.object(
                apk_identity,
                "verify_signing_cert",
                return_value=(pin,) if pin else (),
            ) as pin_check,
            mock.patch.object(
                apk_identity,
                "read_identity",
                return_value=ApkIdentity("com.example.app", "1.0", "100"),
            ),
            mock.patch.object(
                apk_identity,
                "inspect_japanese_resources",
                return_value=JapaneseResourceInspection(
                    JapaneseResourceStatus.PRESENT, "test"
                ),
            ),
        ):
            result = apk_identity.validate_identity(
                Path("app.apk"),
                "com.example.app",
                expected_signing_cert_sha256=pin,
                require_signer=True,
                signer_app_name="example",
                signer_provider="apkmirror",
                signer_registry_path=self.registry,
            )
            return result, pin_check

    def test_validate_identity_records_then_holds_on_change(self) -> None:
        self._validate(CERT_A)
        with self.assertRaises(ApkIdentityError) as raised:
            self._validate(CERT_B)
        self.assertEqual(raised.exception.code, "APK_SIGNER_MISMATCH")

    def test_validate_identity_pin_path_skips_registry(self) -> None:
        _result, pin_check = self._validate(CERT_A, pin=CERT_A)
        pin_check.assert_called_once()
        self.assertFalse(self.registry.exists())


class CacheSiblingTests(unittest.TestCase):
    PACKAGE = "tv.twitch.android.app"

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self._old_cache_dir = apk_cache.CACHE_DIR
        self._old_cwd = os.getcwd()
        apk_cache.CACHE_DIR = self.root / "cache"
        apk_cache._APP_HINTS.clear()
        apk_cache._LAST_RESTORED.clear()
        os.chdir(self.root)
        self.addCleanup(self._restore)

    def _restore(self) -> None:
        os.chdir(self._old_cwd)
        apk_cache.CACHE_DIR = self._old_cache_dir
        apk_cache._APP_HINTS.clear()
        apk_cache._LAST_RESTORED.clear()

    def _make_apk(self, name: str, payload: bytes) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", payload)
        return path

    def _stage_siblings(self) -> tuple[Path, Path]:
        phone = apk_cache.stage(
            self._make_apk("phone.apk", b"phone-build"),
            self.PACKAGE,
            "1.0",
            "apkmirror",
            arch="arm64-v8a",
            app_name="twitch",
            version_code="100",
        )
        tv = apk_cache.stage(
            self._make_apk("tv.apk", b"tv-build"),
            self.PACKAGE,
            "1.0",
            "apkmirror",
            arch="arm64-v8a",
            app_name="twitch-android-tv",
            version_code="200",
        )
        return phone, tv

    def test_v3_asset_name_carries_app_and_code(self) -> None:
        _phone, tv = self._stage_siblings()
        # Staging writes v5 since the GitHub-rename fix (v4's "~"
        # escape was rewritten on upload); the app/code identity
        # contract is unchanged.
        self.assertTrue(tv.name.startswith("baseapk-v5--"))
        self.assertEqual(
            apk_cache.parse_asset_identity(tv.name),
            {"app_name": "twitch-android-tv", "version_code": "200"},
        )
        parsed = apk_cache.parse_asset_name(tv.name)
        self.assertEqual(parsed[0], self.PACKAGE)
        self.assertEqual(parsed[1], "1.0")

    def test_restore_picks_the_requested_sibling(self) -> None:
        self._stage_siblings()
        tv = apk_cache.restore(
            self.PACKAGE, "1.0", "twitch-android-tv", arch="arm64-v8a"
        )
        self.assertIsNotNone(tv)
        with zipfile.ZipFile(tv) as archive:
            self.assertEqual(archive.read("AndroidManifest.xml"), b"tv-build")
        phone = apk_cache.restore(
            self.PACKAGE, "1.0", "twitch", arch="arm64-v8a"
        )
        with zipfile.ZipFile(phone) as archive:
            self.assertEqual(archive.read("AndroidManifest.xml"), b"phone-build")

    def test_restore_by_version_code(self) -> None:
        self._stage_siblings()
        restored = apk_cache.restore(
            self.PACKAGE,
            "1.0",
            "twitch",
            arch="arm64-v8a",
            version_code="200",
        )
        # Code 200 is the TV sibling even though the app says twitch:
        # the pinned code is the identity the caller asked for, and
        # the app-mismatched asset must not serve it either way.
        self.assertIsNone(restored)
        restored = apk_cache.restore(
            self.PACKAGE,
            "1.0",
            "twitch-android-tv",
            arch="arm64-v8a",
            version_code="200",
        )
        self.assertIsNotNone(restored)

    def test_legacy_ambiguous_asset_misses_for_shared_package(self) -> None:
        # A v2 asset has no app/code identity: for a shared package
        # it must miss (provider download proceeds), never guess.
        apk_cache.CACHE_DIR.mkdir(parents=True)
        source = self._make_apk("legacy.apk", b"legacy")
        import hashlib

        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        name = (
            apk_cache._asset_prefix(self.PACKAGE, "1.0")
            + digest
            + "--dp_apkmirror-arm64-v8a-generic-v1.apk"
        )
        (apk_cache.CACHE_DIR / name).write_bytes(source.read_bytes())
        self.assertIsNone(
            apk_cache.restore(
                self.PACKAGE, "1.0", "twitch-android-tv", arch="arm64-v8a"
            )
        )

    def test_evict_only_the_restored_sibling(self) -> None:
        phone, tv = self._stage_siblings()
        apk_cache.restore(
            self.PACKAGE, "1.0", "twitch-android-tv", arch="arm64-v8a"
        )
        removed = apk_cache.evict(self.PACKAGE, "1.0")
        self.assertEqual(removed, 1)
        self.assertTrue(phone.exists())
        self.assertFalse(tv.exists())

    def test_blind_evict_refuses_for_shared_package(self) -> None:
        phone, tv = self._stage_siblings()
        apk_cache._LAST_RESTORED.clear()
        self.assertEqual(apk_cache.evict(self.PACKAGE, "1.0"), 0)
        self.assertTrue(phone.exists())
        self.assertTrue(tv.exists())

    def test_stage_uses_restore_app_hint(self) -> None:
        # Existing call sites stage without an app name; the app
        # from this process's restore() request keys the asset.
        self.assertIsNone(
            apk_cache.restore(
                self.PACKAGE, "1.0", "twitch-android-tv", arch="arm64-v8a"
            )
        )
        staged = apk_cache.stage(
            self._make_apk("tv.apk", b"tv-build"),
            self.PACKAGE,
            "1.0",
            "apkmirror",
            arch="arm64-v8a",
        )
        self.assertEqual(
            apk_cache.parse_asset_identity(staged.name)["app_name"],
            "twitch-android-tv",
        )


class DifferentDistributionIdentityTests(unittest.TestCase):
    def _resolve(self, votes: dict[str, str]):
        modules = {
            provider: types.SimpleNamespace(
                resolve_candidate_identities=(
                    lambda package, candidates, code=code: [
                        VersionCandidate(name="1.0", code=code)
                    ]
                )
            )
            for provider, code in votes.items()
        }
        requested = VersionCandidate(name="1.0", raw="1.0 (2 patches)")
        with (
            mock.patch.object(providers, "MODULES", modules),
            mock.patch.object(
                providers, "IDENTITY_RESOLUTION_PRIORITY", tuple(votes)
            ),
        ):
            return providers.resolve_patch_candidates(
                "example", "com.example.app", [requested]
            )

    def test_fdroid_only_code_is_not_fixed(self) -> None:
        versioning.remember_version_code("com.example.app", "1.0", "111")
        resolved = self._resolve({"fdroid": "111"})
        self.assertIsNone(resolved[0].code)
        self.assertIsNotNone(resolved[0].raw)
        # The provisional code must not survive in the discovered
        # registry either, or the gate would re-fix it.
        self.assertIsNone(
            versioning.discovered_version_code("com.example.app", "1.0")
        )

    def test_same_distribution_vote_overrides_fdroid(self) -> None:
        resolved = self._resolve({"fdroid": "111", "apkmirror": "222"})
        self.assertEqual(resolved[0].code, "222")
        self.assertIsNone(resolved[0].raw)

    def test_two_different_distribution_agreeing_votes_verify(self) -> None:
        resolved = self._resolve({"fdroid": "111", "androidapksfree": "111"})
        self.assertEqual(resolved[0].code, "111")
        self.assertIsNone(resolved[0].raw)

    def test_same_distribution_only_still_verifies(self) -> None:
        resolved = self._resolve({"apkmirror": "222"})
        self.assertEqual(resolved[0].code, "222")
        self.assertIsNone(resolved[0].raw)


if __name__ == "__main__":
    unittest.main()
