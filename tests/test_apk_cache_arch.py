"""Arch keying for the base-APK cache (src/apk_cache.py).

The cache key used to be only (package, version): an armeabi-v7a
download staged for one target could be restored for an arm64 build.
Staging now encodes the arch in the delivery profile, and restore
skips assets keyed for a different specific arch. Assets staged before
arch keying carry no arch segment and, per RC-C C-A9, are NOT usable
for a specific-arch target (they remain usable when no arch is
requested).
"""

import tempfile
import unittest
import zipfile
from pathlib import Path

from src import apk_cache


def _write_asset(
    directory: Path, profile: str, libs: tuple[str, ...] = ()
) -> Path:
    # RC-D E3: fixtures are production-shaped — a real provider APK
    # carries native libraries under lib/<abi>/, and the arch claim of
    # a cache asset lives in those entries, not just in the filename.
    raw = directory / "raw.apk"
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        archive.writestr("classes.dex", b"dex")
        archive.writestr("resources.arsc", b"resources")
        for lib in libs:
            archive.writestr(lib, b"\x7fELF fake shared object")
    digest = apk_cache._sha256(raw)
    name = (
        f"{apk_cache._asset_prefix('com.example.app', '1.0')}"
        f"{digest}--dp_{profile}.apk"
    )
    path = directory / name
    raw.replace(path)
    return path


class DeliveryProfileArchTests(unittest.TestCase):
    def test_no_arch_keeps_legacy_profile(self) -> None:
        self.assertEqual(
            apk_cache.delivery_profile("apkpure"), "apkpure-generic-v1"
        )
        self.assertEqual(
            apk_cache.delivery_profile("apkpure", "universal"),
            "apkpure-generic-v1",
        )

    def test_specific_arch_is_encoded(self) -> None:
        profile = apk_cache.delivery_profile("apkpure", "arm64-v8a")
        self.assertIn("arm64-v8a", profile)
        self.assertEqual(apk_cache._profile_arch(profile), "arm64-v8a")
        self.assertIsNone(apk_cache._profile_arch("apkpure-generic-v1"))


class UsableCandidateArchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def test_matching_arch_is_usable(self) -> None:
        path = _write_asset(
            self.directory,
            apk_cache.delivery_profile("apkpure", "arm64-v8a"),
            libs=("lib/arm64-v8a/libexample.so",),
        )
        self.assertTrue(
            apk_cache._usable_candidate(
                path, require_japanese=False, arch="arm64-v8a"
            )
        )

    def test_mismatched_arch_is_skipped(self) -> None:
        path = _write_asset(
            self.directory,
            apk_cache.delivery_profile("apkpure", "arm64-v8a"),
            libs=("lib/arm64-v8a/libexample.so",),
        )
        self.assertFalse(
            apk_cache._usable_candidate(
                path, require_japanese=False, arch="armeabi-v7a"
            )
        )

    def test_arch_unknown_asset_without_libs_is_not_usable_for_specific_target(self) -> None:
        # R7-D-8: the legacy fixture below carries arm64 libs, so the
        # payload-ABI check rejects it even if the arch-unknown
        # fail-closed branch is removed (mutation M11 went
        # undetected).  An arch-unknown asset with NO native libs has
        # no payload evidence either way — only the fail-closed
        # branch itself can reject it for a specific-arch request.
        path = _write_asset(
            self.directory,
            apk_cache.delivery_profile("apkpure"),
            libs=(),
        )
        self.assertFalse(
            apk_cache._usable_candidate(
                path, require_japanese=False, arch="armeabi-v7a"
            )
        )
        self.assertTrue(
            apk_cache._usable_candidate(path, require_japanese=False)
        )

    def test_legacy_asset_without_arch_is_not_usable_for_specific_target(self) -> None:
        # RC-C C-A9 (supersedes the AO-X-17 deferral): an arch-unknown
        # legacy asset must not serve a specific-arch request — the ABI
        # gate cannot prove it matches. It remains usable when no
        # specific arch is requested.
        path = _write_asset(
            self.directory,
            apk_cache.delivery_profile("apkpure"),
            libs=("lib/arm64-v8a/libexample.so",),
        )
        self.assertFalse(
            apk_cache._usable_candidate(
                path, require_japanese=False, arch="armeabi-v7a"
            )
        )
        self.assertTrue(
            apk_cache._usable_candidate(path, require_japanese=False, arch=None)
        )

    def test_universal_request_accepts_specific_arch_asset(self) -> None:
        path = _write_asset(
            self.directory,
            apk_cache.delivery_profile("apkpure", "arm64-v8a"),
            libs=("lib/arm64-v8a/libexample.so",),
        )
        self.assertTrue(
            apk_cache._usable_candidate(
                path, require_japanese=False, arch="universal"
            )
        )


class PayloadAbiTests(unittest.TestCase):
    """RC-D E3: the arch claim must be checked against the payload.

    Production's _usable_candidate/validate_asset derive the staged
    arch ONLY from the delivery-profile segment of the asset NAME
    (apk_cache._profile_arch); neither function ever opens the archive
    to inspect lib/<abi>/ entries (validate_asset checks zip shape,
    manifest presence and the name-embedded SHA-256 only).
    """

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def test_matching_payload_libs_are_usable(self) -> None:
        path = _write_asset(
            self.directory,
            apk_cache.delivery_profile("apkpure", "arm64-v8a"),
            libs=(
                "lib/arm64-v8a/libexample.so",
                "lib/arm64-v8a/libother.so",
            ),
        )
        self.assertTrue(apk_cache.validate_asset(path, require_japanese=False))
        self.assertTrue(
            apk_cache._usable_candidate(
                path, require_japanese=False, arch="arm64-v8a"
            )
        )

    def test_mislabeled_payload_must_not_be_an_arm64_cache_hit(self) -> None:
        # DEFECT (handoff RC-D E3): the asset NAME claims arm64-v8a
        # (profile segment) but the payload's only native libraries
        # are armeabi-v7a. Production restores this as an arm64-v8a
        # cache hit because the payload ABI is never inspected; the
        # wrong-arch bytes are only caught much later by run_build's
        # separate ABI gate, after the cache has reported a hit and
        # the provider fallthrough ordering has been disturbed.
        # Correct contract: a candidate whose payload libs contradict
        # its claimed arch is not usable for that arch.
        path = _write_asset(
            self.directory,
            apk_cache.delivery_profile("apkpure", "arm64-v8a"),
            libs=("lib/armeabi-v7a/libexample.so",),
        )
        self.assertFalse(
            apk_cache._usable_candidate(
                path, require_japanese=False, arch="arm64-v8a"
            )
        )


if __name__ == "__main__":
    unittest.main()
