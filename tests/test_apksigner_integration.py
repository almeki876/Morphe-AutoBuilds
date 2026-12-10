"""AO-SRC-08 / AO-X-04: exercise the real apksigner seam.

Every pre-existing SigningCertTests case mocks
``read_signing_certs``, so the actual apksigner invocation, the
``--print-certs`` digest parsing (colon-separated, real format), the
nonzero-exit path, the missing-tool path, and the split-container
extraction loop were unverified. These tests install a fake
``apksigner`` executable in a fake SDK build-tools directory and run
the real code against it.
"""

import contextlib
import os
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import apk_identity
from src.apk_identity import ApkIdentityError

CERT_A = "ab" * 32
CERT_B = "cd" * 32
CERT_STAMP = "ee" * 32

_FAKE_APKSIGNER = """#!/usr/bin/env python3
import sys

path = sys.argv[-1]
with open(path, "rb") as handle:
    data = handle.read()
if b"UNSIGNED" in data:
    print("DOES NOT VERIFY", file=sys.stderr)
    sys.exit(1)
digest = "%s"
if b"OTHER-CERT" in data:
    digest = "%s"
colon = ":".join(digest[i:i + 2] for i in range(0, 64, 2))
print("Signer #1 certificate SHA-256 digest: " + colon)
print("Signer #1 certificate SHA-1 digest: 00:11:22")
if b"CO-SIGNED" in data:
    other = ":".join("%s"[i:i + 2] for i in range(0, 64, 2))
    print("Signer #2 certificate SHA-256 digest: " + other)
# R7-B-11: real apksigner prints a Source Stamp signer line for
# stamped APKs; its digest must never enter the per-module signer set.
stamp = ":".join("%s"[i:i + 2] for i in range(0, 64, 2))
print("Source Stamp Signer certificate SHA-256 digest: " + stamp)
sys.exit(0)
""" % (CERT_A, CERT_B, CERT_B, CERT_STAMP)


class ApkSignerIntegrationTests(unittest.TestCase):
    def _install_fake_sdk(self, directory: str) -> Path:
        sdk = Path(directory) / "sdk"
        # RC7-02: the fixture must use the pinned build-tools version;
        # any other version directory is invisible to the resolver now.
        tools = sdk / "build-tools" / "36.0.0"
        tools.mkdir(parents=True)
        script = tools / "apksigner"
        script.write_text(_FAKE_APKSIGNER, encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return sdk

    @contextlib.contextmanager
    def _patched_env(self, sdk: Path):
        """Hermetic SDK environment.

        FB-03 fixed the root cause in product code:
        ``MORPHE_SDK_ROOTS`` is now an explicit override that, when
        set, is the ONLY source for ``apk_identity._sdk_roots()`` --
        the host's ANDROID_HOME / ANDROID_SDK_ROOT and the
        well-known default path are all ignored, so the fake/empty
        SDK is the only root by construction without stubbing the
        function.  The ANDROID_* vars are still set for any direct
        reader.  (Pre-FB-03 this helper had to stub ``_sdk_roots``
        because the function unconditionally appended
        ``/usr/local/lib/android/sdk``, which exists on GitHub
        runners and leaked the host SDK into
        ``test_missing_apksigner_is_an_identity_error`` --
        Repository Validation run 48451305285.  ``find_apksigner``
        never uses ``shutil.which``; the ``which`` patches in the
        tests below are pre-existing belt-and-braces, kept
        unchanged.)
        """
        with mock.patch.dict(
            os.environ,
            {
                "ANDROID_HOME": str(sdk),
                "ANDROID_SDK_ROOT": str(sdk),
                "MORPHE_SDK_ROOTS": str(sdk),
            },
        ):
            yield

    def test_real_digest_line_is_parsed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sdk = self._install_fake_sdk(directory)
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"signed-by-a")
            with self._patched_env(sdk), mock.patch(
                "src.apk_identity.shutil.which", return_value=None
            ):
                self.assertEqual(
                    apk_identity.read_signing_certs(apk), [{CERT_A}]
                )
                # And the full fail-closed gate accepts the right pin.
                apk_identity.verify_signing_cert(apk, CERT_A)

    def test_real_mismatch_and_unsigned_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sdk = self._install_fake_sdk(directory)
            other = Path(directory) / "other.apk"
            other.write_bytes(b"OTHER-CERT payload")
            unsigned = Path(directory) / "unsigned.apk"
            unsigned.write_bytes(b"UNSIGNED payload")
            with self._patched_env(sdk), mock.patch(
                "src.apk_identity.shutil.which", return_value=None
            ):
                with self.assertRaises(ApkIdentityError):
                    apk_identity.verify_signing_cert(other, CERT_A)
                with self.assertRaises(ApkIdentityError):
                    apk_identity.verify_signing_cert(unsigned, CERT_A)

    def test_split_container_extracts_and_checks_every_module(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sdk = self._install_fake_sdk(directory)
            container = Path(directory) / "bundle.apks"
            with zipfile.ZipFile(container, "w") as archive:
                archive.writestr("base.apk", b"signed-by-a")
                archive.writestr("split_config.arm64_v8a.apk", b"OTHER-CERT")
            with self._patched_env(sdk), mock.patch(
                "src.apk_identity.shutil.which", return_value=None
            ):
                certs = apk_identity.read_signing_certs(container)
                self.assertEqual(
                    sorted(certs, key=lambda s: sorted(s)),
                    [{CERT_A}, {CERT_B}],
                )
                # One module signed by someone else rejects the bundle.
                with self.assertRaises(ApkIdentityError):
                    apk_identity.verify_signing_cert(container, CERT_A)

    def test_source_stamp_digest_does_not_pollute_signer_set(self) -> None:
        # R7-B-11: the fake apksigner always prints a Source Stamp
        # signer line; the signer set must hold only the APK signer.
        with tempfile.TemporaryDirectory() as directory:
            sdk = self._install_fake_sdk(directory)
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"signed-by-a")
            with self._patched_env(sdk), mock.patch(
                "src.apk_identity.shutil.which", return_value=None
            ):
                self.assertEqual(
                    apk_identity.read_signing_certs(apk), [{CERT_A}]
                )
                # The stamp digest is not a signer: pinning it fails.
                with self.assertRaises(ApkIdentityError):
                    apk_identity.verify_signing_cert(apk, CERT_STAMP)
                # And the pinned signer still passes with the stamp
                # line present.
                apk_identity.verify_signing_cert(apk, CERT_A)

    def test_co_signed_module_is_rejected(self) -> None:
        # R7-B-11: a module signed by the pinned signer plus an extra
        # signer fails the exact-set match.
        with tempfile.TemporaryDirectory() as directory:
            sdk = self._install_fake_sdk(directory)
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"CO-SIGNED payload")
            with self._patched_env(sdk), mock.patch(
                "src.apk_identity.shutil.which", return_value=None
            ):
                self.assertEqual(
                    apk_identity.read_signing_certs(apk),
                    [{CERT_A, CERT_B}],
                )
                with self.assertRaises(ApkIdentityError) as ctx:
                    apk_identity.verify_signing_cert(apk, CERT_A)
        self.assertEqual(ctx.exception.code, "APK_SIGNER_MISMATCH")

    def test_missing_apksigner_is_an_identity_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            empty_sdk = Path(directory) / "empty-sdk"
            empty_sdk.mkdir()
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"signed-by-a")
            with self._patched_env(empty_sdk), mock.patch(
                "src.apk_identity.shutil.which", return_value=None
            ):
                # R9-X / HQ-HERM / FB-03: _patched_env sets
                # MORPHE_SDK_ROOTS to the empty SDK, the only root
                # by construction, so the pinned lookup fails closed
                # — a real SDK on the host (env vars or the
                # well-known default path) cannot leak in and supply
                # a working apksigner.
                with self.assertRaisesRegex(
                    ApkIdentityError, "apksigner was not found"
                ):
                    apk_identity.read_signing_certs(apk)


if __name__ == "__main__":
    unittest.main()
