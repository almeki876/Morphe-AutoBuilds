import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import apk_identity
from src.apk_identity import (
    ApkIdentity,
    ApkIdentityError,
    parse_badging,
    read_identity,
    read_signing_certs,
    validate_identity,
    verify_signing_cert,
)
from src.apk_language import (
    JapaneseResourceInspection,
    JapaneseResourceStatus,
)
from src.versioning import VersionCandidate, parse_candidate


class ApkIdentityTests(unittest.TestCase):
    @mock.patch(
        "src.apk_identity.inspect_japanese_resources",
        return_value=JapaneseResourceInspection(
            JapaneseResourceStatus.UNVERIFIED,
            "aapt/aapt2 unavailable",
        ),
    )
    @mock.patch("src.apk_identity.read_identity")
    def test_unverified_japanese_recorded_not_gated(
        self, read_identity_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        # 2026-12-10 legislative ruling: the Japanese-resources
        # requirement is abolished (target apps all carry Japanese).
        # UNVERIFIED is recorded on the identity and logged as a
        # warning; it never rejects.
        read_identity_mock.return_value = ApkIdentity(
            "com.example.app", "1.2.3", "123", app_label="Example"
        )
        with self.assertLogs(level="WARNING") as logs:
            result = validate_identity(Path("app.apk"), "com.example.app")
        self.assertEqual(result.version_name, "1.2.3")
        # The badging label must survive validation: fixed-label
        # gates compare against it (dropping it failed every
        # Gboard leg in build 51931972316, 2026-12-26).
        self.assertEqual(result.app_label, "Example")
        self.assertEqual(result.japanese_resources, "unverified")
        self.assertIn("Japanese resources: unverified", "\n".join(logs.output))

    def test_parse_badging(self) -> None:
        identity = parse_badging(
            "package: name='com.example.app' versionCode='123' versionName='1.2.3' platformBuildVersionName=''\n"
        )
        self.assertEqual(identity, ApkIdentity("com.example.app", "1.2.3", "123"))

    def test_parse_badging_app_label_and_provider_authorities(self) -> None:
        identity = parse_badging(
            "package: name='com.akshaykadam.pixelboard' versionCode='1' "
            "versionName='18.8.3'\n"
            "application-label:'PixelBoard'\n"
            "application-label-ja:'PixelBoard'\n"
        )
        self.assertEqual(identity.app_label, "PixelBoard")
        # Badging variants carrying the same label when the plain
        # application-label: line is absent or empty. A label no
        # line carries stays empty (never a verified blank).
        package_line = (
            "package: name='com.akshaykadam.pixelboard' "
            "versionCode='1' versionName='18.8.3'\n"
        )
        variants = {
            "locale only": "application-label-ja:'PixelBoard'\n",
            "empty default, locale value": (
                "application-label:''\n"
                "application-label-en:'PixelBoard'\n"
            ),
            "japanese preferred over other locales": (
                "application-label-fr:'Autre'\n"
                "application-label-ja:'PixelBoard'\n"
            ),
            "application summary line": (
                "application: label='PixelBoard' icon='res/icon.png'\n"
            ),
            "no label anywhere": "uses-permission: name='x'\n",
            "empty everywhere": (
                "application-label:''\n"
                "application: label='' icon='res/icon.png'\n"
            ),
        }
        expected_labels = {
            "locale only": "PixelBoard",
            "empty default, locale value": "PixelBoard",
            "japanese preferred over other locales": "PixelBoard",
            "application summary line": "PixelBoard",
            "no label anywhere": "",
            "empty everywhere": "",
        }
        for name, badging in variants.items():
            with self.subTest(variant=name):
                self.assertEqual(
                    parse_badging(package_line + badging).app_label,
                    expected_labels[name],
                )
        authorities = apk_identity.parse_provider_authorities(
            'A: android:authorities(0x01010018)='
            '"com.akshaykadam.pixelboard.fileprovider;'
            'com.akshaykadam.pixelboard.search" (Raw: "...")\n'
            'A: android:authorities(0x01010018)='
            '"com.akshaykadam.pixelboard.fileprovider" (Raw: "...")\n'
        )
        self.assertEqual(
            authorities,
            (
                "com.akshaykadam.pixelboard.fileprovider",
                "com.akshaykadam.pixelboard.search",
            ),
        )

    @mock.patch("src.apk_identity._read_plain_apk_identity")
    @mock.patch("src.apk_identity.find_aapt", return_value="aapt")
    def test_reads_base_apk_first_from_split_container(self, find_aapt: mock.Mock, read_plain: mock.Mock) -> None:
        expected = ApkIdentity("com.example.app", "1.2.3", "123")
        read_plain.return_value = expected
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.apkm"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("split_config.en.apk", b"language")
                archive.writestr("base.apk", b"base")
            self.assertEqual(read_identity(path), expected)
        first_path = read_plain.call_args_list[0].args[0]
        self.assertEqual(first_path.name, "candidate-0.apk")
        self.assertEqual(read_plain.call_count, 2)
        find_aapt.assert_called_once_with()

    @mock.patch(
        "src.apk_identity.inspect_japanese_resources",
        return_value=JapaneseResourceInspection(
            JapaneseResourceStatus.PRESENT, "values-ja present"
        ),
    )
    @mock.patch("src.apk_identity.read_identity")
    def test_accepts_matching_package_and_version(self, read_identity_mock: mock.Mock, _ja: mock.Mock) -> None:
        read_identity_mock.return_value = ApkIdentity("com.example.app", "1.2.3", "123")
        result = validate_identity(Path("app.apk"), "com.example.app", VersionCandidate(name="1.2.3", code="123"))
        self.assertEqual(result.version_name, "1.2.3")

    @mock.patch(
        "src.apk_identity.inspect_japanese_resources",
        return_value=JapaneseResourceInspection(
            JapaneseResourceStatus.PRESENT, "values-ja present"
        ),
    )
    @mock.patch("src.apk_identity.read_identity")
    def test_accepts_numeric_patch_cli_value_as_version_name(self, read_identity_mock: mock.Mock, _ja: mock.Mock) -> None:
        read_identity_mock.return_value = ApkIdentity("com.urbandroid.sleep", "20260616", "231112")
        candidate = parse_candidate("20260616")
        self.assertIsNotNone(candidate)
        result = validate_identity(Path("app.apk"), "com.urbandroid.sleep", candidate)
        self.assertEqual(result.version_name, "20260616")

    @mock.patch(
        "src.apk_identity.inspect_japanese_resources",
        return_value=JapaneseResourceInspection(
            JapaneseResourceStatus.PRESENT, "values-ja present"
        ),
    )
    @mock.patch("src.apk_identity.read_identity")
    def test_accepts_patch_cli_display_code_when_exact_version_name_matches(self, read_identity_mock: mock.Mock, _ja: mock.Mock) -> None:
        read_identity_mock.return_value = ApkIdentity("com.google.android.apps.magazines", "5.161.0.931240252", "2022244226")
        candidate = parse_candidate("931240252 (5.161.0.931240252)")
        self.assertIsNotNone(candidate)
        result = validate_identity(Path("app.apk"), "com.google.android.apps.magazines", candidate)
        self.assertEqual(result.version_code, "2022244226")

    @mock.patch(
        "src.apk_identity.inspect_japanese_resources",
        return_value=JapaneseResourceInspection(
            JapaneseResourceStatus.PRESENT, "values-ja present"
        ),
    )
    @mock.patch("src.apk_identity.read_identity")
    def test_accepts_second_observed_patch_cli_code_mismatch(self, read_identity_mock: mock.Mock, _ja: mock.Mock) -> None:
        read_identity_mock.return_value = ApkIdentity("com.intsig.camscanner", "7.22.5.2607250000", "72252")
        candidate = parse_candidate("2607250000 (7.22.5.2607250000)")
        self.assertIsNotNone(candidate)
        result = validate_identity(Path("app.apk"), "com.intsig.camscanner", candidate)
        self.assertEqual(result.version_code, "72252")

    @mock.patch("src.apk_identity.read_identity")
    def test_rejects_package_mismatch(self, read_identity_mock: mock.Mock) -> None:
        read_identity_mock.return_value = ApkIdentity("com.other.app", "1.2.3", "123")
        with self.assertRaisesRegex(ApkIdentityError, "package mismatch"):
            validate_identity(Path("app.apk"), "com.example.app")

    @mock.patch("src.apk_identity.read_identity")
    def test_rejects_version_name_mismatch(self, read_identity_mock: mock.Mock) -> None:
        read_identity_mock.return_value = ApkIdentity("com.example.app", "9.9.9", "999")
        with self.assertRaisesRegex(ApkIdentityError, "version mismatch"):
            validate_identity(Path("app.apk"), "com.example.app", VersionCandidate(name="1.2.3"))

    @mock.patch("src.apk_identity.read_identity")
    def test_rejects_version_code_mismatch_when_known(self, read_identity_mock: mock.Mock) -> None:
        read_identity_mock.return_value = ApkIdentity("com.example.app", "1.2.3", "999")
        with self.assertRaisesRegex(ApkIdentityError, "version mismatch"):
            validate_identity(Path("app.apk"), "com.example.app", VersionCandidate(name="1.2.3", code="123"))

    @mock.patch(
        "src.apk_identity.inspect_japanese_resources",
        return_value=JapaneseResourceInspection(
            JapaneseResourceStatus.ABSENT,
            "aapt completed but no Japanese resource configuration was found",
        ),
    )
    @mock.patch("src.apk_identity.read_identity")
    def test_provider_chain_can_accept_missing_japanese(
        self, read_identity_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        read_identity_mock.return_value = ApkIdentity(
            "com.example.app", "1.2.3", "123"
        )
        result = validate_identity(
            Path("app.apk"),
            "com.example.app",
            VersionCandidate(name="1.2.3", code="123"),
        )
        self.assertEqual(result.version_name, "1.2.3")
        self.assertEqual(result.japanese_resources, "absent")


class JapaneseAbsentPolicyTests(unittest.TestCase):
    """The ABSENT branch of validate_identity, all paths.

    Since the 2026-12-10 legislative ruling abolished the
    Japanese-resources requirement, ABSENT is recorded on the
    identity and never rejects, for plain APKs and containers alike.
    """

    def _validate(self, path: Path, **kwargs):
        with mock.patch(
            "src.apk_identity.inspect_japanese_resources",
            return_value=JapaneseResourceInspection(
                JapaneseResourceStatus.ABSENT,
                "no Japanese resource configuration was found",
            ),
        ), mock.patch("src.apk_identity.read_identity") as read_identity_mock:
            read_identity_mock.return_value = ApkIdentity(
                "com.example.app", "1.2.3", "123"
            )
            return validate_identity(path, "com.example.app", **kwargs)

    def test_absent_japanese_recorded_not_rejected_for_plain_apk(self) -> None:
        result = self._validate(Path("app.apk"))
        self.assertEqual(result.version_name, "1.2.3")
        self.assertEqual(result.japanese_resources, "absent")

    def test_absent_japanese_recorded_not_rejected_for_split_container(
        self,
    ) -> None:
        # The container inspection examines every nested module; ABSENT
        # is recorded on the identity just like for a plain APK.
        result = self._validate(Path("bundle.apks"))
        self.assertEqual(result.version_name, "1.2.3")
        self.assertEqual(result.japanese_resources, "absent")

    def test_present_japanese_accepted_by_default(self) -> None:
        with mock.patch(
            "src.apk_identity.inspect_japanese_resources",
            return_value=JapaneseResourceInspection(
                JapaneseResourceStatus.PRESENT, "values-ja present"
            ),
        ), mock.patch("src.apk_identity.read_identity") as read_identity_mock:
            read_identity_mock.return_value = ApkIdentity(
                "com.example.app", "1.2.3", "123"
            )
            result = validate_identity(Path("app.apk"), "com.example.app")
        self.assertEqual(result.japanese_resources, "present")


class SigningCertTests(unittest.TestCase):
    CERT = "ab" * 32
    OTHER = "cd" * 32

    def test_matching_cert_passes(self) -> None:
        with mock.patch(
            "src.apk_identity.read_signing_certs",
            return_value=[{self.CERT}],
        ):
            verify_signing_cert(Path("app.apk"), self.CERT)

    def test_colon_separated_pin_is_normalized(self) -> None:
        pin = ":".join(self.CERT[i : i + 2] for i in range(0, 64, 2))
        with mock.patch(
            "src.apk_identity.read_signing_certs",
            return_value=[{self.CERT}],
        ):
            verify_signing_cert(Path("app.apk"), pin)

    def test_mismatched_cert_fails_closed(self) -> None:
        with mock.patch(
            "src.apk_identity.read_signing_certs",
            return_value=[{self.OTHER}],
        ):
            with self.assertRaises(ApkIdentityError):
                verify_signing_cert(Path("app.apk"), self.CERT)

    def test_every_module_must_carry_the_cert(self) -> None:
        # Split container: one module signed by someone else rejects
        # the whole download.
        with mock.patch(
            "src.apk_identity.read_signing_certs",
            return_value=[{self.CERT}, {self.OTHER}],
        ):
            with self.assertRaises(ApkIdentityError):
                verify_signing_cert(Path("bundle.apks"), self.CERT)

    def test_co_signed_module_is_rejected(self) -> None:
        # R7-B-11: the signer set must match the pin EXACTLY. A module
        # co-signed by the pinned signer plus an unknown signer is a
        # different signing identity, not the pinned one.
        with mock.patch(
            "src.apk_identity.read_signing_certs",
            return_value=[{self.CERT, self.OTHER}],
        ):
            with self.assertRaises(ApkIdentityError) as ctx:
                verify_signing_cert(Path("app.apk"), self.CERT)
        self.assertEqual(ctx.exception.code, "APK_SIGNER_MISMATCH")

    def test_co_signed_module_in_container_is_rejected(self) -> None:
        # R7-B-11: the exact-set rule applies per module, so one
        # co-signed module rejects the whole container even when every
        # other module is singly pinned.
        with mock.patch(
            "src.apk_identity.read_signing_certs",
            return_value=[{self.CERT}, {self.CERT, self.OTHER}],
        ):
            with self.assertRaises(ApkIdentityError):
                verify_signing_cert(Path("bundle.apks"), self.CERT)

    def test_malformed_pin_fails_closed(self) -> None:
        with self.assertRaises(ApkIdentityError):
            verify_signing_cert(Path("app.apk"), "not-a-digest")

    def test_unsigned_module_fails_closed(self) -> None:
        with mock.patch(
            "src.apk_identity.read_signing_certs", return_value=[set()]
        ):
            with self.assertRaises(ApkIdentityError):
                verify_signing_cert(Path("app.apk"), self.CERT)

    @mock.patch(
        "src.apk_identity.inspect_japanese_resources",
        return_value=JapaneseResourceInspection(
            JapaneseResourceStatus.PRESENT, "values-ja present"
        ),
    )
    @mock.patch("src.apk_identity.read_identity")
    def test_validate_identity_enforces_cert_pin(
        self, read_identity_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        read_identity_mock.return_value = ApkIdentity(
            "com.example.app", "1.2.3", "123"
        )
        with mock.patch(
            "src.apk_identity.read_signing_certs",
            return_value=[{self.OTHER}],
        ):
            with self.assertRaises(ApkIdentityError):
                validate_identity(
                    Path("app.apk"),
                    "com.example.app",
                    expected_signing_cert_sha256=self.CERT,
                )


class ApkSignerPrintCertsParsingTests(unittest.TestCase):
    """RC-D E5: recorded `apksigner verify --print-certs` output fed
    through the REAL parsing path (read_signing_certs ->
    _certs_from_apksigner -> _signer_certs_from_apksigner_output).

    The pre-existing SigningCertTests mock read_signing_certs itself,
    so the parser was only exercised on files that do not exist.
    Here only the subprocess invocation and the apksigner location
    are mocked; the file is real and the output below is recorded in
    the genuine apksigner format (Signer #N blocks, SHA-256/SHA-1/MD5
    digest lines, colon-separated UPPERCASE hex).

    R7-B-11: the recorded output also covers the Source Stamp signer
    lines, which real apksigner emits alongside the signer lines
    (``Source Stamp Signer certificate ...`` on build-tools 36.0.0,
    ``Source Stamp Signer: certificate ...`` on 37.0.0, where the
    signers themselves are ``V2 Signer:`` / ``V3.0 Signer:`` lines).
    The stamp digest must never enter the per-module signer set.
    tests/test_apksigner_integration.py covers the complementary
    fake-executable seam.
    """

    SHA256_A = "aa" * 32
    SHA256_B = "bb" * 32
    SHA256_STAMP = "ee" * 32
    SHA1_A = "11" * 20
    SHA1_B = "22" * 20

    @staticmethod
    def _colon(hex_digest: str) -> str:
        return ":".join(
            hex_digest[i : i + 2] for i in range(0, len(hex_digest), 2)
        ).upper()

    @property
    def recorded_output(self) -> str:
        return "\n".join(
            [
                "Signer #1 certificate DN: CN=Example Publisher, O=Example Inc",
                f"Signer #1 certificate SHA-256 digest: {self._colon(self.SHA256_A)}",
                f"Signer #1 certificate SHA-1 digest: {self._colon(self.SHA1_A)}",
                "Signer #1 certificate MD5 digest: 00:11:22:33:44:55:66:77",
                "Signer #2 certificate DN: CN=Example Publisher, O=Example Inc",
                f"Signer #2 certificate SHA-256 digest: {self._colon(self.SHA256_B)}",
                f"Signer #2 certificate SHA-1 digest: {self._colon(self.SHA1_B)}",
                "Signer #2 certificate MD5 digest: 88:99:AA:BB:CC:DD:EE:FF",
                "",
            ]
        )

    def _read_with_fake_apksigner(self, result, path: Path):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return result

        with mock.patch.object(
            apk_identity, "find_apksigner", return_value="/sdk/build-tools/apksigner"
        ), mock.patch.object(apk_identity.subprocess, "run", fake_run):
            return read_signing_certs(path), calls

    def test_multi_signer_sha256_digests_are_captured_normalized(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"real file, parsed for real")
            result = mock.Mock(
                returncode=0, stdout=self.recorded_output, stderr=""
            )
            cert_sets, calls = self._read_with_fake_apksigner(result, apk)

        # One APK -> one set; BOTH signers' SHA-256 digests present,
        # normalized to lowercase hex without colons.
        self.assertEqual(cert_sets, [{self.SHA256_A, self.SHA256_B}])
        # SHA-1 (and MD5) digests must NOT be captured as cert pins.
        captured = cert_sets[0]
        self.assertNotIn(self.SHA1_A, captured)
        self.assertNotIn(self.SHA1_B, captured)
        self.assertTrue(all(len(digest) == 64 for digest in captured))
        # The real invocation shape.
        self.assertEqual(
            calls,
            [["/sdk/build-tools/apksigner", "verify", "--print-certs", str(apk)]],
        )

    def test_nonzero_apksigner_exit_is_an_identity_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"unsigned")
            result = mock.Mock(
                returncode=1,
                stdout="",
                stderr="DOES NOT VERIFY\nERROR: Missing META-INF/MANIFEST.MF",
            )
            with mock.patch.object(
                apk_identity,
                "find_apksigner",
                return_value="/sdk/build-tools/apksigner",
            ), mock.patch.object(
                apk_identity.subprocess,
                "run",
                return_value=result,
            ):
                with self.assertRaisesRegex(
                    ApkIdentityError,
                    "apksigner could not verify.*DOES NOT VERIFY",
                ):
                    read_signing_certs(apk)

    def _verify_with_fake_apksigner(self, result, path: Path, pin: str):
        with mock.patch.object(
            apk_identity, "find_apksigner", return_value="/sdk/build-tools/apksigner"
        ), mock.patch.object(apk_identity.subprocess, "run", return_value=result):
            return verify_signing_cert(path, pin)

    def test_source_stamp_digest_is_excluded_36_shape(self) -> None:
        # R7-B-11: build-tools 36.0.0 spells the stamp
        # ``Source Stamp Signer certificate SHA-256 digest:``. Its
        # digest must not pollute the signer set.
        output = "\n".join(
            [
                "Signer #1 certificate DN: CN=Example Publisher, O=Example Inc",
                f"Signer #1 certificate SHA-256 digest: {self._colon(self.SHA256_A)}",
                f"Signer #1 certificate SHA-1 digest: {self._colon(self.SHA1_A)}",
                "Source Stamp Signer certificate DN: CN=Android, OU=Android, O=Google Inc.",
                f"Source Stamp Signer certificate SHA-256 digest: {self._colon(self.SHA256_STAMP)}",
                f"Source Stamp Signer certificate SHA-1 digest: {self._colon(self.SHA1_B)}",
                "",
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"real file, parsed for real")
            result = mock.Mock(returncode=0, stdout=output, stderr="")
            cert_sets, _calls = self._read_with_fake_apksigner(result, apk)
        self.assertEqual(cert_sets, [{self.SHA256_A}])
        self.assertNotIn(self.SHA256_STAMP, cert_sets[0])

    def test_source_stamp_digest_is_excluded_37_shape(self) -> None:
        # R7-B-11: build-tools 37.0.0 spells the signers ``V3.0
        # Signer: certificate ...`` and the stamp
        # ``Source Stamp Signer: certificate ...`` (colon after
        # Signer). Both spellings are recorded verbatim from real
        # apksigner runs against a stamped APK.
        output = "\n".join(
            [
                "V3.0 Signer: certificate DN: CN=Example Publisher, O=Example Inc",
                f"V3.0 Signer: certificate SHA-256 digest: {self.SHA256_A}",
                f"V3.0 Signer: certificate SHA-1 digest: {self.SHA1_A}",
                "Source Stamp Signer: certificate DN: CN=Android, OU=Android, O=Google Inc.",
                f"Source Stamp Signer: certificate SHA-256 digest: {self.SHA256_STAMP}",
                f"Source Stamp Signer: certificate SHA-1 digest: {self.SHA1_B}",
                "",
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"real file, parsed for real")
            result = mock.Mock(returncode=0, stdout=output, stderr="")
            cert_sets, _calls = self._read_with_fake_apksigner(result, apk)
        self.assertEqual(cert_sets, [{self.SHA256_A}])
        self.assertNotIn(self.SHA256_STAMP, cert_sets[0])

    def test_source_stamp_for_other_cert_does_not_pass_or_fail_pin(self) -> None:
        # R7-B-11: a stamp digest equal to nothing pinned must neither
        # satisfy the pin (it is not a signer) nor reject a correctly
        # signed module (it is not in the signer set at all).
        output = "\n".join(
            [
                "Signer #1 certificate DN: CN=Example Publisher, O=Example Inc",
                f"Signer #1 certificate SHA-256 digest: {self._colon(self.SHA256_A)}",
                "Source Stamp Signer certificate DN: CN=Android, OU=Android, O=Google Inc.",
                f"Source Stamp Signer certificate SHA-256 digest: {self._colon(self.SHA256_STAMP)}",
                "",
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"real file, parsed for real")
            result = mock.Mock(returncode=0, stdout=output, stderr="")
            # The pinned signer passes even though the stamp carries a
            # different digest.
            self._verify_with_fake_apksigner(result, apk, self.SHA256_A)
            # And the stamp digest itself is not a signer: pinning it
            # must fail, not pass on the back of the stamp line.
            with self.assertRaises(ApkIdentityError):
                self._verify_with_fake_apksigner(result, apk, self.SHA256_STAMP)

    def test_co_signed_module_rejected_via_recorded_output(self) -> None:
        # R7-B-11: two Signer lines (pinned + extra) plus a stamp line
        # is a co-signed module; the exact-set rule rejects it even
        # though the pinned signer is present.
        output = "\n".join(
            [
                "Signer #1 certificate DN: CN=Example Publisher, O=Example Inc",
                f"Signer #1 certificate SHA-256 digest: {self._colon(self.SHA256_A)}",
                "Signer #2 certificate DN: CN=Other Publisher, O=Other Inc",
                f"Signer #2 certificate SHA-256 digest: {self._colon(self.SHA256_B)}",
                "Source Stamp Signer certificate DN: CN=Android, OU=Android, O=Google Inc.",
                f"Source Stamp Signer certificate SHA-256 digest: {self._colon(self.SHA256_STAMP)}",
                "",
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "app.apk"
            apk.write_bytes(b"real file, parsed for real")
            result = mock.Mock(returncode=0, stdout=output, stderr="")
            cert_sets, _calls = self._read_with_fake_apksigner(result, apk)
            self.assertEqual(cert_sets, [{self.SHA256_A, self.SHA256_B}])
            self.assertNotIn(self.SHA256_STAMP, cert_sets[0])
            with self.assertRaises(ApkIdentityError) as ctx:
                self._verify_with_fake_apksigner(result, apk, self.SHA256_A)
        self.assertEqual(ctx.exception.code, "APK_SIGNER_MISMATCH")


if __name__ == "__main__":
    unittest.main()


class DeclaredOutputIdentityTests(unittest.TestCase):
    """Patched-output gate accepts only declared package/code rewrites."""

    def _validate(self, identity, **kwargs):
        with mock.patch(
            "src.apk_identity.read_identity", return_value=identity
        ), mock.patch(
            "src.apk_identity.inspect_japanese_resources",
            return_value=JapaneseResourceInspection(
                JapaneseResourceStatus.UNVERIFIED, "test"
            ),
        ):
            return validate_identity(
                Path("app.apk"),
                "com.google.android.youtube",
                VersionCandidate(name="20.51.39", code="123"),
                **kwargs,
            )

    def test_declared_package_rename_accepted(self) -> None:
        result = self._validate(
            ApkIdentity("bill.youtube", "20.51.39", "123"),
            allowed_package_names={"bill.youtube"},
        )
        self.assertEqual(result.package_name, "bill.youtube")

    def test_undeclared_package_rename_rejected(self) -> None:
        with self.assertRaises(ApkIdentityError):
            self._validate(
                ApkIdentity("evil.youtube", "20.51.39", "123"),
                allowed_package_names={"bill.youtube"},
            )

    def test_declared_version_code_accepted_with_gated_name(self) -> None:
        result = self._validate(
            ApkIdentity("bill.youtube", "20.51.39", "2147483647"),
            allowed_package_names={"bill.youtube"},
            allowed_version_codes={"2147483647"},
        )
        self.assertEqual(result.version_code, "2147483647")

    def test_gboard_jason_default_rename_declared(self) -> None:
        from src.__main__ import PatchConfig, _declared_output_identity

        packages, codes = _declared_output_identity(
            "com.google.android.inputmethod.latin",
            "jason",
            PatchConfig(app_name="gboard", source="jason"),
        )
        self.assertEqual(
            packages,
            {"dev.jason.com.google.android.inputmethod.latin"},
        )
        # versionCode floor of the renamed package is declared too.
        self.assertEqual(codes, {"176125038"})

    def test_google_news_docbt_default_rename_declared(self) -> None:
        from src.__main__ import PatchConfig, _declared_output_identity

        packages, codes = _declared_output_identity(
            "com.google.android.apps.magazines",
            "docbt",
            PatchConfig(app_name="google-news", source="docbt"),
        )
        self.assertEqual(
            packages, {"com.google.android.apps.magazines.morphe"}
        )
        self.assertEqual(codes, {"2022246488"})
        # Not declared for other sources.
        packages, _ = _declared_output_identity(
            "com.google.android.apps.magazines",
            "morphe",
            PatchConfig(app_name="google-news", source="morphe"),
        )
        self.assertNotIn("com.google.android.apps.magazines.morphe", packages)

    def test_bundle_default_renames_observed_2026_12_11_declared(self) -> None:
        from src.__main__ import PatchConfig, _declared_output_identity

        cases = [
            ("com.google.android.youtube", "lavinhoque33", {"anddea.youtube"}),
            (
                "com.google.android.apps.youtube.music",
                "lavinhoque33",
                {"anddea.youtube.music"},
            ),
            (
                "com.google.android.apps.photos",
                "rookie",
                {"app.morphe.android.apps.photos"},
            ),
            ("com.netflix.ninja", "ajstrick81", {"com.netflix.ninja.clone"}),
            (
                "com.instagram.barcelona",
                "durgesh0505",
                {"com.instagram.barcelona.morphe"},
            ),
            (
                "com.amazon.amazonvideo.livingroom",
                "ajstrick81-clone",
                {"com.amazon.amazonvideo.livingroom.mod"},
            ),
        ]
        for package, source, expected in cases:
            packages, codes = _declared_output_identity(
                package, source, PatchConfig(app_name="x", source=source)
            )
            self.assertEqual(packages, expected, (package, source))
            # Only versionCode-floor codes may be declared here.
            from src import version_code_floor

            floors = version_code_floor.load_floors()
            self.assertEqual(
                codes,
                {
                    str(floors[p])
                    for p in {package} | expected
                    if p in floors
                },
                (package, source),
            )
            # Not declared for other sources.
            packages, _ = _declared_output_identity(
                package, "docbt", PatchConfig(app_name="x", source="docbt")
            )
            self.assertTrue(expected.isdisjoint(packages), (package, source))
        # Prime Video (ajstrick81): Disable auto-updates adds exactly
        # 10,000,000 to the gated versionCode, and only with a code.
        _, codes = _declared_output_identity(
            "com.amazon.amazonvideo.livingroom",
            "ajstrick81",
            PatchConfig(app_name="prime-video-android-tv", source="ajstrick81"),
            "606024070",
        )
        self.assertEqual(codes, {"616024070"})
        _, codes = _declared_output_identity(
            "com.amazon.amazonvideo.livingroom",
            "ajstrick81",
            PatchConfig(app_name="prime-video-android-tv", source="ajstrick81"),
        )
        # No bump without a gated code; the floor code (which equals
        # the bumped code here) is still declared.
        self.assertEqual(codes, {"616024070"})

    def test_morphe_youtube_default_version_code_declared(self) -> None:
        from src.__main__ import PatchConfig, _declared_output_identity

        for package in (
            "com.google.android.youtube",
            "com.google.android.apps.youtube.music",
        ):
            packages, codes = _declared_output_identity(
                package, "morphe", PatchConfig(app_name="x", source="morphe")
            )
            self.assertEqual(codes, {"2147483647"})
        # Other sources do not get Morphe's bundle-default declaration,
        # but the version-code floor registry now records INT_MAX for
        # the stock YouTube package (bot state record 2026-12-25), and
        # the floor gate raises any source's build to that floor, so
        # the floor code is a declared output identity for every
        # source. Not declared for other Morphe apps without a floor.
        _, codes = _declared_output_identity(
            "com.google.android.youtube",
            "revanced-anddea",
            PatchConfig(app_name="youtube", source="revanced-anddea"),
        )
        self.assertEqual(codes, {"2147483647"})
        # Gmail has no Morphe bundle-default declaration either; only
        # its version-code floor (recorded by bot state after the
        # 2026-12-27 Gmail build, 66160055) may be declared.  Derive
        # the expectation from the floor registry so future bot-state
        # floor updates do not stale this test again.
        from src import version_code_floor

        floors = version_code_floor.load_floors()
        _, codes = _declared_output_identity(
            "com.google.android.gm",
            "morphe",
            PatchConfig(app_name="gmail", source="morphe"),
        )
        self.assertEqual(
            codes,
            {str(floors["com.google.android.gm"])}
            if "com.google.android.gm" in floors
            else set(),
        )

    def test_declared_version_code_rejected_with_other_name(self) -> None:
        with self.assertRaises(ApkIdentityError):
            self._validate(
                ApkIdentity("bill.youtube", "19.43.41", "2147483647"),
                allowed_package_names={"bill.youtube"},
                allowed_version_codes={"2147483647"},
            )


class ConfigDeclaredOutputIdentityTests(unittest.TestCase):
    """output_package/output_version_code config declarations
    (2026-12-26, 46-leg target build 51941383899)."""

    def test_config_declared_package_and_code(self) -> None:
        from src.__main__ import PatchConfig, _declared_output_identity

        config = PatchConfig.from_dict(
            {
                "app_name": "google-maps",
                "source": "bearinmindcat",
                "disable": [],
                "output_package": "org.ungoogled.android.apps.maps",
                "output_identity_note": "bundle default rename",
            }
        )
        packages, _ = _declared_output_identity(
            "com.google.android.apps.maps", "bearinmindcat", config
        )
        self.assertIn("org.ungoogled.android.apps.maps", packages)

        config = PatchConfig.from_dict(
            {
                "app_name": "discord",
                "source": "bettercord",
                "disable": [],
                "output_version_code": 2147483647,
                "output_identity_note": "bundle rewrites to INT_MAX",
            }
        )
        _, codes = _declared_output_identity(
            "com.discord", "bettercord", config
        )
        self.assertIn("2147483647", codes)

    def test_invalid_declarations_are_ignored_not_passed_to_cli(self) -> None:
        from src.__main__ import PatchConfig, _declared_output_identity

        config = PatchConfig.from_dict(
            {
                "app_name": "x",
                "source": "y",
                "output_package": "not a package",
                "output_version_code": -1,
            }
        )
        self.assertIsNone(config.output_version_code)
        packages, codes = _declared_output_identity("com.example.app", "y", config)
        self.assertNotIn("not a package", packages)
        self.assertEqual(codes, set())
        # Declarations never become CLI options.
        self.assertEqual(config.options, [])

    def test_five_legs_declared_in_config(self) -> None:
        import json
        from pathlib import Path

        entries = {
            (e["app_name"], e["source"]): e
            for e in json.loads(
                Path("my-patch-config.json").read_text(encoding="utf-8")
            )["patch_list"]
        }
        expected_packages = {
            ("google-maps", "bearinmindcat"): "org.ungoogled.android.apps.maps",
            ("google-docs", "jofslash"): "app.morphe.android.apps.docs",
            ("gemini", "gemini-microg"): "com.google.android.apps.bard.morphe",
            ("meta-ai", "muse-patches"): "com.facebook.aura.mcdebug",
            ("samsung-internet", "sbrowserx"):
                "sbrowserx.com.sec.android.app.sbrowser",
        }
        for pair, package in expected_packages.items():
            self.assertEqual(entries[pair]["output_package"], package, pair)
            self.assertTrue(entries[pair]["output_identity_note"].strip(), pair)
        discord = entries[("discord", "bettercord")]
        self.assertEqual(discord["output_version_code"], 2147483647)
        self.assertTrue(discord["output_identity_note"].strip())

    def test_samsung_internet_declared_rename_accepted_other_rejected(self) -> None:
        # #1759: sbrowserx bundle renames com.sec.android.app.sbrowser
        # to sbrowserx.com.sec.android.app.sbrowser; only that exact
        # declared rename is accepted, any other rename still fails.
        import json

        from src.__main__ import PatchConfig, _declared_output_identity

        entries = {
            (e["app_name"], e["source"]): e
            for e in json.loads(
                Path("my-patch-config.json").read_text(encoding="utf-8")
            )["patch_list"]
        }
        config = PatchConfig.from_dict(entries[("samsung-internet", "sbrowserx")])
        packages, _ = _declared_output_identity(
            "com.sec.android.app.sbrowser", "sbrowserx", config
        )
        self.assertEqual(
            packages, {"sbrowserx.com.sec.android.app.sbrowser"}
        )
        for actual, accepted in (
            ("sbrowserx.com.sec.android.app.sbrowser", True),
            ("evil.com.sec.android.app.sbrowser", False),
            ("sbrowserx.com.other.app", False),
        ):
            with mock.patch(
                "src.apk_identity.read_identity",
                return_value=ApkIdentity(actual, "1.0", "1"),
            ), mock.patch(
                "src.apk_identity.inspect_japanese_resources",
                return_value=JapaneseResourceInspection(
                    JapaneseResourceStatus.UNVERIFIED, "test"
                ),
            ):
                if accepted:
                    result = validate_identity(
                        Path("app.apk"),
                        "com.sec.android.app.sbrowser",
                        VersionCandidate(name="1.0", code="1"),
                        allowed_package_names=packages,
                    )
                    self.assertEqual(result.package_name, actual)
                else:
                    with self.assertRaises(ApkIdentityError):
                        validate_identity(
                            Path("app.apk"),
                            "com.sec.android.app.sbrowser",
                            VersionCandidate(name="1.0", code="1"),
                            allowed_package_names=packages,
                        )
