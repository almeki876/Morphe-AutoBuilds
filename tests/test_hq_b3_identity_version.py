"""HQ P0 batch 3 (#7 identity gate, #8 signer minimum, #9 list-versions).

- #7: an explicit version whose versionCode cannot be resolved stops
  the leg; the build/upload gate uses matches_strict, never a
  versionName-only comparison a same-name sibling build would pass.
- #8: unpinned apps must carry a valid, uniform, non-empty signer
  set (no invented pins).
- #9: heading/log-only list-versions output is an error, not an
  unrestricted (Any) policy; only an explicit any/null token (or the
  proven universal-patch case) selects the latest release.
"""

import inspect
import unittest
from pathlib import Path
from unittest import mock

from src import apk_identity, cli_compat, utils
from src.apk_identity import ApkIdentity, ApkIdentityError, validate_identity
from src.apk_language import JapaneseResourceInspection, JapaneseResourceStatus
from src.versioning import VersionCandidate

JA_PRESENT = JapaneseResourceInspection(
    JapaneseResourceStatus.PRESENT, "values-ja present"
)
CERT_A = "a" * 64
CERT_B = "b" * 64


def _lookup(output, *, side_effect=None):
    with (
        mock.patch.object(
            cli_compat, "detect_cli_kind", return_value=cli_compat.MORPHE
        ),
        mock.patch.object(
            utils, "run_process", return_value=output, side_effect=side_effect
        ),
    ):
        return utils.get_supported_version_candidates(
            "com.example.app", "morphe-cli.jar", "patches.rvp"
        )


class ListVersionsEmptyPolicyTests(unittest.TestCase):
    def test_heading_only_output_is_error_not_unrestricted(self) -> None:
        output = "\n".join(
            [
                "INFO: Package name: com.example.app",
                "Most common compatible versions:",
            ]
        )
        with self.assertRaises(utils.SupportedVersionLookupError):
            _lookup(output)

    def test_log_only_output_is_error_not_unrestricted(self) -> None:
        output = "\n".join(
            [
                "INFO: Morphe data root: /tmp/tools",
                "WARNING: Universal patches must be declared with default false:",
                "INFO: Package name: com.example.app",
            ]
        )
        with self.assertRaises(utils.SupportedVersionLookupError):
            _lookup(output)

    def test_explicit_any_and_null_still_unrestricted(self) -> None:
        for token in ("Any", "null"):
            output = f"Most common compatible versions:\n\t{token}\n"
            self.assertEqual(_lookup(output), [], token)

    def test_no_compatible_versions_with_patches_still_unrestricted(self) -> None:
        output = "WARN: No compatible versions found in: patches.mpp\n"
        # First run_process: list-versions. Second: list-patches probe.
        result = _lookup(
            None, side_effect=[output, "Name: Hide ADB status\n"]
        )
        self.assertEqual(result, [])

    def test_no_compatible_versions_without_patches_is_error(self) -> None:
        output = "WARN: No compatible versions found in: patches.mpp\n"
        with self.assertRaises(utils.SupportedVersionLookupError):
            _lookup(None, side_effect=[output, "no patches here\n"])


class MatchesStrictTests(unittest.TestCase):
    def test_sibling_code_rejected(self) -> None:
        expected = VersionCandidate(name="1.0", code="100")
        self.assertFalse(expected.matches_strict("1.0", "999"))
        self.assertFalse(expected.matches_strict("1.0", None))
        self.assertTrue(expected.matches_strict("1.0", "100"))

    def test_codeless_expected_never_strict(self) -> None:
        self.assertFalse(VersionCandidate(name="1.0").matches_strict("1.0", "100"))

    def test_code_proving_spellings_accepted(self) -> None:
        # Nameless base module: the agreeing code carries identity.
        self.assertTrue(
            VersionCandidate(name="1.0", code="100").matches_strict("", "100")
        )
        # Manifest name embeds the agreeing code.
        self.assertTrue(
            VersionCandidate(name="8.8.6", code="88600").matches_strict(
                "88600 (8.8.6)", "88600"
            )
        )
        self.assertTrue(
            VersionCandidate(name="21.0.0.40", code="40").matches_strict(
                "21.0.0", "40"
            )
        )
        # Bare-numeric candidate: name IS the code, manifest name differs.
        self.assertTrue(
            VersionCandidate(name="88600", code="88600").matches_strict(
                "8.8.6", "88600"
            )
        )
        self.assertFalse(
            VersionCandidate(name="88600", code="88600").matches_strict(
                "8.8.6", "88601"
            )
        )


@mock.patch("src.apk_identity.inspect_japanese_resources", return_value=JA_PRESENT)
@mock.patch("src.apk_identity.read_identity")
class StrictGateTests(unittest.TestCase):
    def test_explicit_codeless_expected_stops_leg(
        self, read_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        read_mock.return_value = ApkIdentity("com.example.app", "1.0", "999")
        with self.assertRaisesRegex(ApkIdentityError, "versionName alone"):
            validate_identity(
                Path("app.apk"),
                "com.example.app",
                VersionCandidate(name="1.0"),
                strict_version=True,
            )

    def test_strict_rejects_sibling_and_accepts_exact(
        self, read_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        expected = VersionCandidate(name="1.0", code="100")
        read_mock.return_value = ApkIdentity("com.example.app", "1.0", "999")
        with self.assertRaisesRegex(ApkIdentityError, "version mismatch"):
            validate_identity(
                Path("app.apk"), "com.example.app", expected, strict_version=True
            )
        read_mock.return_value = ApkIdentity("com.example.app", "1.0", "100")
        result = validate_identity(
            Path("app.apk"), "com.example.app", expected, strict_version=True
        )
        self.assertEqual(result.version_code, "100")

    def test_non_strict_name_only_unchanged_for_unrestricted(
        self, read_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        read_mock.return_value = ApkIdentity("com.example.app", "1.0", "999")
        result = validate_identity(
            Path("app.apk"), "com.example.app", VersionCandidate(name="1.0")
        )
        self.assertEqual(result.version_code, "999")


@mock.patch("src.apk_identity.inspect_japanese_resources", return_value=JA_PRESENT)
@mock.patch("src.apk_identity.read_identity")
@mock.patch("src.apk_identity.read_signing_certs")
class SignerMinimumTests(unittest.TestCase):
    def test_unsigned_unpinned_rejected(
        self, certs_mock: mock.Mock, read_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        certs_mock.return_value = [set()]
        read_mock.return_value = ApkIdentity("com.example.app", "1.0", "100")
        with self.assertRaisesRegex(ApkIdentityError, "no verifiable signer"):
            validate_identity(
                Path("app.apk"), "com.example.app", require_signer=True
            )

    def test_uniform_signer_accepted_and_recorded(
        self, certs_mock: mock.Mock, read_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        certs_mock.return_value = [{CERT_A}, {CERT_A}]
        read_mock.return_value = ApkIdentity("com.example.app", "1.0", "100")
        result = validate_identity(
            Path("app.apk"), "com.example.app", require_signer=True
        )
        self.assertEqual(result.signer_sha256, (CERT_A,))

    def test_differing_module_signers_rejected(
        self, certs_mock: mock.Mock, read_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        certs_mock.return_value = [{CERT_A}, {CERT_B}]
        read_mock.return_value = ApkIdentity("com.example.app", "1.0", "100")
        with self.assertRaisesRegex(ApkIdentityError, "different signer sets"):
            validate_identity(
                Path("app.apk"), "com.example.app", require_signer=True
            )

    def test_pin_still_exact_and_recorded(
        self, certs_mock: mock.Mock, read_mock: mock.Mock, _ja: mock.Mock
    ) -> None:
        certs_mock.return_value = [{CERT_A}]
        read_mock.return_value = ApkIdentity("com.example.app", "1.0", "100")
        result = validate_identity(
            Path("app.apk"),
            "com.example.app",
            expected_signing_cert_sha256=CERT_A,
            require_signer=True,
        )
        self.assertEqual(result.signer_sha256, (CERT_A,))


class GateWiringTests(unittest.TestCase):
    """The gates must actually pass strict/signer flags (not just exist)."""

    def test_download_gate_wires_strict_and_signer(self) -> None:
        from scripts import download_apks

        with (
            mock.patch.object(
                download_apks.providers, "signing_cert_sha256", return_value=None
            ),
            mock.patch.object(
                download_apks.apk_identity, "validate_identity"
            ) as validate_mock,
            mock.patch.object(
                download_apks.apk_validation, "validate_required_entries"
            ),
        ):
            validate_mock.return_value = ApkIdentity(
                "com.example.app", "1.0", "100"
            )
            download_apks._validate_downloaded_identity(
                "example",
                Path("app.apk"),
                "com.example.app",
                VersionCandidate(name="1.0", code="100"),
                explicit_version=True,
            )
        kwargs = validate_mock.call_args.kwargs
        self.assertTrue(kwargs["strict_version"])
        self.assertTrue(kwargs["require_signer"])

    def test_build_gate_source_wires_strict_and_signer(self) -> None:
        from src import __main__ as build_main

        source = inspect.getsource(build_main)
        self.assertIn("strict_version=_gate_strict(gate_candidate)", source)
        self.assertIn("require_signer=True", source)
        self.assertIn("has no resolved versionCode; refusing to validate", source)

    def test_downloader_gate_source_wires_strict_and_signer(self) -> None:
        from src import downloader

        source = inspect.getsource(downloader.download_platform)
        self.assertIn("strict_version=explicit_version", source)
        self.assertIn("require_signer=True", source)


if __name__ == "__main__":
    unittest.main()
