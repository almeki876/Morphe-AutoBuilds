import unittest

from src.versioning import parse_candidate


class VersionCodesCliMetadataTests(unittest.TestCase):
    def test_unanimous_arch_version_codes_become_exact_identity(self):
        raw = (
            "16.11.1(262250408)(9a6c828835) "
            "[versionCodes: ARM64_V8A=262250408, ARMEABI_V7A=262250408, "
            "X86_64=262250408, X86=262250408]"
        )

        candidate = parse_candidate(raw)

        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.name, "16.11.1(262250408)(9a6c828835)")
        # The CLI table is the compatibility constraint, not display
        # metadata: a unanimous code is the exact identity, and a
        # same-name sibling build must not match.
        self.assertEqual(candidate.code, "262250408")
        self.assertTrue(
            candidate.matches(
                "16.11.1(262250408)(9a6c828835)",
                "262250408",
            )
        )
        self.assertFalse(
            candidate.matches(
                "16.11.1(262250408)(9a6c828835)",
                "262250409",
            )
        )

    def test_windy_shape_sibling_code_rejected(self):
        # windy/amfakh 2026-12-23: patches compatible with 51.5.0
        # code 5105000 only; the downloaded 5105001 sibling had every
        # patch skipped as incompatible.
        candidate = parse_candidate(
            "51.5.0 [versionCodes: ARM64_V8A=5105000, "
            "ARMEABI_V7A=5105000, X86_64=5105000, X86=5105000] (3 patches)"
        )
        assert candidate is not None
        self.assertEqual((candidate.name, candidate.code), ("51.5.0", "5105000"))
        self.assertTrue(candidate.matches("51.5.0", "5105000"))
        self.assertFalse(candidate.matches("51.5.0", "5105001"))

    def test_differing_arch_codes_ride_as_alternates(self):
        candidate = parse_candidate(
            "9.8.7 [versionCodes: ARM64_V8A=98701, ARMEABI_V7A=98702] (2 patches)"
        )
        assert candidate is not None
        self.assertIsNone(candidate.code)
        self.assertEqual(candidate.alternate_codes, ("98701", "98702"))

    def test_does_not_strip_unrecognized_bracket_suffix(self):
        raw = "16.11.1(262250408)(9a6c828835) [otherMetadata: 262250408]"

        candidate = parse_candidate(raw)

        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.name, raw)
        self.assertFalse(
            candidate.matches(
                "16.11.1(262250408)(9a6c828835)",
                "262250408",
            )
        )


if __name__ == "__main__":
    unittest.main()
