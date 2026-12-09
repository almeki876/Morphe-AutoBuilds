import types
import unittest
from unittest import mock

from src import providers
from src.versioning import VersionCandidate, parse_candidate, pinned_candidate


class BuildCodeExtractionTests(unittest.TestCase):
    def test_parse_candidate_extracts_trailing_build_code(self) -> None:
        candidate = parse_candidate("13.0.1 build 25028")

        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.name, "13.0.1 build 25028")
        self.assertEqual(candidate.code, "25028")

    def test_direct_construction_extracts_trailing_build_code(self) -> None:
        candidate = VersionCandidate(name="13.0.1 build 25028")

        self.assertEqual(candidate.name, "13.0.1 build 25028")
        self.assertEqual(candidate.canonical, "13.0.1 build 25028")
        self.assertEqual(candidate.code, "25028")

    def test_pinned_candidate_extracts_trailing_build_code(self) -> None:
        candidate = pinned_candidate({"version": "13.0.1 build 25028"})

        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.code, "25028")

    def test_name_without_build_suffix_stays_code_less(self) -> None:
        candidate = parse_candidate("13.0.1")

        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertIsNone(candidate.code)
        self.assertIsNone(VersionCandidate(name="13.0.1").code)

    def test_explicit_code_is_never_overwritten(self) -> None:
        candidate = VersionCandidate(name="13.0.1 build 25028", code="99999")

        self.assertEqual(candidate.code, "99999")

        parsed = parse_candidate("25028 (13.0.1 build 25028)")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.code, "25028")
        self.assertEqual(parsed.name, "13.0.1 build 25028")

    def test_hyphenated_build_label_is_not_a_code(self) -> None:
        # Poweramp's ``build-1025-bundle-play`` embeds a display/build
        # identifier, not the Android versionCode (1025004).
        candidate = parse_candidate("build-1025-bundle-play")

        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertIsNone(candidate.code)

    def test_leading_zero_build_number_is_not_a_code(self) -> None:
        # ``build 002`` style suffixes are display build numbers; a real
        # versionCode's decimal form has no leading zeros.
        self.assertIsNone(VersionCandidate(name="6.6 build 002").code)

    def test_extracted_code_agrees_with_identity_matching(self) -> None:
        candidate = VersionCandidate(name="13.0.1 build 25028")

        self.assertTrue(candidate.matches("13.0.1 build 25028", "25028"))
        self.assertFalse(candidate.matches("13.0.1 build 25028", "25029"))
        self.assertFalse(candidate.matches("13.0.1 build 25028", None))
        self.assertTrue(candidate.matches("", "25028"))

    def test_resolve_patch_candidates_keeps_extracted_code(self) -> None:
        requested = parse_candidate("13.0.1 build 25028")
        self.assertIsNotNone(requested)
        assert requested is not None

        passthrough = types.SimpleNamespace(
            resolve_candidate_identities=lambda package, candidates: [
                VersionCandidate(name="13.0.1 build 25028")
            ]
        )
        with (
            mock.patch.object(providers, "MODULES", {"fake": passthrough}),
            mock.patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", ()),
        ):
            resolved = providers.resolve_patch_candidates(
                "netflix-ninja", "com.netflix.ninja", [requested]
            )

        # The resolver proposed the same name without a code; reconstruction
        # must not lose the code recovered from the name itself.
        self.assertEqual(len(resolved), 1)
        self.assertEqual(resolved[0].name, "13.0.1 build 25028")
        self.assertEqual(resolved[0].code, "25028")


if __name__ == "__main__":
    unittest.main()
