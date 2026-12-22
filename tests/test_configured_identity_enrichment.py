import json
import types
import unittest
from pathlib import Path
from unittest import mock

from src import providers
from src.versioning import VersionCandidate


class DynamicIdentityEnrichmentTests(unittest.TestCase):
    def test_repository_provider_configs_do_not_pin_version_codes_alone(self) -> None:
        # A versionCode pin is allowed only as the exact identity of a
        # pinned versionName (e.g. phone vs TV builds sharing one name);
        # a code without its version pin would silently go stale.
        unpinned = []
        for path in Path("apps").glob("*/*.json"):
            payload = json.loads(path.read_text(encoding="utf-8"))
            if "version_code" in payload and not str(
                payload.get("version") or ""
            ).strip():
                unpinned.append(str(path))
        self.assertEqual(unpinned, [])

    def test_all_opted_in_live_resolvers_are_used_without_priority_entry(self) -> None:
        requested = VersionCandidate(name="9.8.7", raw="9.8.7 (2 patches)")
        unresolved = types.SimpleNamespace(
            resolve_candidate_identities=lambda package, candidates: candidates
        )
        resolved = types.SimpleNamespace(
            resolve_candidate_identities=lambda package, candidates: [
                VersionCandidate(name="9.8.7", code="98742")
            ]
        )
        modules = {"first": unresolved, "future-provider": resolved}

        with (
            mock.patch.object(providers, "IDENTITY_MODULES", modules),
            mock.patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", ("first",)),
        ):
            candidates = providers.resolve_patch_candidates(
                "example", "com.example.app", [requested]
            )

        # The code came from live provider metadata, so the candidate is an
        # exact identity: the patch CLI ``raw`` relaxation is dropped and a
        # sibling build with a different versionCode no longer matches.
        self.assertEqual(
            candidates,
            [VersionCandidate(name="9.8.7", code="98742")],
        )
        self.assertIsNone(candidates[0].raw)
        self.assertTrue(candidates[0].matches("9.8.7", "98742"))
        self.assertFalse(candidates[0].matches("9.8.7", "98743"))

    def test_identity_resolution_order_is_unique_and_live_only(self) -> None:
        resolver = types.SimpleNamespace(resolve_candidate_identities=lambda p, c: c)
        modules = {
            "metadata": resolver,
            "download-only": types.SimpleNamespace(),
            "fallback": resolver,
        }
        with (
            mock.patch.object(providers, "IDENTITY_MODULES", modules),
            mock.patch.object(
                providers,
                "IDENTITY_RESOLUTION_PRIORITY",
                ("metadata", "download-only", "metadata"),
            ),
        ):
            self.assertEqual(
                providers.identity_resolution_order(),
                ("metadata", "fallback"),
            )

    def test_mismatched_live_identity_is_rejected(self) -> None:
        requested = VersionCandidate(name="9.8.7", raw="9.8.7 (2 patches)")
        wrong = types.SimpleNamespace(
            resolve_candidate_identities=lambda package, candidates: [
                VersionCandidate(name="9.8.8", code="98842")
            ]
        )
        with (
            mock.patch.object(providers, "IDENTITY_MODULES", {"metadata": wrong}),
            mock.patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", ("metadata",)),
        ):
            candidates = providers.resolve_patch_candidates(
                "example", "com.example.app", [requested]
            )
        self.assertEqual(candidates, [requested])

    def test_provider_vote_outside_cli_version_codes_is_rejected(self) -> None:
        # windy/amfakh 2026-12-23: the patch CLI asserted code
        # 5105000 for 51.5.0, APKPure voted the 5105001 sibling, and
        # the sibling became the release identity (evicting the
        # correct cached APK) before every patch was skipped.
        from src.versioning import parse_candidate

        requested = parse_candidate(
            "51.5.0 [versionCodes: ARM64_V8A=5105000, "
            "ARMEABI_V7A=5105000, X86_64=5105000, X86=5105000] (3 patches)"
        )
        sibling = types.SimpleNamespace(
            resolve_candidate_identities=lambda package, candidates: [
                VersionCandidate(name="51.5.0", code="5105001")
            ]
        )
        with (
            mock.patch.object(providers, "IDENTITY_MODULES", {"metadata": sibling}),
            mock.patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", ("metadata",)),
        ):
            candidates = providers.resolve_patch_candidates(
                "windy", "com.windyty.android", [requested]
            )
        self.assertEqual(candidates[0].code, "5105000")
        self.assertFalse(candidates[0].matches("51.5.0", "5105001"))

    def test_unresolved_identity_does_not_fall_back_to_local_config(self) -> None:
        requested = VersionCandidate(name="9.8.7", raw="9.8.7 (2 patches)")
        with (
            mock.patch.object(providers, "MODULES", {}),
            mock.patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", ()),
            mock.patch("src.providers.load_config") as load_config,
        ):
            candidates = providers.resolve_patch_candidates(
                "example", "com.example.app", [requested]
            )
        self.assertEqual(candidates, [requested])
        load_config.assert_not_called()


if __name__ == "__main__":
    unittest.main()
