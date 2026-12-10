import os
import sys
import unittest
from types import ModuleType, SimpleNamespace
from unittest import mock

from src import google_play_metadata
from src.versioning import VersionCandidate


class GooglePlayMetadataTests(unittest.TestCase):
    def setUp(self) -> None:
        google_play_metadata.reset_health()
        self.api_key = mock.patch.dict(
            os.environ,
            {
                "GPLAYDL_API_KEY": "test-key",
                "GPLAYDL_ARCH": "",
                "GPLAYDL_DISPENSER_URL": "",
                "GPLAYDL_EMAIL": "",
                "GPLAY_EMAIL": "",
                "GPLAY_AAS_TOKEN": "",
            },
        )
        self.api_key.start()
        self.addCleanup(self.api_key.stop)

    def test_same_root_cause_infra_failure_counts_once(self) -> None:
        # HQ-C-05: one root cause reported by two layers (or twice by
        # one lookup) must not trip the process-wide disable on its
        # own; a *different* root cause is the second failure.
        first = google_play_metadata._record_failure("dispenser port collision")
        self.assertIsInstance(first, google_play_metadata.PlayLookupError)
        again = google_play_metadata._record_failure("dispenser port collision")
        self.assertIsInstance(again, google_play_metadata.PlayLookupError)
        self.assertEqual(
            google_play_metadata.play_health()["consecutive_failures"], 1
        )
        other = google_play_metadata._record_failure("authentication failed")
        self.assertIsInstance(other, google_play_metadata.PlayUnavailableError)
        self.assertEqual(
            google_play_metadata.play_health()["consecutive_failures"], 2
        )

    @mock.patch("src.google_play_metadata._lookup_identity")
    def test_current_release_identity_returns_name_and_code_without_download(
        self,
        lookup_identity: mock.Mock,
    ) -> None:
        lookup_identity.return_value = VersionCandidate(
            name="9.8.7",
            code="98742",
        )

        current = google_play_metadata.current_release_identity("com.example.app")

        self.assertEqual(current, VersionCandidate(name="9.8.7", code="98742"))
        lookup_identity.assert_called_once_with("com.example.app")

    @mock.patch("src.google_play_metadata._lookup_identity")
    def test_current_release_identity_returns_none_when_lookup_has_no_match(
        self,
        lookup_identity: mock.Mock,
    ) -> None:
        lookup_identity.return_value = None

        self.assertIsNone(
            google_play_metadata.current_release_identity("com.example.app")
        )
        lookup_identity.assert_called_once_with("com.example.app")

    @mock.patch("src.google_play_metadata._remember")
    @mock.patch("src.google_play_metadata._profile_details")
    @mock.patch("src.google_play_metadata._authenticate", return_value=object())
    @mock.patch("src.google_play_metadata._context", return_value=("arm64", None, None))
    def test_lookup_identity_uses_profile_if_primary_is_incomplete(
        self,
        context: mock.Mock,
        authenticate: mock.Mock,
        profile_details: mock.Mock,
        remember: mock.Mock,
    ) -> None:
        primary_details = SimpleNamespace(
            package="com.example.app",
            version_string="",
            version_code=None,
        )
        profile_identity = SimpleNamespace(
            package="com.example.app",
            version_string="9.8.7",
            version_code=98742,
        )
        api = ModuleType("gplaydl.api")
        api.get_details = mock.Mock(return_value=primary_details)
        package = ModuleType("gplaydl")
        package.__path__ = []

        def profile_results(
            package_name: str,
            arch: str,
            dispenser: str | None,
            email: str | None,
            *,
            stats: dict[str, int],
        ):
            stats["auth_ok"] = 1
            yield profile_identity

        profile_details.side_effect = profile_results
        with mock.patch.dict(
            sys.modules,
            {"gplaydl": package, "gplaydl.api": api},
        ):
            identity = google_play_metadata._lookup_identity("com.example.app")

        self.assertEqual(identity, VersionCandidate(name="9.8.7", code="98742"))
        profile_details.assert_called_once()

    @mock.patch("src.google_play_metadata.local_gplaydl_dispenser.ensure_running")
    def test_aas_credentials_can_bootstrap_metadata_context(
        self,
        ensure_running: mock.Mock,
    ) -> None:
        def bootstrap() -> bool:
            os.environ["GPLAYDL_API_KEY"] = "generated-key"
            os.environ["GPLAYDL_DISPENSER_URL"] = "http://127.0.0.1:18080"
            return True

        ensure_running.side_effect = bootstrap
        with mock.patch.dict(
            os.environ,
            {
                "GPLAYDL_API_KEY": "",
                "GPLAY_EMAIL": "user@example.invalid",
                "GPLAY_AAS_TOKEN": "aas_et/test",
                "GPLAYDL_DISPENSER_URL": "",
            },
        ):
            self.assertEqual(
                google_play_metadata._context(),
                ("arm64", "http://127.0.0.1:18080", "user@example.invalid"),
            )
        ensure_running.assert_called_once_with()

    @mock.patch("src.google_play_metadata._current_details")
    @mock.patch("src.google_play_metadata._profile_details")
    @mock.patch("src.google_play_metadata.local_gplaydl_dispenser.ensure_running")
    def test_exact_current_release_adds_version_code(
        self,
        ensure_running: mock.Mock,
        profile_details: mock.Mock,
        current_details: mock.Mock,
    ) -> None:
        current_details.return_value = SimpleNamespace(
            package="com.example.app",
            version_string="32.13.2.100",
            version_code=1241320216,
        )
        requested = VersionCandidate(
            name="32.13.2.100",
            raw="32.13.2.100 (9 patches)",
        )

        resolved = google_play_metadata.resolve_candidate_identities(
            "com.example.app", [requested]
        )

        self.assertEqual(
            resolved,
            [
                VersionCandidate(
                    name="32.13.2.100",
                    code="1241320216",
                    raw=requested.raw,
                )
            ],
        )
        ensure_running.assert_called_once_with()
        current_details.assert_called_once_with(
            "com.example.app", "arm64", None, None
        )
        profile_details.assert_not_called()

    @mock.patch("src.google_play_metadata._current_details")
    @mock.patch("src.google_play_metadata._profile_details")
    @mock.patch("src.google_play_metadata.local_gplaydl_dispenser.ensure_running")
    def test_different_current_release_is_not_substituted(
        self,
        ensure_running: mock.Mock,
        profile_details: mock.Mock,
        current_details: mock.Mock,
    ) -> None:
        current_details.return_value = SimpleNamespace(
            package="com.example.app",
            version_string="32.13.0.100",
            version_code=1241320016,
        )
        requested = VersionCandidate(name="32.13.2.100", raw="32.13.2.100")
        profile_details.return_value = []

        self.assertEqual(
            google_play_metadata.resolve_candidate_identities(
                "com.example.app", [requested]
            ),
            [requested],
        )

    @mock.patch("src.google_play_metadata._current_details")
    @mock.patch("src.google_play_metadata._profile_details")
    @mock.patch("src.google_play_metadata.local_gplaydl_dispenser.ensure_running")
    def test_device_specific_current_release_adds_version_code(
        self,
        ensure_running: mock.Mock,
        profile_details: mock.Mock,
        current_details: mock.Mock,
    ) -> None:
        current_details.return_value = SimpleNamespace(
            package="com.example.app",
            version_string="32.13.0.100",
            version_code=1241320016,
        )
        profile_details.return_value = [
            SimpleNamespace(
                package="com.example.app",
                version_string="32.13.2.100",
                version_code=1241320216,
            )
        ]
        requested = VersionCandidate(name="32.13.2.100", raw="32.13.2.100")

        self.assertEqual(
            google_play_metadata.resolve_candidate_identities(
                "com.example.app", [requested]
            ),
            [
                VersionCandidate(
                    name="32.13.2.100",
                    code="1241320216",
                    raw=requested.raw,
                )
            ],
        )
        profile_details.assert_called_once_with(
            "com.example.app", "arm64", None, None
        )

    @mock.patch("src.google_play_metadata._current_details")
    @mock.patch("src.google_play_metadata._profile_details")
    @mock.patch("src.google_play_metadata.local_gplaydl_dispenser.ensure_running")
    def test_profile_lookup_failure_keeps_explicit_release_unresolved(
        self,
        ensure_running: mock.Mock,
        profile_details: mock.Mock,
        current_details: mock.Mock,
    ) -> None:
        current_details.return_value = SimpleNamespace(
            package="com.example.app",
            version_string="32.13.0.100",
            version_code=1241320016,
        )
        profile_details.side_effect = RuntimeError("dispenser unavailable")
        requested = VersionCandidate(name="32.13.2.100", raw="32.13.2.100")

        self.assertEqual(
            google_play_metadata.resolve_candidate_identities(
                "com.example.app", [requested]
            ),
            [requested],
        )

    @mock.patch("src.google_play_metadata.local_gplaydl_dispenser.ensure_running")
    def test_missing_credentials_does_not_contact_play(
        self,
        ensure_running: mock.Mock,
    ) -> None:
        requested = VersionCandidate(name="1.2.3", raw="1.2.3")
        with mock.patch.dict(
            os.environ,
            {
                "GPLAYDL_API_KEY": "",
                "GPLAY_EMAIL": "",
                "GPLAYDL_EMAIL": "",
                "GPLAY_AAS_TOKEN": "",
            },
        ):
            self.assertIsNone(
                google_play_metadata.current_release_identity("com.example.app")
            )
            self.assertEqual(
                google_play_metadata.resolve_candidate_identities(
                    "com.example.app", [requested]
                ),
                [requested],
            )
        ensure_running.assert_not_called()


if __name__ == "__main__":
    unittest.main()
