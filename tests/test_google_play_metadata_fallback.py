"""Strengthening tests: labelled results, web fallback, cache, diagnostics."""

import os
import unittest
from types import SimpleNamespace
from unittest import mock

from src import google_play_metadata
from src.google_play_metadata import (
    PlayIdentityResult,
    PlayLookupError,
    PlayNotConfiguredError,
    PlayUnavailableError,
)
from src.versioning import VersionCandidate

PACKAGE = "com.example.app"
VERIFIED = VersionCandidate(name="9.8.7", code="98742")
WEB_IDENTITY = VersionCandidate(name="9.8.7", code=None)

LD_JSON_HTML = """
<html><head>
<script type="application/ld+json">
{"@context":"https://schema.org","@type":"SoftwareApplication",
 "name":"Example","softwareVersion":"9.8.7",
 "url":"https://play.google.com/store/apps/details?id=com.example.app"}
</script>
</head><body></body></html>
"""

VARIES_HTML = """
<html><head>
<script type="application/ld+json">
{"@type":"SoftwareApplication","softwareVersion":"Varies with device",
 "url":"https://play.google.com/store/apps/details?id=com.example.app"}
</script>
</head></html>
"""

OTHER_PACKAGE_HTML = """
<html><head>
<script type="application/ld+json">
{"@type":"SoftwareApplication","softwareVersion":"1.0.0",
 "url":"https://play.google.com/store/apps/details?id=com.other.app"}
</script>
</head></html>
"""


class DetailedLookupTests(unittest.TestCase):
    def setUp(self) -> None:
        google_play_metadata.reset_health()
        env = mock.patch.dict(
            os.environ,
            {"GPLAYDL_WEB_FALLBACK": "1", "GPLAYDL_METADATA_CACHE_TTL": "600"},
        )
        env.start()
        self.addCleanup(env.stop)

    @mock.patch("src.google_play_metadata._lookup_identity", return_value=VERIFIED)
    def test_verified_result_is_labelled(self, lookup: mock.Mock) -> None:
        result = google_play_metadata.current_release_identity_detailed(PACKAGE)

        self.assertEqual(result.identity, VERIFIED)
        self.assertEqual(result.confidence, "verified")
        self.assertEqual(result.source, "gplaydl-details")
        self.assertTrue(result.verified)
        self.assertIsNone(result.failure)

    def test_profile_route_source_is_labelled(self) -> None:
        def lookup(package: str) -> VersionCandidate:
            google_play_metadata._record_route_source(package, "gplaydl-profile")
            return VERIFIED

        with mock.patch(
            "src.google_play_metadata._lookup_identity", side_effect=lookup
        ):
            result = google_play_metadata.current_release_identity_detailed(PACKAGE)

        self.assertEqual(result.source, "gplaydl-profile")
        self.assertEqual(result.confidence, "verified")

    @mock.patch(
        "src.google_play_metadata._lookup_identity",
        side_effect=PlayNotConfiguredError("no Google Play credentials configured"),
    )
    @mock.patch(
        "src.google_play_metadata._web_release_identity",
        return_value=(WEB_IDENTITY, None),
    )
    def test_web_fallback_when_not_configured(
        self, web: mock.Mock, lookup: mock.Mock
    ) -> None:
        # A partially configured deployment (an AAS token is present but the
        # bootstrap credentials are incomplete) still gets the web fallback.
        with mock.patch.dict(
            os.environ, {"GPLAY_AAS_TOKEN": "aas-token"}, clear=False
        ):
            result = google_play_metadata.current_release_identity_detailed(PACKAGE)

        self.assertEqual(result.identity, WEB_IDENTITY)
        self.assertEqual(result.confidence, "estimated")
        self.assertEqual(result.source, "play-web")
        self.assertIsNone(result.identity.code)
        # AO2-X-04 (adjudicated change): the labelled detailed result
        # still exposes the estimate, but the plain wrapper refuses it --
        # an estimated identity must never be persisted as authoritative.
        self.assertIsNone(google_play_metadata.current_release_identity(PACKAGE))

    @mock.patch(
        "src.google_play_metadata._lookup_identity",
        side_effect=PlayUnavailableError("auth down"),
    )
    @mock.patch(
        "src.google_play_metadata._web_release_identity",
        return_value=(None, "play-web returned HTTP 404"),
    )
    def test_failure_reason_combines_both_routes(
        self, web: mock.Mock, lookup: mock.Mock
    ) -> None:
        result = google_play_metadata.current_release_identity_detailed(PACKAGE)

        self.assertIsNone(result.identity)
        self.assertEqual(result.confidence, "none")
        self.assertIn("auth down", result.failure)
        self.assertIn("play-web returned HTTP 404", result.failure)
        self.assertEqual(
            google_play_metadata.last_lookup_failure(PACKAGE), result.failure
        )

    @mock.patch(
        "src.google_play_metadata._lookup_identity",
        side_effect=PlayNotConfiguredError("no creds"),
    )
    @mock.patch("src.google_play_metadata._web_release_identity")
    def test_no_web_fallback_when_fully_unconfigured(
        self, web: mock.Mock, lookup: mock.Mock
    ) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "GPLAYDL_EMAIL": "",
                "GPLAY_EMAIL": "",
                "GPLAY_AAS_TOKEN": "",
                "GPLAYDL_DISPENSER_URL": "",
            },
            clear=False,
        ):
            result = google_play_metadata.current_release_identity_detailed(PACKAGE)

        self.assertIsNone(result.identity)
        web.assert_not_called()

    @mock.patch("src.google_play_metadata._lookup_identity", return_value=None)
    @mock.patch("src.google_play_metadata._web_release_identity")
    def test_no_web_fallback_when_play_answered(
        self, web: mock.Mock, lookup: mock.Mock
    ) -> None:
        result = google_play_metadata.current_release_identity_detailed(PACKAGE)

        self.assertIsNone(result.identity)
        self.assertEqual(result.failure_kind, "no_identity")
        web.assert_not_called()

    @mock.patch(
        "src.google_play_metadata._lookup_identity",
        side_effect=PlayNotConfiguredError("no creds"),
    )
    @mock.patch("src.google_play_metadata._web_release_identity")
    def test_web_fallback_can_be_disabled_by_env(
        self, web: mock.Mock, lookup: mock.Mock
    ) -> None:
        with mock.patch.dict(os.environ, {"GPLAYDL_WEB_FALLBACK": "0"}):
            result = google_play_metadata.current_release_identity_detailed(PACKAGE)

        self.assertIsNone(result.identity)
        web.assert_not_called()

    @mock.patch("src.google_play_metadata._lookup_identity", return_value=VERIFIED)
    def test_successful_identity_is_cached(self, lookup: mock.Mock) -> None:
        first = google_play_metadata.current_release_identity_detailed(PACKAGE)
        second = google_play_metadata.current_release_identity_detailed(PACKAGE)

        self.assertEqual(first, second)
        lookup.assert_called_once_with(PACKAGE)

        google_play_metadata.reset_health()
        google_play_metadata.current_release_identity_detailed(PACKAGE)
        self.assertEqual(lookup.call_count, 2)

    @mock.patch(
        "src.google_play_metadata._lookup_identity",
        side_effect=PlayUnavailableError("disabled"),
    )
    def test_strict_still_raises_unavailable(self, lookup: mock.Mock) -> None:
        with mock.patch(
            "src.google_play_metadata._web_release_identity",
            return_value=(None, "play-web returned HTTP 503"),
        ):
            with self.assertRaises(PlayUnavailableError):
                google_play_metadata.current_release_identity(
                    PACKAGE, strict=True
                )

    @mock.patch(
        "src.google_play_metadata._lookup_identity",
        side_effect=PlayLookupError("details request failed"),
    )
    def test_strict_still_raises_lookup_error(self, lookup: mock.Mock) -> None:
        with mock.patch(
            "src.google_play_metadata._web_release_identity",
            return_value=(None, "play-web returned HTTP 503"),
        ):
            with self.assertRaises(PlayLookupError):
                google_play_metadata.current_release_identity_detailed(
                    PACKAGE, strict=True
                )

    @mock.patch(
        "src.google_play_metadata._lookup_identity",
        side_effect=PlayNotConfiguredError("no Google Play credentials configured"),
    )
    def test_strict_estimated_only_raises_instead_of_returning_it(
        self, lookup: mock.Mock
    ) -> None:
        # AO2-X-04: when only an estimated (name-only, web-sourced)
        # identity exists, strict callers must get a failure, not the
        # estimate -- the estimate is not a verified identity.
        with mock.patch(
            "src.google_play_metadata._web_release_identity",
            return_value=(WEB_IDENTITY, None),
        ):
            with self.assertRaises(PlayUnavailableError):
                google_play_metadata.current_release_identity_detailed(
                    PACKAGE, strict=True
                )
            with self.assertRaises(PlayUnavailableError):
                google_play_metadata.current_release_identity(
                    PACKAGE, strict=True
                )

    @mock.patch("src.google_play_metadata._lookup_identity", return_value=None)
    def test_strict_no_identity_returns_result(self, lookup: mock.Mock) -> None:
        result = google_play_metadata.current_release_identity_detailed(
            PACKAGE, strict=True
        )
        self.assertIsInstance(result, PlayIdentityResult)
        self.assertIsNone(result.identity)


class WebParsingTests(unittest.TestCase):
    def setUp(self) -> None:
        google_play_metadata.reset_health()

    def test_parse_ld_json_version(self) -> None:
        identity = google_play_metadata._parse_web_identity(LD_JSON_HTML, PACKAGE)
        self.assertEqual(identity, VersionCandidate(name="9.8.7", code=None))

    def test_parse_rejects_varies_with_device(self) -> None:
        self.assertIsNone(
            google_play_metadata._parse_web_identity(VARIES_HTML, PACKAGE)
        )

    def test_parse_rejects_other_package(self) -> None:
        self.assertIsNone(
            google_play_metadata._parse_web_identity(OTHER_PACKAGE_HTML, PACKAGE)
        )

    def test_parse_embedded_array_fallback(self) -> None:
        html = '<script>AF_initDataCallback({key: "ds:5", data: [[["2.3.4"]]]})</script>'
        identity = google_play_metadata._parse_web_identity(html, PACKAGE)
        self.assertEqual(identity, VersionCandidate(name="2.3.4", code=None))

    def test_web_identity_http_error_reason(self) -> None:
        response = SimpleNamespace(status_code=404, text="", close=lambda: None)
        with mock.patch(
            "src.utils.cf_aware_get", return_value=response
        ) as getter:
            identity, reason = google_play_metadata._web_release_identity(PACKAGE)

        self.assertIsNone(identity)
        self.assertEqual(reason, "play-web returned HTTP 404")
        getter.assert_called_once()
        self.assertIn("id=com.example.app", getter.call_args.args[0])

    def test_web_identity_success(self) -> None:
        response = SimpleNamespace(
            status_code=200, text=LD_JSON_HTML, close=lambda: None
        )
        with mock.patch("src.utils.cf_aware_get", return_value=response):
            identity, reason = google_play_metadata._web_release_identity(PACKAGE)

        self.assertEqual(identity, VersionCandidate(name="9.8.7", code=None))
        self.assertIsNone(reason)

    def test_web_identity_bot_protection_reason(self) -> None:
        with mock.patch(
            "src.utils.cf_aware_get", side_effect=RuntimeError("challenge")
        ):
            identity, reason = google_play_metadata._web_release_identity(PACKAGE)

        self.assertIsNone(identity)
        self.assertIn("RuntimeError", reason)


if __name__ == "__main__":
    unittest.main()
