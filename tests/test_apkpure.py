from __future__ import annotations

import base64
import unittest
from unittest.mock import Mock, patch
from urllib.parse import quote

from src import apkpure
from src.versioning import VersionCandidate


def _cms_url(package: str, name: str, code: str, kind: str = "XAPK") -> str:
    segment = (
        base64.b64encode(f"{package}_{code}_1bec1e33".encode()).decode().rstrip("=")
    )
    filename = (
        base64.b64encode(
            f"Some App_v{name}_apkpure.com.{kind.lower()}".encode()
        ).decode()
    )
    return (
        f"https://download.pureapk.com/b/{kind}/{segment}"
        f"?_fn={quote(filename, safe='')}&at=1&k=x"
    )


def _cms_response(*urls: str) -> Mock:
    response = Mock()
    response.status_code = 200
    response.content = b"\xff\x00".join(url.encode() for url in urls) + b"\x08\x01"
    return response


class ApkPureTests(unittest.TestCase):
    def test_latest_version_uses_highest_history_version_code(self):
        rows = [
            {
                "package_name": "app.ninjavpn.android",
                "version_name": "1.4.8",
                "version_code": "45",
            },
            {
                "package_name": "app.ninjavpn.android",
                "version_name": "1.4.9",
                "version_code": "46",
            },
            # The API can return duplicate assets for the same release.
            {
                "package_name": "app.ninjavpn.android",
                "version_name": "1.4.9",
                "version_code": "46",
            },
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            version = apkpure.get_latest_version(
                "ninja-vpn",
                {"name": "ninja-vpn-fast-secure-vpn", "package": "app.ninjavpn.android"},
            )

        self.assertEqual(version, "1.4.9")

    def test_history_download_requires_exact_identity_and_trusted_host(self):
        rows = [
            {
                "package_name": "app.ninjavpn.android",
                "version_name": "1.4.8",
                "version_code": "45",
                "asset": {"url": "https://data.winudf.com/XAPK/wrong"},
            },
            {
                "package_name": "app.ninjavpn.android",
                "version_name": "1.4.9",
                "version_code": "46",
                "asset": {"url": "https://winudf.com.example.org/XAPK/untrusted"},
            },
            {
                "package_name": "app.ninjavpn.android",
                "version_name": "1.4.9",
                "version_code": "46",
                "asset": {"url": "https://data.winudf.com/XAPK/exact?token=test"},
            },
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            url = apkpure._history_download_for_candidate(
                VersionCandidate(name="1.4.9", code="46"),
                "ninja-vpn",
                {"package": "app.ninjavpn.android"},
            )

        self.assertEqual(
            url,
            "https://data.winudf.com/XAPK/exact?token=test",
        )

    def test_history_download_rejects_wrong_package(self):
        rows = [
            {
                "package_name": "app.attacker.android",
                "version_name": "1.4.9",
                "version_code": "46",
                "asset": {"url": "https://data.winudf.com/XAPK/wrong-package"},
            }
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            url = apkpure._history_download_for_candidate(
                VersionCandidate(name="1.4.9", code="46"),
                "ninja-vpn",
                {"package": "app.ninjavpn.android"},
            )

        self.assertIsNone(url)

    def test_history_download_prefers_arm64_variant_row(self):
        # Live poweramp shape: one release appears as two rows with the same
        # name and versionCode, differing only in native_code, and the
        # armeabi-v7a row can come first. The download must pick arm64.
        rows = [
            {
                "package_name": "com.maxmpz.audioplayer",
                "version_name": "build-1035-bundle-play",
                "version_code": "1035009",
                "native_code": ["armeabi-v7a"],
                "asset": {"url": "https://data.winudf.com/XAPK/v7a"},
            },
            {
                "package_name": "com.maxmpz.audioplayer",
                "version_name": "build-1035-bundle-play",
                "version_code": "1035009",
                "native_code": ["arm64-v8a"],
                "asset": {"url": "https://data.winudf.com/XAPK/arm64"},
            },
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            url = apkpure._history_download_for_candidate(
                VersionCandidate(name="build-1035-bundle-play", code="1035009"),
                "poweramp",
                {"package": "com.maxmpz.audioplayer"},
            )

        self.assertEqual(url, "https://data.winudf.com/XAPK/arm64")

    def test_history_download_fails_fast_when_no_row_matches_required_abi(self):
        # Live Discord 351.11 shape: exactly one history row, armeabi-v7a
        # only. The default required arch is arm64-v8a, so the provider
        # must refuse from metadata instead of returning a URL whose
        # 182MB download the ABI gate would reject afterwards.
        rows = [
            {
                "package_name": "com.discord",
                "version_name": "351.11 - Stable",
                "version_code": "351011",
                "native_code": ["armeabi-v7a"],
                "asset": {"url": "https://data.winudf.com/XAPK/v7a-only"},
            }
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            with self.assertRaises(apkpure.AbiVariantUnavailableError):
                apkpure._history_download_for_candidate(
                    VersionCandidate(name="351.11 - Stable", code="351011"),
                    "discord",
                    {"package": "com.discord"},
                )

    def test_history_download_serves_v7a_row_for_v7a_target(self):
        # Apps whose configured arch is armeabi-v7a (e.g. netflix-ninja)
        # must keep their APKPure route: the pre-check is arch-aware,
        # not an arm64-only rule.
        rows = [
            {
                "package_name": "com.netflix.ninja",
                "version_name": "11.0.1",
                "version_code": "19770",
                "native_code": ["armeabi-v7a"],
                "asset": {"url": "https://data.winudf.com/XAPK/v7a"},
            }
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            url = apkpure._history_download_for_candidate(
                VersionCandidate(name="11.0.1", code="19770"),
                "netflix-ninja",
                {"package": "com.netflix.ninja", "arch": "armeabi-v7a"},
            )

        self.assertEqual(url, "https://data.winudf.com/XAPK/v7a")

    def test_history_download_uses_caller_target_arch_not_config_default(self):
        # AO-SRC-07: the build's effective target is armeabi-v7a but
        # the config carries no arch. Judging against the arm64
        # default would kill this route even though a v7a row exists.
        rows = [
            {
                "package_name": "com.example.app",
                "version_name": "2.0",
                "version_code": "20",
                "native_code": ["armeabi-v7a"],
                "asset": {"url": "https://data.winudf.com/XAPK/v7a"},
            }
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            url = apkpure._history_download_for_candidate(
                VersionCandidate(name="2.0", code="20"),
                "example",
                {"package": "com.example.app"},
                required_arch="armeabi-v7a",
            )

        self.assertEqual(url, "https://data.winudf.com/XAPK/v7a")

    def test_history_download_caller_arch_rejects_missing_variant(self):
        rows = [
            {
                "package_name": "com.example.app",
                "version_name": "2.0",
                "version_code": "20",
                "native_code": ["arm64-v8a"],
                "asset": {"url": "https://data.winudf.com/XAPK/arm64"},
            }
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            with self.assertRaises(apkpure.AbiVariantUnavailableError):
                apkpure._history_download_for_candidate(
                    VersionCandidate(name="2.0", code="20"),
                    "example",
                    {"package": "com.example.app"},
                    required_arch="armeabi-v7a",
                )

    def test_history_download_unknown_abi_metadata_still_serves(self):
        # Rows without native_code metadata must not be pre-rejected:
        # the check fires only on positive evidence of a mismatch.
        rows = [
            {
                "package_name": "app.ninjavpn.android",
                "version_name": "1.4.9",
                "version_code": "46",
                "asset": {"url": "https://data.winudf.com/XAPK/exact"},
            }
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            url = apkpure._history_download_for_candidate(
                VersionCandidate(name="1.4.9", code="46"),
                "ninja-vpn",
                {"package": "app.ninjavpn.android"},
            )

        self.assertEqual(url, "https://data.winudf.com/XAPK/exact")

    def test_candidate_link_skips_other_routes_on_abi_proof(self):
        # Once history metadata proves no suitable ABI exists, the
        # direct endpoint / HTML routes (same asset pool) must not be
        # tried: each could otherwise trigger the full doomed download.
        # The proof propagates as AbiVariantUnavailableError (not a bare
        # None) so the caller records *why* the candidate failed.
        rows = [
            {
                "package_name": "com.discord",
                "version_name": "351.11 - Stable",
                "version_code": "351011",
                "native_code": ["armeabi-v7a"],
                "asset": {"url": "https://data.winudf.com/XAPK/v7a-only"},
            }
        ]

        with (
            patch("src.apkpure._history_entries", return_value=rows),
            patch("src.apkpure._direct_download_for_candidate") as direct,
            patch("src.apkpure._html_download_link") as html,
        ):
            with self.assertRaises(apkpure.AbiVariantUnavailableError):
                apkpure.get_download_link_for_candidate(
                    VersionCandidate(name="351.11 - Stable", code="351011"),
                    "discord",
                    {"package": "com.discord"},
                )

        direct.assert_not_called()
        html.assert_not_called()

    def test_version_code_endpoint_accepts_matching_version_name_filename(self):
        candidate = VersionCandidate(name="26.08.01", code="262512929")
        config = {"package": "com.adobe.scan.android"}

        with patch(
            "src.apkpure._probe_direct_endpoint",
            return_value="Adobe Scan AI PDF Scanner, OCR_26.08.01_APKPure.xapk",
        ):
            url = apkpure._direct_download_for_candidate(
                candidate, "adobe-scan", config
            )

        self.assertEqual(
            url,
            "https://d.apkpure.net/b/APK/com.adobe.scan.android?versionCode=262512929",
        )

    def test_version_code_endpoint_rejects_wrong_version_filename(self):
        candidate = VersionCandidate(name="26.08.01", code="262512929")
        config = {"package": "com.adobe.scan.android"}

        with patch(
            "src.apkpure._probe_direct_endpoint",
            return_value="Adobe Scan AI PDF Scanner, OCR_26.08.10_APKPure.xapk",
        ):
            url = apkpure._direct_download_for_candidate(
                candidate, "adobe-scan", config
            )

        self.assertIsNone(url)

    def _html_page_response(self, href: str) -> Mock:
        response = Mock(status_code=200)
        response.content = (
            f'<html><body><a id="download_link" href="{href}">'
            "Download</a></body></html>"
        ).encode()
        response.url = "https://apkpure.com/example/com.example.app/download/13.0.1"
        return response

    def test_html_link_rejects_wrong_version_filename(self):
        # Probe #6: the 13.0.1 page served the 11.0.1 file (89.6 MB), which
        # was then downloaded in full and discarded by justapk. The link
        # must be rejected at the 4-byte probe stage.
        candidate = VersionCandidate(name="13.0.1", code="25028")
        config = {"name": "netflix", "package": "com.netflix.mediaclient"}

        with (
            patch(
                "src.apkpure.utils.cf_aware_get",
                return_value=self._html_page_response(
                    "https://data.winudf.com/XAPK/netflix-11"
                ),
            ),
            patch(
                "src.apkpure._probe_direct_endpoint",
                return_value="Netflix_11.0.1 build 19770_APKPure.xapk",
            ) as probe,
        ):
            link = apkpure._html_download_link(
                "13.0.1", "netflix-ninja", config, candidate
            )

        self.assertIsNone(link)
        probe.assert_called_once()

    def test_html_link_accepts_matching_version_filename(self):
        candidate = VersionCandidate(name="13.0.1", code="25028")
        config = {"name": "netflix", "package": "com.netflix.mediaclient"}

        with (
            patch(
                "src.apkpure.utils.cf_aware_get",
                return_value=self._html_page_response(
                    "https://data.winudf.com/XAPK/netflix-13"
                ),
            ),
            patch(
                "src.apkpure._probe_direct_endpoint",
                return_value="Netflix_13.0.1 build 25028_APKPure.xapk",
            ),
        ):
            link = apkpure._html_download_link(
                "13.0.1", "netflix-ninja", config, candidate
            )

        self.assertEqual(link, "https://data.winudf.com/XAPK/netflix-13")

    def test_html_link_returned_when_probe_cannot_determine_filename(self):
        # Filename unreadable (probe failure): keep the old behaviour and
        # return the link; the downloaded manifest is still validated later.
        candidate = VersionCandidate(name="13.0.1", code="25028")
        config = {"name": "netflix", "package": "com.netflix.mediaclient"}

        with (
            patch(
                "src.apkpure.utils.cf_aware_get",
                return_value=self._html_page_response(
                    "https://data.winudf.com/XAPK/netflix-13"
                ),
            ),
            patch(
                "src.apkpure._probe_direct_endpoint",
                side_effect=ValueError("not an APK archive"),
            ),
        ):
            link = apkpure._html_download_link(
                "13.0.1", "netflix-ninja", config, candidate
            )

        self.assertEqual(link, "https://data.winudf.com/XAPK/netflix-13")

    def test_candidate_link_returns_none_when_html_serves_wrong_version(self):
        # End-to-end: history and direct paths miss, the HTML fallback serves
        # the wrong release, so no link is handed to the downloader at all.
        candidate = VersionCandidate(name="29.9.2", code="1299000")
        config = {"name": "viber", "package": "com.viber.voip"}

        with (
            patch(
                "src.apkpure._history_download_for_candidate", return_value=None
            ),
            patch(
                "src.apkpure._direct_download_for_candidate", return_value=None
            ),
            patch(
                "src.apkpure.utils.cf_aware_get",
                return_value=self._html_page_response(
                    "https://data.winudf.com/XAPK/viber-298"
                ),
            ),
            patch(
                "src.apkpure._probe_direct_endpoint",
                return_value="Rakuten Viber Messenger_29.8.1.0_APKPure.xapk",
            ),
        ):
            link = apkpure.get_download_link_for_candidate(
                candidate, "viber", config
            )

        self.assertIsNone(link)


class ApkPureCmsArchiveTests(unittest.TestCase):
    # Shape captured from the live CMS payload for com.viber.voip; the
    # identity must decode to versionName 28.7.0.0 / versionCode 1287000.
    REAL_URL = (
        "https://download.pureapk.com/b/XAPK/"
        "Y29tLnZpYmVyLnZvaXBfMTI4NzAwMF8xYmVjMWUzMw"
        "?_fn=UmFrdXRlbiBWaWJlciBNZXNzZW5nZXJfdjI4LjcuMC4wX2Fwa3B1cmUuY29tLnhhcGs"
        "&as=7fd3f07be6ceffa5047dc17adf0558316b18d0d7&ai=843553503&at=1796702039"
        "&_sa=ai%2Cat&k=99163c800b8bc6413b08488745022df26b1a2257"
        "&_p=Y29tLnZpYmVyLnZvaXA"
        "&c=1%7CCOMMUNICATION%7CZGV2PVZpYmVyJTIwTWVkaWEmdD14YXBrJnM9MjU4NTQ2Njg2"
        "JnZuPTI4LjcuMC4wJnZjPTEyODcwMDA"
    )

    def test_cms_pair_extraction_matches_live_url_shape(self):
        identity = apkpure._cms_pair_from_url(self.REAL_URL, "com.viber.voip")
        self.assertIsNotNone(identity)
        self.assertEqual(identity.name, "28.7.0.0")
        self.assertEqual(identity.code, "1287000")

    def test_cms_entries_ignore_foreign_packages_and_garbage(self):
        response = _cms_response(
            _cms_url("com.example.app", "1.0.0", "100"),
            _cms_url("com.other.app", "9.9.9", "999"),
            "https://download.pureapk.com/b/APK/not-base64!!",
            _cms_url("com.example.app", "1.0.0", "100"),
            _cms_url("com.example.app", "1.1.0", "101", kind="APK"),
        )
        with patch("src.apkpure.utils.cf_aware_get", return_value=response):
            rows = apkpure._cms_history_entries("com.example.app")
        self.assertEqual(
            {(row["version_name"], row["version_code"]) for row in rows},
            {("1.0.0", "100"), ("1.1.0", "101")},
        )

    def test_cms_entries_empty_on_http_failure(self):
        response = Mock(status_code=503, content=b"")
        with patch("src.apkpure.utils.cf_aware_get", return_value=response):
            self.assertEqual(apkpure._cms_history_entries("com.example.app"), [])


class ApkPureResolveMultiSourceTests(unittest.TestCase):
    PACKAGE = "com.example.app"

    def _history_row(self, name: str, code: str, native: list | None = None) -> dict:
        row = {
            "package_name": self.PACKAGE,
            "version_name": name,
            "version_code": code,
        }
        if native is not None:
            row["native_code"] = native
        return row

    def test_resolve_falls_back_to_cms_for_old_versions(self):
        candidates = [VersionCandidate(name="1.0.0")]
        with (
            patch(
                "src.apkpure._history_entries",
                return_value=[self._history_row("3.0.0", "300")],
            ),
            patch(
                "src.apkpure._cms_history_entries",
                return_value=[self._history_row("1.0.0", "100")],
            ) as cms,
            patch("src.apkpure._detail_identity", return_value=None),
        ):
            resolved = apkpure.resolve_candidate_identities(self.PACKAGE, candidates)
        cms.assert_called_once()
        self.assertEqual(resolved[0].code, "100")

    def test_resolve_uses_detail_when_history_and_cms_miss(self):
        candidates = [VersionCandidate(name="3.0.0")]
        with (
            patch("src.apkpure._history_entries", return_value=[]),
            patch("src.apkpure._cms_history_entries", return_value=[]),
            patch(
                "src.apkpure._detail_identity",
                return_value=VersionCandidate(name="3.0.0", code="300"),
            ),
        ):
            resolved = apkpure.resolve_candidate_identities(self.PACKAGE, candidates)
        self.assertEqual(resolved[0].code, "300")

    def test_resolve_skips_cms_when_history_resolves_everything(self):
        candidates = [VersionCandidate(name="3.0.0")]
        with (
            patch(
                "src.apkpure._history_entries",
                return_value=[self._history_row("3.0.0", "300")],
            ),
            patch("src.apkpure._cms_history_entries") as cms,
        ):
            resolved = apkpure.resolve_candidate_identities(self.PACKAGE, candidates)
        cms.assert_not_called()
        self.assertEqual(resolved[0].code, "300")

    def test_resolve_survives_history_exception_and_uses_cms(self):
        candidates = [VersionCandidate(name="1.0.0")]
        with (
            patch(
                "src.apkpure._history_entries",
                side_effect=RuntimeError("edge down"),
            ),
            patch(
                "src.apkpure._cms_history_entries",
                return_value=[self._history_row("1.0.0", "100")],
            ),
        ):
            resolved = apkpure.resolve_candidate_identities(self.PACKAGE, candidates)
        self.assertEqual(resolved[0].code, "100")

    def test_resolve_prefers_arm64_variant_over_larger_code(self):
        rows = [
            self._history_row("2.0.0", "200", native=["armeabi-v7a"]),
            self._history_row("2.0.0", "210", native=["x86_64"]),
            self._history_row("2.0.0", "205", native=["arm64-v8a"]),
        ]
        with patch("src.apkpure._history_entries", return_value=rows):
            resolved = apkpure.resolve_candidate_identities(
                self.PACKAGE, [VersionCandidate(name="2.0.0")]
            )
        self.assertEqual(resolved[0].code, "205")

    def test_resolve_prefers_largest_code_without_arch_info(self):
        rows = [
            self._history_row("2.0.0", "200"),
            self._history_row("2.0.0", "210"),
        ]
        with patch("src.apkpure._history_entries", return_value=rows):
            resolved = apkpure.resolve_candidate_identities(
                self.PACKAGE, [VersionCandidate(name="2.0.0")]
            )
        self.assertEqual(resolved[0].code, "210")

    def test_latest_version_falls_back_to_detail_identity(self):
        with (
            patch("src.apkpure._history_entries", return_value=[]),
            patch(
                "src.apkpure._detail_identity",
                return_value=VersionCandidate(name="3.0.0", code="300"),
            ),
        ):
            version = apkpure.get_latest_version(
                "example", {"name": "example", "package": self.PACKAGE}
            )
        self.assertEqual(version, "3.0.0")


class ApkPureRealisticShapeTests(unittest.TestCase):
    """C5: shapes the simple fixtures did not model -- the
    ``asset.urls`` LIST form, non-string (int) version codes coming
    back from the history API, and HTML pages whose markup repeats
    the ``download_link`` id."""

    PACKAGE = "app.ninjavpn.android"
    CONFIG = {"package": PACKAGE}

    def test_history_download_uses_asset_urls_list_form(self):
        # No singular asset.url at all: candidates live only in the
        # urls list. The first list entry is on an untrusted host and
        # must be skipped; the first trusted list entry wins.
        rows = [
            {
                "package_name": self.PACKAGE,
                "version_name": "1.4.9",
                "version_code": "46",
                "asset": {
                    "urls": [
                        "https://winudf.com.example.org/XAPK/untrusted",
                        "https://data.winudf.com/XAPK/from-list",
                        "https://data.winudf.com/XAPK/from-list-later",
                    ]
                },
            }
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            url = apkpure._history_download_for_candidate(
                VersionCandidate(name="1.4.9", code="46"),
                "ninja-vpn",
                self.CONFIG,
            )

        self.assertEqual(url, "https://data.winudf.com/XAPK/from-list")

    def test_history_download_accepts_int_version_code(self):
        rows = [
            {
                "package_name": self.PACKAGE,
                "version_name": "1.4.9",
                "version_code": 46,  # int, not str
                "asset": {"url": "https://data.winudf.com/XAPK/int-code"},
            }
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            url = apkpure._history_download_for_candidate(
                VersionCandidate(name="1.4.9", code="46"),
                "ninja-vpn",
                self.CONFIG,
            )

        self.assertEqual(url, "https://data.winudf.com/XAPK/int-code")

    def test_latest_version_accepts_int_version_codes(self):
        rows = [
            {
                "package_name": self.PACKAGE,
                "version_name": "1.4.8",
                "version_code": 45,
            },
            {
                "package_name": self.PACKAGE,
                "version_name": "1.4.9",
                "version_code": 46,
            },
        ]

        with patch("src.apkpure._history_entries", return_value=rows):
            version = apkpure.get_latest_version(
                "ninja-vpn",
                {"name": "ninja-vpn", "package": self.PACKAGE},
            )

        self.assertEqual(version, "1.4.9")

    def test_history_entries_preserve_int_code_from_real_payload(self):
        # Exercise the real _history_entries (requests seam patched):
        # an int version_code in the JSON payload must survive and
        # still produce a usable identity.
        row = {
            "package_name": self.PACKAGE,
            "version_name": "1.4.9",
            "version_code": 46,
            "asset": {"urls": ["https://data.winudf.com/XAPK/x"]},
        }
        response = Mock(status_code=200)
        response.json.return_value = {"version_list": [row]}

        with patch(
            "src.apkpure.utils.cf_aware_get", return_value=response
        ):
            rows = apkpure._history_entries(self.PACKAGE)

        self.assertEqual(rows, [row])
        identity = apkpure._history_identity(rows[0], self.PACKAGE)
        self.assertIsNotNone(identity)
        self.assertEqual(identity.code, "46")

    def test_html_link_picks_first_of_duplicate_download_link_ids(self):
        # Real pages repeat ids; soup.find returns the first matching
        # anchor in document order, and that is the link production
        # hands to the downloader.
        response = Mock(status_code=200)
        response.content = (
            b"<html><body>"
            b'<a id="download_link" href="https://data.winudf.com/XAPK/first">One</a>'
            b'<a id="download_link" href="https://data.winudf.com/XAPK/second">Two</a>'
            b"</body></html>"
        )
        response.url = (
            "https://apkpure.com/example/app.ninjavpn.android/download/1.4.9"
        )
        config = {"name": "ninja-vpn", "package": self.PACKAGE}

        with patch(
            "src.apkpure.utils.cf_aware_get", return_value=response
        ):
            link = apkpure._html_download_link("1.4.9", "ninja-vpn", config)

        self.assertEqual(link, "https://data.winudf.com/XAPK/first")


if __name__ == "__main__":
    unittest.main()
