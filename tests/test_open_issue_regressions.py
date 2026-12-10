import unittest
from pathlib import Path
from unittest import mock

from scripts import download_apks
from src import apk_identity, downloader, uptodown_direct, versioning
from src.versioning import VersionCandidate, parse_candidate


class OpenIssueRegressionTests(unittest.TestCase):
    def test_github_tag_can_omit_manifest_trailing_zero_component(self) -> None:
        candidate = VersionCandidate(name="4.14")
        self.assertTrue(candidate.matches("4.14.0", "42218017"))
        self.assertFalse(candidate.matches("4.14.1", "42218017"))

    def test_trailing_zero_equivalence_does_not_weaken_known_version_code(self) -> None:
        candidate = VersionCandidate(name="4.14", code="42218017")
        self.assertFalse(candidate.matches("4.14.0", "42218018"))

    def test_numeric_cli_version_code_is_attached_by_resolution(self) -> None:
        # Audit B2-01: a bare numeric CLI value is ambiguous (it may
        # be a versionCode or a numeric versionName), so parse must NOT
        # assert it as the code.  Resolution attaches the real code;
        # only the resolved candidate compares codes, and a differing
        # known code then fails even on an exact name match.
        candidate = parse_candidate("88600 (1 patch)")
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertIsNone(candidate.code)
        resolved = VersionCandidate(name=candidate.name, code="88600")
        self.assertTrue(resolved.matches("8.8.6", "88600"))
        self.assertFalse(resolved.matches("8.8.9", "88900"))
        self.assertFalse(resolved.matches("88600", "88601"))

    def test_nova_code_prefixed_manifest_name_matches_exact_candidate(self) -> None:
        candidate = parse_candidate("88600 (8.8.6)")
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertTrue(candidate.matches("88600 (8.8.6)", "88600"))
        self.assertFalse(candidate.matches("88600 (8.8.5)", "88600"))
        self.assertFalse(candidate.matches("88600 (8.8.6)", "88500"))

    def test_exact_version_code_allows_missing_split_version_name(self) -> None:
        candidate = VersionCandidate(name="12.12.0", code="121200004")
        self.assertTrue(candidate.matches("", "121200004"))
        self.assertFalse(candidate.matches("", "121200003"))
        self.assertFalse(VersionCandidate(name="12.12.0").matches("", "121200004"))

    def test_aapt_package_line_survives_later_resource_error(self) -> None:
        completed = mock.Mock(
            returncode=1,
            stdout="package: name='tv.twitch.android.app' versionCode='1100000018' versionName='13.0.0.2'\n",
            stderr="AndroidManifest.xml:26: error: ERROR getting 'android:icon' attribute",
        )
        with mock.patch("src.apk_identity.subprocess.run", return_value=completed):
            identity = apk_identity._read_plain_apk_identity(Path("twitch.apk"), "aapt")
        self.assertEqual(identity.package_name, "tv.twitch.android.app")
        self.assertEqual(identity.version_name, "13.0.0.2")
        self.assertEqual(identity.version_code, "1100000018")

    def test_discovered_provider_code_enriches_expected_identity(self) -> None:
        package = "com.overlook.android.fing"
        versioning.remember_version_code(package, "12.12.0", "121200004")
        with (
            mock.patch("scripts.download_apks.providers.load_config", return_value={}),
            mock.patch("scripts.download_apks.providers.configured_package", return_value=package),
        ):
            candidate = download_apks._expected_candidate(
                "fing", "apkmirror", "12.12.0", [VersionCandidate(name="12.12.0")]
            )
        self.assertEqual(candidate.code, "121200004")
        self.assertTrue(candidate.matches("", "121200004"))

    def test_discovered_provider_code_enrichment_is_strict(self) -> None:
        # A code learned from live provider metadata turns a raw patch CLI
        # candidate into an exact identity: a same-name sibling build with
        # the next versionCode must be rejected at download time.
        package = "com.windscribe.vpn"
        versioning.remember_version_code(package, "4.3.2360", "2360")
        raw_candidate = VersionCandidate(name="4.3.2360", raw="4.3.2360")
        with (
            mock.patch("scripts.download_apks.providers.load_config", return_value={}),
            mock.patch("scripts.download_apks.providers.configured_package", return_value=package),
        ):
            candidate = download_apks._expected_candidate(
                "windscribe-vpn", "apkpure", "4.3.2360", [raw_candidate]
            )
        self.assertEqual(candidate, VersionCandidate(name="4.3.2360", code="2360"))
        self.assertIsNone(candidate.raw)
        self.assertTrue(candidate.matches("4.3.2360", "2360"))
        self.assertFalse(candidate.matches("4.3.2360", "2361"))

    def test_configured_version_code_pin_supplies_exact_identity(self) -> None:
        # Windscribe 4.3.2360 exists as a phone build (2360) and a TV build
        # (2361); the bundle targets only 2360.  Production resolves the
        # exact code from live provider metadata at runtime
        # (download_apks._expected_candidate: never a hardcoded config
        # pin — R7-D-1 removed the stale comment that claimed otherwise),
        # so this test mocks the resolver itself instead of letting it
        # reach a real provider.
        with (
            mock.patch.dict(versioning._DISCOVERED_VERSION_CODES, {}, clear=True),
            mock.patch(
                "scripts.download_apks.providers.configured_package",
                return_value="com.windscribe.vpn",
            ),
            mock.patch(
                "scripts.download_apks.play_version_resolver.resolve_version_code",
                return_value="2360",
            ) as resolve,
        ):
            selected = download_apks._expected_candidate(
                "windscribe-vpn",
                "apkpure",
                "4.3.2360",
                [VersionCandidate(name="4.3.2360", raw="4.3.2360")],
            )
        resolve.assert_called_once()
        self.assertEqual(selected, VersionCandidate(name="4.3.2360", code="2360"))
        self.assertTrue(selected.matches("4.3.2360", "2360"))
        self.assertFalse(selected.matches("4.3.2360", "2361"))

    def test_unresolvable_version_code_falls_back_to_name_only_identity(self) -> None:
        # R7-D-1: the resolver's failure branch must also be pinned by
        # fixture — when dynamic resolution fails, _expected_candidate
        # validates on the versionName alone instead of failing the
        # download (the sibling-code rejection above only applies once
        # a code was actually resolved).
        with (
            mock.patch.dict(versioning._DISCOVERED_VERSION_CODES, {}, clear=True),
            mock.patch(
                "scripts.download_apks.providers.configured_package",
                return_value="com.windscribe.vpn",
            ),
            mock.patch(
                "scripts.download_apks.play_version_resolver.resolve_version_code",
                side_effect=download_apks.play_version_resolver.VersionCodeResolutionError(
                    "no provider could resolve a versionCode"
                ),
            ),
        ):
            selected = download_apks._expected_candidate(
                "windscribe-vpn",
                "apkpure",
                "4.3.2360",
                [VersionCandidate(name="4.3.2360", raw="4.3.2360")],
            )
        self.assertIsNotNone(selected)
        assert selected is not None
        self.assertIsNone(selected.code)
        self.assertTrue(selected.matches("4.3.2360", "2361"))

    def test_patch_candidate_code_beats_stale_provider_pin(self) -> None:
        candidate = VersionCandidate(
            name="32.13.2.100",
            code="1241320216",
        )
        with mock.patch(
            "scripts.download_apks.providers.load_config",
            return_value={
                "version": "32.13.2.100",
                "version_code": "1241322016",
            },
        ):
            selected = download_apks._expected_candidate(
                "amazon-shopping",
                "apkpure",
                "32.13.2.100",
                [candidate],
            )
        self.assertEqual(selected, candidate)

    def test_play_selection_uses_resolved_patch_identity_unchanged(self) -> None:
        candidate = VersionCandidate(
            name="32.13.2.100",
            code="1241320216",
        )
        selected = download_apks._preferred_play_candidate(
            "amazon-shopping",
            "com.amazon.mShop.android.shopping",
            [candidate],
        )
        self.assertEqual(selected, candidate)

    def test_downloader_patch_candidate_overrides_stale_provider_pin(self) -> None:
        candidate = VersionCandidate(
            name="32.13.2.100",
            code="1241320216",
        )
        provider_module = mock.Mock()
        provider_module.get_download_link_for_candidate.return_value = (
            "https://example.invalid/amazon.apk"
        )
        config = {
            "name": "amazon-shopping",
            "package": "com.amazon.mShop.android.shopping",
            "version": "32.13.2.100",
            "version_code": "1241322016",
            "cache": False,
        }

        with (
            mock.patch("src.downloader.providers.load_config", return_value=config),
            mock.patch.dict(
                "src.downloader.providers.MODULES",
                {"apkpure": provider_module},
            ),
            mock.patch(
                "src.downloader.download_resource",
                return_value=Path("amazon.apk"),
            ),
            mock.patch(
                "src.downloader.apk_cache.is_valid_apk_archive",
                return_value=True,
            ),
            # download_platform now verifies the downloaded file's
            # identity and ABI before accepting it (I1 D2); the fake
            # "amazon.apk" path is not a real APK, so stub the gates.
            mock.patch("src.downloader.apk_identity.validate_identity"),
            mock.patch("src.downloader.apk_validation.validate_required_abi"),
            mock.patch("src.downloader.provenance.record"),
        ):
            filepath, version = downloader.download_platform(
                "amazon-shopping",
                "apkpure",
                "cli.jar",
                "patches.rvp",
                "arm64-v8a",
                version_candidates=[candidate],
            )

        self.assertEqual(filepath, Path("amazon.apk"))
        self.assertEqual(version, "32.13.2.100")
        provider_module.get_download_link_for_candidate.assert_called_once_with(
            candidate,
            "amazon-shopping",
            mock.ANY,
        )

    def test_poweramp_build_label_is_not_android_version_code(self) -> None:
        candidate = parse_candidate("build-1025-bundle-play (1 patch)")
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.name, "build-1025-bundle-play")
        self.assertIsNone(candidate.code)
        self.assertTrue(candidate.matches("build-1025-bundle-play", "1025004"))
        self.assertFalse(candidate.matches("build-1024-bundle-play", "1025004"))

    def test_composite_asset_version_matches_manifest_name_and_code(self) -> None:
        candidate = VersionCandidate(name="21.0.0.40")
        self.assertTrue(candidate.matches("21.0.0", "40"))
        self.assertFalse(candidate.matches("21.0.0", "41"))
        self.assertFalse(candidate.matches("20.0.0", "40"))

    def test_uptodown_history_card_uses_current_data_attributes(self) -> None:
        soup = uptodown_direct.BeautifulSoup(
            """
            <div data-version-id="987654"
                 data-url="https://amazon-shopping.en.uptodown.com/android"
                 data-extra-url="download">
              <span class="type">xapk</span>
              <span class="version">32.13.2.100</span>
            </div>
            """,
            "html.parser",
        )
        card = soup.select_one("[data-version-id]")
        self.assertIsNotNone(card)
        assert card is not None
        candidate = VersionCandidate(name="32.13.2.100", code="1241320216")

        self.assertTrue(
            uptodown_direct._history_card_matches_candidate(card, candidate)
        )
        self.assertEqual(
            uptodown_direct._history_download_page(
                card, "https://amazon-shopping.en.uptodown.com/android"
            ),
            "https://amazon-shopping.en.uptodown.com/android/download/987654",
        )

    def test_uptodown_history_resolves_exact_version_card_before_legacy_api(self) -> None:
        html = b"""
        <div id="versions-items-list">
          <div data-version-id="424242"
               data-url="https://crunchyroll.en.uptodown.com/android"
               data-extra-url="download">
            <span class="type">xapk</span>
            <span class="version">3.112.2</span>
          </div>
        </div>
        """
        response = mock.Mock(status_code=200, content=html)
        with (
            mock.patch.object(
                uptodown_direct,
                "_base_urls",
                return_value=["https://crunchyroll.en.uptodown.com/android"],
            ),
            mock.patch("src.uptodown_direct.utils.cf_aware_get", return_value=response),
            mock.patch(
                "src.uptodown_direct.legacy._download_url_from_page",
                return_value="https://dw.uptodown.com/dwn/example",
            ) as resolve,
        ):
            link = uptodown_direct._direct_link_from_history(
                VersionCandidate(name="3.112.2"),
                "crunchyroll",
                {"name": "crunchyroll", "package": "com.crunchyroll.crunchyroid"},
            )

        self.assertEqual(link, "https://dw.uptodown.com/dwn/example")
        resolve.assert_called_once_with(
            "https://crunchyroll.en.uptodown.com/android/download/424242"
        )

    def test_uptodown_history_rejects_external_data_url(self) -> None:
        soup = uptodown_direct.BeautifulSoup(
            """
            <div data-version-id="7"
                 data-url="https://example.invalid/android"
                 data-extra-url="download">
              <span class="version">11.4.5</span>
            </div>
            """,
            "html.parser",
        )
        card = soup.select_one("[data-version-id]")
        self.assertIsNotNone(card)
        assert card is not None
        self.assertIsNone(
            uptodown_direct._history_download_page(
                card, "https://adobe-lightroom-mobile.en.uptodown.com/android"
            )
        )


if __name__ == "__main__":
    unittest.main()
