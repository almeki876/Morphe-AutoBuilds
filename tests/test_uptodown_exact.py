from __future__ import annotations

import os
import unittest
from unittest import mock

from src import providers, uptodown_exact
from src.versioning import VersionCandidate


class UptodownExactTests(unittest.TestCase):
    @mock.patch("src.uptodown_exact.utils.cf_aware_get")
    def test_current_page_hash_requires_exact_package_and_version(
        self,
        get: mock.Mock,
    ) -> None:
        response = mock.Mock(status_code=200)
        response.content = b"""
            <html><head><title>Amazon Shopping 32.13.2.100</title></head>
            <body><div class="version">32.13.2.100</div><table>
              <tr><td></td><th>SHA256</th><td>2fd6af83751c86ce3822f8f8bc874d2a64db462c5e798364d54fac00b8b1c109</td></tr>
              <tr><td></td><th>Package Name</th><td>com.amazon.mShop.android.shopping</td></tr>
            </table></body></html>
        """
        get.return_value = response

        self.assertEqual(
            uptodown_exact._current_page_hash(
                "com.amazon.mShop.android.shopping",
                VersionCandidate(name="32.13.2.100"),
                "amazon-shopping",
            ),
            "2fd6af83751c86ce3822f8f8bc874d2a64db462c5e798364d54fac00b8b1c109",
        )
        self.assertIsNone(
            uptodown_exact._current_page_hash(
                "com.example.other",
                VersionCandidate(name="32.13.2.100"),
                "amazon-shopping",
            )
        )

    # The web-history route runs before the current-page route and
    # is not the route under test: mock it out instead of letting
    # the test pass only because a real fetch happened to fail.
    @mock.patch("src.uptodown_exact._resolve_web_history_identities")
    @mock.patch("src.virustotal_identity.identities_for_sha256")
    @mock.patch("src.uptodown_exact._current_page_hash", return_value="a" * 64)
    @mock.patch("src.uptodown_exact._configured_slugs", return_value=["amazon-shopping"])
    @mock.patch("src.uptodown_exact._iter_api_version_entries", return_value=iter(()))
    def test_current_page_sha_and_vt_manifest_enrich_exact_identity(
        self,
        api_entries: mock.Mock,
        configured_slugs: mock.Mock,
        current_page_hash: mock.Mock,
        identities_for_sha256: mock.Mock,
        web_history: mock.Mock,
    ) -> None:
        identities_for_sha256.return_value = [
            VersionCandidate(name="32.13.2.100", code="1241320216")
        ]
        requested = VersionCandidate(name="32.13.2.100", raw="32.13.2.100")
        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "test-key"}):
            resolved = uptodown_exact.resolve_candidate_identities(
                "com.amazon.mShop.android.shopping",
                [requested],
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
        identities_for_sha256.assert_called_once_with(
            "a" * 64,
            "com.amazon.mShop.android.shopping",
        )

    def test_entry_matches_separate_version_name_and_code(self) -> None:
        entry = {
            "version": "32.13.2.100",
            "versionCode": 1241320216,
            "fileID": 99,
        }
        candidate = VersionCandidate(
            name="32.13.2.100",
            code="1241320216",
        )

        self.assertTrue(uptodown_exact._entry_matches_candidate(entry, candidate))

    def test_entry_rejects_same_name_with_wrong_version_code(self) -> None:
        entry = {
            "version": "32.13.2.100",
            "versionCode": 1241320016,
            "fileID": 99,
        }
        candidate = VersionCandidate(
            name="32.13.2.100",
            code="1241320216",
        )

        self.assertFalse(uptodown_exact._entry_matches_candidate(entry, candidate))

    @mock.patch("src.uptodown_exact.legacy._api_get")
    @mock.patch("src.uptodown_exact.legacy._api_app_id", return_value="12345")
    def test_resolve_candidate_identities_enriches_patch_name_with_live_code(
        self,
        api_app_id: mock.Mock,
        api_get: mock.Mock,
    ) -> None:
        versions = mock.Mock(status_code=200)
        versions.json.return_value = {
            "data": [
                {
                    "version": "32.13.2.100",
                    "versionCode": 1241320216,
                    "fileID": 67890,
                }
            ]
        }
        api_get.return_value = versions

        resolved = uptodown_exact.resolve_candidate_identities(
            "com.amazon.mShop.android.shopping",
            [VersionCandidate(name="32.13.2.100")],
        )

        self.assertEqual(
            resolved,
            [VersionCandidate(name="32.13.2.100", code="1241320216")],
        )
        api_app_id.assert_called_once_with("com.amazon.mShop.android.shopping")

    @mock.patch("src.uptodown_exact.legacy._api_get")
    @mock.patch("src.uptodown_exact.legacy._api_app_id", return_value="12345")
    def test_resolve_candidate_identities_recovers_name_from_patch_version_code(
        self,
        api_app_id: mock.Mock,
        api_get: mock.Mock,
    ) -> None:
        versions = mock.Mock(status_code=200)
        versions.json.return_value = {
            "data": [
                {
                    "version": "8.8.6",
                    "versionCode": 88600,
                    "fileID": 42,
                }
            ]
        }
        api_get.return_value = versions

        resolved = uptodown_exact.resolve_candidate_identities(
            "com.teslacoilsw.launcher",
            [VersionCandidate(name="88600", code="88600")],
        )

        self.assertEqual(
            resolved,
            [VersionCandidate(name="8.8.6", code="88600")],
        )
        api_app_id.assert_called_once_with("com.teslacoilsw.launcher")

    @mock.patch("src.uptodown_exact.legacy._api_get")
    @mock.patch("src.uptodown_exact.legacy._api_app_id", return_value="12345")
    def test_exact_api_paginates_until_matching_release(
        self,
        api_app_id: mock.Mock,
        api_get: mock.Mock,
    ) -> None:
        first_page = mock.Mock(status_code=200)
        first_page.json.return_value = {
            "data": [
                {
                    "version": f"31.0.{index}.100",
                    "versionCode": 1000000000 + index,
                    "fileID": index + 1,
                }
                for index in range(50)
            ]
        }
        second_page = mock.Mock(status_code=200)
        second_page.json.return_value = {
            "data": [
                {
                    "version": "32.13.2.100",
                    "versionCode": 1241320216,
                    "fileID": 67890,
                }
            ]
        }
        download_response = mock.Mock(status_code=200)
        download_response.json.return_value = {
            "data": {
                "downloadURL": "https://dw.uptodown.com/dwn/exact-token"
            }
        }
        api_get.side_effect = [first_page, second_page, download_response]

        link = uptodown_exact._exact_api_download_link(
            "com.amazon.mShop.android.shopping",
            VersionCandidate(
                name="32.13.2.100",
                code="1241320216",
            ),
        )

        self.assertEqual(link, "https://dw.uptodown.com/dwn/exact-token")
        api_app_id.assert_called_once_with("com.amazon.mShop.android.shopping")
        self.assertIn("page[offset]=0", api_get.call_args_list[0].args[0])
        self.assertIn("page[offset]=50", api_get.call_args_list[1].args[0])
        self.assertEqual(
            api_get.call_args_list[2].args[0],
            "/apps/12345/file/67890/downloadUrl?update=0",
        )

    @mock.patch("src.uptodown_exact.legacy._api_get")
    @mock.patch("src.uptodown_exact.legacy._api_app_id", return_value="12345")
    def test_exact_api_rejects_download_url_when_success_is_zero(
        self,
        api_app_id: mock.Mock,
        api_get: mock.Mock,
    ) -> None:
        versions = mock.Mock(status_code=200)
        versions.json.return_value = {
            "data": [
                {
                    "version": "32.13.2.100",
                    "versionCode": 1241320216,
                    "fileID": 67890,
                }
            ]
        }
        download_response = mock.Mock(status_code=200)
        download_response.json.return_value = {
            "success": 0,
            "data": {
                "downloadURL": "https://dw.uptodown.com/dwn/disowned"
            },
        }
        api_get.side_effect = [versions, download_response]

        link = uptodown_exact._exact_api_download_link(
            "com.amazon.mShop.android.shopping",
            VersionCandidate(
                name="32.13.2.100",
                code="1241320216",
            ),
        )

        self.assertIsNone(link)
        api_app_id.assert_called_once_with("com.amazon.mShop.android.shopping")

    @mock.patch("src.uptodown_exact.legacy._api_get")
    @mock.patch("src.uptodown_exact.legacy._api_app_id", return_value="12345")
    def test_exact_api_never_substitutes_nearby_release(
        self,
        api_app_id: mock.Mock,
        api_get: mock.Mock,
    ) -> None:
        versions = mock.Mock(status_code=200)
        versions.json.return_value = {
            "data": [
                {
                    "version": "32.13.0.100",
                    "versionCode": 1241320016,
                    "fileID": 11111,
                }
            ]
        }
        api_get.return_value = versions

        link = uptodown_exact._exact_api_download_link(
            "com.amazon.mShop.android.shopping",
            VersionCandidate(
                name="32.13.2.100",
                code="1241320216",
            ),
        )

        self.assertIsNone(link)
        self.assertEqual(api_get.call_count, 1)

    def test_download_url_must_stay_on_uptodown_domains(self) -> None:
        self.assertEqual(
            uptodown_exact._safe_download_url(
                "https://dw.uptodown.com/dwn/exact-token"
            ),
            "https://dw.uptodown.com/dwn/exact-token",
        )
        self.assertIsNone(
            uptodown_exact._safe_download_url("https://example.com/fake.apk")
        )

    def test_entry_identity_derives_code_from_composite_label(self) -> None:
        self.assertEqual(
            uptodown_exact._entry_identity({"version": "4.3.2360"}),
            VersionCandidate(name="4.3.2360", code="2360"),
        )
        self.assertEqual(
            uptodown_exact._entry_identity({"version": "18.8.3.1022711984"}),
            VersionCandidate(name="18.8.3.1022711984", code="1022711984"),
        )

    def test_entry_identity_never_splits_plain_version_names(self) -> None:
        self.assertEqual(
            uptodown_exact._entry_identity({"version": "32.13.2.100"}),
            VersionCandidate(name="32.13.2.100"),
        )
        self.assertEqual(
            uptodown_exact._entry_identity({"version": "8.8.6"}),
            VersionCandidate(name="8.8.6"),
        )

    def test_entry_identity_accepts_snake_case_code_and_explicit_wins(self) -> None:
        self.assertEqual(
            uptodown_exact._entry_identity(
                {"versionName": "8.8.6", "version_code": "88600"}
            ),
            VersionCandidate(name="8.8.6", code="88600"),
        )
        self.assertEqual(
            uptodown_exact._entry_identity(
                {"version": "4.3.2360", "versionCode": 9999}
            ),
            VersionCandidate(name="4.3.2360", code="9999"),
        )

    def test_composite_entry_matches_candidate_with_real_code(self) -> None:
        self.assertTrue(
            uptodown_exact._entry_matches_candidate(
                {"version": "4.3.2360"},
                VersionCandidate(name="4.3.2360", code="2360"),
            )
        )

    @mock.patch("src.virustotal_identity.identities_for_sha256")
    @mock.patch("src.uptodown_exact.legacy._api_get")
    @mock.patch("src.uptodown_exact.legacy._api_app_id", return_value="12345")
    def test_entry_sha256_and_vt_prove_code_for_strict_candidate(
        self,
        api_app_id: mock.Mock,
        api_get: mock.Mock,
        identities_for_sha256: mock.Mock,
    ) -> None:
        versions = mock.Mock(status_code=200)
        versions.json.return_value = {
            "data": [
                {"version": "9.1", "fileID": 7, "sha256": "b" * 64},
            ]
        }
        api_get.return_value = versions
        identities_for_sha256.return_value = [
            VersionCandidate(name="9.1", code="9100")
        ]

        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "test-key"}):
            resolved = uptodown_exact.resolve_candidate_identities(
                "com.example.someapp",
                [VersionCandidate(name="9.1", code="9100")],
            )

        self.assertEqual(resolved, [VersionCandidate(name="9.1", code="9100")])
        identities_for_sha256.assert_called_once_with(
            "b" * 64, "com.example.someapp"
        )

    @mock.patch("src.uptodown_exact.utils.cf_aware_get")
    @mock.patch("src.uptodown_exact._configured_slugs", return_value=["windscribe"])
    @mock.patch("src.uptodown_exact.legacy._api_get")
    @mock.patch("src.uptodown_exact.legacy._api_app_id", return_value="12345")
    def test_web_history_resolves_when_api_history_is_empty(
        self,
        api_app_id: mock.Mock,
        api_get: mock.Mock,
        configured_slugs: mock.Mock,
        get: mock.Mock,
    ) -> None:
        api_versions = mock.Mock(status_code=200)
        api_versions.json.return_value = {"data": []}
        api_get.return_value = api_versions

        versions_page = mock.Mock(status_code=200)
        versions_page.content = (
            b'<html><body><h1 id="detail-app-name" '
            b'data-code="777">Windscribe</h1></body></html>'
        )
        history = mock.Mock(status_code=200)
        history.json.return_value = {
            "data": [{"version": "4.3.2360", "versionCode": 2360, "fileID": 55}]
        }
        get.side_effect = [versions_page, history]

        requested = VersionCandidate(name="4.3.2360", raw="4.3.2360")
        resolved = uptodown_exact.resolve_candidate_identities(
            "com.windscribe.vpn",
            [requested],
        )

        self.assertEqual(
            resolved,
            [VersionCandidate(name="4.3.2360", code="2360", raw="4.3.2360")],
        )
        self.assertIn("/apps/777/versions/1", get.call_args_list[1].args[0])

    @mock.patch("src.virustotal_identity.identities_for_sha256")
    @mock.patch("src.uptodown_exact.utils.cf_aware_get")
    @mock.patch("src.uptodown_exact._configured_slugs", return_value=["someapp"])
    @mock.patch("src.uptodown_exact.legacy._api_get")
    @mock.patch("src.uptodown_exact.legacy._api_app_id", return_value="12345")
    def test_historical_page_sha_and_vt_resolve_older_release(
        self,
        api_app_id: mock.Mock,
        api_get: mock.Mock,
        configured_slugs: mock.Mock,
        get: mock.Mock,
        identities_for_sha256: mock.Mock,
    ) -> None:
        api_versions = mock.Mock(status_code=200)
        api_versions.json.return_value = {"data": []}
        api_get.return_value = api_versions
        identities_for_sha256.return_value = [
            VersionCandidate(name="9.1", code="9100")
        ]

        code_page = mock.Mock(status_code=200)
        code_page.content = (
            b'<html><body><h1 id="detail-app-name" '
            b'data-code="777">SomeApp</h1></body></html>'
        )
        empty_history = mock.Mock(status_code=200)
        empty_history.json.return_value = {"data": []}
        current_page = mock.Mock(status_code=200)
        current_page.content = b"""
            <html><head><title>SomeApp 9.2</title></head>
            <body><div class="version">9.2</div><table>
              <tr><td></td><th>SHA256</th><td>cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc</td></tr>
              <tr><td></td><th>Package Name</th><td>com.example.someapp</td></tr>
            </table></body></html>
        """
        versions_page = mock.Mock(status_code=200)
        versions_page.content = b"""
            <html><body><h1 id="detail-app-name" data-code="777">SomeApp</h1>
            <div id="versions-items-list">
              <a class="item" href="/android/download/555-x">
                <span class="version">9.1</span>
              </a>
            </div></body></html>
        """
        historical_page = mock.Mock(status_code=200)
        historical_page.content = b"""
            <html><head><title>SomeApp 9.1</title></head>
            <body><div class="version">9.1</div><table>
              <tr><td></td><th>SHA256</th><td>dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd</td></tr>
              <tr><td></td><th>Package Name</th><td>com.example.someapp</td></tr>
            </table></body></html>
        """
        get.side_effect = [
            code_page,
            empty_history,
            current_page,
            versions_page,
            historical_page,
        ]

        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "test-key"}):
            resolved = uptodown_exact.resolve_candidate_identities(
                "com.example.someapp",
                [VersionCandidate(name="9.1", code="9100")],
            )

        self.assertEqual(resolved, [VersionCandidate(name="9.1", code="9100")])
        identities_for_sha256.assert_called_once_with(
            "d" * 64, "com.example.someapp"
        )

    def test_provider_registry_uses_exact_wrapper(self) -> None:
        self.assertIs(providers.MODULES["uptodown"], uptodown_exact)

    @mock.patch(
        "src.uptodown_exact.fallback.get_download_link_for_candidate",
        return_value="https://dw.uptodown.com/dwn/fallback-token",
    )
    @mock.patch(
        "src.uptodown_exact._exact_api_download_link",
        side_effect=RuntimeError("temporary eAPI failure"),
    )
    def test_provider_falls_back_without_weakening_candidate(
        self,
        exact_api: mock.Mock,
        fallback: mock.Mock,
    ) -> None:
        candidate = VersionCandidate(name="11.4.5")
        config = {
            "name": "adobe-lightroom-mobile",
            "package": "com.adobe.lrmobile",
        }

        link = uptodown_exact.get_download_link_for_candidate(
            candidate,
            "lightroom",
            config,
        )

        self.assertEqual(link, "https://dw.uptodown.com/dwn/fallback-token")
        exact_api.assert_called_once_with("com.adobe.lrmobile", candidate)
        fallback.assert_called_once_with(candidate, "lightroom", config)


if __name__ == "__main__":
    unittest.main()


class ApplyIdentityGateTests(unittest.TestCase):
    def test_name_only_match_does_not_clear_pending(self) -> None:
        requested = VersionCandidate(name="32.13.2.100", raw="32.13.2.100")
        resolved = [requested]
        pending = {0}
        uptodown_exact._apply_identity(
            "com.amazon.mShop.android.shopping",
            VersionCandidate(name="32.13.2.100"),
            [requested],
            resolved,
            pending,
            0,
        )
        self.assertEqual(pending, {0})
        self.assertIsNone(resolved[0].code)

    def test_code_bearing_match_clears_pending(self) -> None:
        requested = VersionCandidate(name="32.13.2.100", raw="32.13.2.100")
        resolved = [requested]
        pending = {0}
        uptodown_exact._apply_identity(
            "com.amazon.mShop.android.shopping",
            VersionCandidate(name="32.13.2.100", code="1241320216"),
            [requested],
            resolved,
            pending,
            0,
        )
        self.assertEqual(pending, set())
        self.assertEqual(resolved[0].code, "1241320216")
