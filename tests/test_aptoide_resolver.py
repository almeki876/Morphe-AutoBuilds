from __future__ import annotations

import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from src import aptoide_resolver, utils
from src.versioning import VersionCandidate, discovered_version_code


class _Response:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self) -> None:
        pass

    def json(self):
        return self._payload


def _item(package: str, vername: str, vercode, rank: str | None = None) -> dict:
    file_data = {"vername": vername, "vercode": vercode}
    if rank is not None:
        file_data["malware"] = {"rank": rank}
    return {"package": package, "file": file_data}


def _fake_get(pages: dict):
    """Dispatch listAppVersions responses by (aab, offset)."""

    def get(url: str):
        query = parse_qs(urlparse(url).query)
        offset = int(query.get("offset", ["0"])[0])
        aab = "aab" in query
        payload = pages.get((aab, offset))
        if payload is None:
            payload = {"info": {"status": "OK"}, "list": []}
        return _Response(payload)

    return get


class AptoideResolverTests(unittest.TestCase):
    def test_resolves_code_from_live_top_level_list_shape(self) -> None:
        package = "com.example.resolverlive"
        pages = {
            (False, 0): {
                "info": {"status": "OK"},
                "list": [
                    _item(package, "2.26.49.1", 264900110),
                    _item(package, "2.23.8.78", 230878003),
                ],
            }
        }
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get", side_effect=_fake_get(pages)
        ):
            resolved = aptoide_resolver.resolve_candidate_identities(
                package, [VersionCandidate(name="2.26.49.1")]
            )
        self.assertEqual(resolved[0].code, "264900110")
        self.assertEqual(
            discovered_version_code(package, "2.26.49.1"), "264900110"
        )

    def test_resolves_code_from_legacy_datalist_shape(self) -> None:
        package = "com.example.resolverlegacy"
        pages = {
            (False, 0): {
                "datalist": {
                    "list": [_item(package, "8.8.6", 88600)],
                    "next": 1,
                }
            }
        }
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get", side_effect=_fake_get(pages)
        ):
            resolved = aptoide_resolver.resolve_candidate_identities(
                package, [VersionCandidate(name="8.8.6")]
            )
        self.assertEqual(resolved[0].code, "88600")

    def test_aab_pass_resolves_build_missing_from_default_listing(self) -> None:
        package = "com.example.resolveraab"
        pages = {
            (False, 0): {
                "list": [_item(package, "2.26.49.1", 264900110)],
            },
            (True, 0): {
                "list": [_item(package, "2.26.48.74", 264807411)],
            },
        }
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get", side_effect=_fake_get(pages)
        ):
            resolved = aptoide_resolver.resolve_candidate_identities(
                package, [VersionCandidate(name="2.26.48.74")]
            )
        self.assertEqual(resolved[0].code, "264807411")

    def test_sibling_version_is_not_substituted(self) -> None:
        package = "com.example.resolversibling"
        pages = {
            (False, 0): {"list": [_item(package, "2.26.49.2", 264900120)]},
            (True, 0): {"list": []},
        }
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get", side_effect=_fake_get(pages)
        ):
            resolved = aptoide_resolver.resolve_candidate_identities(
                package, [VersionCandidate(name="2.26.49.1")]
            )
        self.assertIsNone(resolved[0].code)

    def test_rows_for_other_packages_are_ignored(self) -> None:
        package = "com.example.resolverexact"
        pages = {
            (False, 0): {
                "list": [
                    _item("com.example.other", "1.0.0", 10000),
                    _item(package, "1.0.0", 10001),
                ]
            }
        }
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get", side_effect=_fake_get(pages)
        ):
            resolved = aptoide_resolver.resolve_candidate_identities(
                package, [VersionCandidate(name="1.0.0")]
            )
        self.assertEqual(resolved[0].code, "10001")

    def test_trusted_store_row_wins_over_untrusted_same_version(self) -> None:
        package = "com.example.resolvertrusted"
        pages = {
            (False, 0): {
                "list": [
                    _item(package, "3.0.0", 300001, rank="UNKNOWN"),
                    _item(package, "3.0.0", 300002, rank="TRUSTED"),
                ]
            }
        }
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get", side_effect=_fake_get(pages)
        ):
            resolved = aptoide_resolver.resolve_candidate_identities(
                package, [VersionCandidate(name="3.0.0")]
            )
        self.assertEqual(resolved[0].code, "300002")

    def test_vername_with_embedded_code_is_normalized(self) -> None:
        package = "com.example.resolvernorm"
        pages = {
            (False, 0): {"list": [_item(package, "88600 (8.8.6)", 88600)]}
        }
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get", side_effect=_fake_get(pages)
        ):
            resolved = aptoide_resolver.resolve_candidate_identities(
                package, [VersionCandidate(name="8.8.6")]
            )
        self.assertEqual(resolved[0].code, "88600")

    def test_pagination_walks_past_full_first_page(self) -> None:
        package = "com.example.resolverpaging"
        first_page = [
            _item(package, f"1.0.{index}", 100000 + index) for index in range(100)
        ]
        pages = {
            (False, 0): {"list": first_page},
            (False, 100): {"list": [_item(package, "9.9.9", 999999)]},
        }
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get", side_effect=_fake_get(pages)
        ):
            resolved = aptoide_resolver.resolve_candidate_identities(
                package, [VersionCandidate(name="9.9.9")]
            )
        self.assertEqual(resolved[0].code, "999999")

    def test_http_failure_returns_candidates_unchanged(self) -> None:
        package = "com.example.resolverfail"
        candidates = [VersionCandidate(name="1.2.3")]
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get",
            side_effect=RuntimeError("connection reset"),
        ):
            resolved = aptoide_resolver.resolve_candidate_identities(
                package, candidates
            )
        self.assertEqual(resolved, candidates)

    def test_bot_protection_propagates(self) -> None:
        package = "com.example.resolverbot"
        with patch(
            "src.aptoide_resolver.utils.cf_aware_get",
            side_effect=utils.BotProtectionError("challenge"),
        ):
            with self.assertRaises(utils.BotProtectionError):
                aptoide_resolver.resolve_candidate_identities(
                    package, [VersionCandidate(name="1.2.3")]
                )

    def test_empty_inputs_skip_http(self) -> None:
        with patch("src.aptoide_resolver.utils.cf_aware_get") as get:
            self.assertEqual(
                aptoide_resolver.resolve_candidate_identities("", []), []
            )
            self.assertEqual(
                aptoide_resolver.resolve_candidate_identities(
                    "com.example.resolverempty", []
                ),
                [],
            )
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
