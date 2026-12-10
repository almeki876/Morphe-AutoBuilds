from __future__ import annotations

import unittest
from unittest.mock import patch

from src import fdroid_resolver
from src.versioning import VersionCandidate, discovered_version_code


PACKAGE = "org.example.foss"
MAIN_URL = fdroid_resolver.MAIN_INDEX_URL
ARCHIVE_URL = fdroid_resolver.ARCHIVE_INDEX_URL


def _index(package: str, builds: list[tuple[str, int]]) -> dict:
    """Build an index-v2 shaped payload: versions keyed by versionCode."""
    return {
        "repo": {"name": "F-Droid"},
        "packages": {
            package: {
                "versions": {
                    str(code): {
                        "manifest": {"versionName": name, "versionCode": code},
                        "file": {"name": f"{package}_{code}.apk"},
                    }
                    for name, code in builds
                }
            }
        },
    }


class _FakeResponse:
    """Plain response double with no context-manager protocol.

    ``utils.cf_aware_get`` returns a plain response; using it with ``with``
    was a real bug on the F-Droid Archive download path. This double fails
    loudly if the resolver ever treats the response as a context manager.
    """

    def __init__(self, payload: object, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code

    def json(self) -> object:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class FdroidResolverTests(unittest.TestCase):
    def setUp(self) -> None:
        # The resolver caches each index per process (failures
        # included); tests must not see a previous test's payload.
        fdroid_resolver._INDEX_CACHE.clear()
        self.addCleanup(fdroid_resolver._INDEX_CACHE.clear)

    def _get(self, payloads: dict[str, object], calls: list[str]):
        def fake_get(url: str, **kwargs: object) -> _FakeResponse:
            calls.append(url)
            payload = payloads[url]
            if isinstance(payload, _FakeResponse):
                return payload
            return _FakeResponse(payload)

        return fake_get

    def test_main_index_resolves_name_to_code_without_archive_fetch(self):
        calls: list[str] = []
        payloads = {MAIN_URL: _index(PACKAGE, [("1.2.3", 123), ("1.2.4", 124)])}
        candidates = [VersionCandidate(name="1.2.4", raw="1.2.4")]

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            side_effect=self._get(payloads, calls),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)

        self.assertEqual(resolved[0].code, "124")
        self.assertEqual(resolved[0].name, "1.2.4")
        self.assertEqual(calls, [MAIN_URL])
        self.assertEqual(discovered_version_code(PACKAGE, "1.2.4"), "124")

    def test_archive_index_resolves_rotated_release(self):
        calls: list[str] = []
        payloads = {
            MAIN_URL: _index(PACKAGE, [("2.0.0", 200)]),
            ARCHIVE_URL: _index(PACKAGE, [("1.0.0", 100), ("2.0.0", 200)]),
        }
        candidates = [VersionCandidate(name="1.0.0", raw="1.0.0")]

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            side_effect=self._get(payloads, calls),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)

        self.assertEqual(resolved[0].code, "100")
        self.assertEqual(calls, [MAIN_URL, ARCHIVE_URL])

    def test_multiple_candidates_resolved_across_both_indexes(self):
        payloads = {
            MAIN_URL: _index(PACKAGE, [("2.0.0", 200)]),
            ARCHIVE_URL: _index(PACKAGE, [("1.0.0", 100)]),
        }
        candidates = [
            VersionCandidate(name="2.0.0", raw="2.0.0"),
            VersionCandidate(name="1.0.0", raw="1.0.0"),
        ]

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            side_effect=self._get(payloads, []),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)

        self.assertEqual([c.code for c in resolved], ["200", "100"])

    def test_unknown_package_returns_candidates_unchanged(self):
        payloads = {
            MAIN_URL: _index("org.other.app", [("1.0.0", 100)]),
            ARCHIVE_URL: _index("org.other.app", [("1.0.0", 100)]),
        }
        candidates = [VersionCandidate(name="1.0.0", raw="1.0.0")]

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            side_effect=self._get(payloads, []),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)

        self.assertEqual(resolved, candidates)
        self.assertIsNone(resolved[0].code)

    def test_nearby_release_is_never_substituted(self):
        payloads = {
            MAIN_URL: _index(PACKAGE, [("1.0.1", 101)]),
            ARCHIVE_URL: _index(PACKAGE, [("1.0.1", 101)]),
        }
        candidates = [VersionCandidate(name="1.0.0", raw="1.0.0")]

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            side_effect=self._get(payloads, []),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)

        self.assertEqual(resolved, candidates)

    def test_strict_configured_code_is_not_overwritten(self):
        payloads = {
            MAIN_URL: _index(PACKAGE, [("1.0.0", 100)]),
            ARCHIVE_URL: _index(PACKAGE, [("1.0.0", 100)]),
        }
        # raw=None marks an explicit/configured identity: a same-name build
        # with a different versionCode must not replace it.
        candidates = [VersionCandidate(name="1.0.0", code="999")]

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            side_effect=self._get(payloads, []),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)

        self.assertEqual(resolved[0].code, "999")

    def test_http_error_and_bad_json_return_candidates_unchanged(self):
        candidates = [VersionCandidate(name="1.0.0", raw="1.0.0")]

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            return_value=_FakeResponse({}, status_code=404),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)
        self.assertEqual(resolved, candidates)

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            return_value=_FakeResponse(ValueError("no json")),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)
        self.assertEqual(resolved, candidates)

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            side_effect=RuntimeError("network down"),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)
        self.assertEqual(resolved, candidates)

    def test_malformed_entries_are_skipped(self):
        payload = {
            "packages": {
                PACKAGE: {
                    "versions": {
                        "100": {"manifest": {"versionName": "1.0.0"}},
                        "101": {"manifest": {"versionCode": 101}},
                        "102": {"file": {"name": "x.apk"}},
                        "103": "not-a-dict",
                        "104": {
                            "manifest": {"versionName": "1.0.4", "versionCode": 104}
                        },
                    }
                }
            }
        }
        payloads = {MAIN_URL: payload, ARCHIVE_URL: payload}
        candidates = [VersionCandidate(name="1.0.4", raw="1.0.4")]

        with patch(
            "src.fdroid_resolver.utils.cf_aware_get",
            side_effect=self._get(payloads, []),
        ):
            resolved = fdroid_resolver.resolve_candidate_identities(PACKAGE, candidates)

        self.assertEqual(resolved[0].code, "104")

    def test_empty_candidates_short_circuit_without_network(self):
        with patch("src.fdroid_resolver.utils.cf_aware_get") as get:
            self.assertEqual(
                fdroid_resolver.resolve_candidate_identities(PACKAGE, []), []
            )
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
