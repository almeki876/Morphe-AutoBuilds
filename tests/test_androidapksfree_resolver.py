from __future__ import annotations

import unittest
from unittest.mock import patch

from src import androidapksfree_resolver as resolver
from src import versioning
from src.versioning import VersionCandidate, discovered_version_code


PACKAGE = "com.example.app"
DASHED = "com-example-app"
SEARCH_URL = f"{resolver.SITE_BASE_URL}/?s={DASHED}"
INDEX_URL = f"{resolver.SITE_BASE_URL}/example-app/{DASHED}/old/"
INDEX_PAGE2_URL = f"{INDEX_URL}page/2/"


class _FakeResponse:
    """Plain response double with no context-manager protocol.

    ``utils.cf_aware_get`` returns a plain response object; the double
    mirrors the attributes this resolver reads and nothing more.
    """

    def __init__(self, content: bytes = b"", status_code: int = 200) -> None:
        self.content = content
        self.status_code = status_code


def _search_html(*hrefs: str) -> bytes:
    links = "".join(f'<a href="{href}">result</a>' for href in hrefs)
    return f"<html><body>{links}</body></html>".encode()


def _index_html(*headings: str) -> bytes:
    entries = "".join(f"<h3>{heading}</h3>" for heading in headings)
    return f"<html><body>{entries}</body></html>".encode()


class AndroidApksFreeResolverTests(unittest.TestCase):
    def tearDown(self) -> None:
        for name in ("1.2.3", "1.2.4", "2.0.0", "3.0.0"):
            versioning._DISCOVERED_VERSION_CODES.pop((PACKAGE, name), None)

    def _resolve(self, pages: dict[str, _FakeResponse], candidates):
        calls: list[str] = []

        def fake_get(url: str, **kwargs: object) -> _FakeResponse:
            calls.append(url)
            return pages[url]

        with patch.object(resolver.utils, "cf_aware_get", side_effect=fake_get):
            resolved = resolver.resolve_candidate_identities(PACKAGE, candidates)
        return resolved, calls

    def test_search_discovery_resolves_exact_version_name(self) -> None:
        pages = {
            SEARCH_URL: _FakeResponse(
                _search_html(f"/example-app/{DASHED}/")
            ),
            INDEX_URL: _FakeResponse(
                _index_html(
                    "Example App 1.2.3 (12345)",
                    "Example App 1.2.4 (12346)",
                )
            ),
        }
        candidates = [VersionCandidate(name="1.2.4", raw="1.2.4 (5 patches)")]

        resolved, calls = self._resolve(pages, candidates)

        self.assertEqual(resolved[0].name, "1.2.4")
        self.assertEqual(resolved[0].code, "12346")
        self.assertEqual(resolved[0].raw, "1.2.4 (5 patches)")
        self.assertEqual(discovered_version_code(PACKAGE, "1.2.4"), "12346")
        # The wanted release was on page 1, so pagination stopped there.
        self.assertEqual(calls, [SEARCH_URL, INDEX_URL])

    def test_pagination_follows_until_wanted_version_found(self) -> None:
        pages = {
            SEARCH_URL: _FakeResponse(_search_html(INDEX_URL)),
            INDEX_URL: _FakeResponse(
                _index_html("Example App 1.2.3 (12345)")
            ),
            INDEX_PAGE2_URL: _FakeResponse(
                _index_html("Example App 3.0.0 (30000)")
            ),
        }
        candidates = [VersionCandidate(name="3.0.0", raw="3.0.0")]

        resolved, calls = self._resolve(pages, candidates)

        self.assertEqual(resolved[0].code, "30000")
        self.assertEqual(calls, [SEARCH_URL, INDEX_URL, INDEX_PAGE2_URL])

    def test_trailing_annotation_group_is_not_part_of_identity(self) -> None:
        pages = {
            SEARCH_URL: _FakeResponse(_search_html(INDEX_URL)),
            INDEX_URL: _FakeResponse(
                _index_html("Example App 2.0.0 (20000) (Stable)")
            ),
        }
        candidates = [VersionCandidate(name="2.0.0", raw="2.0.0")]

        resolved, _ = self._resolve(pages, candidates)

        self.assertEqual(resolved[0].name, "2.0.0")
        self.assertEqual(resolved[0].code, "20000")

    def test_unmatched_version_leaves_candidate_unchanged(self) -> None:
        pages = {
            SEARCH_URL: _FakeResponse(_search_html(INDEX_URL)),
            INDEX_URL: _FakeResponse(
                _index_html("Example App 1.2.3 (12345)")
            ),
            INDEX_PAGE2_URL: _FakeResponse(_index_html()),
        }
        requested = VersionCandidate(name="9.9.9", raw="9.9.9")

        resolved, _ = self._resolve(pages, [requested])

        self.assertEqual(resolved, [requested])

    def test_no_search_result_leaves_candidate_unchanged(self) -> None:
        pages = {SEARCH_URL: _FakeResponse(_search_html("/other/other-app/"))}
        requested = VersionCandidate(name="1.2.4", raw="1.2.4")

        resolved, calls = self._resolve(pages, [requested])

        self.assertEqual(resolved, [requested])
        self.assertEqual(calls, [SEARCH_URL])

    def test_http_failure_leaves_candidate_unchanged(self) -> None:
        pages = {
            SEARCH_URL: _FakeResponse(_search_html(INDEX_URL)),
            INDEX_URL: _FakeResponse(b"missing", status_code=404),
        }
        requested = VersionCandidate(name="1.2.4", raw="1.2.4")

        resolved, _ = self._resolve(pages, [requested])

        self.assertEqual(resolved, [requested])

    def test_candidate_with_code_is_not_refetched(self) -> None:
        requested = VersionCandidate(name="1.2.4", code="12346", raw="1.2.4")

        resolved, calls = self._resolve({}, [requested])

        self.assertEqual(resolved, [requested])
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
