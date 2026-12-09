import unittest
from unittest.mock import patch

from src import apkcombo, providers, utils, versioning
from src.versioning import VersionCandidate


PACKAGE = "com.example.app"
LIST_URL = f"https://apkcombo.com/example-app/{PACKAGE}/old-versions/"
CONFIG = ("example-app", {"name": "example-app", "package": PACKAGE})


class _FakeResponse:
    def __init__(self, content: bytes, url: str):
        self.content = content
        self.url = url

    def raise_for_status(self) -> None:
        pass


def _list_page(*anchors: str) -> bytes:
    body = "".join(anchors)
    return f"<html><body>{body}</body></html>".encode()


def _coded_anchor(code: str, name: str, href: str) -> str:
    # Legacy list markup: the anchor text states "CODE (NAME)".
    return (
        f'<a class="ver-item" href="{href}">'
        f"Example App {code} ({name}) APK</a>"
    )


def _plain_anchor(name: str, href: str) -> str:
    # Legacy list markup variant whose text names the version only; the
    # code lives on the per-version page the anchor links to.
    return f'<a class="ver-item" href="{href}">Example App {name} APK</a>'


def _version_page(name: str, code: str) -> bytes:
    return (
        f'<span class="vername">Example App {name}</span> '
        f'<span class="vercode">({code})</span>'
    ).encode()


class ApkcomboResolverTests(unittest.TestCase):
    def setUp(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()

    def tearDown(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()

    def _resolve(self, router, candidates, use_config=True):
        patches = [patch.object(utils, "cf_aware_get", side_effect=router)]
        if use_config:
            patches.append(
                patch.object(apkcombo, "_config_for_package", return_value=CONFIG)
            )
        for patcher in patches:
            patcher.start()
        try:
            return apkcombo.resolve_candidate_identities(PACKAGE, candidates)
        finally:
            for patcher in patches:
                patcher.stop()

    def test_resolves_code_from_list_anchor(self) -> None:
        page = _list_page(
            _coded_anchor("78902", "7.8.9", f"/example-app/{PACKAGE}/download/phone-7-8-9-apk")
        )

        def router(url, **kwargs):
            self.assertEqual(url, LIST_URL)
            return _FakeResponse(page, LIST_URL)

        resolved = self._resolve(router, [VersionCandidate(name="7.8.9", raw="7.8.9")])

        self.assertEqual(resolved[0].name, "7.8.9")
        self.assertEqual(resolved[0].code, "78902")
        self.assertEqual(
            versioning.discovered_version_code(PACKAGE, "7.8.9"), "78902"
        )

    def test_resolves_code_from_per_version_page(self) -> None:
        page = _list_page(
            _plain_anchor("6.5.4", f"/example-app/{PACKAGE}/download/phone-6-5-4-apk")
        )
        version_url = (
            f"https://apkcombo.com/example-app/{PACKAGE}/download/phone-6-5-4-apk"
        )

        def router(url, **kwargs):
            if url == LIST_URL:
                return _FakeResponse(page, LIST_URL)
            if url == version_url:
                return _FakeResponse(_version_page("6.5.4", "65401"), version_url)
            raise AssertionError(f"unexpected URL: {url}")

        resolved = self._resolve(router, [VersionCandidate(name="6.5.4", raw="6.5.4")])

        self.assertEqual(resolved[0].code, "65401")
        self.assertEqual(
            versioning.discovered_version_code(PACKAGE, "6.5.4"), "65401"
        )

    def test_version_page_with_mismatched_name_donates_no_code(self) -> None:
        page = _list_page(
            _plain_anchor("6.5.4", f"/example-app/{PACKAGE}/download/phone-6-5-4-apk")
        )

        def router(url, **kwargs):
            if url == LIST_URL:
                return _FakeResponse(page, LIST_URL)
            return _FakeResponse(_version_page("9.9.9", "99901"), url)

        resolved = self._resolve(router, [VersionCandidate(name="6.5.4", raw="6.5.4")])

        self.assertIsNone(resolved[0].code)

    def test_mixed_candidates_resolve_independently(self) -> None:
        page = _list_page(
            _coded_anchor("78902", "7.8.9", f"/example-app/{PACKAGE}/download/phone-7-8-9-apk"),
            _plain_anchor("6.5.4", f"/example-app/{PACKAGE}/download/phone-6-5-4-apk"),
        )

        def router(url, **kwargs):
            if url == LIST_URL:
                return _FakeResponse(page, LIST_URL)
            return _FakeResponse(_version_page("6.5.4", "65401"), url)

        candidates = [
            VersionCandidate(name="7.8.9", raw="7.8.9"),
            VersionCandidate(name="6.5.4", raw="6.5.4"),
            VersionCandidate(name="1.0.0", raw="1.0.0"),
            VersionCandidate(name="2.0.0", code="20000", raw="2.0.0"),
        ]
        resolved = self._resolve(router, candidates)

        self.assertEqual(
            [(item.name, item.code) for item in resolved],
            [
                ("7.8.9", "78902"),
                ("6.5.4", "65401"),
                ("1.0.0", None),
                ("2.0.0", "20000"),
            ],
        )

    def test_package_only_app_uses_synthesized_config(self) -> None:
        page = _list_page(
            _coded_anchor("78902", "7.8.9", f"/x/{PACKAGE}/download/phone-7-8-9-apk")
        )
        seen_urls = []

        def router(url, **kwargs):
            seen_urls.append(url)
            return _FakeResponse(page, url)

        resolved = self._resolve(
            router,
            [VersionCandidate(name="7.8.9", raw="7.8.9")],
            use_config=False,
        )

        self.assertEqual(resolved[0].code, "78902")
        self.assertEqual(
            seen_urls, [f"https://apkcombo.com/{PACKAGE}/{PACKAGE}/old-versions/"]
        )

    def test_current_archive_markup_passes_candidates_through(self) -> None:
        # The redesigned archive exposes versionNames via data-version but
        # no versionCode anywhere; nothing may be fabricated from it.
        page = (
            '<div class="ak-ver-row" data-version="7.8.9" '
            'data-min-android="8.0" data-beta="0">'
            f'<a href="https://apkcombo.com/example-app/{PACKAGE}/download/apk">'
            "v7.8.9</a></div>"
        ).encode()

        def router(url, **kwargs):
            return _FakeResponse(page, LIST_URL)

        resolved = self._resolve(router, [VersionCandidate(name="7.8.9", raw="7.8.9")])

        self.assertIsNone(resolved[0].code)

    def test_bot_protection_fails_fast(self) -> None:
        def router(url, **kwargs):
            raise utils.BotProtectionError("challenge")

        with self.assertRaises(utils.BotProtectionError):
            self._resolve(router, [VersionCandidate(name="7.8.9", raw="7.8.9")])

    def test_transport_failure_returns_candidates_unchanged(self) -> None:
        def router(url, **kwargs):
            raise ConnectionError("boom")

        candidates = [VersionCandidate(name="7.8.9", raw="7.8.9")]
        resolved = self._resolve(router, candidates)

        self.assertEqual(resolved, candidates)

    def test_resolver_is_registered_in_identity_resolution_order(self) -> None:
        self.assertIn("apkcombo", providers.identity_resolution_order())


if __name__ == "__main__":
    unittest.main()
