from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bs4 import BeautifulSoup

from src import apkmirror, browser_fallback
from src.versioning import VersionCandidate


ORG = "example-org"
NAME = "example-app"
PACKAGE = "com.example.app"
VERSION = "1.2.3"
CODE = "1234567"
CONFIG = {
    "org": ORG,
    "name": NAME,
    "package": PACKAGE,
    "type": "APK",
    "arch": "universal",
    "dpi": "nodpi",
}
RELEASE_URL = (
    f"https://www.apkmirror.com/apk/{ORG}/{NAME}/"
    f"{NAME}-1-2-3-release/"
)
VARIANT_URL = RELEASE_URL + f"{NAME}-1-2-3-android-apk-download/"
KEYED_URL = VARIANT_URL + "download/?key=abc123"
FINAL_URL = (
    "https://www.apkmirror.com/wp-content/themes/APKMirror/"
    "download.php?id=42&key=def456"
)

RELEASE_HTML = f"""<html><head><title>Example App {VERSION}</title></head><body>
<h1>Example App {VERSION} {PACKAGE}</h1>
<div class="table-row">
  <div><a href="{VARIANT_URL}">Download</a></div>
  <div>{VERSION} APK universal Android 5.0+ nodpi {CODE}</div>
</div>
</body></html>"""

VARIANT_HTML = """<html><body>
<a class="downloadButton" href="download/?key=abc123">Download APK</a>
</body></html>"""

KEYED_HTML = """<html><body>
<p class="notes"><span><a href="/wp-content/themes/APKMirror/download.php?id=42&amp;key=def456">here</a></span></p>
</body></html>"""

DIRECT_VARIANT_HTML = (
    '<html><body><a id="download-link" href="/wp-content/themes/'
    'APKMirror/download.php?id=42&amp;key=def456">Download</a></body></html>'
)

SEARCH_HTML = f"""<html><body>
<a href="{RELEASE_URL}">Example App {VERSION}</a>
</body></html>"""


class _FakeApkmirrorBrowser:
    """Driver stand-in serving fixture HTML per URL."""

    def __init__(self, pages: dict[str, str]):
        self.pages = pages
        self.current_url = ""
        self.title = ""
        self.visited: list[str] = []

    @property
    def page_source(self) -> str:
        return self.pages.get(
            self.current_url, "<html><body>not found</body></html>"
        )

    def get(self, url):
        self.current_url = url
        self.visited.append(url)

    def get_cookies(self):
        return []

    def execute_script(self, script, *args):
        if "navigator.userAgent" in script:
            return "FakeBrowser/1.0"
        return None

    def quit(self):
        pass


def _resolve(browser, config=CONFIG, candidate=None):
    with (
        patch.object(browser_fallback, "_new_driver", return_value=browser),
        patch.object(
            browser_fallback, "_apkmirror_config", return_value=config
        ),
    ):
        return browser_fallback.resolve_apkmirror_download(
            NAME,
            PACKAGE,
            candidate or VersionCandidate(name=VERSION, code=CODE),
        )


class ApkMirrorPureExtractionTests(unittest.TestCase):
    def test_direct_link_url_from_keyed_variant_page(self):
        soup = BeautifulSoup(DIRECT_VARIANT_HTML, "html.parser")
        self.assertEqual(
            apkmirror._direct_link_url(soup, VARIANT_URL), FINAL_URL
        )

    def test_direct_link_url_absent_on_plain_variant_page(self):
        soup = BeautifulSoup(VARIANT_HTML, "html.parser")
        self.assertIsNone(apkmirror._direct_link_url(soup, VARIANT_URL))

    def test_keyed_page_url_from_download_button(self):
        soup = BeautifulSoup(VARIANT_HTML, "html.parser")
        self.assertEqual(
            apkmirror._keyed_page_url(soup, VARIANT_URL), KEYED_URL
        )

    def test_keyed_page_url_absent_without_button(self):
        soup = BeautifulSoup("<html><body>empty</body></html>", "html.parser")
        self.assertIsNone(apkmirror._keyed_page_url(soup, VARIANT_URL))

    def test_final_link_url_prefers_download_php_anchor(self):
        soup = BeautifulSoup(KEYED_HTML, "html.parser")
        self.assertEqual(
            apkmirror._final_link_url(soup, KEYED_URL), FINAL_URL
        )

    def test_final_link_url_absent_without_anchor(self):
        soup = BeautifulSoup("<html><body>empty</body></html>", "html.parser")
        self.assertIsNone(apkmirror._final_link_url(soup, KEYED_URL))


class ApkMirrorBrowserResolveTests(unittest.TestCase):
    def test_full_flow_release_variant_keyed(self):
        browser = _FakeApkmirrorBrowser(
            {
                RELEASE_URL: RELEASE_HTML,
                VARIANT_URL: VARIANT_HTML,
                KEYED_URL: KEYED_HTML,
            }
        )
        spec = _resolve(browser)
        self.assertEqual(spec.url, FINAL_URL)
        self.assertEqual(spec.source, "browser-apkmirror")
        self.assertEqual(
            browser.visited, [RELEASE_URL, RELEASE_URL, VARIANT_URL, KEYED_URL]
        )

    def test_variant_page_with_direct_link_skips_keyed_page(self):
        browser = _FakeApkmirrorBrowser(
            {RELEASE_URL: RELEASE_HTML, VARIANT_URL: DIRECT_VARIANT_HTML}
        )
        spec = _resolve(browser)
        self.assertEqual(spec.url, FINAL_URL)
        self.assertNotIn(KEYED_URL, browser.visited)

    def test_search_discovery_without_configured_slugs(self):
        search_url = apkmirror._search_url(f"{PACKAGE} {VERSION}")
        browser = _FakeApkmirrorBrowser(
            {
                search_url: SEARCH_HTML,
                RELEASE_URL: RELEASE_HTML,
                VARIANT_URL: VARIANT_HTML,
                KEYED_URL: KEYED_HTML,
            }
        )
        spec = _resolve(browser, config={"package": PACKAGE})
        self.assertEqual(spec.url, FINAL_URL)
        self.assertEqual(browser.visited[0], search_url)

    def test_missing_release_raises(self):
        browser = _FakeApkmirrorBrowser({})
        with self.assertRaises(browser_fallback.BrowserFallbackError):
            _resolve(browser)

    def test_variant_version_code_mismatch_raises(self):
        browser = _FakeApkmirrorBrowser({RELEASE_URL: RELEASE_HTML})
        with self.assertRaises(browser_fallback.BrowserFallbackError):
            _resolve(
                browser,
                candidate=VersionCandidate(name=VERSION, code="9999999"),
            )

    def test_challenge_raises_without_retry_storm(self):
        browser = _FakeApkmirrorBrowser({RELEASE_URL: RELEASE_HTML})
        challenge = browser_fallback.BrowserFallbackError(
            "interactive browser challenge persisted"
        )
        with patch.object(
            browser_fallback, "_wait_for_normal_page", side_effect=challenge
        ):
            with self.assertRaises(browser_fallback.BrowserFallbackError):
                _resolve(browser)
        # Only the deterministic release probes and discovery pages were
        # rendered; no unbounded retry loop.
        self.assertLessEqual(len(browser.visited), 5)


class DownloadCandidateMirrorFallbackTests(unittest.TestCase):
    def test_uptodown_failure_falls_back_to_apkmirror(self):
        spec = browser_fallback.BrowserDownload(
            url=FINAL_URL, headers={}, source="browser-apkmirror"
        )
        with tempfile.TemporaryDirectory() as directory:
            downloaded = Path(directory) / "input.xapk"
            import zipfile as _zipfile

            with _zipfile.ZipFile(downloaded, "w") as _bundle:
                _bundle.writestr("base.apk", b"base")
                _bundle.writestr("config.arm64_v8a.apk", b"split")
            original = downloaded.read_bytes()
            with (
                patch.object(
                    browser_fallback,
                    "resolve_uptodown_download",
                    side_effect=browser_fallback.BrowserFallbackError(
                        "uptodown blocked"
                    ),
                ),
                patch.object(
                    browser_fallback,
                    "resolve_apkmirror_download",
                    return_value=spec,
                ) as resolve_mirror,
                patch(
                    "src.downloader.download_resource",
                    return_value=downloaded,
                ) as download_resource,
            ):
                result = browser_fallback.download_candidate(
                    NAME, PACKAGE, VersionCandidate(name=VERSION)
                )
            # Split bundle returned unmerged for the identity gate.
            self.assertEqual(downloaded.read_bytes(), original)
        self.assertEqual(result, downloaded)
        resolve_mirror.assert_called_once()
        download_resource.assert_called_once_with(
            spec.url, headers=spec.headers, validate_apk=False
        )

    def test_both_mirrors_failing_reports_both(self):
        with (
            patch.object(
                browser_fallback,
                "resolve_uptodown_download",
                side_effect=browser_fallback.BrowserFallbackError(
                    "uptodown blocked"
                ),
            ),
            patch.object(
                browser_fallback,
                "resolve_apkmirror_download",
                side_effect=browser_fallback.BrowserFallbackError(
                    "apkmirror challenged"
                ),
            ),
        ):
            with self.assertRaises(
                browser_fallback.BrowserFallbackError
            ) as caught:
                browser_fallback.download_candidate(
                    NAME, PACKAGE, VersionCandidate(name=VERSION)
                )
        message = str(caught.exception)
        self.assertIn("uptodown blocked", message)
        self.assertIn("apkmirror challenged", message)


if __name__ == "__main__":
    unittest.main()
