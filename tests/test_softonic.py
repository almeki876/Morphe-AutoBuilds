from __future__ import annotations

import unittest
from unittest import mock

from bs4 import BeautifulSoup

from src import softonic


CONFIG = {"name": "nova-launcher", "package": "com.teslacoilsw.launcher"}

# Mirrors the live nova-launcher page (2026-12-08): Softonic publishes
# composite "{versionCode}-{versionName}" download segments.
LIVE_SHAPED_HTML = """
<html><body>
  <a href="https://en.softonic.com/download/nova-launcher/android/post-download/v/90200-9.0.2">9.0.2</a>
  <a href="https://en.softonic.com/download/nova-launcher/android/post-download/v/90100-9.0.1">9.0.1</a>
  <a href="https://en.softonic.com/download/nova-launcher/android/post-download/v/89700-8.9.7">8.9.7</a>
  <a href="https://en.softonic.com/download/nova-launcher/android/post-download/v/90200-9.0.2?dt=internalDownload">dl</a>
</body></html>
"""

PLAIN_HTML = """
<html><body>
  <a href="/post-download/v/1.2.3">1.2.3</a>
  <a href="/post-download/v/1.2.2">1.2.2</a>
</body></html>
"""


class FakeResponse:
    def __init__(self, html: str, url: str) -> None:
        self.content = html.encode()
        self.text = html
        self.url = url


class VersionLinksTest(unittest.TestCase):
    def test_composite_segments_yield_version_names(self) -> None:
        links = softonic._version_links(BeautifulSoup(LIVE_SHAPED_HTML, "html.parser"))
        names = [name for name, _ in links]
        self.assertEqual(names[:3], ["9.0.2", "9.0.1", "8.9.7"])
        self.assertNotIn("90200-9.0.2", names)

    def test_plain_segments_pass_through(self) -> None:
        links = softonic._version_links(BeautifulSoup(PLAIN_HTML, "html.parser"))
        self.assertEqual([name for name, _ in links], ["1.2.3", "1.2.2"])

    def test_version_name_helper(self) -> None:
        self.assertEqual(softonic._version_name("90200-9.0.2"), "9.0.2")
        self.assertEqual(softonic._version_name("81036-8.4.4"), "8.4.4")
        self.assertEqual(softonic._version_name("9.0.2"), "9.0.2")
        self.assertEqual(softonic._version_name("8.1.0-beta"), "8.1.0-beta")


class ProviderBehaviourTest(unittest.TestCase):
    def _page(self, html: str):
        return mock.patch.object(
            softonic,
            "_page",
            return_value=FakeResponse(
                html, "https://nova-launcher.en.softonic.com/android"
            ),
        )

    def test_latest_version_is_a_version_name(self) -> None:
        with self._page(LIVE_SHAPED_HTML):
            self.assertEqual(softonic.get_latest_version("nova", CONFIG), "9.0.2")

    def test_download_link_matches_by_version_name(self) -> None:
        with self._page(LIVE_SHAPED_HTML):
            link = softonic.get_download_link("9.0.1", "nova", CONFIG)
        self.assertIn("/post-download/v/90100-9.0.1", link)

    def test_download_link_unknown_version_raises(self) -> None:
        with self._page(LIVE_SHAPED_HTML):
            with self.assertRaises(ValueError):
                softonic.get_download_link("7.0.0", "nova", CONFIG)


if __name__ == "__main__":
    unittest.main()
