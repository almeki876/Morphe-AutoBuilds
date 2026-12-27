from __future__ import annotations

import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from bs4 import BeautifulSoup

from src import apkmirror


class ApkMirrorTests(unittest.TestCase):
    def test_tiktok_prefers_standalone_apk_variant(self):
        config_path = (
            Path(__file__).resolve().parents[1]
            / "apps"
            / "apkmirror"
            / "tiktok.json"
        )
        config = json.loads(config_path.read_text(encoding="utf-8"))
        full_apk_score = apkmirror._variant_score(
            "47.4.3 APK arm64-v8a + armeabi-v7a Android 6.0+ nodpi",
            config,
            "arm64-v8a",
        )
        bundle_score = apkmirror._variant_score(
            "47.4.3 BUNDLE arm64-v8a + armeabi-v7a Android 6.0+ nodpi",
            config,
            "arm64-v8a",
        )

        self.assertEqual(config["type"], "APK")
        self.assertGreater(full_apk_score, bundle_score)

    def test_release_prefix_overrides_app_slug(self):
        config = {
            "org": "adobe",
            "name": "lightroom",
            "release_prefix": "lightroom-photo-video-editor",
        }

        self.assertEqual(
            apkmirror._configured_release_url("11.4.5", config),
            "https://www.apkmirror.com/apk/adobe/lightroom/"
            "lightroom-photo-video-editor-11-4-5-release/",
        )

    def test_release_prefix_defaults_to_app_slug(self):
        config = {"org": "adobe", "name": "lightroom"}

        self.assertEqual(
            apkmirror._configured_release_url("11.4.5", config),
            "https://www.apkmirror.com/apk/adobe/lightroom/"
            "lightroom-11-4-5-release/",
        )

    def test_explicit_release_prefix_bypasses_discovery_page(self):
        config = {
            "org": "adobe",
            "name": "lightroom",
            "release_prefix": "lightroom-photo-video-editor",
            "package": "com.adobe.lrmobile",
        }
        release_url = (
            "https://www.apkmirror.com/apk/adobe/lightroom/"
            "lightroom-photo-video-editor-11-4-5-release/"
        )

        with (
            patch("src.apkmirror._validated_release_url", return_value=release_url),
            patch("src.apkmirror._discovery_page") as discovery_page,
        ):
            self.assertEqual(
                apkmirror._discover_release("11.4.5", "lightroom", config),
                release_url,
            )

        discovery_page.assert_not_called()

    def test_discovery_page_serves_cache_after_block(self):
        url = "https://www.apkmirror.com/apk/example/app/"
        soup = BeautifulSoup("<html><body>cached</body></html>", "html.parser")

        with (
            patch.dict(apkmirror._DISCOVERY_PAGES, {url: soup}),
            patch.dict(apkmirror._DISCOVERY_FINAL_URLS, {url: url}),
            patch.object(apkmirror, "_DISCOVERY_BLOCKED", True),
            patch.object(
                apkmirror, "_get", side_effect=AssertionError("request attempted")
            ),
        ):
            result = apkmirror._discovery_page(url)

        self.assertIsNotNone(result)
        self.assertIs(result[0], soup)
        self.assertEqual(result[1], url)

    def test_final_download_link_via_download_php_anchor(self):
        variant_url = (
            "https://www.apkmirror.com/apk/org/app/"
            "app-1-0-release/app-1-0-android-apk-download/"
        )
        keyed_url = variant_url + "download/?key=abc123"
        variant_html = (
            b'<a class="downloadButton" href="download/?key=abc123">'
            b"Download APK</a>"
        )
        # The keyed page's final link is a bare download.php anchor inside a
        # notes paragraph: no id and no rel=nofollow.
        keyed_html = (
            b'<p class="notes"><span>'
            b'<a href="/wp-content/themes/APKMirror/download.php'
            b'?id=42&amp;key=def456">here</a>'
            b"</span></p>"
        )

        class _Response:
            def __init__(self, content: bytes, url: str) -> None:
                self.content = content
                self.url = url

        with patch(
            "src.apkmirror._get",
            side_effect=[
                _Response(variant_html, variant_url),
                _Response(keyed_html, keyed_url),
            ],
        ):
            spec = apkmirror._final_download_link(variant_url)

        self.assertEqual(
            spec.url,
            "https://www.apkmirror.com/wp-content/themes/APKMirror/"
            "download.php?id=42&key=def456",
        )
        self.assertEqual(spec.headers["Referer"], keyed_url)

class MultiAnchorSelectionTests(unittest.TestCase):
    """C4: real APKMirror pages carry nav anchors, variant lists and
    several download anchors. Production selects with select_one
    (first match in document order); these fixtures model that page
    shape instead of a page containing exactly one anchor."""

    VARIANT_URL = (
        "https://www.apkmirror.com/apk/org/app/"
        "app-1-0-release/app-1-0-android-apk-download/"
    )
    # Nav links and a variant list precede/follow the buttons; the
    # FIRST a.downloadButton in document order is the variant this
    # page is for, later ones belong to other variants listed on the
    # same page.
    VARIANT_HTML = b"""
    <html><body>
      <nav>
        <a href="/apk/org/app/">All versions</a>
        <a href="/uploads/">Uploads</a>
      </nav>
      <div class="variants">
        <a class="downloadButton" href="download/?key=correct-key">
          Download APK (this variant)
        </a>
        <a class="downloadButton" href="download/?key=other-variant">
          Download APK (other variant)
        </a>
        <a class="downloadButton" href="download/?key=third-variant">
          Download BUNDLE
        </a>
      </div>
    </body></html>
    """
    KEYED_URL = VARIANT_URL + "download/?key=correct-key"
    # The keyed page: a nofollow anchor appears BEFORE the real
    # download.php anchors, and there are two download.php anchors;
    # production's selector chain tries download.php before the
    # nofollow fallback and takes the first download.php match.
    KEYED_HTML = b"""
    <html><body>
      <p class="notes">
        <a rel="nofollow" href="https://ads.example.invalid/click">Ad</a>
        <span>Download
          <a href="/wp-content/themes/APKMirror/download.php?id=42&amp;key=correct-key">here</a>
        </span>
      </p>
      <p>
        <a href="/wp-content/themes/APKMirror/download.php?id=99&amp;key=stale">Mirror</a>
      </p>
    </body></html>
    """
    EXPECTED_FINAL_URL = (
        "https://www.apkmirror.com/wp-content/themes/APKMirror/"
        "download.php?id=42&key=correct-key"
    )

    def test_keyed_page_url_picks_first_download_button(self):
        soup = BeautifulSoup(self.VARIANT_HTML, "html.parser")
        self.assertEqual(
            apkmirror._keyed_page_url(soup, self.VARIANT_URL),
            self.KEYED_URL,
        )

    def test_final_link_url_picks_first_download_php_anchor(self):
        soup = BeautifulSoup(self.KEYED_HTML, "html.parser")
        self.assertEqual(
            apkmirror._final_link_url(soup, self.KEYED_URL),
            self.EXPECTED_FINAL_URL,
        )

    def test_final_download_link_over_multi_anchor_pages(self):
        class _Response:
            def __init__(self, content: bytes, url: str) -> None:
                self.content = content
                self.url = url

        with patch(
            "src.apkmirror._get",
            side_effect=[
                _Response(self.VARIANT_HTML, self.VARIANT_URL),
                _Response(self.KEYED_HTML, self.KEYED_URL),
            ],
        ) as get:
            spec = apkmirror._final_download_link(self.VARIANT_URL)

        self.assertEqual(spec.url, self.EXPECTED_FINAL_URL)
        self.assertEqual(spec.headers["Referer"], self.KEYED_URL)
        # The second fetch must be for the FIRST button's keyed page.
        self.assertEqual(get.call_args_list[1].args[0], self.KEYED_URL)

    def test_final_download_link_exercises_cf_aware_get_seam(self):
        # Patch at the utils/requests seam (not src.apkmirror._get)
        # so the production _get -> cf_aware_get path itself runs.
        class _Response:
            def __init__(self, content: bytes, url: str) -> None:
                self.content = content
                self.url = url

            def raise_for_status(self) -> None:
                pass

        with (
            patch.dict(
                os.environ, {"APKMIRROR_REQUEST_INTERVAL_SECONDS": "0"}
            ),
            patch(
                "src.apkmirror.utils.cf_aware_get",
                side_effect=[
                    _Response(self.VARIANT_HTML, self.VARIANT_URL),
                    _Response(self.KEYED_HTML, self.KEYED_URL),
                ],
            ) as cf_get,
        ):
            spec = apkmirror._final_download_link(self.VARIANT_URL)

        self.assertEqual(spec.url, self.EXPECTED_FINAL_URL)
        self.assertEqual(spec.headers["Referer"], self.KEYED_URL)
        self.assertEqual(cf_get.call_count, 2)
        self.assertEqual(cf_get.call_args_list[0].args[0], self.VARIANT_URL)
        self.assertEqual(cf_get.call_args_list[1].args[0], self.KEYED_URL)
        # The keyed fetch goes out through _get with the variant page
        # as its Referer header.
        self.assertEqual(
            cf_get.call_args_list[1].kwargs["headers"]["Referer"],
            self.VARIANT_URL,
        )


class DiscordReleaseUrlTests(unittest.TestCase):
    def test_discord_release_url_uses_talk_play_hang_out_prefix(self) -> None:
        """APKMirror lists Discord releases under org 'discord' (the
        publisher slug was 'discord-inc' only up to ~281.x; 324.16 already
        uses 'discord', and the 351.11 target is newer still) with the
        release title prefix 'discord-talk-play-hang-out'."""
        config = json.loads(
            Path("apps/apkmirror/discord.json").read_text(encoding="utf-8")
        )
        self.assertEqual(config["release_prefix"], "discord-talk-play-hang-out")
        self.assertEqual(
            apkmirror._configured_release_url("351.11 - Stable", config),
            "https://www.apkmirror.com/apk/discord/discord-chat-for-gamers/"
            "discord-talk-play-hang-out-351-11-stable-release/",
        )


class BrowserFallbackOnBotProtectionTests(unittest.TestCase):
    """A 403/interactive challenge on the HTTP path must trigger the
    real-browser route instead of giving up on the page."""

    _CONFIG = {
        "org": "discord",
        "name": "discord-chat-for-gamers",
        "release_prefix": "discord-talk-play-hang-out",
        "package": "com.discord",
    }
    _RELEASE_URL = (
        "https://www.apkmirror.com/apk/discord/discord-chat-for-gamers/"
        "discord-talk-play-hang-out-351-11-stable-release/"
    )
    _RELEASE_HTML = (
        "<html><body>Discord - Talk, Play, Hang Out "
        "351.11 - Stable com.discord</body></html>"
    )

    def _browser_render(self):
        soup = BeautifulSoup(self._RELEASE_HTML, "html.parser")
        return soup, self._RELEASE_URL, self._RELEASE_HTML

    def test_validated_release_url_recovers_via_browser(self):
        from src import utils

        with (
            patch.dict(apkmirror._RELEASE_PAGES, {}, clear=True),
            patch.object(apkmirror, "_DISCOVERY_BLOCKED", False),
            patch.object(
                apkmirror,
                "_get",
                side_effect=utils.BotProtectionError("HTTP 403"),
            ),
            patch.object(
                apkmirror,
                "_fetch_page_via_browser",
                return_value=self._browser_render(),
            ) as browser_fetch,
        ):
            result = apkmirror._validated_release_url(
                self._RELEASE_URL, "351.11 - Stable", self._CONFIG
            )

        self.assertEqual(result, self._RELEASE_URL)
        browser_fetch.assert_called_once_with(self._RELEASE_URL)

    def test_release_page_reraises_bot_error_when_browser_also_fails(self):
        from src import utils

        with (
            patch.dict(apkmirror._RELEASE_PAGES, {}, clear=True),
            patch.object(apkmirror, "_DISCOVERY_BLOCKED", False),
            patch.object(
                apkmirror,
                "_get",
                side_effect=utils.BotProtectionError("HTTP 403"),
            ),
            patch.object(
                apkmirror, "_fetch_page_via_browser", return_value=None
            ),
        ):
            with self.assertRaises(utils.BotProtectionError):
                apkmirror._release_page(self._RELEASE_URL, retries=2)
            # A challenged release page must not poison discovery:
            # bot protection is path-dependent and the app page may
            # still be reachable.
            self.assertFalse(apkmirror._DISCOVERY_BLOCKED)

    def test_release_page_recovers_via_browser_even_when_discovery_blocked(self):
        # _DISCOVERY_BLOCKED records a discovery-page block; it must not
        # suppress the release-page browser recovery (bot protection is
        # path-dependent, and release_prefix apps probe the release URL
        # first).
        from src import utils

        with (
            patch.dict(apkmirror._RELEASE_PAGES, {}, clear=True),
            patch.object(apkmirror, "_DISCOVERY_BLOCKED", True),
            patch.object(
                apkmirror,
                "_get",
                side_effect=utils.BotProtectionError("HTTP 403"),
            ),
            patch.object(
                apkmirror,
                "_fetch_page_via_browser",
                return_value=self._browser_render(),
            ) as browser_fetch,
        ):
            soup, final_url, _html = apkmirror._release_page(
                self._RELEASE_URL, retries=2
            )

        browser_fetch.assert_called_once_with(self._RELEASE_URL)
        self.assertEqual(final_url, self._RELEASE_URL)
        self.assertIn("com.discord", soup.get_text(" "))

    def test_browser_failures_are_negative_cached_per_url(self):
        # A challenged URL must not spawn a fresh browser on every call:
        # after the first challenge failure the seam returns None from
        # the negative cache without touching the browser again.
        url = "https://www.apkmirror.com/apk/example/example-release/"
        apkmirror._BROWSER_FAILED_URLS.pop(url, None)
        try:
            with patch(
                "src.browser_fallback.fetch_apkmirror_page",
                side_effect=Exception("challenge persists"),
            ) as render:
                self.assertIsNone(apkmirror._fetch_page_via_browser(url))
                self.assertIsNone(apkmirror._fetch_page_via_browser(url))
            render.assert_called_once_with(url)
        finally:
            apkmirror._BROWSER_FAILED_URLS.pop(url, None)

    def test_non_challenge_browser_failure_is_not_negative_cached(self):
        # Transient driver errors must not poison the URL: only
        # challenge failures enter the negative cache, and entries
        # expire after the TTL so the cache can self-heal.
        url = "https://www.apkmirror.com/apk/example/example-release-2/"
        apkmirror._BROWSER_FAILED_URLS.pop(url, None)
        try:
            with patch(
                "src.browser_fallback.fetch_apkmirror_page",
                side_effect=Exception("driver crashed"),
            ) as render:
                self.assertIsNone(apkmirror._fetch_page_via_browser(url))
                self.assertIsNone(apkmirror._fetch_page_via_browser(url))
            self.assertEqual(render.call_count, 2)
            self.assertNotIn(url, apkmirror._BROWSER_FAILED_URLS)

            with patch(
                "src.browser_fallback.fetch_apkmirror_page",
                side_effect=Exception("challenge persists"),
            ):
                self.assertIsNone(apkmirror._fetch_page_via_browser(url))
            self.assertIn(url, apkmirror._BROWSER_FAILED_URLS)
            # Expire the entry: the next call must render again.
            apkmirror._BROWSER_FAILED_URLS[url] -= (
                apkmirror._BROWSER_FAILURE_TTL_SECONDS + 1
            )
            rendered = self._browser_render()
            with patch(
                "src.browser_fallback.fetch_apkmirror_page",
                return_value=rendered,
            ) as render:
                self.assertIsNotNone(apkmirror._fetch_page_via_browser(url))
            render.assert_called_once_with(url)
        finally:
            apkmirror._BROWSER_FAILED_URLS.pop(url, None)

    def test_discovery_page_recovers_via_browser_on_403(self):
        url = "https://www.apkmirror.com/apk/discord/discord-chat-for-gamers/"
        soup = BeautifulSoup(self._RELEASE_HTML, "html.parser")

        with (
            patch.dict(apkmirror._DISCOVERY_PAGES, {}, clear=True),
            patch.dict(apkmirror._DISCOVERY_FINAL_URLS, {}, clear=True),
            patch.object(apkmirror, "_DISCOVERY_BLOCKED", False),
            patch.object(
                apkmirror, "_get", side_effect=Exception("HTTP Error 403")
            ),
            patch.object(
                apkmirror,
                "_fetch_page_via_browser",
                return_value=(soup, url, self._RELEASE_HTML),
            ),
        ):
            result = apkmirror._discovery_page(url)
            self.assertFalse(apkmirror._DISCOVERY_BLOCKED)

        self.assertIsNotNone(result)
        self.assertIs(result[0], soup)
        self.assertEqual(result[1], url)

    def test_discovery_page_blocks_when_browser_also_fails(self):
        url = "https://www.apkmirror.com/apk/discord/discord-chat-for-gamers/"

        with (
            patch.dict(apkmirror._DISCOVERY_PAGES, {}, clear=True),
            patch.dict(apkmirror._DISCOVERY_FINAL_URLS, {}, clear=True),
            patch.object(apkmirror, "_DISCOVERY_BLOCKED", False),
            patch.object(
                apkmirror, "_get", side_effect=Exception("HTTP Error 403")
            ),
            patch.object(
                apkmirror, "_fetch_page_via_browser", return_value=None
            ),
        ):
            result = apkmirror._discovery_page(url)
            self.assertTrue(apkmirror._DISCOVERY_BLOCKED)

        self.assertIsNone(result)


class ViberReleaseUrlTests(unittest.TestCase):
    def test_viber_release_url_uses_full_release_title(self) -> None:
        """APKMirror titles the release 'rakuten-viber-messenger-...';
        the configured prefix must reproduce that slug exactly."""
        import json
        from pathlib import Path

        config = json.loads(
            Path("apps/apkmirror/viber.json").read_text(encoding="utf-8")
        )
        url = apkmirror._configured_release_url("26.1.2.0", config)
        self.assertEqual(
            url,
            "https://www.apkmirror.com/apk/viber-media-s-a-r-l/viber/"
            "rakuten-viber-messenger-26-1-2-0-release/",
        )


class WpsOfficeReleaseUrlTests(unittest.TestCase):
    def test_wps_release_url_uses_current_listing_slugs(self) -> None:
        """APKMirror lists WPS Office under org 'wps-software-pte-ltd' and
        app slug 'wps-office-pdf', with releases titled
        'wps-office-pdf-word-sheet-...'; the previous name
        'wps-office-pdf-word-excel-ppt' matched no listing at all."""
        config = json.loads(
            Path("apps/apkmirror/wps-office.json").read_text(encoding="utf-8")
        )
        url = apkmirror._configured_release_url("18.6.2", config)
        self.assertEqual(
            url,
            "https://www.apkmirror.com/apk/wps-software-pte-ltd/wps-office-pdf/"
            "wps-office-pdf-word-sheet-18-6-2-release/",
        )


class DisneyPlusReleaseUrlTests(unittest.TestCase):
    def test_plus_sign_concatenates_in_version_slug(self) -> None:
        """Disney+ '26.12.1+rc1-2026.07.15' is listed as
        '26-12-1rc1-2026-07-15': the '+' joins '1' and 'rc1' instead of
        becoming a separator."""
        config = json.loads(
            Path("apps/apkmirror/disney-plus.json").read_text(encoding="utf-8")
        )
        # The target version is no longer pinned in the config (it is
        # resolved from the patch bundle at runtime); the slug spelling
        # under test is supplied directly.
        self.assertEqual(config["version"], "")
        url = apkmirror._configured_release_url("26.12.1+rc1-2026.07.15", config)
        # The patch target is the Android TV build; APKMirror lists it
        # under 'disney-android-tv', not the phone 'disney' listing
        # (whose versionCodes are the phone scheme). Pointing at the
        # phone listing made discovery search the wrong app page.
        self.assertEqual(
            url,
            "https://www.apkmirror.com/apk/disney/disney-android-tv/"
            "disney-android-tv-26-12-1rc1-2026-07-15-release/",
        )

    def test_version_slug_other_spellings_unchanged(self) -> None:
        self.assertEqual(apkmirror._version_slug("26.1.2.0"), "26-1-2-0")
        self.assertEqual(
            apkmirror._version_slug("13.0.1 build 25028"),
            "13-0-1-build-25028",
        )


class NetflixReleaseUrlTests(unittest.TestCase):
    def test_netflix_release_url_uses_android_tv_slug(self) -> None:
        """APKMirror lists com.netflix.ninja as 'Netflix (Android TV)';
        the release slug embeds the build number, so the full version
        string '13.0.1 build 25028' must reproduce the real URL exactly."""
        config = json.loads(
            Path("apps/apkmirror/netflix-ninja.json").read_text(encoding="utf-8")
        )
        url = apkmirror._configured_release_url("13.0.1 build 25028", config)
        self.assertEqual(
            url,
            "https://www.apkmirror.com/apk/netflix-inc/netflix-android-tv/"
            "netflix-android-tv-13-0-1-build-25028-release/",
        )

    def test_discover_release_tries_build_titled_candidate(self) -> None:
        """Discovery must retain the candidate's original build-titled
        spelling after the established clean-version candidate."""
        config = json.loads(
            Path("apps/apkmirror/netflix-ninja.json").read_text(encoding="utf-8")
        )
        clean_url = (
            "https://www.apkmirror.com/apk/netflix-inc/netflix-android-tv/"
            "netflix-android-tv-13-0-1-release/"
        )
        build_url = (
            "https://www.apkmirror.com/apk/netflix-inc/netflix-android-tv/"
            "netflix-android-tv-13-0-1-build-25028-release/"
        )
        probed: list[tuple[str, str]] = []

        def validate(url: str, version: str, _config: dict) -> str | None:
            probed.append((url, version))
            return url if url == build_url else None

        with (
            patch(
                "src.apkmirror._validated_release_url",
                side_effect=validate,
            ),
            patch("src.apkmirror._discovery_page") as discovery_page,
        ):
            result = apkmirror._discover_release(
                "13.0.1 build 25028",
                "netflix-ninja",
                config,
            )

        self.assertEqual(result, build_url)
        self.assertEqual(
            probed,
            [(clean_url, "13.0.1"), (build_url, "13.0.1")],
        )
        discovery_page.assert_not_called()


class VariantVersionCodeTests(unittest.TestCase):
    """2026-12-10 sleep-as-android: bare-numeric versionName must not
    be remembered as the versionCode (row: '20260616 APK 231105 ...',
    correct APK rejected as expected 20260616, actual 231105)."""

    def test_bare_numeric_version_name_is_not_the_code(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "20260616 APK 231105 June 17, 2026 arm64-v8a + "
                "armeabi-v7a Android 7.0+ nodpi",
                "20260616",
            ),
            ["231105"],
        )

    def test_dotted_version_name_bundle_row(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "434.0.0.41.74 BUNDLE 434004174 December 1, 2026 "
                "arm64-v8a Android 10+ nodpi",
                "434.0.0.41.74",
            ),
            ["434004174"],
        )

    def test_fallback_without_type_word_excludes_version_name(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "20260616 231105 June 17, 2026 nodpi",
                "20260616",
            ),
            ["231105"],
        )

    # 2026-12-27 Gmail: the four-character hex signing-certificate
    # shorthand between the type word and the code (``3891``) was
    # remembered as the versionCode; a single vote then marked the
    # identity verified and the Play ``vc=3891`` lookup wasted its
    # budget.  The code is the number before the release date.
    def test_apk_signature_shorthand_is_not_the_code(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "1.0 APK 3891 66160055 December 1, 2026 arm64-v8a "
                "Android 10+ nodpi",
                "1.0",
            ),
            ["66160055"],
        )

    def test_bundle_split_count_and_signature_are_not_the_code(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "1.0 BUNDLE 31 S 3891 264665013 December 1, 2026 "
                "arm64-v8a Android 10+ nodpi (12345678)",
                "1.0",
            ),
            ["264665013"],
        )

    def test_letter_signature_shorthand_is_not_the_code(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "1.0 APK bd32 66160055 December 1, 2026 arm64-v8a "
                "Android 10+ nodpi",
                "1.0",
            ),
            ["66160055"],
        )

    def test_multiple_signature_shorthands_are_not_the_code(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "1.0 APK 3891 bd32 66160055 December 1, 2026 "
                "arm64-v8a Android 10+ nodpi",
                "1.0",
            ),
            ["66160055"],
        )

    def test_fallback_without_date_skips_shorthand(self):
        rows = [
            ("1.0 APK 3891 66160055 arm64-v8a nodpi", "66160055"),
            (
                "1.0 BUNDLE 31 S 3891 264665013 arm64-v8a nodpi "
                "(12345678)",
                "264665013",
            ),
            ("1.0 APK bd32 66160055 arm64-v8a nodpi", "66160055"),
            (
                "1.0 APK 3891 bd32 66160055 arm64-v8a nodpi",
                "66160055",
            ),
        ]
        for row, code in rows:
            with self.subTest(row=row):
                self.assertEqual(
                    apkmirror._variant_version_codes(row, "1.0"),
                    [code],
                )

    def test_parenthesised_code_before_type_word(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "7.8.9 (78902) APK arm64-v8a Android 10+ nodpi", "7.8.9"
            ),
            ["78902"],
        )

    def test_trailing_code_after_arch_tokens(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "1.2.3 APK universal Android 5.0+ nodpi 1234567", "1.2.3"
            ),
            ["1234567"],
        )

    def test_single_four_digit_code_is_not_shorthand(self):
        self.assertEqual(
            apkmirror._variant_version_codes(
                "1.0 APK 1234 arm64-v8a nodpi", "1.0"
            ),
            ["1234"],
        )

    @staticmethod
    def _gmail_like_soup():
        return BeautifulSoup(
            "<div class='table-row'>"
            "<a href='/apk/example/app/app-1-0-release/apk-download/'>"
            "1.0 APK 3891 66160055 December 1, 2026 arm64-v8a "
            "Android 10+ nodpi</a></div>"
            "<div class='table-row'>"
            "<a href='/apk/example/app/app-1-0-release/"
            "bundle-download/apk-download/'>"
            "1.0 BUNDLE 31 S 3891 264665013 December 1, 2026 "
            "arm64-v8a Android 10+ nodpi (12345678)</a></div>",
            "html.parser",
        )

    def test_release_version_code_from_html_fixture(self):
        soup = self._gmail_like_soup()
        release_text = "1.0 com.example.app"
        with (
            patch(
                "src.apkmirror._discover_release",
                return_value="https://www.apkmirror.com/apk/example/",
            ),
            patch(
                "src.apkmirror._release_page",
                return_value=(soup, "https://www.apkmirror.com/", release_text),
            ),
            self.assertLogs(level="INFO") as logs,
        ):
            code = apkmirror._release_version_code(
                "1.0",
                "app",
                {"package": "com.example.app", "arch": "arm64-v8a"},
            )
        self.assertEqual(code, "66160055")
        self.assertTrue(
            any(
                "code=66160055" in line and "APK 3891 66160055" in line
                for line in logs.output
            ),
            logs.output,
        )

    def test_select_variant_accepts_real_code_from_html_fixture(self):
        url = apkmirror._select_variant(
            self._gmail_like_soup(),
            "1.0",
            {},
            "arm64-v8a",
            candidate=apkmirror.VersionCandidate(
                name="1.0", code="66160055"
            ),
        )
        self.assertIsNotNone(url)
        self.assertTrue(url.endswith("/apk-download/"), url)
        self.assertNotIn("bundle-download", url)

    def test_select_variant_rejects_signature_shorthand_code(self):
        url = apkmirror._select_variant(
            self._gmail_like_soup(),
            "1.0",
            {},
            "arm64-v8a",
            candidate=apkmirror.VersionCandidate(name="1.0", code="3891"),
        )
        self.assertIsNone(url)
