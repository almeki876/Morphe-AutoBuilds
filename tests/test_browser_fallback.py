import tempfile
import threading
import types
import zipfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from src import browser_fallback
from src.versioning import VersionCandidate


# The three tests in this class (and QuitBrowserTests below) were
# module-level plain functions; converted to TestCase methods
# (D-2/C8-03) so unittest discovery — the CI gate — collects them.
# Assertions are unchanged; the pytest `tmp_path` fixture is replaced
# by an equivalent TemporaryDirectory.
class BrowserFallbackFunctionTests(TestCase):
    def test_challenge_detection_rejects_interactive_pages(self):
        assert browser_fallback._challenge_present(
            "Just a moment...",
            "<html><script src='/cdn-cgi/challenge-platform/x'></script></html>",
        )
        assert not browser_fallback._challenge_present(
            "Older versions",
            "<html><body>11.4.5</body></html>",
        )

    def test_signed_uptodown_token_is_converted_to_redacted_cdn_path(self):
        url = browser_fallback._safe_download_url(
            "abcdefghijklmnopqrstuvwxyz0123456789",
            "https://example.en.uptodown.com/android/download",
        )
        assert url == "https://dw.uptodown.com/dwn/abcdefghijklmnopqrstuvwxyz0123456789"

    def test_browser_discovery_still_uses_hardened_apk_downloader(self):
        spec = browser_fallback.BrowserDownload(
            url="https://dw.uptodown.com/dwn/token",
            headers={"Referer": "https://example.en.uptodown.com/android/download"},
            source="browser-uptodown",
        )
        # The fake must be a structurally valid APK: download_candidate passes
        # it through _normalize_apk_bundle, which rejects anything that is
        # neither a valid APK archive nor a ZIP bundle (a bare "PK\x03\x04"
        # prefix is neither).
        with tempfile.TemporaryDirectory() as directory:
            downloaded = Path(directory) / "input.apk"
            with zipfile.ZipFile(downloaded, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
                archive.writestr("classes.dex", b"dex")

            with patch.object(browser_fallback, "resolve_uptodown_download", return_value=spec), patch(
                "src.downloader.download_resource", return_value=downloaded
            ) as download_resource:
                result = browser_fallback.download_candidate(
                    "lightroom",
                    "com.adobe.lrmobile",
                    VersionCandidate(name="11.4.5"),
                )

            assert result == downloaded
            # Deliberately validate_apk=False: browser downloads may arrive as
            # split bundles (XAPK/APKM/APKS), which validate_apk would reject
            # outright (see src/downloader.py _reject_apk_without_arch). Validation
            # instead happens in _normalize_apk_bundle, which asserts the archive
            # is a valid APK or merges + validates the bundle.
            download_resource.assert_called_once_with(
                spec.url,
                headers=spec.headers,
                validate_apk=False,
            )


class _FakeBrowser:
    """Minimal driver stand-in: records history-page renders only."""

    def __init__(self):
        self.current_url = ""
        self.title = ""
        self.page_source = "<html><body>older versions</body></html>"
        self.rendered: list[str] = []

    def get(self, url):
        self.current_url = url
        self.rendered.append(url)

    def quit(self):
        pass


def _resolve_with_fake_browser(test_case, browser, names, wait_side_effect=None):
    patches = [
        patch.object(browser_fallback, "_new_driver", return_value=browser),
        patch.object(browser_fallback, "_uptodown_names", return_value=names),
        patch.object(browser_fallback, "_expand_version_history", return_value=None),
    ]
    if wait_side_effect is not None:
        patches.append(
            patch.object(
                browser_fallback, "_wait_for_normal_page", side_effect=wait_side_effect
            )
        )
    for patcher in patches:
        patcher.start()
    try:
        with test_case.assertRaises(browser_fallback.BrowserFallbackError):
            browser_fallback.resolve_uptodown_download(
                "youtube",
                "com.google.android.youtube",
                VersionCandidate(name="21.35.448"),
            )
    finally:
        for patcher in patches:
            patcher.stop()
    return browser.rendered


class UptodownRenderBudgetTests(TestCase):
    def test_configured_slug_is_tried_first_across_all_locales(self):
        names = browser_fallback._uptodown_names(
            "youtube", "com.google.android.youtube"
        )
        assert names[0] == "youtube"

        browser = _FakeBrowser()
        rendered = _resolve_with_fake_browser(self, browser, ["youtube", "youtube-plus"])
        locales = browser_fallback._UPTODOWN_LOCALES
        assert rendered[: len(locales)] == [
            f"https://youtube.{locale}.uptodown.com/android/versions"
            for locale in locales
        ]

    def test_render_attempts_are_capped(self):
        browser = _FakeBrowser()
        names = [f"slug-{index}" for index in range(27)]
        rendered = _resolve_with_fake_browser(self, browser, names)
        assert len(rendered) == browser_fallback._MAX_UPTODOWN_RENDER_ATTEMPTS == 12

    def test_confirmed_challenge_locale_is_not_retried(self):
        def wait_or_challenge(driver):
            if ".en." in driver.current_url:
                raise browser_fallback.BrowserFallbackError(
                    "interactive browser challenge persisted at "
                    "https://example.en.uptodown.com"
                )

        browser = _FakeBrowser()
        rendered = _resolve_with_fake_browser(
            self,
            browser,
            ["youtube", "youtube-plus", "youtube-lite"],
            wait_side_effect=wait_or_challenge,
        )
        en_renders = [url for url in rendered if ".en." in url]
        assert en_renders == ["https://youtube.en.uptodown.com/android/versions"]
        # 3 slugs x 3 surviving locales + the single challenged render.
        assert len(rendered) == 10


class NewDriverProfileDirTests(TestCase):
    def test_profile_dir_argument_only_when_env_configured(self):
        # Default: no persistent profile (ephemeral, unchanged
        # behaviour). With MORPHE_BROWSER_PROFILE_DIR set, the driver
        # must reuse that profile directory so state (cookies, a
        # previously cleared bot-protection challenge) survives across
        # local runs.
        import sys
        import types
        from unittest.mock import MagicMock

        captured = {}

        class FakeOptions:
            def __init__(self):
                self.arguments = []
                self.binary_location = None

            def add_argument(self, argument):
                self.arguments.append(argument)

            def add_experimental_option(self, name, value):
                pass

        def fake_chrome(service=None, options=None):
            captured["arguments"] = list(options.arguments)
            return MagicMock()

        selenium_mod = types.ModuleType("selenium")
        webdriver_mod = types.ModuleType("selenium.webdriver")
        chrome_mod = types.ModuleType("selenium.webdriver.chrome")
        options_mod = types.ModuleType("selenium.webdriver.chrome.options")
        service_mod = types.ModuleType("selenium.webdriver.chrome.service")
        options_mod.Options = FakeOptions
        service_mod.Service = lambda executable_path=None: object()
        webdriver_mod.Chrome = fake_chrome
        webdriver_mod.chrome = chrome_mod
        chrome_mod.options = options_mod
        chrome_mod.service = service_mod
        selenium_mod.webdriver = webdriver_mod
        fake_modules = {
            "selenium": selenium_mod,
            "selenium.webdriver": webdriver_mod,
            "selenium.webdriver.chrome": chrome_mod,
            "selenium.webdriver.chrome.options": options_mod,
            "selenium.webdriver.chrome.service": service_mod,
        }

        with (
            patch.dict(sys.modules, fake_modules),
            patch.object(
                browser_fallback,
                "_driver_paths",
                return_value=("/bin/chrome", "/bin/driver"),
            ),
            patch.dict("os.environ", {}, clear=True),
        ):
            browser_fallback._new_driver()
        assert not any(
            argument.startswith("--user-data-dir=")
            for argument in captured["arguments"]
        )

        with (
            patch.dict(sys.modules, fake_modules),
            patch.object(
                browser_fallback,
                "_driver_paths",
                return_value=("/bin/chrome", "/bin/driver"),
            ),
            patch.dict(
                "os.environ", {"MORPHE_BROWSER_PROFILE_DIR": "/tmp/profile-x"}
            ),
        ):
            browser_fallback._new_driver()
        assert "--user-data-dir=/tmp/profile-x" in captured["arguments"]


# --- AO-X-19: _quit_browser -------------------------------------------


class _FastJoinThread(threading.Thread):
    """Thread whose join() caps the wait, so the hung-quit path (a
    real 15-second deadline in production) runs instantly in tests."""

    def join(self, timeout=None):
        capped = 0.2 if timeout is None or timeout > 0.2 else timeout
        super().join(capped)


_FAST_THREADING = types.SimpleNamespace(Thread=_FastJoinThread)


class QuitBrowserTests(TestCase):
    def test_quit_browser_none_is_a_noop(self):
        assert browser_fallback._quit_browser(None) is None

    def test_quit_browser_cooperative_quit_needs_no_kill(self):
        browser = Mock()
        browser_fallback._quit_browser(browser)
        browser.quit.assert_called_once_with()
        browser.service.process.kill.assert_not_called()

    def test_quit_browser_swallows_quit_errors(self):
        browser = Mock()
        browser.quit.side_effect = RuntimeError("driver already gone")
        assert browser_fallback._quit_browser(browser) is None
        browser.service.process.kill.assert_not_called()

    def test_quit_browser_kills_hung_driver_process(self):
        browser = Mock()
        browser.quit.side_effect = lambda: threading.Event().wait(30)
        with patch.object(browser_fallback, "threading", _FAST_THREADING):
            browser_fallback._quit_browser(browser)
        browser.service.process.kill.assert_called_once_with()

    def test_quit_browser_hung_without_process_does_not_raise(self):
        browser = Mock()
        browser.quit.side_effect = lambda: threading.Event().wait(30)
        browser.service = None
        with patch.object(browser_fallback, "threading", _FAST_THREADING):
            assert browser_fallback._quit_browser(browser) is None
