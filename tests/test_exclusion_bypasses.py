"""AO-CFG-04: excluded providers must never be consulted, anywhere.

Two pre-existing bypasses qualified the "excluded provider's config
is never read" premise: (a) browser_fallback.download_candidate
re-appended resolver providers missing from download_priority -- which
can only ever be the excluded ones; (b) download_platform's
direct_url version-resolution fallback iterated the unfiltered
DOWNLOAD_PRIORITY and could take a version string from an excluded
provider.
"""

import unittest
from types import SimpleNamespace
from unittest import mock

from src import browser_fallback, downloader, providers
from src.versioning import VersionCandidate


class BrowserCandidateExclusionTests(unittest.TestCase):
    def test_excluded_provider_is_not_readded_to_browser_routes(self) -> None:
        candidate = VersionCandidate(name="1.0")
        apkmirror = mock.Mock(side_effect=AssertionError("excluded route consulted"))
        uptodown = mock.Mock(
            side_effect=browser_fallback.BrowserFallbackError("no listing")
        )
        with mock.patch.object(
            providers, "download_priority", return_value=("uptodown",)
        ), mock.patch.object(
            providers, "excluded_providers", return_value=("apkmirror",)
        ), mock.patch.object(
            browser_fallback, "resolve_apkmirror_download", apkmirror
        ), mock.patch.object(
            browser_fallback, "resolve_uptodown_download", uptodown
        ):
            with self.assertRaises(browser_fallback.BrowserFallbackError):
                browser_fallback.download_candidate(
                    "myapp", "com.example.app", candidate
                )
        apkmirror.assert_not_called()


class DirectUrlVersionFallbackExclusionTests(unittest.TestCase):
    def test_excluded_provider_supplies_no_version(self) -> None:
        consulted: list[str] = []

        def module(name: str, version: str | None = None):
            def get_latest_version(app_name, config):
                consulted.append(name)
                if version is None:
                    raise RuntimeError("no version")
                return version

            return SimpleNamespace(get_latest_version=get_latest_version)

        modules = {
            "github": module("github"),
            "apkpure": module("apkpure", "6.6.6"),
            "uptodown": module("uptodown", "9.9"),
        }
        config = {
            "direct_url": "https://example.invalid/app.apk",
            "package": "com.example.app",
        }
        with mock.patch.object(
            providers, "load_config", return_value=dict(config)
        ), mock.patch.object(
            providers, "excluded_providers", return_value=("apkpure",)
        ), mock.patch.object(
            providers,
            "DOWNLOAD_PRIORITY",
            ("github", "apkpure", "uptodown"),
        ), mock.patch.object(
            providers, "MODULES", modules
        ), mock.patch.object(
            downloader.apk_cache, "restore", return_value=None
        ), mock.patch.object(
            downloader,
            "download_resource",
            side_effect=RuntimeError("offline"),
        ):
            result = downloader.download_platform(
                "myapp", "github", "cli", "bundle", version_candidates=[]
            )
        self.assertIsNone(result.filepath)
        self.assertNotIn("apkpure", consulted)
        self.assertIn("uptodown", consulted)


if __name__ == "__main__":
    unittest.main()
