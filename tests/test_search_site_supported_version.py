"""2026-12-27 audit100 B3/B5: supportedVersion honesty + skip display.

The TV legs' supportedVersion in the seed once carried upstream
experimental versions above the distributed bundle's compatible
maximum (ajstrick81 v1.73.0; CLI compatible lists in
release-details/2026.12.26.1833).  Skipped legs must read Skipped
with their reason in the catalog, never "Not yet built".
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts import generate_search_site as site

ROOT = Path(__file__).resolve().parent.parent

TV_SUPPORTED = {
    "disney-android-tv": "26.16.0+rc2-2026.09.08",
    "prime-video-android-tv": "6.24.7+v16.0.0.332-allAbis",
    "netflix-android-tv": "13.2.2 build 27250",
}


def _catalog(legs: list[dict]) -> dict:
    return {
        "apps": [{"id": leg["app"], "name": leg["app"], "icon": "x",
                  "package": f"com.example.{leg['app']}"} for leg in legs],
        "bundles": [{"id": leg["bundle"], "host": "github",
                     "url": f"https://github.com/example/{leg['bundle']}",
                     "repo": f"example/{leg['bundle']}"} for leg in legs],
        "legs": legs,
    }


class SupportedVersionTests(unittest.TestCase):
    def test_seed_tv_supported_versions_match_bundle_maximum(self) -> None:
        seed = json.loads(
            (ROOT / "scripts" / "search_site_seed.json").read_text(
                encoding="utf-8"
            )
        )
        legs = {leg["app"]: leg for leg in seed["legs"]}
        for app, expected in TV_SUPPORTED.items():
            self.assertEqual(legs[app]["supportedVersion"], expected, app)
            self.assertNotIn(
                legs[app]["supportedVersion"],
                site.KNOWN_EXPERIMENTAL_SUPPORTED,
            )

    def test_validate_rejects_known_experimental_supported(self) -> None:
        cat = _catalog([{
            "app": "netflix-android-tv", "bundle": "ajstrick81",
            "variant": None, "supportedVersion": "13.2.3 build 27285",
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.26.1833/x.apk",
                           "releaseTag": "2026.12.26.1833",
                           "isOld": False}],
            "patches": [{"name": "p"}], "status": "OK",
        }])
        errs, _warns = site.validate(cat)
        self.assertTrue(
            any("experimental" in err for err in errs), errs
        )


class SkippedLegTests(unittest.TestCase):
    def _config(self, root: Path) -> Path:
        config = root / "my-patch-config.json"
        config.write_text(json.dumps({"patch_list": [
            {"app_name": "minecraft", "source": "hajs110208",
             "skip_build": True, "skip_reason": "Paid app."},
            {"app_name": "youtube", "source": "morphe", "disable": []},
        ]}), encoding="utf-8")
        return config

    def test_refresh_skipped_legs_overlay(self) -> None:
        cat = _catalog([
            {"app": "minecraft", "bundle": "hajs110208", "variant": None,
             "status": "Not yet built", "downloads": [], "patches": []},
            {"app": "youtube", "bundle": "morphe", "variant": None,
             "status": "OK",
             "downloads": [{"url": "https://example.invalid/releases/"
                                    "download/2026.12.26.2313/y.apk",
                            "releaseTag": "2026.12.26.2313",
                            "isOld": False}],
             "patches": [{"name": "p"}]},
        ])
        with tempfile.TemporaryDirectory() as tmp:
            site.refresh_skipped_legs(cat, self._config(Path(tmp)))
        minecraft, youtube = cat["legs"]
        self.assertEqual(minecraft["status"], "Skipped")
        self.assertEqual(minecraft["skipReason"], "Paid app.")
        # Non-skip legs are untouched (no skipReason key appears).
        self.assertEqual(youtube["status"], "OK")
        self.assertNotIn("skipReason", youtube)
        errs, warns = site.validate(cat)
        self.assertEqual(errs, [])
        self.assertFalse(any("minecraft" in warn for warn in warns), warns)

    def test_validate_requires_skip_reason(self) -> None:
        cat = _catalog([{
            "app": "minecraft", "bundle": "hajs110208", "variant": None,
            "status": "Skipped", "downloads": [], "patches": [],
        }])
        errs, _warns = site.validate(cat)
        self.assertTrue(any("skipReason" in err for err in errs), errs)

    def test_config_read_failure_fails_generation(self) -> None:
        cat = _catalog([])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(OSError):
                site.refresh_skipped_legs(cat, Path(tmp) / "missing.json")


if __name__ == "__main__":
    unittest.main()
