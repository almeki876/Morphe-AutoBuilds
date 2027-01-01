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
import urllib.parse
from unittest import mock
from pathlib import Path

from scripts import generate_search_site as site

ROOT = Path(__file__).resolve().parent.parent

TV_SUPPORTED = {
    "disney-android-tv": "26.16.0+rc2-2026.09.08",
    "prime-video-android-tv": "6.24.7+v16.0.0.332-allAbis",
    "netflix-android-tv": "13.2.2 build 27250",
}

# 2026-12-28 catalog audit: seed supportedVersion must be the
# bundle compatible maximum (stable), never an experimental build
# above it (Morphe) nor a stale value below it (Anddea Reseam).
# Evidence: release-details/2026.12.27.2316 download-status
# (youtube/morphe compatible_maximum=21.40.166; youtube-music/morphe
# CLI compatible [9.40.51, 9.35.54, 9.15.51]) and the 2026-12-26
# Reseam compatible list (youtube/anddea up to 21.45.90,
# youtube-music/anddea up to 9.45.51).
LEG_SUPPORTED = {
    # 2026-12-30 catalog audit: PixelBoard bundle compatible maximum
    # is 18.8.4 (CLI parsed compatible list in
    # release-details/2026.12.28.2315 gboard/pixelboard
    # download-status); the built 18.8.4 leg equalled the maximum
    # while the seed still said 18.8.3.
    ("gboard", "akshayykadam"): "18.8.4.1022711984-release-arm64-v8a",
    # 2027-01-01 catalog audit: Panta (nanbeimerco) compatible
    # maximum is 18.8.4 and Proton Mail (hxreborn) maximum is
    # 7.12.16 (CLI parsed compatible lists in
    # release-details/2026.12.31.2317 download-status); both legs
    # were built at the maximum while the seed lagged one step.
    ("gboard", "nanbeimerco"): "18.8.4.1022711984-release-arm64-v8a",
    ("proton-mail", "hxreborn"): "7.12.16",
    ("youtube", "morphe"): "21.40.166",
    ("youtube-music", "morphe"): "9.40.51",
    ("youtube", "anddea"): "21.45.90",
    ("youtube-music", "anddea"): "9.45.51",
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
        by_leg = {(leg["app"], leg["bundle"]): leg for leg in seed["legs"]}
        for key, expected in LEG_SUPPORTED.items():
            self.assertEqual(by_leg[key]["supportedVersion"], expected, key)
            self.assertNotIn(
                by_leg[key]["supportedVersion"],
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


class StaleWarnAllowIconTests(unittest.TestCase):
    def _cat(self, apps):
        return {"apps": apps, "bundles": [], "legs": []}

    def test_icon_allowance_stale_when_app_has_icon(self):
        # WARN_ALLOW carries "アイコンなし: Samsung Keyboard"; if
        # the catalog app gains an icon the allowance is stale and
        # validate() must error so it gets removed.
        cat = self._cat([{"id": "samsung-keyboard",
                          "name": "Samsung Keyboard", "icon": "x",
                          "package": "com.example.kb"}])
        errs, _warns = site.validate(cat)
        self.assertTrue(
            any("陳腐化したWARN_ALLOW" in e for e in errs), errs)

    def test_icon_allowance_absent_app_is_not_an_error(self):
        cat = self._cat([])
        errs, _warns = site.validate(cat)
        self.assertFalse(
            any("陳腐化したWARN_ALLOW" in e for e in errs), errs)

    def test_icon_allowance_still_needed_without_icon(self):
        cat = self._cat([{"id": "samsung-keyboard",
                          "name": "Samsung Keyboard", "icon": None,
                          "package": "com.example.kb"}])
        errs, warns = site.validate(cat)
        self.assertIn("アイコンなし: Samsung Keyboard", warns)
        self.assertFalse(
            any("陳腐化したWARN_ALLOW" in e for e in errs), errs)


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
             "status": "OK", "version": "21.23.492",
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


class CatalogConsistencyTests(unittest.TestCase):
    """2026-12-27 follow-up: OK/version/downloads must agree."""

    def _leg(self, **overrides):
        leg = {
            "app": "gboard", "bundle": "vortexnode",
            "variant": "GboardSamsung", "status": "OK",
            "version": "18.8.3",
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.26.2313/g.apk",
                           "releaseTag": "2026.12.26.2313",
                           "isOld": False}],
            "patches": [{"name": "p"}],
        }
        leg.update(overrides)
        return leg

    def test_validate_rejects_ok_without_version(self) -> None:
        errs, _ = site.validate(_catalog([self._leg(version=None)]))
        self.assertTrue(any("OKなのに" in e for e in errs), errs)

    def test_validate_rejects_ok_without_downloads(self) -> None:
        errs, _ = site.validate(_catalog([self._leg(downloads=[])]))
        self.assertTrue(any("OKなのに" in e for e in errs), errs)

    def test_validate_rejects_not_yet_built_with_downloads(self) -> None:
        errs, _ = site.validate(
            _catalog([self._leg(status="Not yet built")])
        )
        self.assertTrue(
            any("Not yet builtなのに" in e for e in errs), errs
        )

    def test_variant_key_matches_source_id_and_display_variant(self) -> None:
        self.assertEqual(
            site._variant_key("gboard-samsung"),
            site._variant_key("GboardSamsung"),
        )
        self.assertNotEqual(
            site._variant_key("gboard-samsung"),
            site._variant_key("pixelboard"),
        )

    def test_search_site_regenerates_after_successful_build(self) -> None:
        # Regression (2026-12-27 23:00 slot): the scheduled build is
        # dispatched by operations.yml with the repository
        # GITHUB_TOKEN, and GitHub creates no workflow_run runs for
        # token-triggered workflows -- only workflow_dispatch and
        # repository_dispatch are exempt.  Build 52120589420
        # (actor github-actions[bot]) published release
        # 2026.12.27.2316 yet no Search Site run followed and the
        # catalog stayed at 21:29 JST, while a user-dispatched
        # build the same day did fire workflow_run.  The refresh
        # must therefore be an explicit workflow_dispatch from a
        # build.yml tail job gated on actual publication, and the
        # search site must not rely on workflow_run again.
        build = (
            ROOT / ".github" / "workflows" / "build.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("refresh-search-site:", build)
        self.assertIn(
            "gh workflow run search-site.yml", build,
        )
        self.assertIn(
            "needs.create-release.outputs.published == 'true'",
            build,
        )
        self.assertIn(
            "needs.resume-draft-release.outputs.published == 'true'",
            build,
        )
        # The dispatch must wait for every main-pushing tail job:
        # search-site pushes with a bare git push (no rebase retry),
        # so a provider-health push landing mid-generation would
        # reject it non-fast-forward and strand the catalog again.
        self.assertIn(
            "needs: [create-release, resume-draft-release, "
            "persist-successful-state, persist-provider-health, "
            "report-run-summary]",
            build,
        )
        workflow = (
            ROOT / ".github" / "workflows" / "search-site.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotIn("\n  workflow_run:", workflow)

    def test_refresh_downloads_ignores_draft_releases(self) -> None:
        # Regression (2026-12-27): the authenticated releases API
        # returns drafts.  Swift Backup's VirusTotal-withheld APK
        # sat in draft 2026.12.27.1457 with an untagged-* download
        # URL; refresh_downloads adopted it, flipped the leg to OK
        # with version=None, and Search Site validation failed,
        # blocking the Gmail catalog update.  Drafts must be
        # ignored while published releases still refresh.
        def obtainium(pattern):
            payload = {"additionalSettings": json.dumps(
                {"apkFilterRegEx": pattern})}
            return ("https://apps.obtainium.imranr.dev/redirect?r="
                    "obtainium://app/"
                    + urllib.parse.quote(json.dumps(payload), safe=""))

        cat = {"legs": [
            {"app": "swift-backup", "bundle": "okish",
             "status": "Not yet built", "version": None,
             "downloads": [],
             "obtainium": obtainium(r"^swift-backup-.*-okish-.*\.apk$")},
            {"app": "gmail", "bundle": "bearinmindcat",
             "status": "Not yet built", "version": None,
             "downloads": [],
             "obtainium": obtainium(r"^gmail-.*-bearinmindcat-.*\.apk$")},
        ]}
        releases = [
            {"tag_name": "2026.12.27.1457", "draft": True,
             "published_at": None,
             "assets": [{"name": "swift-backup-arm64-v8a-okish-v5.1.1.apk",
                         "browser_download_url":
                         "https://github.com/almeki876/Morphe-AutoBuilds/"
                         "releases/download/untagged-f576df217a4af39af2ad/"
                         "swift-backup-arm64-v8a-okish-v5.1.1.apk"}]},
            {"tag_name": "2026.12.27.1901", "draft": False,
             "published_at": "2026-12-27T10:13:51Z",
             "assets": [{"name": "gmail-arm64-v8a-bearinmindcat-v1.apk",
                         "browser_download_url":
                         "https://github.com/almeki876/Morphe-AutoBuilds/"
                         "releases/download/2026.12.27.1901/"
                         "gmail-arm64-v8a-bearinmindcat-v1.apk"}]},
        ]
        with mock.patch.object(
            site, "http_json", side_effect=[releases, [], []]
        ):
            site.refresh_downloads(cat, token="x")
        swift, gmail = cat["legs"]
        self.assertEqual(swift["downloads"], [])
        self.assertEqual(swift["status"], "Not yet built")
        self.assertEqual(gmail["status"], "OK")
        self.assertEqual(gmail["downloads"][0]["releaseTag"],
                         "2026.12.27.1901")

    def test_published_legs_not_in_warn_allow(self) -> None:
        for leg in ("gboard×vortexnode", "gboard×nanbeimerco",
                    "gboard×akshayykadam",
                    "samsung-internet×sbrowserx",
                    "swiftkey×swiftkey-gigaam",
                    "telegram×hushtelegram",
                    "samsung-keyboard×heval99",
                    "gmail×bearinmindcat",
                    "google-maps×bearinmindcat",
                    "google-docs×jofslash",
                    "gemini×gemini-microg",
                    "meta-ai×muse-patches",
                    "capcut×kveld9",
                    "discord×bettercord"):
            self.assertNotIn(f"未リリース?: {leg}", site.WARN_ALLOW)
            self.assertNotIn(f"パッチ記録なし: {leg}", site.WARN_ALLOW)


class DisplayRootCauseTests(unittest.TestCase):
    """2026-12-27 root-cause sweep: Obtainium/status/VT/below/excluded."""

    def _leg(self, **overrides):
        leg = {
            "app": "swift-backup", "bundle": "okish", "variant": None,
            "status": "Not yet built", "version": None,
            "supportedVersion": None, "downloads": [], "patches": [],
            "obtainium": "https://example.invalid/obtainium",
        }
        leg.update(overrides)
        return leg

    def test_withheld_overlay_and_obtainium_stripped(self) -> None:
        # google-camera is still unreleased and WARN_ALLOW-listed;
        # swift-backup published in 2026.12.30.2319, so its pair
        # was removed 2027-01-01 (published-leg guard) and it can
        # no longer serve as the withheld fixture.
        cat = _catalog([self._leg(app="google-camera",
                                  bundle="euthopiar")])
        with tempfile.TemporaryDirectory() as tmp:
            entry = Path(tmp) / "2026.12.27.1457"
            entry.mkdir()
            (entry / "virustotal-exclusions.json").write_text(
                json.dumps({"exclusions": [{
                    "app_name": "google-camera", "source": "euthopiar",
                    "reason": "VirusTotal verdict: malicious.",
                }]}), encoding="utf-8")
            site.refresh_withheld_legs(cat, Path(tmp))
        site.finalize_legs(cat)
        leg = cat["legs"][0]
        self.assertEqual(leg["status"], "Withheld (VirusTotal)")
        self.assertIn("malicious", leg["withheldReason"])
        self.assertIsNone(leg["obtainium"])
        errs, _ = site.validate(cat)
        self.assertEqual(errs, [])

    def test_validate_rejects_obtainium_on_unreleased_leg(self) -> None:
        cat = _catalog([self._leg(status="Skipped",
                                  skipReason="Paid app.")])
        errs, _ = site.validate(cat)
        self.assertTrue(any("Obtainium" in e for e in errs), errs)

    def test_below_supported_flag_and_validation(self) -> None:
        leg = self._leg(
            app="netflix-android-tv", bundle="ajstrick81", status="OK",
            version="13.0.1 build 25028",
            supportedVersion="13.2.2 build 27250",
            downloads=[{"url": "https://example.invalid/releases/"
                               "download/2026.12.26.1833/n.apk",
                        "releaseTag": "2026.12.26.1833",
                        "isOld": False}],
            patches=[{"name": "p"}])
        cat = _catalog([leg])
        site.finalize_legs(cat)
        self.assertTrue(leg["belowSupported"])
        errs, _ = site.validate(cat)
        self.assertEqual(errs, [])
        leg["belowSupported"] = False
        errs, _ = site.validate(cat)
        self.assertTrue(any("belowSupported" in e for e in errs), errs)

    def test_refresh_obtainium_never_crosses_app_prefix(self) -> None:
        cat = {
            "apps": [{"id": "youtube", "name": "YouTube"}],
            "bundles": [{"id": "morphe", "name": "morphe",
                         "author": "Morphe"}],
            "legs": [{"app": "youtube", "bundle": "morphe",
                      "variant": None, "obtainium": None}],
        }
        site.refresh_obtainium(cat)
        payload = json.loads(urllib.parse.unquote(
            cat["legs"][0]["obtainium"].split("obtainium://app/", 1)[1]))
        self.assertEqual(payload["name"], "YouTube (Morphe)")

    def test_validate_rejects_patch_count_below_applied(self) -> None:
        leg = self._leg(
            app="mi-fitness", bundle="callmebeyonder", status="OK",
            version="3.60.0", appliedPatchCount=9, patchCount=5,
            downloads=[{"url": "https://example.invalid/releases/"
                               "download/2026.12.26.1614/m.apk",
                        "releaseTag": "2026.12.26.1614",
                        "isOld": False}],
            patches=[{"name": "p"}],
            excludedPatches=[{"name": "x", "reason": "explicit"}],
            excludedSummary={"total": 1, "defaultOff": 0, "other": 1})
        errs, _ = site.validate(_catalog([leg]))
        self.assertTrue(any("patchCount" in e for e in errs), errs)
        leg["patchCount"] = 9
        leg["excludedSummary"] = {"total": 1, "defaultOff": 1, "other": 0}
        errs, _ = site.validate(_catalog([leg]))
        self.assertTrue(any("excludedSummary" in e for e in errs), errs)

    def test_template_carries_status_fields(self) -> None:
        template = (ROOT / "scripts" / "search_site_template.html").read_text(
            encoding="utf-8")
        for needle in ("status:l.status", "skipReason:l.skipReason",
                       "withheldReason:l.withheldReason",
                       "belowSupported:l.belowSupported",
                       "Withheld (VirusTotal)"):
            self.assertIn(needle, template)


class JudicialNonBlockingFixTests(unittest.TestCase):
    """2026-12-27 judicial non-blocking findings 1-4."""

    def test_patch_count_derived_from_build_report_not_seed(self) -> None:
        # Finding 1: max(seed, relevant) kept inflated seeds
        # (github/amfakh 65 vs relevant 1).  Counts must be the
        # measured relevant value even when the seed is larger.
        cat = _catalog([{
            "app": "youtube", "bundle": "morphe", "variant": None,
            "status": "OK", "version": "21.23.492",
            "releaseTag": "2026.12.27.0000",
            "patchCount": 999, "availablePatchCount": 999,
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.27.0000/y.apk",
                           "releaseTag": "2026.12.27.0000",
                           "isOld": False}],
            "patches": [],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = (Path(tmp) / "release-details" / "2026.12.27.0000"
                          / "apps" / "youtube" / "variants" / "morphe"
                          / "developer")
            report_dir.mkdir(parents=True)
            (report_dir / "build-report.json").write_text(json.dumps({
                "status": "success", "version": "21.23.492",
                "applied_patches": ["a", "b"],
                "excluded_patches": ["x"],
                "feature_failures": [{
                    "name": "y",
                    "reason": "[runtime-skipped-default] off",
                }],
            }), encoding="utf-8")
            site.refresh_patch_records(cat, Path(tmp))
        leg = cat["legs"][0]
        self.assertEqual(leg["appliedPatchCount"], 2)
        self.assertEqual(leg["excludedSummary"],
                         {"total": 2, "defaultOff": 1, "other": 1})
        self.assertEqual(leg["patchCount"], 3)
        self.assertEqual(leg["availablePatchCount"], 3)
        errs, _ = site.validate(cat)
        self.assertEqual(errs, [])

    def test_validate_rejects_inflated_patch_count(self) -> None:
        leg = {
            "app": "github", "bundle": "amfakh", "variant": None,
            "status": "OK", "version": "1.0",
            "appliedPatchCount": 1, "patchCount": 65,
            "availablePatchCount": 1,
            "excludedPatches": [],
            "excludedSummary": {"total": 0, "defaultOff": 0, "other": 0},
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.27.0000/g.apk",
                           "releaseTag": "2026.12.27.0000",
                           "isOld": False}],
            "patches": [{"name": "p"}],
        }
        errs, _ = site.validate(_catalog([leg]))
        self.assertTrue(any("patchCount" in e for e in errs), errs)
        leg["patchCount"] = 1
        leg["availablePatchCount"] = 65
        errs, _ = site.validate(_catalog([leg]))
        self.assertTrue(
            any("availablePatchCount" in e for e in errs), errs)
        leg["availablePatchCount"] = 1
        errs, _ = site.validate(_catalog([leg]))
        self.assertEqual(errs, [])

    def test_withheld_incomplete_items_fail_closed(self) -> None:
        # Finding 2: malformed exclusion items were skipped or
        # given a default reason, erasing a VirusTotal hold.
        bad_items = [
            "not-an-object",
            {"source": "okish", "reason": "malicious"},
            {"app_name": "swift-backup", "reason": "malicious"},
            {"app_name": "swift-backup", "source": "okish"},
            {"app_name": "swift-backup", "source": "okish",
             "reason": "  "},
        ]
        for item in bad_items:
            with self.subTest(item=item):
                cat = _catalog([{
                    "app": "swift-backup", "bundle": "okish",
                    "variant": None, "status": "Not yet built",
                    "downloads": [], "patches": [],
                }])
                with tempfile.TemporaryDirectory() as tmp:
                    entry = Path(tmp) / "2026.12.27.1457"
                    entry.mkdir()
                    (entry / "virustotal-exclusions.json").write_text(
                        json.dumps({"exclusions": [item]}),
                        encoding="utf-8")
                    with self.assertRaises(ValueError):
                        site.refresh_withheld_legs(cat, Path(tmp))

    def _obtainium_cat(self, legs):
        return {
            "apps": [{"id": "youtube", "name": "YouTube"}],
            "bundles": [
                {"id": "morphe", "name": "morphe", "author": "Morphe"},
                {"id": "anddea", "name": "anddea", "author": "anddea"},
            ],
            "legs": legs,
        }

    def _refresh_obtainium(self, cat, entries):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "obtainium-apps.json"
            path.write_text(json.dumps({"apps": entries}),
                            encoding="utf-8")
            site.refresh_obtainium(cat, path)

    def test_obtainium_single_wrong_bundle_candidate_not_assigned(
            self) -> None:
        # Finding 3: a lone parenthetical candidate for another
        # bundle was assigned without any bundle check.
        cat = self._obtainium_cat([{
            "app": "youtube", "bundle": "morphe", "variant": None,
            "obtainium": None,
        }])
        self._refresh_obtainium(cat, [{"name": "YouTube (Anddea)"}])
        self.assertIsNone(cat["legs"][0]["obtainium"])

    def test_obtainium_single_correct_bundle_candidate_assigned(
            self) -> None:
        cat = self._obtainium_cat([{
            "app": "youtube", "bundle": "morphe", "variant": None,
            "obtainium": None,
        }])
        self._refresh_obtainium(cat, [{"name": "YouTube (Morphe)"}])
        payload = json.loads(urllib.parse.unquote(
            cat["legs"][0]["obtainium"].split("obtainium://app/", 1)[1]))
        self.assertEqual(payload["name"], "YouTube (Morphe)")

    def test_obtainium_exact_name_multi_leg_needs_filter_proof(
            self) -> None:
        legs = [
            {"app": "youtube", "bundle": "morphe", "variant": None,
             "obtainium": None},
            {"app": "youtube", "bundle": "anddea", "variant": None,
             "obtainium": None},
        ]
        cat = self._obtainium_cat(legs)
        self._refresh_obtainium(cat, [{"name": "YouTube"}])
        self.assertIsNone(cat["legs"][0]["obtainium"])
        self.assertIsNone(cat["legs"][1]["obtainium"])
        # With an apkFilterRegEx naming the morphe bundle, only
        # the morphe leg is assigned.
        cat = self._obtainium_cat([dict(leg) for leg in legs])
        self._refresh_obtainium(cat, [{
            "name": "YouTube",
            "additionalSettings": json.dumps(
                {"apkFilterRegEx": r"^youtube-.*-morphe-.*\.apk$"}),
        }])
        self.assertIsNotNone(cat["legs"][0]["obtainium"])
        self.assertIsNone(cat["legs"][1]["obtainium"])

    def test_composite_version_comparison(self) -> None:
        # Finding 4: build/date/+suffix numbers must not override
        # the main version; prerelease ranks below its release.
        cases = [
            ("13.0.1 build 25028", "13.2.2 build 27250", True),
            ("1.2", "1.2.0", False),
            ("1.2.0", "1.2", False),
            ("1.0 build 99999", "1.0.1 build 1", True),
            ("2.0-rc1", "2.0", True),
            ("2.0", "2.0-rc1", False),
            ("26.16.0+rc2-2026.09.08", "26.20.0+rc3-2026.11.02", True),
            ("13.2.2 build 25028", "13.2.2 build 27250", True),
            ("6.24.7+v16.0.0.332-allAbis", "6.24.7", False),
            ("9.45.51", "9.40.51", False),
        ]
        for version, supported, expected in cases:
            with self.subTest(version=version, supported=supported):
                self.assertEqual(
                    site._is_below_supported(version, supported),
                    expected)
                leg = {
                    "app": "x", "bundle": "y", "variant": None,
                    "status": "OK", "version": version,
                    "supportedVersion": supported,
                    "downloads": [{
                        "url": "https://example.invalid/releases/"
                               "download/2026.12.27.0000/x.apk",
                        "releaseTag": "2026.12.27.0000",
                        "isOld": False}],
                    "patches": [{"name": "p"}],
                }
                cat = _catalog([leg])
                site.finalize_legs(cat)
                self.assertEqual(leg["belowSupported"], expected)
                errs, _ = site.validate(cat)
                # 26.20.0+rc3-2026.11.02 is on the experimental
                # denylist by design; belowSupported must agree.
                self.assertFalse(
                    any("belowSupported" in e for e in errs), errs)


class AnsiEscapeTests(unittest.TestCase):
    """2026-12-28: ANSI escapes from patch CLI log lines reached
    the published catalog in excludedPatches reasons
    (youtube/anddea x4, youtube-music/anddea x5)."""

    ANSI_REASON = (
        "[unsupported] not supported in this APK version. "
        "Use YouTube versions up to 20.51. "
        "\x1b[3mpatch\x1b[0m\x1b[2m=\x1b[0m"
        "rvx-patches/app.morphe.patches.youtube.general."
        "components.layoutComponentsPatch"
    )
    CLEAN_REASON = (
        "[unsupported] not supported in this APK version. "
        "Use YouTube versions up to 20.51. "
        "patch=rvx-patches/app.morphe.patches.youtube.general."
        "components.layoutComponentsPatch"
    )

    def test_refresh_patch_records_strips_ansi(self) -> None:
        cat = _catalog([{
            "app": "youtube", "bundle": "anddea", "variant": None,
            "status": "OK", "version": "21.39.525",
            "releaseTag": "2026.12.26.1924",
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.26.1924/y.apk",
                           "releaseTag": "2026.12.26.1924",
                           "isOld": False}],
            "patches": [],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = (Path(tmp) / "release-details" / "2026.12.26.1924"
                          / "apps" / "youtube" / "variants" / "anddea"
                          / "developer")
            report_dir.mkdir(parents=True)
            (report_dir / "build-report.json").write_text(json.dumps({
                "status": "success", "version": "21.39.525",
                "applied_patches": ["\x1b[1mApplied\x1b[0m"],
                "excluded_patches": ["\x1b[2mExcluded\x1b[0m"],
                "feature_failures": [{
                    "name": "Disable PiP notification",
                    "reason": self.ANSI_REASON,
                }],
            }), encoding="utf-8")
            site.refresh_patch_records(cat, Path(tmp))
        leg = cat["legs"][0]
        self.assertEqual(leg["patches"][0]["name"], "Applied")
        self.assertEqual(
            leg["excludedPatches"],
            [{"name": "Excluded", "reason": ""},
             {"name": "Disable PiP notification",
              "reason": self.CLEAN_REASON}])
        errs, _ = site.validate(cat)
        self.assertEqual(errs, [])

    def test_validate_rejects_ansi_anywhere(self) -> None:
        leg = {
            "app": "youtube", "bundle": "anddea", "variant": None,
            "status": "OK", "version": "21.39.525",
            "appliedPatchCount": 1, "patchCount": 2,
            "availablePatchCount": 2,
            "excludedPatches": [{
                "name": "Disable PiP notification",
                "reason": self.ANSI_REASON,
            }],
            "excludedSummary": {"total": 1, "defaultOff": 0,
                                "other": 1},
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.26.1924/y.apk",
                           "releaseTag": "2026.12.26.1924",
                           "isOld": False}],
            "patches": [{"name": "p"}],
        }
        errs, _ = site.validate(_catalog([leg]))
        self.assertTrue(
            any("ANSI" in e and "excludedPatches" in e for e in errs),
            errs)
        leg["excludedPatches"][0]["reason"] = self.CLEAN_REASON
        errs, _ = site.validate(_catalog([leg]))
        self.assertEqual(errs, [])

    def test_dict_excluded_entry_unpacked(self) -> None:
        # excluded_patches entries are dicts (name/reason), not
        # plain names: youtube-music/anddea 2026.12.26.1924.
        # They must unpack, never publish as a dict/repr name.
        cat = _catalog([{
            "app": "youtube-music", "bundle": "anddea", "variant": None,
            "status": "OK", "version": "9.45.51",
            "releaseTag": "2026.12.26.1924",
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.26.1924/y.apk",
                           "releaseTag": "2026.12.26.1924",
                           "isOld": False}],
            "patches": [],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = (Path(tmp) / "release-details" / "2026.12.26.1924"
                          / "apps" / "youtube-music" / "variants"
                          / "revanced-anddea" / "developer")
            report_dir.mkdir(parents=True)
            (report_dir / "build-report.json").write_text(json.dumps({
                "status": "success", "version": "9.45.51",
                "applied_patches": ["Applied"],
                "excluded_patches": [{
                    "name": "Spoof app version",
                    "reason": "explicitly disabled in "
                              "my-patch-config.json or patches allowlist",
                }],
                "feature_failures": [],
            }), encoding="utf-8")
            site.refresh_patch_records(cat, Path(tmp))
        leg = cat["legs"][0]
        self.assertEqual(
            leg["excludedPatches"],
            [{"name": "Spoof app version",
              "reason": "explicitly disabled in "
                        "my-patch-config.json or patches allowlist"}])
        errs, _ = site.validate(cat)
        self.assertEqual(errs, [])

    def test_validate_rejects_dict_patch_name(self) -> None:
        leg = {
            "app": "youtube-music", "bundle": "anddea", "variant": None,
            "status": "OK", "version": "9.45.51",
            "appliedPatchCount": 1, "patchCount": 2,
            "availablePatchCount": 2,
            "excludedPatches": [{
                "name": {"name": "Spoof app version", "reason": "x"},
                "reason": "",
            }],
            "excludedSummary": {"total": 1, "defaultOff": 0,
                                "other": 1},
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.26.1924/y.apk",
                           "releaseTag": "2026.12.26.1924",
                           "isOld": False}],
            "patches": [{"name": "p"}],
        }
        errs, _ = site.validate(_catalog([leg]))
        self.assertTrue(
            any("excludedPatches" in e and "文字列" in e for e in errs),
            errs)


class ExcludedDuplicateTests(unittest.TestCase):
    """2026-12-28: feature_failures is already the (name, reason)
    union of configured exclusions and runtime outcomes, so
    concatenating excluded_patches double-counted dict-form
    exclusions (youtube-music/anddea: excluded 15 / patchCount 65
    instead of 10 / 60)."""

    REASON = ("explicitly disabled in my-patch-config.json "
              "or patches allowlist")

    def test_refresh_patch_records_dedupes_excluded_union(self) -> None:
        cat = _catalog([{
            "app": "youtube-music", "bundle": "anddea", "variant": None,
            "status": "OK", "version": "9.45.51",
            "releaseTag": "2026.12.26.1924",
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.26.1924/y.apk",
                           "releaseTag": "2026.12.26.1924",
                           "isOld": False}],
            "patches": [],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = (Path(tmp) / "release-details" / "2026.12.26.1924"
                          / "apps" / "youtube-music" / "variants"
                          / "revanced-anddea" / "developer")
            report_dir.mkdir(parents=True)
            (report_dir / "build-report.json").write_text(json.dumps({
                "status": "success", "version": "9.45.51",
                "applied_patches": ["Applied"],
                "excluded_patches": [
                    {"name": "Spoof app version", "reason": self.REASON},
                    {"name": "Hide handle", "reason": self.REASON},
                    "String form excluded",
                ],
                "feature_failures": [
                    {"name": "Spoof app version", "reason": self.REASON},
                    {"name": "Hide handle", "reason": self.REASON},
                    {"name": "Spoof app version",
                     "reason": "[unsupported] not supported"},
                ],
            }), encoding="utf-8")
            site.refresh_patch_records(cat, Path(tmp))
        leg = cat["legs"][0]
        # Order preserved; same name with a different reason stays;
        # string-form excluded (never copied into feature_failures)
        # stays.  Pre-fix this was 6 entries.
        self.assertEqual(
            leg["excludedPatches"],
            [{"name": "Spoof app version", "reason": self.REASON},
             {"name": "Hide handle", "reason": self.REASON},
             {"name": "String form excluded", "reason": ""},
             {"name": "Spoof app version",
              "reason": "[unsupported] not supported"}])
        self.assertEqual(
            leg["excludedSummary"],
            {"total": 4, "defaultOff": 0, "other": 4})
        self.assertEqual(leg["patchCount"], 5)
        self.assertEqual(leg["availablePatchCount"], 5)
        errs, _ = site.validate(cat)
        self.assertEqual(errs, [])

    def test_validate_rejects_duplicate_excluded_patch(self) -> None:
        leg = {
            "app": "youtube-music", "bundle": "anddea", "variant": None,
            "status": "OK", "version": "9.45.51",
            "appliedPatchCount": 1, "patchCount": 3,
            "availablePatchCount": 3,
            "excludedPatches": [
                {"name": "Spoof app version", "reason": self.REASON},
                {"name": "Spoof app version", "reason": self.REASON},
            ],
            "excludedSummary": {"total": 2, "defaultOff": 0,
                                "other": 2},
            "downloads": [{"url": "https://example.invalid/releases/"
                                   "download/2026.12.26.1924/y.apk",
                           "releaseTag": "2026.12.26.1924",
                           "isOld": False}],
            "patches": [{"name": "p"}],
        }
        errs, _ = site.validate(_catalog([leg]))
        self.assertTrue(
            any("excludedPatches重複" in e for e in errs), errs)
        # Same name, different reason: distinct facts, no error.
        leg["excludedPatches"][1]["reason"] = "[unsupported] x"
        errs, _ = site.validate(_catalog([leg]))
        self.assertEqual(errs, [])


if __name__ == "__main__":
    unittest.main()
