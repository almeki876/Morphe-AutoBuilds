"""kazexor 12-app comparison: add the missing legs, remove nothing.

User order 2027-01-01: compare all 12 k4z3x0r/kazexor-patches apps
against the current catalog and add what is missing, without deleting
or replacing any existing patch leg ("既存パッチを消す形はとらず追加で").
Google Photos and Netflix already had kazexor legs; the other ten are
added here. These checks keep config, catalog seed, app metadata and
release labels coherent so a later edit cannot silently drop a leg,
desync the seed, or remove an incumbent leg the addition was meant to
sit beside.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# app -> (package, kazexor supported version at addition time)
KAZEXOR_APPS = {
    "booking": ("com.booking", "71.8.1"),
    "facebook-lite": ("com.facebook.lite", "543.0.0.6.108"),
    "gmail": ("com.google.android.gm", "2026.11.09.1019722178.Release"),
    "google-maps": ("com.google.android.apps.maps", "26.50.01.1037654286"),
    "google-photos": ("com.google.android.apps.photos", "8.4.0.1038368332"),
    "instagram": ("com.instagram.android", "459.1.0.56.68"),
    "locket": ("com.locket.Locket", "2.6.2"),
    "messenger": ("com.facebook.orca", "591.1.0.72.94"),
    "netflix": ("com.netflix.mediaclient", "9.96.1 build 16 74920"),
    "soundcloud": ("com.soundcloud.android", "2026.12.04-release"),
    "spotify": ("com.spotify.music", "9.2.8.2987"),
    "zalo": ("com.zing.zalo", "26.12.01"),
}
ADDED = [
    app for app in KAZEXOR_APPS if app not in ("google-photos", "netflix")
]
# Incumbent legs that must survive the addition untouched.
INCUMBENTS = [
    ("gmail", "bearinmindcat"),
    ("google-maps", "bearinmindcat"),
    ("soundcloud", "2kshoka"),
    ("soundcloud", "v4n1x"),
    ("spotify", "spicetify"),
    ("google-photos", "kazexor"),
    ("netflix", "kazexor"),
    ("capcut", "kveld9"),
]


def _json(relative: str):
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


class Kazexor12AppsRegistrationTests(unittest.TestCase):
    def test_all_twelve_kazexor_legs_registered(self):
        config = _json("my-patch-config.json")
        legs = {(e["app_name"], e["source"]) for e in config["patch_list"]}
        for app in KAZEXOR_APPS:
            self.assertIn((app, "kazexor"), legs, app)

        # The dispatch quota estimate must count every configured leg;
        # it had drifted stale (141 against 147 configured).
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "dispatch_build", ROOT / "scripts" / "dispatch_build.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.TOTAL_LEGS, len(config["patch_list"]))

        # Every other full-run leg registry must move with it.
        # Validation run 53068327920 failed because dispatch_build
        # alone was raised to 157 while these stayed at 138
        # (= the stale 141 total minus the 3 skipped legs), so the
        # quota budget silently under-counted the full run.
        full = module.FULL_RUN_LEGS
        quota = (ROOT / "scripts" / "check_dispatch_quota.py").read_text(
            encoding="utf-8"
        )
        self.assertIn(f"default={full}", quota)
        for workflow in ("build.yml", "operations.yml"):
            text = (
                ROOT / ".github" / "workflows" / workflow
            ).read_text(encoding="utf-8")
            self.assertIn(f"print({full} if", text, workflow)

    def test_first_build_failures_stay_fixed(self):
        # Run 53072173975 (2027-01-01): 10/12 legs published.
        # google-maps patched fine but the bundle default renames
        # the package to com.google.android.apps.maps.x0r, and the
        # identity gate rejected it (APK_PACKAGE_MISMATCH) because
        # no output_package was declared. zalo applied 75/76; the
        # one failure, "Inbox Privacy Declutter & Compact Layout",
        # dies inside its HighlightChatsPatch dependency, so that
        # single patch is disabled and the other 75 still build.
        config = _json("my-patch-config.json")
        entries = {
            (e["app_name"], e["source"]): e for e in config["patch_list"]
        }
        maps = entries[("google-maps", "kazexor")]
        self.assertEqual(
            maps.get("output_package"),
            "com.google.android.apps.maps.x0r",
        )
        self.assertTrue(maps.get("output_identity_note"))
        zalo = entries[("zalo", "kazexor")]
        self.assertEqual(
            zalo.get("disable"),
            ["Inbox Privacy Declutter & Compact Layout"],
        )

    def test_config_disable_survives_bundle_default_route(self):
        # Run 53078867689 (2027-01-01): the zalo disable above was
        # silently dropped because kazexor ships no patches-list.json
        # and there is no patches/zalo-kazexor.txt, so the
        # bundle-default route returned no flags at all and the CLI
        # re-applied the failing patch. The disable must reach the
        # CLI as -d even with no enables.
        import tempfile

        from src.__main__ import PatchConfig, _build_patch_flags

        config = PatchConfig(
            app_name="zalo",
            source="kazexor",
            disable=["Inbox Privacy Declutter & Compact Layout"],
        )
        with tempfile.TemporaryDirectory() as directory:
            enables, disables = _build_patch_flags(
                "zalo", "kazexor", "morphe", config, Path(directory)
            )
        self.assertEqual(enables, [])
        self.assertEqual(
            disables,
            ["-d", "Inbox Privacy Declutter & Compact Layout"],
        )

    def test_no_incumbent_leg_removed(self):
        config = _json("my-patch-config.json")
        legs = {(e["app_name"], e["source"]) for e in config["patch_list"]}
        for leg in INCUMBENTS:
            self.assertIn(leg, legs, leg)

    def test_seed_apps_and_legs_match_config(self):
        seed = _json("scripts/search_site_seed.json")
        apps = {a["id"]: a for a in seed["apps"]}
        seed_legs = {(l["app"], l["bundle"]) for l in seed["legs"]}
        for app, (package, version) in KAZEXOR_APPS.items():
            self.assertIn(app, apps, app)
            self.assertEqual(apps[app]["package"], package, app)
            self.assertIn((app, "kazexor"), seed_legs, app)
        for app in ADDED:
            leg = next(
                l
                for l in seed["legs"]
                if l["app"] == app and l["bundle"] == "kazexor"
            )
            # Unpublished at registration: no Obtainium payload may
            # point at an asset that does not exist yet.
            self.assertFalse(leg.get("obtainium"), app)
            self.assertEqual(
                leg.get("supportedVersion"), KAZEXOR_APPS[app][1], app
            )

    def test_new_apps_have_metadata_and_labels(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "release_notes", ROOT / "scripts" / "release_notes.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for app in ADDED:
            self.assertIn(app, module.APP_LABELS, app)
        for app in ("booking", "facebook-lite", "instagram", "locket",
                    "messenger", "zalo"):
            metadata = _json(f"app-metadata/{app}.json")
            self.assertEqual(metadata["package"], KAZEXOR_APPS[app][0], app)


if __name__ == "__main__":
    unittest.main()
