"""capcut source switch kazexor -> kveld9 (2026-12-29).

kazexor's bundle dropped com.lemon.lvoverseas (23:00 slot failure,
issue #1784); the user chose the Codeberg replacement
kveld9/kveld-extra-morphe-patches (v1.41.0, 17 CapCut patches for
20.8.0 arm64-v8a). These checks keep the registration coherent so a
later edit cannot silently point capcut back at a bundle without
the package, drop the Codeberg digest pin, or desync the catalog
seed from the build config.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _json(relative: str):
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


class CapcutKveldRegistrationTests(unittest.TestCase):
    def test_capcut_leg_uses_kveld9_and_kazexor_keeps_other_legs(self):
        config = _json("my-patch-config.json")
        legs = {(e["app_name"], e["source"]) for e in config["patch_list"]}
        self.assertIn(("capcut", "kveld9"), legs)
        self.assertNotIn(("capcut", "kazexor"), legs)
        # The switch is capcut-only; kazexor still serves its other apps.
        self.assertIn(("google-photos", "kazexor"), legs)
        self.assertIn(("netflix", "kazexor"), legs)

    def test_kveld9_source_is_codeberg_and_pinned(self):
        source = _json("sources/kveld9.json")
        self.assertEqual(source[0], {"name": "kveld9"})
        bundle = source[-1]
        self.assertEqual(bundle["user"], "kveld9")
        self.assertEqual(bundle["repo"], "kveld-extra-morphe-patches")
        self.assertIs(bundle["codeberg"], True)
        self.assertNotIn("gitlab", bundle)
        # Codeberg publishes no asset digests: the bundle must stay
        # pinned in tools-manifest.json (hoodles precedent), and the
        # pin must name the same repo the source resolves.
        manifest = _json("tools-manifest.json")
        pin = manifest["tools"]["kveld9-patches"]
        self.assertEqual(pin["user"], "kveld9")
        self.assertEqual(pin["repo"], "kveld-extra-morphe-patches")
        self.assertTrue(pin["version"].startswith("v"))
        for name, asset in pin["assets"].items():
            self.assertTrue(name.endswith(".mpp"))
            self.assertEqual(len(asset["sha256"]), 64)
            self.assertTrue(
                asset["url"].startswith(
                    "https://codeberg.org/kveld9/"
                    "kveld-extra-morphe-patches/releases/download/"
                    + pin["version"] + "/"
                )
            )

    def test_seed_leg_matches_config_without_stale_obtainium(self):
        seed = _json("scripts/search_site_seed.json")
        bundles = {b["id"]: b for b in seed["bundles"]}
        self.assertIn("kveld9", bundles)
        self.assertEqual(bundles["kveld9"]["host"], "codeberg")
        self.assertEqual(
            bundles["kveld9"]["repo"],
            "kveld9/kveld-extra-morphe-patches",
        )
        legs = [l for l in seed["legs"] if l["app"] == "capcut"]
        self.assertEqual(len(legs), 1)
        self.assertEqual(legs[0]["bundle"], "kveld9")
        # Unpublished under the new source: no Obtainium payload may
        # point at the old kazexor asset filter.
        self.assertFalse(legs[0].get("obtainium"))


if __name__ == "__main__":
    unittest.main()
