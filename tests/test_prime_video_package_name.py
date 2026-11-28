"""Prime Video (mobile) renames its package via hoo-dles (issue #1555).

The hoo-dles bundle ships the universal ``Change package name`` patch as
opt-in (default off), while its companion ``Rename shared permissions``
patch is already applied by default.  The mobile build therefore
force-enables (and requires) ``Change package name`` so the patched app
installs side-by-side with a preinstalled copy signed by Amazon, instead
of failing with a signature conflict.

Unlike the Android TV build, this is not split into default + clone
builds: the hoo-dles upstream repository is currently unreachable, so a
second ``hoo-dles-clone`` source could not resolve its tag or be restored
from the patch-bundle cache and would never build.
"""

import json
import unittest
from pathlib import Path

from scripts import validate_repository

ROOT = Path(__file__).resolve().parent.parent


class PrimeVideoPackageNameTests(unittest.TestCase):
    def _entry(self) -> dict:
        config = json.loads((ROOT / "my-patch-config.json").read_text(encoding="utf-8"))
        entries = [
            item
            for item in config["patch_list"]
            if item["app_name"] == "prime-video" and item["source"] == "hoo-dles"
        ]
        self.assertEqual(len(entries), 1)
        return entries[0]

    def test_change_package_name_is_force_enabled_and_required(self) -> None:
        entry = self._entry()
        self.assertEqual(entry["force_enable"], ["Change package name"])
        # required must stay inside force_enable: a force_enable list makes
        # an unlisted required patch unappliable (see validate_repository).
        self.assertEqual(entry["required"], ["Change package name"])

    def test_no_unresolvable_clone_source_is_registered(self) -> None:
        config = json.loads((ROOT / "my-patch-config.json").read_text(encoding="utf-8"))
        sources = {
            item["source"]
            for item in config["patch_list"]
            if item["app_name"] == "prime-video"
        }
        self.assertEqual(sources, {"hoo-dles"})
        self.assertFalse((ROOT / "sources/hoo-dles-clone.json").exists())

    def test_pair_is_an_explicit_patch_selection_exception(self) -> None:
        self.assertIn(
            ("prime-video", "hoo-dles"),
            validate_repository.EXPLICIT_PATCH_SELECTION_EXCEPTIONS,
        )

    def test_repository_validation_passes(self) -> None:
        result = validate_repository.validate()
        self.assertEqual(result.errors, [])


if __name__ == "__main__":
    unittest.main()
