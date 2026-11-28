"""Prime Video (Android TV) ships in default and clone builds (issue #1555).

The clone build reuses the ajstrick81 upstream bundle under the separate
``ajstrick81-clone`` source identity so the matrix, tools cache, arch config
and release artifacts stay distinct from the default build, and it
force-enables (and requires) the opt-in ``Clone Prime Video`` patch, which
renames the package to ``com.amazon.amazonvideo.livingroom.mod`` so the
patched app installs side-by-side with the non-removable system app on
Fire TV / Google TV devices.
"""

import json
import unittest
from pathlib import Path

from scripts import validate_repository

ROOT = Path(__file__).resolve().parent.parent


def _patch_entries(app: str) -> list[dict]:
    config = json.loads((ROOT / "my-patch-config.json").read_text(encoding="utf-8"))
    return [item for item in config["patch_list"] if item["app_name"] == app]


class PrimeVideoTvCloneTests(unittest.TestCase):
    def test_both_default_and_clone_builds_are_configured(self) -> None:
        entries = {
            item["source"]: item
            for item in _patch_entries("prime-video-android-tv")
        }
        self.assertEqual(set(entries), {"ajstrick81", "ajstrick81-clone"})

        default = entries["ajstrick81"]
        self.assertNotIn("force_enable", default)
        self.assertNotIn("required", default)

        clone = entries["ajstrick81-clone"]
        self.assertEqual(clone["force_enable"], ["Clone Prime Video"])
        # required must stay inside force_enable: a force_enable list makes
        # an unlisted required patch unappliable (see validate_repository).
        self.assertEqual(clone["required"], ["Clone Prime Video"])

    def test_clone_source_reuses_the_same_upstream_bundle(self) -> None:
        default = json.loads(
            (ROOT / "sources/ajstrick81.json").read_text(encoding="utf-8")
        )
        clone = json.loads(
            (ROOT / "sources/ajstrick81-clone.json").read_text(encoding="utf-8")
        )
        self.assertEqual(clone[0]["name"], "ajstrick81-clone")
        self.assertEqual(clone[1:], default[1:])
        self.assertEqual(clone[2]["user"], "ajstrick81")
        self.assertEqual(clone[2]["repo"], "morphe-androidtv-patches")

    def test_clone_build_keeps_the_tv_architecture(self) -> None:
        arch_config = json.loads(
            (ROOT / "arch-config.json").read_text(encoding="utf-8")
        )
        entries = {
            item["source"]: item
            for item in arch_config
            if item["app_name"] == "prime-video-android-tv"
        }
        self.assertEqual(set(entries), {"ajstrick81", "ajstrick81-clone"})
        self.assertEqual(entries["ajstrick81-clone"]["arches"], ["armeabi-v7a"])

    def test_clone_pair_is_an_explicit_patch_selection_exception(self) -> None:
        self.assertIn(
            ("prime-video-android-tv", "ajstrick81-clone"),
            validate_repository.EXPLICIT_PATCH_SELECTION_EXCEPTIONS,
        )

    def test_repository_validation_passes(self) -> None:
        result = validate_repository.validate()
        self.assertEqual(result.errors, [])


if __name__ == "__main__":
    unittest.main()
