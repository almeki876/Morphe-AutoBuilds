"""E7-U3: one canonical app/source label source.

``scripts/generate_direct_download_md.py`` used to mirror APP_LABELS /
SOURCE_LABELS; the mirrors drifted ("Proton Vpn" in the catalogs vs
"Proton VPN" in the release notes).  The mirrors are deleted and the
module imports both tables from ``scripts/release_notes.py``.
"""

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class CanonicalLabelTests(unittest.TestCase):
    def test_all_three_modules_import_together_without_a_cycle(self) -> None:
        # release_notes imports virustotal_gate at top and
        # generate_release_details lazily; verify_download_links
        # imports generate_direct_download_md + generate_obtainium_md.
        # Importing them together must not raise (circular import).
        from scripts import generate_direct_download_md  # noqa: F401
        from scripts import generate_obtainium_md  # noqa: F401
        from scripts import generate_release_details  # noqa: F401
        from scripts import release_notes  # noqa: F401
        from scripts import verify_download_links  # noqa: F401

        # PDCA P-81: import success alone is a weak green; assert
        # the canonical tables are actually populated.
        self.assertGreater(len(release_notes.APP_LABELS), 50)
        self.assertGreater(len(release_notes.SOURCE_LABELS), 10)

    def test_direct_download_uses_the_canonical_label_tables(self) -> None:
        from scripts import generate_direct_download_md as direct
        from scripts import release_notes

        self.assertIs(direct.APP_LABELS, release_notes.APP_LABELS)
        self.assertIs(direct.SOURCE_LABELS, release_notes.SOURCE_LABELS)

    def test_labels_moved_from_the_mirror_are_not_dropped(self) -> None:
        # The deleted mirror held five apps release_notes lacked; they
        # moved into the canonical table with the mirror's values.
        from scripts import release_notes

        self.assertEqual(release_notes.APP_LABELS["google-maps"], "Google Maps")
        self.assertEqual(release_notes.APP_LABELS["reddit"], "Reddit")
        self.assertEqual(release_notes.APP_LABELS["spotify"], "Spotify")
        self.assertEqual(release_notes.APP_LABELS["instagram"], "Instagram")
        self.assertEqual(release_notes.APP_LABELS["twitter"], "X (Twitter)")

    def test_known_drift_cases_render_canonically(self) -> None:
        from scripts import generate_direct_download_md as direct
        from scripts import release_notes

        self.assertEqual(direct.app_label("proton-vpn"), "Proton VPN")
        self.assertEqual(direct.app_label("smart_launcher"), "Smart Launcher")
        self.assertEqual(direct.app_label("photoshop-mix"), "Adobe Photoshop Mix")
        self.assertEqual(direct.app_label("line"), "LINE")
        # Source heading: the GitHub user is heval99; the catalogs,
        # the status page and Obtainium now agree on it.
        self.assertEqual(release_notes.SOURCE_LABELS["heval"], "heval99")
        self.assertEqual(direct.SOURCE_LABELS["heval"], "heval99")

    def test_no_label_mirror_remains_in_the_generator(self) -> None:
        source = (
            REPO_ROOT / "scripts" / "generate_direct_download_md.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("APP_LABELS = {", source)
        self.assertNotIn("SOURCE_LABELS = {", source)
        self.assertNotIn("Keep the shared entries in sync", source)

    def test_obtainium_ja_has_no_translationese_for_unpatched_apk(self) -> None:
        text = (
            REPO_ROOT / "Morphe-AutoBuilds-Obtainium.ja.md"
        ).read_text(encoding="utf-8")
        self.assertNotIn("未加工の元 APK", text)
        self.assertIn("パッチを当てていない元のAPK", text)


if __name__ == "__main__":
    unittest.main()
