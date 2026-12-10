"""Contract tests for the public release-notes body.

Legislative amendment (さき, 2026-12-10): W3-02 is extended to the
build-time body in scripts/release_notes.py.  The pre-amendment
contract kept that body version-free (this file previously asserted
``"| Version |"`` never appears); the body now carries a
"## Version changes" section listing previous-recorded -> built
transitions whenever both sides are known from last-tags.json and
the base-input manifests.  The rest of the minimal shape is
unchanged: no status table, no timestamps, links to patch sources.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import release_notes


class PublicReleaseNotesTests(unittest.TestCase):
    def test_only_successful_apk_artifacts_are_publicly_listed(self) -> None:
        matrix = [
            {"app_name": "amazon-shopping", "source": "rushiranpise"},
            {"app_name": "yuucho-tsucho", "source": "rushiranpise"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            successful = root / "apk-amazon-shopping-rushiranpise"
            successful.mkdir()
            (successful / "Amazon.apk").write_bytes(b"apk")
            with mock.patch.dict(
                os.environ,
                {
                    "EXPECTED_MATRIX": json.dumps(matrix),
                    "ARTIFACT_ROOT": str(root),
                },
            ):
                selected = release_notes._successful_release_matrix()

        self.assertEqual(selected, [matrix[0]])

    def test_release_notes_are_minimal_and_link_to_patch_source(self) -> None:
        selected = [
            {"app_name": "youtube", "source": "revanced-anddea"},
            {"app_name": "youtube-music", "source": "revanced-anddea"},
        ]
        source_url = "https://github.com/anddea/revanced-patches"
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory)
            with (
                mock.patch.object(
                    release_notes,
                    "_successful_release_matrix",
                    return_value=selected,
                ),
                mock.patch.object(
                    release_notes, "_load_event_inputs", return_value={}
                ),
                mock.patch.object(
                    release_notes, "_source_url", return_value=source_url
                ),
                mock.patch.object(
                    release_notes, "_exclusion_records", return_value=[]
                ),
                mock.patch.dict(
                    os.environ, {"GITHUB_REPOSITORY": "example/Morphe-AutoBuilds"}
                ),
            ):
                published = release_notes.render(
                    base_inputs=empty / "no-base-inputs",
                    last_tags=empty / "no-last-tags.json",
                )

        # HQ-L-29: one row per pair, with a Version column.
        self.assertIn("| App | Version | Patch source |", published)
        self.assertIn(f"| YouTube | Unknown | [Anddea]({source_url}) |", published)
        self.assertIn(
            f"| YouTube Music | Unknown | [Anddea]({source_url}) |", published
        )
        self.assertIn(
            "[Details / 詳細](https://github.com/example/Morphe-AutoBuilds#readme)",
            published,
        )
        # Amended contract (see file header): without recorded/built
        # version data there is no version table of any kind.
        self.assertNotIn("## Version changes", published)
        self.assertNotIn("| Status |", published)
        self.assertNotIn("JST", published)

    def test_release_notes_state_final_scan_coverage(self) -> None:
        # W2-31/W3-08: "Included APKs" must not imply the patched
        # APKs were VT-scanned; the notes state the coverage driven
        # by the FINAL_VT_SCAN workflow input.
        selected = [{"app_name": "youtube", "source": "revanced-anddea"}]
        cases = (
            # HQ-C-17: with no usable final report in the workspace,
            # "true" must not claim the scan happened.
            ("true", "could not be downloaded or was not usable"),
            ("false", "were **not** scanned with VirusTotal"),
            (None, "do not record whether the final"),
        )
        for value, expected in cases:
            with self.subTest(final_vt_scan=value):
                env = {"GITHUB_REPOSITORY": "example/Morphe-AutoBuilds"}
                if value is not None:
                    env["FINAL_VT_SCAN"] = value
                with (
                    mock.patch.object(
                        release_notes,
                        "_successful_release_matrix",
                        return_value=selected,
                    ),
                    mock.patch.object(
                        release_notes, "_load_event_inputs", return_value={}
                    ),
                    mock.patch.object(
                        release_notes, "_source_url", return_value=""
                    ),
                    mock.patch.object(
                        release_notes, "_exclusion_records", return_value=[]
                    ),
                    mock.patch.dict(os.environ, env),
                ):
                    if value is None:
                        os.environ.pop("FINAL_VT_SCAN", None)
                    published = release_notes.render()
                self.assertIn("## VirusTotal coverage", published)
                # HQ-C-17: no base report is available here, so the
                # notes must not claim every app passed the gate.
                self.assertNotIn("passed the VirusTotal gate on its", published)
                self.assertIn("No VirusTotal report for the unpatched", published)
                self.assertIn(expected, published)

    def test_public_release_omits_internal_and_clean_scan_reports(self) -> None:
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build_status.md").write_text(
                "FAILED JOB: internal traceback", encoding="utf-8"
            )
            (root / "virustotal_base_results.md").write_text(
                "Security scan: clean", encoding="utf-8"
            )
            try:
                os.chdir(root)
                with mock.patch.object(
                    release_notes, "render", return_value="# User release notes\n"
                ):
                    release_notes.main()
                published = (root / "release_notes.md").read_text(encoding="utf-8")
            finally:
                os.chdir(original_directory)

        self.assertNotIn("FAILED JOB", published)
        self.assertNotIn("internal traceback", published)
        self.assertNotIn("Security scan: clean", published)

    def test_release_tag_prefers_explicit_release_tag(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"RELEASE_TAG": "2026-08-24_14-30-JST"},
            clear=False,
        ):
            self.assertEqual(
                release_notes._release_tag_from_previous_step(),
                "2026-08-24_14-30-JST",
            )

    def test_main_uses_prepublication_details_path_when_available(self) -> None:
        with (
            mock.patch.object(
                release_notes,
                "_generate_and_publish_release_details",
                return_value=True,
            ) as generate,
            mock.patch.object(release_notes, "render") as legacy_render,
        ):
            release_notes.main()

        generate.assert_called_once_with(
            Path("release_notes.md"),
            Path("virustotal_base_results.json"),
            Path("virustotal_final_results.json"),
        )
        legacy_render.assert_not_called()


class VersionTransitionNotesTests(unittest.TestCase):
    """W3-02 (legislative ruling 2026-12-10): from -> to transitions."""

    def _render(self, root: Path, selected: list[dict]) -> str:
        with (
            mock.patch.object(
                release_notes,
                "_successful_release_matrix",
                return_value=selected,
            ),
            mock.patch.object(release_notes, "_load_event_inputs", return_value={}),
            mock.patch.object(release_notes, "_source_url", return_value=""),
            mock.patch.object(
                release_notes, "_exclusion_records", return_value=[]
            ),
            mock.patch.dict(
                os.environ, {"GITHUB_REPOSITORY": "example/Morphe-AutoBuilds"}
            ),
        ):
            return release_notes.render(
                base_inputs=root / "base-apk-inputs",
                last_tags=root / "last-tags.json",
            )

    def _write_last_tags(self, root: Path, data: dict) -> None:
        (root / "last-tags.json").write_text(
            json.dumps(data), encoding="utf-8"
        )

    def _write_manifest(
        self, root: Path, pair_dir: str, manifest: dict
    ) -> None:
        target = root / "base-apk-inputs" / pair_dir
        target.mkdir(parents=True, exist_ok=True)
        (target / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )

    def test_transition_row_shows_recorded_to_built_with_codes(self) -> None:
        selected = [{"app_name": "youtube", "source": "revanced-anddea"}]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._write_last_tags(root, {"apk_youtube": "100 (1.0.0)"})
            self._write_manifest(
                root,
                "base-input-youtube-revanced-anddea",
                {
                    "app_name": "youtube",
                    "source": "revanced-anddea",
                    "version": "1.1.0",
                    "version_code": "101",
                },
            )
            published = self._render(root, selected)

        self.assertIn("## Version changes", published)
        self.assertIn("| App | Patch source | From | To |", published)
        self.assertIn(
            "| YouTube | Anddea | `1.0.0 (100)` | `1.1.0 (101)` |",
            published,
        )

    def test_pair_without_recorded_version_is_omitted(self) -> None:
        selected = [{"app_name": "youtube", "source": "revanced-anddea"}]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._write_last_tags(root, {"morphe": "v2.6.3"})
            self._write_manifest(
                root,
                "base-input-youtube-revanced-anddea",
                {
                    "app_name": "youtube",
                    "source": "revanced-anddea",
                    "version": "1.1.0",
                    "version_code": "101",
                },
            )
            published = self._render(root, selected)

        self.assertNotIn("## Version changes", published)

    def test_pair_without_built_manifest_is_omitted(self) -> None:
        selected = [{"app_name": "youtube", "source": "revanced-anddea"}]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._write_last_tags(root, {"apk_youtube": "1.0.0"})
            published = self._render(root, selected)

        self.assertNotIn("## Version changes", published)

    def test_unchanged_version_produces_no_section(self) -> None:
        selected = [{"app_name": "youtube", "source": "revanced-anddea"}]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._write_last_tags(root, {"apk_youtube": "1.0.0"})
            self._write_manifest(
                root,
                "base-input-youtube-revanced-anddea",
                {
                    "app_name": "youtube",
                    "source": "revanced-anddea",
                    "version": "1.0.0",
                    "version_code": None,
                },
            )
            published = self._render(root, selected)

        self.assertNotIn("## Version changes", published)

    def test_code_only_change_is_a_transition(self) -> None:
        selected = [{"app_name": "youtube", "source": "revanced-anddea"}]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._write_last_tags(root, {"apk_youtube": "100 (1.0.0)"})
            self._write_manifest(
                root,
                "base-input-youtube-revanced-anddea",
                {
                    "app_name": "youtube",
                    "source": "revanced-anddea",
                    "version": "1.0.0",
                    "version_code": "101",
                },
            )
            published = self._render(root, selected)

        self.assertIn(
            "| YouTube | Anddea | `1.0.0 (100)` | `1.0.0 (101)` |",
            published,
        )

    def test_conflicting_manifests_for_a_pair_are_omitted(self) -> None:
        selected = [{"app_name": "youtube", "source": "revanced-anddea"}]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._write_last_tags(root, {"apk_youtube": "1.0.0"})
            for arch, version in (("arm64-v8a", "1.1.0"), ("x86_64", "1.2.0")):
                self._write_manifest(
                    root,
                    f"base-input-youtube-revanced-anddea-{arch}",
                    {
                        "app_name": "youtube",
                        "source": "revanced-anddea",
                        "version": version,
                        "version_code": None,
                    },
                )
            published = self._render(root, selected)

        self.assertNotIn("## Version changes", published)


if __name__ == "__main__":
    unittest.main()
