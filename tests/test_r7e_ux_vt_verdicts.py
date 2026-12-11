"""E7-U5: the release body carries one VirusTotal verdict per shipped app.

Verdicts come from the final scan where present, else the base scan;
"not scanned" when neither has a result.  Each line links to that
variant's virustotal.md in the release-details tree.
"""

import argparse
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import generate_release_details as details
from scripts import release_notes
from scripts import virustotal_gate

BASE_PAYLOAD = {
    "results": [
        {
            "file": "youtube-revanced-anddea-arm64-v8a.apk",
            "sha256": "aa",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 60,
            "undetected": 10,
            "verdict": "clean",
        },
        {
            "file": "discord-venus-arm64-v8a.apks",
            "sha256": "bb",
            "malicious": 2,
            "suspicious": 0,
            "harmless": 60,
            "undetected": 10,
            "verdict": "unsafe",
        },
        {
            "file": "gboard-jason-arm64-v8a.apk",
            "sha256": "cc",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 60,
            "undetected": 10,
            "verdict": "clean",
        },
    ],
    "failures": [],
}

FINAL_PAYLOAD = {
    "provenance": {"release_tag": "2026.12.10.0700"},
    "results": [
        {
            "file": "youtube-arm64-v8a-revanced-anddea-v21.0.apk",
            "sha256": "dd",
            "malicious": 1,
            "suspicious": 0,
            "harmless": 60,
            "undetected": 10,
            "verdict": "unsafe",
        },
        {
            "file": "gboard-arm64-v8a-jason-v18.8.3-release-arm64-v8a.apk",
            "sha256": "ee",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 60,
            "undetected": 10,
            "verdict": "clean",
        },
    ],
    "failures": [],
}

PAIRS = [
    ("youtube", "revanced-anddea"),
    ("discord", "venus"),
    ("gboard", "jason"),
    ("tiktok", "rushiranpise"),
]


class FinalFilePairTests(unittest.TestCase):
    def test_final_apk_names_attribute_to_their_pair(self) -> None:
        self.assertEqual(
            virustotal_gate.final_file_pair(
                "youtube-arm64-v8a-revanced-anddea-v21.0.apk"
            ),
            ("youtube", "revanced-anddea"),
        )
        # The Gboard version itself ends in an arch suffix; the
        # source group must stop at the FIRST "-v".
        self.assertEqual(
            virustotal_gate.final_file_pair(
                "gboard-arm64-v8a-jason-v18.8.3-release-arm64-v8a.apk"
            ),
            ("gboard", "jason"),
        )
        self.assertIsNone(
            virustotal_gate.final_file_pair("discord-venus-arm64-v8a.apks")
        )
        self.assertIsNone(virustotal_gate.final_file_pair("not-an-apk.txt"))

    def test_final_pattern_stays_in_sync_with_the_catalog_pattern(self) -> None:
        from scripts import generate_direct_download_md

        self.assertEqual(
            virustotal_gate.FINAL_APK_RE.pattern,
            generate_direct_download_md.ASSET_RE.pattern,
        )


class PairVerdictTests(unittest.TestCase):
    def test_final_scan_wins_where_present_else_base(self) -> None:
        # youtube has a final result (unsafe) AND a base result
        # (clean): the final verdict wins.
        verdicts = release_notes._vt_pair_verdicts(
            PAIRS, BASE_PAYLOAD, FINAL_PAYLOAD, "2026.12.10.0700"
        )
        self.assertEqual(verdicts[("youtube", "revanced-anddea")], "unsafe")
        # discord has no final result: the base verdict applies.
        self.assertEqual(verdicts[("discord", "venus")], "unsafe")
        # gboard is clean in both scans.
        self.assertEqual(verdicts[("gboard", "jason")], "clean")
        # tiktok is in neither report.
        self.assertEqual(verdicts[("tiktok", "rushiranpise")], "not scanned")

    def test_worst_verdict_wins_within_a_pair(self) -> None:
        base = {
            "results": [
                {
                    "file": "discord-venus-arm64-v8a.apks",
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 60,
                    "undetected": 10,
                    "verdict": "clean",
                },
                {
                    "file": "discord-venus-armeabi-v7a.apks",
                    "malicious": 2,
                    "suspicious": 0,
                    "harmless": 60,
                    "undetected": 10,
                    "verdict": "unsafe",
                },
            ],
            "failures": [],
        }
        verdicts = release_notes._vt_pair_verdicts(
            [("discord", "venus")], base, None, "2026.12.10.0700"
        )
        self.assertEqual(verdicts[("discord", "venus")], "unsafe")

    def test_final_report_for_another_tag_is_ignored(self) -> None:
        verdicts = release_notes._vt_pair_verdicts(
            PAIRS, BASE_PAYLOAD, FINAL_PAYLOAD, "2026.12.09.1200"
        )
        # The final report names 2026.12.10.0700, so youtube falls back
        # to its clean base verdict.
        self.assertEqual(verdicts[("youtube", "revanced-anddea")], "clean")

    def test_missing_verdict_is_recomputed_from_counts(self) -> None:
        base = {
            "results": [
                {
                    "file": "discord-venus-arm64-v8a.apks",
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 10,
                    "undetected": 50,
                    "engines": {},
                }
            ],
            "failures": [],
        }
        verdicts = release_notes._vt_pair_verdicts(
            [("discord", "venus")], base, None, "2026.12.10.0700"
        )
        self.assertEqual(verdicts[("discord", "venus")], "clean")

    def test_verdict_lines_link_to_each_variants_details_page(self) -> None:
        lines = release_notes._vt_verdict_lines(
            PAIRS,
            tag="2026.12.10.0700",
            repository="example/repo",
            base_payload=BASE_PAYLOAD,
            final_payload=FINAL_PAYLOAD,
        )
        self.assertIn("## VirusTotal (app verdicts)", lines)
        self.assertIn(
            "- YouTube: unsafe — "
            "[details](https://github.com/example/repo/blob/main/"
            "release-details/2026.12.10.0700/apps/youtube/variants/"
            "revanced-anddea/virustotal.md)",
            lines,
        )
        self.assertIn(
            "- TikTok: not scanned — "
            "[details](https://github.com/example/repo/blob/main/"
            "release-details/2026.12.10.0700/apps/tiktok/variants/"
            "rushiranpise/virustotal.md)",
            lines,
        )

    def test_verdict_lines_are_plain_text_without_a_repository(self) -> None:
        lines = release_notes._vt_verdict_lines(
            [("discord", "venus")],
            tag="2026.12.10.0700",
            repository="",
            base_payload=BASE_PAYLOAD,
            final_payload=None,
        )
        self.assertIn("- Discord: unsafe", lines)
        self.assertNotIn("github.com", "\n".join(lines))

    def test_multi_source_apps_name_their_source(self) -> None:
        lines = release_notes._vt_verdict_lines(
            [("youtube", "morphe"), ("youtube", "revanced-anddea")],
            tag="2026.12.10.0700",
            repository="example/repo",
            base_payload=BASE_PAYLOAD,
            final_payload=None,
        )
        self.assertIn(
            "- YouTube (Morphe): not scanned — "
            "[details](https://github.com/example/repo/blob/main/"
            "release-details/2026.12.10.0700/apps/youtube/variants/"
            "morphe/virustotal.md)",
            lines,
        )


class ReleaseBodyVerdictTests(unittest.TestCase):
    def _render_with_fixtures(self, env_extra=None):
        selected = [
            {"app_name": "youtube", "source": "revanced-anddea"},
            {"app_name": "discord", "source": "venus"},
        ]
        env = {
            "GITHUB_REPOSITORY": "example/repo",
            "RELEASE_TAG": "2026.12.10.0700",
        }
        if env_extra:
            env.update(env_extra)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base_path = root / "base.json"
            base_path.write_text(json.dumps(BASE_PAYLOAD), encoding="utf-8")
            final_path = root / "final.json"
            final_path.write_text(json.dumps(FINAL_PAYLOAD), encoding="utf-8")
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
                return release_notes.render(base_path, final_path)

    def test_render_adds_per_app_verdicts_with_details_links(self) -> None:
        published = self._render_with_fixtures()
        self.assertIn("## VirusTotal (app verdicts)", published)
        # VT explanation lives in README, not in release notes.
        self.assertNotIn("## VirusTotal coverage", published)
        self.assertIn("- Discord: unsafe — [details](", published)
        self.assertIn(
            "release-details/2026.12.10.0700/apps/discord/variants/venus/virustotal.md",
            published,
        )
        self.assertIn("- YouTube: unsafe — [details](", published)

    def test_render_without_a_repository_has_plain_text_verdicts(self) -> None:
        published = self._render_with_fixtures({"GITHUB_REPOSITORY": ""})
        self.assertIn("- Discord: unsafe", published)
        self.assertNotIn("virustotal.md", published)


class DetailsNotesVerdictTests(unittest.TestCase):
    def _generate(self, root: Path, args: argparse.Namespace) -> Path:
        cwd = Path.cwd()
        try:
            os.chdir(root)
            with (
                mock.patch.object(
                    details, "_source_url", return_value="https://example.invalid/source"
                ),
                mock.patch.object(details, "_patch_entries", return_value={}),
            ):
                _, notes_path = details.generate(args)
        finally:
            os.chdir(cwd)
        return notes_path

    def test_details_notes_carry_per_app_verdicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / "build"
            build.mkdir()
            report = {
                "app_name": "youtube",
                "source": "revanced-anddea",
                "version": "21.0",
                "status": "success",
                "applied_patches": ["A"],
            }
            (build / "youtube-revanced-anddea.json").write_text(
                json.dumps(report), encoding="utf-8"
            )
            (root / "my-patch-config.json").write_text(
                '{"patch_list": []}', encoding="utf-8"
            )
            (root / "last-tags.json").write_text("{}", encoding="utf-8")
            vt_path = root / "vt.json"
            vt_path.write_text(json.dumps(BASE_PAYLOAD), encoding="utf-8")
            final_path = root / "vt-final.json"
            final_path.write_text(json.dumps(FINAL_PAYLOAD), encoding="utf-8")
            args = argparse.Namespace(
                tag="2026.12.10.0700",
                repository="example/repo",
                run_url="",
                build_results=build,
                download_results=root / "downloads",
                base_inputs=root / "base",
                virustotal=vt_path,
                virustotal_final=final_path,
                output_root=root / "release-details",
                release_notes=root / "notes.md",
            )
            notes = self._generate(root, args).read_text(encoding="utf-8")
        self.assertIn("## VirusTotal (app verdicts)", notes)
        self.assertNotIn("## VirusTotal coverage", notes)
        self.assertIn(
            "- YouTube: unsafe — "
            "[details](https://github.com/example/repo/blob/main/"
            "release-details/2026.12.10.0700/apps/youtube/variants/"
            "revanced-anddea/virustotal.md)",
            notes,
        )


if __name__ == "__main__":
    unittest.main()
