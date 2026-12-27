import argparse
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import generate_release_details as details


class ReleaseDetailsTests(unittest.TestCase):
    def test_vt_results_are_scoped_to_app_and_patch_source(self) -> None:
        payload = {
            "results": [
                {"file": "gboard-jason-arm64-v8a.apk", "verdict": "clean"},
                {"file": "youtube-morphe-arm64-v8a.apk", "verdict": "clean"},
            ]
        }
        self.assertEqual(
            details._find_vt(payload, "gboard", "jason"),
            [payload["results"][0]],
        )

    def test_gboard_applied_patch_is_attributed_to_supplemental_source(self) -> None:
        config = [
            {
                "app_name": "gboard",
                "source": "adobo",
                "force_enable": ["Enable OCR feature", "Enable Undo feature"],
            },
            {
                "app_name": "gboard",
                "source": "morning-entree",
                "force_enable": [
                    "Always incognito mode",
                    "Block tracking and analytics",
                    "Change package name",
                ],
            },
        ]
        effective = details._gboard_supplemental_selections(config)
        self.assertEqual(effective["adobo"], {"Enable Undo feature"})
        self.assertEqual(
            effective["morning-entree"],
            {"Always incognito mode", "Block tracking and analytics"},
        )
        self.assertEqual(
            details._patch_source_for(
                "gboard", "jason", "Enable Undo feature", effective
            ),
            "adobo",
        )
        self.assertEqual(
            details._patch_source_for(
                "gboard", "jason", "Always incognito mode", effective
            ),
            "morning-entree",
        )
        self.assertEqual(
            details._patch_source_for(
                "gboard", "jason", "Some Jason patch", effective
            ),
            "jason",
        )

    def test_generate_creates_release_app_and_variant_indexes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / "build"
            download = root / "download"
            base = root / "base" / "base-input-gboard-jason" / "base-apk-input"
            build.mkdir(parents=True)
            download.mkdir(parents=True)
            base.mkdir(parents=True)

            report = {
                "app_name": "gboard",
                "source": "jason",
                "source_name": "jasonwu1994",
                "version": "18.0.3",
                "status": "success",
                "lifecycle_status": "success_full",
                "applying_count": 3,
                "applied_patches": [
                    "Some Jason patch",
                    "Enable Undo feature",
                    "Always incognito mode",
                ],
                "required_patches_satisfied": True,
                "output_package": "dev.jason.com.google.android.inputmethod.latin",
            }
            (build / "gboard-jason.json").write_text(
                json.dumps(report), encoding="utf-8"
            )
            (build / "gboard-jason-build.txt").write_text(
                "status=success\n", encoding="utf-8"
            )
            (download / "gboard-jason-download.txt").write_text(
                "status=success\n", encoding="utf-8"
            )
            origin = {
                "app_name": "gboard",
                "patch_source": "jason",
                "version": "18.0.3",
                "architecture": "arm64-v8a",
                "provider": "apkmirror",
                "provider_label": "APKMirror",
                "provider_url": "https://www.apkmirror.com/",
                "origin_url": "https://www.apkmirror.com/example/",
                "japanese_resources": "absent",
                "japanese_resources_detail": "aapt completed; ja not found",
                "cached": True,
                "cache_tag": "base-apk-cache-v2",
            }
            (base / "origin.json").write_text(json.dumps(origin), encoding="utf-8")
            vt_path = root / "vt.json"
            vt_path.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "file": "gboard-jason-arm64-v8a.apk",
                                "sha256": "abc",
                                "malicious": 0,
                                "suspicious": 0,
                                "verdict": "clean",
                                "method": "hash lookup",
                                "permalink": "https://www.virustotal.com/gui/file/abc",
                                "engines": {},
                            }
                        ],
                        "failures": [],
                    }
                ),
                encoding="utf-8",
            )
            (root / "my-patch-config.json").write_text(
                json.dumps(
                    {
                        "patch_list": [
                            {"app_name": "gboard", "source": "jason"},
                            {
                                "app_name": "gboard",
                                "source": "adobo",
                                "force_enable": ["Enable Undo feature"],
                            },
                            {
                                "app_name": "gboard",
                                "source": "morning-entree",
                                "force_enable": ["Always incognito mode"],
                            },
                            {"app_name": "gboard", "source": "rambler-enhancements", "force_enable": []},
                            {"app_name": "gboard", "source": "gboard-tweaks", "force_enable": []},
                            {"app_name": "gboard", "source": "encarnian", "force_enable": []},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (root / "last-tags.json").write_text("{}", encoding="utf-8")

            args = argparse.Namespace(
                tag="2026-08-24_13-30-JST",
                repository="example/repo",
                run_url="https://github.com/example/repo/actions/runs/1",
                build_results=build,
                download_results=download,
                base_inputs=root / "base",
                virustotal=vt_path,
                output_root=root / "release-details",
                release_notes=root / "release-notes-details.md",
            )
            cwd = Path.cwd()
            try:
                os.chdir(root)
                with (
                    mock.patch.object(
                        details,
                        "_source_url",
                        return_value="https://example.invalid/source",
                    ),
                    mock.patch.object(details, "_patch_entries", return_value={}),
                ):
                    release_dir, notes_path = details.generate(args)
            finally:
                os.chdir(cwd)

            variant = release_dir / "apps/gboard/variants/jason"
            release_index = (release_dir / "README.md").read_text(encoding="utf-8")
            app_index = (release_dir / "apps/gboard/README.md").read_text(encoding="utf-8")
            variant_index = (variant / "README.md").read_text(encoding="utf-8")
            patches = (variant / "patches.md").read_text(encoding="utf-8")
            apk_source = (variant / "apk-source.md").read_text(encoding="utf-8")
            vt = (variant / "virustotal.md").read_text(encoding="utf-8")
            notes = notes_path.read_text(encoding="utf-8")

            self.assertIn("収録アプリ数:** 1", release_index)
            self.assertIn("ビルド構成数:** 1", release_index)
            self.assertIn("Jason + Adobo + Morning-Entree + Rambler Enhancements", release_index)
            self.assertIn("variants/jason/README.md", app_index)
            self.assertIn("開発者向け診断・ログ", variant_index)
            self.assertIn("Enable Undo feature", patches)
            self.assertIn("jkennethcarino", patches)
            self.assertIn("Always incognito mode", patches)
            self.assertIn("Entree3k", patches)
            self.assertIn("GitHub Base APK Cache から復元", apk_source)
            self.assertIn("APKMirror", apk_source)
            self.assertIn("日本語リソース:** 未検出", apk_source)
            self.assertIn("日本語非対応の可能性", apk_source)
            self.assertIn("パッチ適用前", vt)
            self.assertIn("virustotal.com/gui/file/abc", vt)
            self.assertIn(
                "[Gboard](https://github.com/example/repo/blob/main/", notes
            )

    def test_multiple_sources_for_same_app_are_not_collapsed(self) -> None:
        reports = [
            {
                "app_name": "youtube",
                "source": "morphe",
                "version": "1",
                "status": "success",
                "applied_patches": ["A"],
            },
            {
                "app_name": "youtube",
                "source": "revanced-anddea",
                "version": "1",
                "status": "success",
                "applied_patches": ["B"],
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / "build"
            build.mkdir()
            for report in reports:
                (build / f"youtube-{report['source']}.json").write_text(
                    json.dumps(report), encoding="utf-8"
                )
            (root / "my-patch-config.json").write_text(
                '{"patch_list": []}', encoding="utf-8"
            )
            (root / "last-tags.json").write_text("{}", encoding="utf-8")
            vt = root / "vt.json"
            vt.write_text('{"results": [], "failures": []}', encoding="utf-8")
            args = argparse.Namespace(
                tag="tag",
                repository="example/repo",
                run_url="",
                build_results=build,
                download_results=root / "downloads",
                base_inputs=root / "base",
                virustotal=vt,
                output_root=root / "release-details",
                release_notes=root / "notes.md",
            )
            cwd = Path.cwd()
            try:
                os.chdir(root)
                with mock.patch.object(details, "_patch_entries", return_value={}):
                    release_dir, _ = details.generate(args)
            finally:
                os.chdir(cwd)

            app_index = (release_dir / "apps/youtube/README.md").read_text(
                encoding="utf-8"
            )
            self.assertIn("variants/morphe/README.md", app_index)
            self.assertIn("variants/revanced-anddea/README.md", app_index)
            self.assertTrue(
                (release_dir / "apps/youtube/variants/morphe/patches.md").is_file()
            )
            self.assertTrue(
                (
                    release_dir
                    / "apps/youtube/variants/revanced-anddea/patches.md"
                ).is_file()
            )


class CleanRebuildTests(unittest.TestCase):
    """AO-X-19: generate() must start from a clean release directory
    (shutil.rmtree) so a rebuild never leaves stale pages behind."""

    def _write_inputs(self, root: Path) -> argparse.Namespace:
        build = root / "build"
        download = root / "download"
        base = root / "base" / "base-input-gboard-jason" / "base-apk-input"
        build.mkdir(parents=True)
        download.mkdir(parents=True)
        base.mkdir(parents=True)
        report = {
            "app_name": "gboard",
            "source": "jason",
            "source_name": "jasonwu1994",
            "version": "18.0.3",
            "status": "success",
            "lifecycle_status": "success_full",
            "applying_count": 1,
            "applied_patches": ["Some Jason patch"],
            "required_patches_satisfied": True,
            "output_package": "dev.jason.com.google.android.inputmethod.latin",
        }
        (build / "gboard-jason.json").write_text(
            json.dumps(report), encoding="utf-8"
        )
        (build / "gboard-jason-build.txt").write_text(
            "status=success\n", encoding="utf-8"
        )
        (download / "gboard-jason-download.txt").write_text(
            "status=success\n", encoding="utf-8"
        )
        origin = {
            "app_name": "gboard",
            "patch_source": "jason",
            "version": "18.0.3",
            "architecture": "arm64-v8a",
            "provider": "apkmirror",
            "provider_label": "APKMirror",
            "provider_url": "https://www.apkmirror.com/",
            "origin_url": "https://www.apkmirror.com/example/",
            "japanese_resources": "absent",
            "japanese_resources_detail": "aapt completed; ja not found",
            "cached": True,
            "cache_tag": "base-apk-cache-v2",
        }
        (base / "origin.json").write_text(json.dumps(origin), encoding="utf-8")
        vt_path = root / "vt.json"
        vt_path.write_text(
            json.dumps({"results": [], "failures": []}), encoding="utf-8"
        )
        (root / "my-patch-config.json").write_text(
            json.dumps(
                {
                    "patch_list": [
                        {"app_name": "gboard", "source": "jason"},
                        {"app_name": "gboard", "source": "adobo", "force_enable": []},
                        {
                            "app_name": "gboard",
                            "source": "morning-entree",
                            "force_enable": [],
                        },
                        {"app_name": "gboard", "source": "rambler-enhancements", "force_enable": []},
                        {"app_name": "gboard", "source": "gboard-tweaks", "force_enable": []},
                        {"app_name": "gboard", "source": "encarnian", "force_enable": []},
                    ]
                }
            ),
            encoding="utf-8",
        )
        (root / "last-tags.json").write_text("{}", encoding="utf-8")
        return argparse.Namespace(
            tag="2026.12.09.1200",
            repository="example/repo",
            run_url="https://github.com/example/repo/actions/runs/1",
            build_results=build,
            download_results=download,
            base_inputs=root / "base",
            virustotal=vt_path,
            output_root=root / "release-details",
            release_notes=root / "release-notes-details.md",
        )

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
                release_dir, _ = details.generate(args)
        finally:
            os.chdir(cwd)
        return release_dir

    def test_rebuild_removes_stale_pages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = self._write_inputs(root)
            release_dir = self._generate(root, args)
            variant_readme = (
                release_dir / "apps/gboard/variants/jason/README.md"
            )
            self.assertTrue(variant_readme.is_file())

            stale_app = release_dir / "apps/stale-app"
            stale_app.mkdir(parents=True)
            (stale_app / "README.md").write_text("stale", encoding="utf-8")
            stale_variant = release_dir / "apps/gboard/variants/old-source"
            stale_variant.mkdir(parents=True)
            (stale_variant / "README.md").write_text("stale", encoding="utf-8")
            stale_top = release_dir / "stale.md"
            stale_top.write_text("stale", encoding="utf-8")

            rebuilt_dir = self._generate(root, args)

            self.assertEqual(rebuilt_dir, release_dir)
            self.assertFalse(stale_app.exists())
            self.assertFalse(stale_variant.exists())
            self.assertFalse(stale_top.exists())
            self.assertTrue(variant_readme.is_file())



class BelowMaximumNotesTests(unittest.TestCase):
    """2026-12-27 audit100 B1: below-maximum note reaches the notes."""

    def _lines(self, root: Path, status_text: str | None, by_app=None):
        download = root / "download"
        download.mkdir(parents=True, exist_ok=True)
        if status_text is not None:
            (download / "youtube-revanced-anddea-download.txt").write_text(
                status_text, encoding="utf-8"
            )
        return details._below_maximum_lines(
            download,
            by_app or {"youtube": [{"source": "revanced-anddea"}]},
        )

    def test_both_fields_render_note(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lines = self._lines(
                Path(tmp),
                "status=success\n"
                "below_compatible_maximum=21.13.164\n"
                "compatible_maximum=21.45.90\n",
            )
        text = "\n".join(lines)
        self.assertIn("Published below the compatible maximum", text)
        self.assertIn("21.13.164", text)
        self.assertIn("21.45.90", text)
        self.assertIn("互換上限", text)

    def test_no_fields_no_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                self._lines(Path(tmp), "status=success\n"), []
            )
            self.assertEqual(self._lines(Path(tmp), None), [])

    def test_partial_or_malformed_fields_omitted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(
                self._lines(root, "below_compatible_maximum=21.13.164\n"),
                [],
            )
            self.assertEqual(
                self._lines(
                    root,
                    "below_compatible_maximum=[x](https://evil.invalid)\n"
                    "compatible_maximum=21.45.90\n",
                ),
                [],
            )
        # A leg that is not included never renders, even with fields.
        with tempfile.TemporaryDirectory() as tmp:
            lines = self._lines(
                Path(tmp),
                "below_compatible_maximum=21.13.164\n"
                "compatible_maximum=21.45.90\n",
                by_app={"discord": [{"source": "bettercord"}]},
            )
        self.assertEqual(lines, [])

    def test_parenthesised_version_renders_note(self) -> None:
        # Real version formats: mega / nova-launcher parentheses
        # must not silently drop the note (2026-12-27 follow-up).
        with tempfile.TemporaryDirectory() as tmp:
            lines = self._lines(
                Path(tmp),
                "below_compatible_maximum=88600 (8.8.6)\n"
                "compatible_maximum=90800 (9.0.8)\n",
            )
        text = "\n".join(lines)
        self.assertIn("88600 (8.8.6)", text)
        self.assertIn("90800 (9.0.8)", text)

    def test_duplicate_report_recovers_from_missing_status(self) -> None:
        # First duplicate has no status file; the second carries
        # both fields.  Dedup must not hide the usable report,
        # and the emitted note must appear exactly once.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            download = root / "download"
            download.mkdir(parents=True)
            (download / "youtube-revanced-anddea-download.txt").write_text(
                "below_compatible_maximum=21.13.164\n"
                "compatible_maximum=21.45.90\n",
                encoding="utf-8",
            )
            lines = details._below_maximum_lines(
                download,
                {"youtube": [{"source": "revanced-anddea"},
                             {"source": "revanced-anddea"}]},
            )
        self.assertEqual(
            sum("21.13.164" in line for line in lines), 1, lines
        )

if __name__ == "__main__":
    unittest.main()
