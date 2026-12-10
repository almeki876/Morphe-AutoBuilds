"""HQ-R2 discriminating tests: HQ-C-07, HQ-M-45/46, HQ-L-31/32."""

import argparse
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import generate_release_details as details

FAKE_TOKEN = "ghp_" + "A" * 30
FAKE_AAS = "supersecretvalue123"


def _base_args(root: Path, build: Path, **overrides):
    args = argparse.Namespace(
        tag="2026.12.10.1200",
        repository="example/repo",
        run_url="",
        build_results=build,
        download_results=root / "download",
        base_inputs=root / "base",
        virustotal=root / "vt.json",
        virustotal_final=root / "vt-final.json",
        virustotal_exclusions=root / "no-exclusions.json",
        output_root=root / "release-details",
        release_notes=root / "notes.md",
        release_assets=root / "no-assets",
        sha256sums=root / "no-sums.txt",
    )
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


def _setup_root(root: Path, report: dict, config=None):
    build = root / "build"
    build.mkdir(parents=True, exist_ok=True)
    app, source = report["app_name"], report["source"]
    (build / f"{app}-{source}.json").write_text(json.dumps(report), encoding="utf-8")
    (root / "vt.json").write_text('{"results": [], "failures": []}', encoding="utf-8")
    (root / "my-patch-config.json").write_text(
        json.dumps(config if config is not None else {"patch_list": []}),
        encoding="utf-8",
    )
    (root / "last-tags.json").write_text("{}", encoding="utf-8")
    return build


def _generate(root: Path, args):
    cwd = Path.cwd()
    try:
        os.chdir(root)
        with (
            mock.patch.object(details, "_source_url", return_value=""),
            mock.patch.object(details, "_patch_entries", return_value={}),
        ):
            return details.generate(args)
    finally:
        os.chdir(cwd)


class RedactionTests(unittest.TestCase):
    def test_status_and_report_text_is_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = {
                "app_name": "youtube",
                "source": "morphe",
                "version": "1",
                "status": "success",
                "applied_patches": ["A"],
                "notes": f"GPLAY_AAS_TOKEN={FAKE_AAS}",
            }
            build = _setup_root(root, report)
            (build / "youtube-morphe-build.txt").write_text(
                f"leaked {FAKE_TOKEN} and GPLAY_AAS_TOKEN={FAKE_AAS}\n",
                encoding="utf-8",
            )
            (root / "download").mkdir()
            (root / "download" / "youtube-morphe-download.txt").write_text(
                f"Authorization: Bearer {FAKE_AAS}xyz\n", encoding="utf-8"
            )
            release_dir, _ = _generate(root, _base_args(root, build))
            dev = release_dir / "apps/youtube/variants/morphe/developer"
            build_status = (dev / "build-status.txt").read_text(encoding="utf-8")
            download_status = (dev / "download-status.txt").read_text(encoding="utf-8")
            build_report = (dev / "build-report.json").read_text(encoding="utf-8")
            for text in (build_status, download_status, build_report):
                self.assertNotIn(FAKE_TOKEN, text)
                self.assertNotIn(FAKE_AAS, text)
            self.assertIn("***", build_status)


class CorruptAndReconcileTests(unittest.TestCase):
    def test_corrupt_report_surfaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / "build"
            build.mkdir()
            (build / "broken.json").write_text("{not json", encoding="utf-8")
            (root / "my-patch-config.json").write_text(
                '{"patch_list": []}', encoding="utf-8"
            )
            (root / "last-tags.json").write_text("{}", encoding="utf-8")
            (root / "vt.json").write_text(
                '{"results": [], "failures": []}', encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                _generate(root, _base_args(root, build))

    def test_asset_mismatch_surfaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = {
                "app_name": "youtube",
                "source": "morphe",
                "version": "1",
                "status": "success",
                "applied_patches": ["A"],
                "output_apks": ["youtube-a.apk"],
            }
            build = _setup_root(root, report)
            assets = root / "release-apks"
            assets.mkdir()
            (assets / "youtube-b.apk").write_bytes(b"x")
            args = _base_args(root, build, release_assets=assets)
            with self.assertRaises(ValueError):
                _generate(root, args)

    def test_matching_assets_and_sums_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = {
                "app_name": "youtube",
                "source": "morphe",
                "version": "1",
                "status": "success",
                "applied_patches": ["A"],
                "output_apks": ["youtube-a.apk"],
            }
            build = _setup_root(root, report)
            assets = root / "release-apks"
            assets.mkdir()
            (assets / "youtube-a.apk").write_bytes(b"x")
            sums = root / "SHA256SUMS.txt"
            sums.write_text("0" * 64 + "  youtube-a.apk\n", encoding="utf-8")
            args = _base_args(root, build, release_assets=assets, sha256sums=sums)
            release_dir, _ = _generate(root, args)
            self.assertTrue((release_dir / "README.md").is_file())


class ValidateInPrimaryPathTests(unittest.TestCase):
    def test_missing_gboard_supplemental_patch_fails_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = {
                "app_name": "gboard",
                "source": "jason",
                "version": "1",
                "status": "success",
                "applied_patches": ["Some Jason patch"],
            }
            config = {
                "patch_list": [
                    {
                        "app_name": "gboard",
                        "source": "adobo",
                        "force_enable": ["Enable Undo feature"],
                    },
                    {
                        "app_name": "gboard",
                        "source": "morning-entree",
                        "force_enable": [],
                    },
                ]
            }
            build = _setup_root(root, report, config=config)
            with self.assertRaises(RuntimeError):
                _generate(root, _base_args(root, build))


class ProvenanceTests(unittest.TestCase):
    def test_deterministic_origin_match(self):
        origins = [
            {
                "app_name": "youtube",
                "patch_source": "morphe",
                "architecture": "x86_64",
                "version": "2",
                "_path": "b/origin.json",
            },
            {
                "app_name": "youtube",
                "patch_source": "morphe",
                "architecture": "arm64-v8a",
                "version": "1",
                "_path": "a/origin.json",
            },
        ]
        first = details._find_origin(origins, "youtube", "morphe")
        second = details._find_origin(list(reversed(origins)), "youtube", "morphe")
        self.assertEqual(first, second)
        self.assertEqual(first["architecture"], "arm64-v8a")

    def test_rebuild_preserves_correct_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = {
                "app_name": "youtube",
                "source": "morphe",
                "version": "1",
                "status": "success",
                "applied_patches": ["A"],
            }
            build = _setup_root(root, report)
            base = root / "base" / "leg"
            base.mkdir(parents=True)
            origin = {
                "app_name": "youtube",
                "patch_source": "morphe",
                "version": "1",
                "architecture": "arm64-v8a",
                "provider": "apkmirror",
                "provider_label": "APKMirror",
                "cached": False,
            }
            (base / "origin.json").write_text(json.dumps(origin), encoding="utf-8")
            args = _base_args(root, build)
            release_dir, _ = _generate(root, args)
            page = release_dir / "apps/youtube/variants/morphe/apk-source.md"
            self.assertIn("APKMirror", page.read_text(encoding="utf-8"))

            # Rebuild with no origin records restored: the correct
            # provenance must not be erased by an "unavailable" page.
            (base / "origin.json").unlink()
            release_dir2, _ = _generate(root, args)
            text = (release_dir2 / "apps/youtube/variants/morphe/apk-source.md").read_text(
                encoding="utf-8"
            )
            self.assertIn("APKMirror", text)
            self.assertNotIn("取得できませんでした", text)


if __name__ == "__main__":
    unittest.main()
