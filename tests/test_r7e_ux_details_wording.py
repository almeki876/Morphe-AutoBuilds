"""E7-U4: release-details pages use plain language for end users.

Scanner telemetry moves from the user-facing scan page to the
developer page; the build page, variant index and origin page drop
CI jargon ("Required satisfied", "APK origin", "cache restore").
"""

import argparse
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import generate_release_details as details


def _write_fixture(root: Path) -> argparse.Namespace:
    build = root / "build"
    download = root / "download"
    base = root / "base"
    build.mkdir(parents=True)
    download.mkdir(parents=True)
    base.mkdir(parents=True)

    reports = [
        {
            "app_name": "discord",
            "source": "venus",
            "version": "1.2.3",
            "status": "success",
            "lifecycle_status": "success_full",
            "applying_count": 2,
            "applied_patches": ["Hide typing indicator"],
            "required_patches_satisfied": True,
        },
        {
            "app_name": "discord",
            "source": "morphe",
            "version": "1.2.3",
            "status": "success",
            "lifecycle_status": "success_full",
            "applying_count": 1,
            "applied_patches": ["Hide typing indicator"],
            "required_patches_satisfied": False,
        },
    ]
    for report in reports:
        (build / f"discord-{report['source']}.json").write_text(
            json.dumps(report), encoding="utf-8"
        )
        (build / f"discord-{report['source']}-build.txt").write_text(
            "status=success\n", encoding="utf-8"
        )
        (download / f"discord-{report['source']}-download.txt").write_text(
            "status=success\n", encoding="utf-8"
        )

    origins = [
        {
            "app_name": "discord",
            "patch_source": "venus",
            "version": "1.2.3",
            "architecture": "arm64-v8a",
            "provider": "aurora-google-play",
            "provider_label": "Aurora Google Play",
            "provider_url": "https://example.invalid/aurora",
            "origin_url": "https://example.invalid/aurora/discord",
            "japanese_resources": "present",
            "japanese_resources_detail": "",
            "cached": True,
            "cache_tag": "base-apk-cache-v2",
        },
        {
            "app_name": "discord",
            "patch_source": "morphe",
            "version": "1.2.3",
            "architecture": "arm64-v8a",
            "provider": "apkmirror",
            "provider_label": "APKMirror",
            "provider_url": "https://www.apkmirror.com/",
            "origin_url": "https://www.apkmirror.com/example/",
            "japanese_resources": "present",
            "japanese_resources_detail": "",
            "cached": False,
        },
    ]
    for index, origin in enumerate(origins):
        folder = base / f"base-input-{index}"
        folder.mkdir(parents=True)
        (folder / "origin.json").write_text(json.dumps(origin), encoding="utf-8")

    vt_path = root / "vt.json"
    vt_path.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "file": "discord-venus-arm64-v8a.apks",
                        "sha256": "bb",
                        "malicious": 0,
                        "suspicious": 0,
                        "verdict": "clean",
                        "method": "hash lookup",
                        "permalink": "https://www.virustotal.com/gui/file/bb",
                        "engines": {},
                    }
                ],
                "failures": [],
                "telemetry": {
                    "cache_hits": 3,
                    "new_hashes": 1,
                    "analyses_started": 2,
                },
            }
        ),
        encoding="utf-8",
    )
    (root / "my-patch-config.json").write_text(
        '{"patch_list": []}', encoding="utf-8"
    )
    (root / "last-tags.json").write_text("{}", encoding="utf-8")
    return argparse.Namespace(
        tag="2026.12.10.0700",
        repository="example/repo",
        run_url="https://github.com/example/repo/actions/runs/1",
        build_results=build,
        download_results=download,
        base_inputs=base,
        virustotal=vt_path,
        output_root=root / "release-details",
        release_notes=root / "release-notes-details.md",
    )


class DetailsWordingTests(unittest.TestCase):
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

    def test_telemetry_lives_on_the_developer_page_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release_dir = self._generate(root, _write_fixture(root))

            vt = (
                release_dir / "apps/discord/variants/venus/virustotal.md"
            ).read_text(encoding="utf-8")
            self.assertNotIn("Scanner telemetry", vt)
            self.assertNotIn("cache_hits", vt)

            developer = (
                release_dir
                / "apps/discord/variants/venus/developer/README.md"
            ).read_text(encoding="utf-8")
            self.assertIn("## Scanner telemetry (developer)", developer)
            self.assertIn("Persistent cache hits: `3`", developer)
            self.assertIn("New hashes: `1`", developer)
            self.assertIn("Analyses started: `2`", developer)

    def test_build_page_states_required_patches_in_plain_language(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release_dir = self._generate(root, _write_fixture(root))

            satisfied = (
                release_dir / "apps/discord/variants/venus/build.md"
            ).read_text(encoding="utf-8")
            self.assertIn("- **必須パッチ:** すべて適用済み", satisfied)
            self.assertNotIn("Required satisfied", satisfied)

            unsatisfied = (
                release_dir / "apps/discord/variants/morphe/build.md"
            ).read_text(encoding="utf-8")
            self.assertIn("- **必須パッチ:** 一部未適用", unsatisfied)

        # A report with no value at all must not render True/False.
        self.assertIn(
            "- **必須パッチ:** 未確認",
            details._render_build_page("discord", {"version": "1"}, ""),
        )
        self.assertNotIn(
            "Required satisfied",
            details._render_build_page("discord", {"version": "1"}, ""),
        )

    def test_variant_index_states_origin_in_plain_language(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release_dir = self._generate(root, _write_fixture(root))

            cached = (
                release_dir / "apps/discord/variants/venus/README.md"
            ).read_text(encoding="utf-8")
            self.assertIn(
                "- **入手元:** Aurora Google Play（保存済みのAPKを再利用）",
                cached,
            )
            self.assertNotIn("APK origin", cached)
            self.assertNotIn("cache restore", cached)

            direct = (
                release_dir / "apps/discord/variants/morphe/README.md"
            ).read_text(encoding="utf-8")
            self.assertIn("- **入手元:** APKMirror", direct)
            self.assertNotIn("保存済みのAPKを再利用", direct)

    def test_origin_page_states_missing_metadata_in_plain_language(self) -> None:
        self.assertIn(
            "APKの入手元情報を取得できませんでした",
            details._render_origin_page("discord", None),
        )
        self.assertNotIn(
            "originメタデータ",
            details._render_origin_page("discord", None),
        )


if __name__ == "__main__":
    unittest.main()
