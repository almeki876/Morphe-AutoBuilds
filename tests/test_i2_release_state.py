"""Tests for the I2 (scripts release & state) 100-point fixes.

Covered behaviors:
- the shared VirusTotal verdict rule (``derive_verdict``) and the
  rule that stored verdict strings are never trusted (scan cache
  quarantine + expiry, merge derivation, gate derivation);
- the gate's exact pair matching (prefix collisions between sources
  such as ``ajstrick81`` / ``ajstrick81-clone``) and its fail-closed
  union with the expected matrix;
- create_release's non-destructive ordering, SHA256SUMS, and the
  pre-publish re-verification;
- the patch-bundle cache completeness gate and integrity manifest;
- source-tag truthfulness (M-13/M-15) and state monotonicity (S-04).
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import time
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from scripts import (
    check_release_assets,
    create_release,
    download_all_tools,
    merge_virustotal_reports,
    prepare_release_assets,
    release_notes,
    resolve_build_tools,
    save_successful_state,
    scan_virustotal,
    update_patch_bundle_cache,
    virustotal_gate,
)
from scripts.virustotal_report import derive_verdict, is_passing_verdict


# ---------------------------------------------------------------------------
# Shared verdict rule
# ---------------------------------------------------------------------------


class DeriveVerdictTests(unittest.TestCase):
    def test_no_completed_engines_is_unknown(self) -> None:
        self.assertEqual(
            derive_verdict(
                malicious=0, suspicious=0, harmless=0, undetected=0,
                engines={},
            ),
            "unknown",
        )

    def test_clean_counts_are_clean(self) -> None:
        self.assertEqual(
            derive_verdict(
                malicious=0, suspicious=0, harmless=30, undetected=40,
                engines={},
            ),
            "clean",
        )

    def test_single_low_confidence_detection_is_tolerated_not_plain_clean(self) -> None:
        # RC7-01: the tolerated state is a distinct passing verdict,
        # never plain "clean".
        self.assertEqual(
            derive_verdict(
                malicious=1, suspicious=0, harmless=30, undetected=40,
                engines={"MaxSecure": {"category": "malicious"}},
            ),
            "clean-tolerated",
        )
        self.assertTrue(is_passing_verdict("clean-tolerated"))
        self.assertTrue(is_passing_verdict("clean"))
        self.assertFalse(is_passing_verdict("unsafe"))

    def test_major_engine_detection_is_unsafe(self) -> None:
        self.assertEqual(
            derive_verdict(
                malicious=1, suspicious=0, harmless=30, undetected=40,
                engines={"Kaspersky": {"category": "malicious"}},
            ),
            "unsafe",
        )

    def test_two_detections_are_unsafe(self) -> None:
        self.assertEqual(
            derive_verdict(
                malicious=2, suspicious=0, harmless=30, undetected=40,
                engines={},
            ),
            "unsafe",
        )

    def test_any_suspicious_is_unsafe(self) -> None:
        self.assertEqual(
            derive_verdict(
                malicious=0, suspicious=1, harmless=30, undetected=40,
                engines={},
            ),
            "unsafe",
        )

    def test_mostly_failed_engines_is_unknown(self) -> None:
        # C5-06: undetected=2 with ~60 engine failures is not
        # evidence of cleanliness — too few engines completed.
        self.assertEqual(
            derive_verdict(
                malicious=0, suspicious=0, harmless=0, undetected=2,
                engines={}, failure=60,
            ),
            "unknown",
        )

    def test_few_completed_engines_is_unknown(self) -> None:
        self.assertEqual(
            derive_verdict(
                malicious=0, suspicious=0, harmless=0, undetected=3,
                engines={},
            ),
            "unknown",
        )

    def test_failures_beside_many_completed_stay_clean(self) -> None:
        # The floor counts completed verdicts only: 70 completed
        # with 5 failures is still a conclusive clean.
        self.assertEqual(
            derive_verdict(
                malicious=0, suspicious=0, harmless=30, undetected=40,
                engines={}, failure=5,
            ),
            "clean",
        )


# ---------------------------------------------------------------------------
# Scan cache: verdict recomputation + expiry (Critical 4-1 / M-07)
# ---------------------------------------------------------------------------


def _cache_entry(sha: str, **overrides) -> dict:
    entry = {
        "file": "app.apk",
        "sha256": sha,
        "size": 10,
        "analysis_id": "analysis-1",
        "malicious": 0,
        "suspicious": 0,
        "harmless": 10,
        "undetected": 50,
        "timeout": 0,
        "failure": 0,
        "unsupported": 0,
        "verdict": "clean",
        "method": "uploaded",
        "engines": {},
        "permalink": f"https://www.virustotal.com/gui/file/{sha}",
        "last_analysis_date": int(time.time()),
        "reanalyzed": False,
    }
    entry.update(overrides)
    return entry


class ScanCacheTrustTests(unittest.TestCase):
    def _load(self, results: dict) -> dict:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cache.json"
            path.write_text(
                json.dumps(
                    {"version": scan_virustotal.CACHE_VERSION, "results": results}
                ),
                encoding="utf-8",
            )
            return scan_virustotal._load_cache(path)

    def test_consistent_fresh_entry_is_still_dropped(self) -> None:
        # Fresh rule: even a consistent, recent cache entry is
        # never reused; every leg re-uploads.
        sha = "a" * 64
        self.assertNotIn(sha, self._load({sha: _cache_entry(sha)}))

    def test_stored_verdict_contradicting_counts_is_quarantined(self) -> None:
        sha = "b" * 64
        entry = _cache_entry(sha, malicious=5, verdict="clean")
        self.assertNotIn(sha, self._load({sha: entry}))

    def test_stale_entry_is_dropped(self) -> None:
        sha = "c" * 64
        entry = _cache_entry(sha, last_analysis_date=int(time.time()) - 200 * 86400)
        self.assertNotIn(sha, self._load({sha: entry}))

    def test_entry_without_analysis_date_is_dropped(self) -> None:
        sha = "d" * 64
        entry = _cache_entry(sha, last_analysis_date=0)
        # derived verdict for zero counts is "unknown" != "clean", and a
        # zero date is expired anyway; either way it must not survive.
        self.assertNotIn(sha, self._load({sha: entry}))


# ---------------------------------------------------------------------------
# Merge: recency, cache version gate, verdict derivation
# ---------------------------------------------------------------------------


class MergeTrustTests(unittest.TestCase):
    def test_dict_to_scan_result_derives_verdict(self) -> None:
        result = merge_virustotal_reports.dict_to_scan_result(
            _cache_entry("e" * 64, malicious=3, verdict="clean")
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.verdict, "unsafe")

    def test_freshest_result_wins_across_chunks(self) -> None:
        sha = "f" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Same (sha256, file) reported by two chunks with different
            # analysis dates: the fresher analysis must win.
            older = _cache_entry(
                sha,
                last_analysis_date=int(time.time()) - 2000,
                permalink="https://www.virustotal.com/gui/file/old",
            )
            newer = _cache_entry(
                sha,
                last_analysis_date=int(time.time()) - 1000,
                permalink="https://www.virustotal.com/gui/file/new",
            )
            for index, item in enumerate((older, newer)):
                chunk = root / f"chunk-{index}"
                chunk.mkdir()
                (chunk / "virustotal_base_results.json").write_text(
                    json.dumps({
                        "results": [item], "failures": [],
                        "provenance": {
                            "scan_started_at":
                                int(time.time()) - 3600},
                    }),
                    encoding="utf-8",
                )
            results, _failures, _cache = merge_virustotal_reports.load_chunk_results(root)
            kept = [item for item in results if item["sha256"] == sha]
            self.assertEqual(len(kept), 1)
            self.assertTrue(kept[0]["permalink"].endswith("/new"))

    def test_wrong_version_chunk_cache_is_ignored(self) -> None:
        sha = "0" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            chunk = root / "chunk-0"
            chunk.mkdir()
            (chunk / "virustotal_base_results.json").write_text(
                json.dumps({"results": [], "failures": []}), encoding="utf-8"
            )
            (chunk / "virustotal-cache-v1.json").write_text(
                json.dumps(
                    {"version": 999, "results": {sha: _cache_entry(sha)}}
                ),
                encoding="utf-8",
            )
            _results, _failures, cache = merge_virustotal_reports.load_chunk_results(root)
            self.assertNotIn(sha, cache)


# ---------------------------------------------------------------------------
# Gate: pair-prefix collision + derived verdict + matrix union
# ---------------------------------------------------------------------------


def _vt_item(file: str, **overrides) -> dict:
    item = {
        "file": file,
        "sha256": "a" * 64,
        "verdict": "clean",
        "malicious": 0,
        "suspicious": 0,
        "harmless": 20,
        "undetected": 40,
        "engines": {},
        "method": "uploaded",
        "analysis_id": "analysis-1",
        "permalink": "https://www.virustotal.com/gui/file/aaa",
        "last_analysis_date": int(time.time()) - 60,
    }
    item.update(overrides)
    return item


class GatePairMatchingTests(unittest.TestCase):
    def test_source_prefix_collision_does_not_match(self) -> None:
        # prime-video-android-tv ships from both "ajstrick81" and
        # "ajstrick81-clone": the clone's clean result must not clear
        # the non-clone pair.
        payload = {
            "results": [
                _vt_item(
                    "prime-video-android-tv-ajstrick81-clone-armeabi-v7a.apk"
                )
            ],
            "failures": [],
            "provenance": {
                "scan_started_at": int(time.time()) - 3600},
        }
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("prime-video-android-tv", "ajstrick81")]
        )
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "unknown")

        exclusions = virustotal_gate.compute_exclusions(
            payload, [("prime-video-android-tv", "ajstrick81-clone")]
        )
        self.assertEqual(exclusions, [])

    def test_gate_derives_verdict_instead_of_trusting_stored(self) -> None:
        payload = {
            "results": [
                _vt_item("youtube-morphe-arm64-v8a.apk", malicious=2)
            ],
            "failures": [],
            "provenance": {
                "scan_started_at": int(time.time()) - 3600},
        }
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("youtube", "morphe")]
        )
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "malicious")

    def test_exclusions_from_another_release_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exclusions.json"
            virustotal_gate.write_exclusions(
                path,
                [
                    virustotal_gate.Exclusion(
                        app_name="youtube",
                        source="morphe",
                        verdict="malicious",
                        reason="r",
                    )
                ],
                release_tag="2026.01.01.0000",
            )
            self.assertEqual(
                virustotal_gate.load_exclusions(
                    path, expected_tag="2026.12.09.1102"
                ),
                [],
            )
            self.assertEqual(
                len(
                    virustotal_gate.load_exclusions(
                        path, expected_tag="2026.01.01.0000"
                    )
                ),
                1,
            )


class GateMatrixUnionTests(unittest.TestCase):
    def test_pair_missing_from_reports_is_still_gated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact_root = root / "all-apks"
            artifact = artifact_root / "apk-twitch-morphe"
            artifact.mkdir(parents=True)
            (artifact / "Twitch.apk").write_bytes(b"apk")
            report_root = root / "build-results"
            report_root.mkdir()
            # Corrupt report: the pair never reaches the report-derived
            # pair set, but its APKs exist and the matrix expects it.
            (report_root / "twitch-morphe.json").write_text(
                "{not json", encoding="utf-8"
            )
            release_dir = root / "release-apks"
            release_dir.mkdir()
            (release_dir / "Twitch.apk").write_bytes(b"apk")
            vt_report = root / "vt.json"
            vt_report.write_text(
                json.dumps({"results": [], "failures": []}), encoding="utf-8"
            )
            matrix = json.dumps(
                [{"app_name": "twitch", "source": "morphe"}]
            )
            with mock.patch.dict(
                os.environ, {"EXPECTED_MATRIX": matrix}, clear=False
            ):
                exclusions = virustotal_gate.enforce_release_gate(
                    vt_report=vt_report,
                    artifact_root=artifact_root,
                    report_root=report_root,
                    release_dir=release_dir,
                    exclusions_path=root / "exclusions.json",
                    release_tag="2026-test",
                )
            self.assertEqual([item.app_name for item in exclusions], ["twitch"])
            self.assertFalse((release_dir / "Twitch.apk").exists())


# ---------------------------------------------------------------------------
# create_release: ordering, SHA256SUMS, pre-publish verification
# ---------------------------------------------------------------------------


class CreateReleaseSafetyTests(unittest.TestCase):
    def test_write_sha256sums_format(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "App.apk"
            apk.write_bytes(b"payload")
            output = root / "SHA256SUMS.txt"
            create_release.write_sha256sums([apk], output)
            expected = hashlib.sha256(b"payload").hexdigest()
            self.assertEqual(
                output.read_text(encoding="utf-8"), f"{expected}  App.apk\n"
            )

    def test_verify_blocks_leftover_transfer_asset(self) -> None:
        info = {
            "isDraft": True,
            "assets": [
                {"name": "App.apk"},
                {"name": "ci-transfer-download-status-x"},
            ],
        }
        with mock.patch.object(
            create_release.draft_release, "release_info", return_value=info
        ), mock.patch.object(
            # C8-02/D-1: mock the asset listing as well; unmocked it
            # invokes the real `gh` with real retry sleeps.
            create_release.draft_release, "list_asset_records",
            return_value=[("App.apk", ""), ("ci-transfer-download-status-x", "")],
        ):
            with self.assertRaisesRegex(RuntimeError, "Transfer asset"):
                create_release.verify_ready_to_publish(
                    "tag", "owner/repo", {"App.apk"}
                )

    def test_verify_blocks_unapproved_apk_and_missing_apk(self) -> None:
        info = {
            "isDraft": True,
            "assets": [{"name": "App.apk"}, {"name": "Withheld.apk"}],
        }
        with mock.patch.object(
            create_release.draft_release, "release_info", return_value=info
        ), mock.patch.object(
            create_release.draft_release, "list_asset_records",
            return_value=[("App.apk", ""), ("Withheld.apk", "")],
        ):
            with self.assertRaisesRegex(RuntimeError, "outside the"):
                create_release.verify_ready_to_publish(
                    "tag", "owner/repo", {"App.apk"}
                )
        info = {"isDraft": True, "assets": [{"name": "Other.txt"}]}
        with mock.patch.object(
            create_release.draft_release, "release_info", return_value=info
        ), mock.patch.object(
            create_release.draft_release, "list_asset_records",
            return_value=[("Other.txt", "")],
        ):
            with self.assertRaisesRegex(RuntimeError, "missing from the"):
                create_release.verify_ready_to_publish(
                    "tag", "owner/repo", {"App.apk"}
                )

    def test_verify_blocks_published_release(self) -> None:
        info = {"isDraft": False, "assets": [{"name": "App.apk"}]}
        with mock.patch.object(
            create_release.draft_release, "release_info", return_value=info
        ):
            with self.assertRaisesRegex(RuntimeError, "no longer a draft"):
                create_release.verify_ready_to_publish(
                    "tag", "owner/repo", {"App.apk"}
                )

    def test_failed_cache_export_publishes_without_cache(self) -> None:
        # Ordering (RC-03): the fallible, non-destructive preparation
        # runs before any deletion, so a failure leaves the draft
        # exactly as the build jobs left it.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release_dir = root / "release-apks"
            release_dir.mkdir()
            (release_dir / "App.apk").write_bytes(b"apk")
            vt_report = root / "virustotal_base_results.json"
            vt_report.write_text("{}", encoding="utf-8")
            notes = root / "release_notes.md"
            notes.write_text("notes", encoding="utf-8")
            info = {"isDraft": True, "assets": [{"name": "App.apk"}]}
            with (
                mock.patch.object(create_release, "RELEASE_DIR", release_dir),
                mock.patch.object(create_release, "VT_REPORT", vt_report),
                mock.patch.object(create_release, "VT_CACHE", root / "virustotal-cache-v1.json"),
                mock.patch.object(create_release, "RELEASE_NOTES", notes),
                mock.patch.object(create_release, "SHA256SUMS", root / "SHA256SUMS.txt"),
                mock.patch.object(create_release, "EXCLUSIONS_PATH", root / "virustotal_exclusions.json"),
                mock.patch.object(create_release, "ARTIFACT_ROOT", root / "all-apks"),
                mock.patch.object(create_release, "REPORT_ROOT", root / "build-results"),
                mock.patch.object(
                    create_release.virustotal_gate,
                    "enforce_release_gate",
                    return_value=[],
                ),
                mock.patch.object(
                    create_release,
                    "export_cache",
                    side_effect=RuntimeError("export boom"),
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "release_info",
                    return_value=info,
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "list_asset_names",
                    # HQ #1: the integrity assets (not the failed
                    # cache) are on the draft and verified before
                    # publishing; only the cache is optional.
                    return_value=[
                        "App.apk", "SHA256SUMS.txt",
                        "virustotal_exclusions.json",
                        "virustotal_base_results.json",
                    ],
                ),
                mock.patch.object(create_release.draft_release, "delete_asset") as delete,
                mock.patch.object(create_release.draft_release, "publish_draft") as publish,
                mock.patch.object(
                    create_release.draft_release, "upload_asset"
                ),
                mock.patch.object(
                    create_release.draft_release, "upload_assets",
                    side_effect=lambda t, r, items: [n or p.name for p, n in items],
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "list_asset_records",
                    side_effect=lambda _t, _r, **_k: [
                        (
                            path.name,
                            "sha256:"
                            + hashlib.sha256(path.read_bytes()).hexdigest(),
                        )
                        for path in (
                            release_dir / "App.apk",
                            root / "SHA256SUMS.txt",
                            root / "virustotal_exclusions.json",
                            vt_report,
                        )
                        if path.is_file()
                    ],
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "remove_transfer_assets",
                    return_value=[],
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "remove_incomplete_assets",
                    return_value=[],
                ),
            ):
                # Cache export is an extra, not a gate: publish
                # proceeds without the portable cache.
                create_release.create_release("tag", "owner/repo")
            publish.assert_called_once()


# ---------------------------------------------------------------------------
# Patch-bundle cache: completeness gate + manifest
# ---------------------------------------------------------------------------


class BundleCacheGateTests(unittest.TestCase):
    def test_find_uncovered_sources(self) -> None:
        missing = update_patch_bundle_cache.find_uncovered_sources(
            ["morphe", "ghost", "unresolved"],
            {"morphe": {"v2.0.0"}},
            {"morphe": "v2.0.0", "ghost": "v1.0.0", "unresolved": ""},
        )
        self.assertEqual(
            [entry["source"] for entry in missing], ["ghost", "unresolved"]
        )

    def test_build_manifest_hashes_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "patches.mpp"
            path.write_bytes(b"bundle-bytes")
            manifest = update_patch_bundle_cache.build_manifest(
                "morphe", "v2.0.0", [path]
            )
            self.assertEqual(manifest["files"][0]["file"], "patches.mpp")
            self.assertEqual(
                manifest["files"][0]["sha256"],
                hashlib.sha256(b"bundle-bytes").hexdigest(),
            )
            self.assertEqual(manifest["files"][0]["size"], len(b"bundle-bytes"))

    def test_main_excludes_only_affected_apps_when_source_missing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools_dir = root / "tools"
            (tools_dir / "morphe").mkdir(parents=True)
            _raw = io.BytesIO()
            with zipfile.ZipFile(_raw, "w") as _archive:
                _archive.writestr("patches.txt", b"x")
            (tools_dir / "morphe" / "patches.mpp").write_bytes(_raw.getvalue())
            fake_release = mock.Mock()
            fake_release.get_assets.return_value = []
            fake_release.tag_name = "patch-bundle-cache-v1"
            fake_repo = mock.Mock()
            fake_repo.get_releases.return_value = [fake_release]
            fake_gh = mock.Mock()
            fake_gh.get_repo.return_value = fake_repo
            failures = root / "cache-population-failures.json"
            with (
                mock.patch.object(update_patch_bundle_cache, "TOOLS_DIR", tools_dir),
                mock.patch.object(
                    update_patch_bundle_cache, "_get_github", return_value=fake_gh
                ),
                mock.patch.object(
                    update_patch_bundle_cache, "upload_with_retry", return_value=True
                ),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "configured_sources",
                    return_value=["ghost", "morphe"],
                ),
                mock.patch.object(update_patch_bundle_cache, "FAILURES_FILE", failures),
                mock.patch.dict(
                    os.environ,
                    {
                        "GITHUB_TOKEN": "t",
                        "GITHUB_REPOSITORY": "owner/repo",
                        "SOURCE_TAGS_JSON": json.dumps(
                            {"morphe": "v2.0.0", "ghost": "v1.0.0"}
                        ),
                    },
                    clear=False,
                ),
            ):
                result = update_patch_bundle_cache.main()
            # Owner decision 2026-12-17: only the apps using the missing
            # source are excluded; the run itself continues.
            self.assertEqual(result, 0)
            payload = json.loads(failures.read_text(encoding="utf-8"))
            self.assertEqual(
                [entry["source"] for entry in payload["missing_sources"]],
                ["ghost"],
            )


# ---------------------------------------------------------------------------
# Source-tag truthfulness: M-13 (download) and M-15 (resolve)
# ---------------------------------------------------------------------------


class ResolveValidationTests(unittest.TestCase):
    def test_unknown_supplied_source_raises(self) -> None:
        with mock.patch.object(
            resolve_build_tools, "iter_sources", return_value=[{"name": "new"}]
        ):
            with self.assertRaisesRegex(ValueError, "not configured"):
                resolve_build_tools.resolve_all(
                    {"SOURCE_TAGS_JSON": '{"typo": "v1.0.0"}'}
                )

    def test_moving_selector_raises(self) -> None:
        with mock.patch.object(
            resolve_build_tools, "iter_sources", return_value=[{"name": "new"}]
        ):
            with self.assertRaisesRegex(ValueError, "moving selector"):
                resolve_build_tools.resolve_all(
                    {"SOURCE_TAGS_JSON": '{"new": "latest"}'}
                )


class DownloadTagTruthTests(unittest.TestCase):
    def _run(self, root: Path, *, requested: dict, cached_tag: str):
        sources_dir = root / "sources"
        sources_dir.mkdir()
        (sources_dir / "good.json").write_text(
            json.dumps(
                [
                    {"name": "good"},
                    {"user": "MorpheApp", "repo": "morphe-cli", "tag": "latest"},
                    {"user": "good-user", "repo": "good-patches", "tag": "latest"},
                ]
            ),
            encoding="utf-8",
        )
        fake_src = types.ModuleType("src")
        fake_src.tool_manifest = types.ModuleType("src.tool_manifest")
        fake_src.tool_manifest.tool_for_repo = lambda user, repo: None
        fake_src.utils = types.ModuleType("src.utils")
        fake_src.patch_bundle_cache = types.ModuleType("src.patch_bundle_cache")
        fake_src.patch_bundle_cache.restore_cached_bundle = mock.Mock(
            return_value=["patches.mpp"]
        )
        fake_src.patch_bundle_cache.get_cached_bundle_tags = mock.Mock(
            return_value={"good": cached_tag}
        )

        def mock_detect(user: str, repo: str, tag: str, **_kwargs):
            if repo == "good-patches":
                raise RuntimeError("403 Forbidden")
            return {
                "tag_name": "v3.0.0",
                "assets": [
                    {
                        "name": "cli.jar",
                        "browser_download_url": "https://example.com/cli.jar",
                        "digest": "sha256:" + hashlib.sha256(b"cli-bytes").hexdigest(),
                    }
                ],
            }

        fake_src.utils.detect_github_release = mock_detect
        output_file = root / "github_output.txt"
        env = {"GITHUB_OUTPUT": str(output_file)}
        if requested:
            env["SOURCE_TAGS_JSON"] = json.dumps(requested)
        with (
            mock.patch.dict(
                sys.modules, {"src": fake_src, "src.utils": fake_src.utils, "src.tool_manifest": fake_src.tool_manifest}
            ),
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch.object(download_all_tools, "SOURCES_DIR", sources_dir),
            mock.patch.object(download_all_tools, "TOOLS_DIR", root / "tools"),
            mock.patch.object(
                download_all_tools,
                "download_asset",
                mock.Mock(side_effect=lambda url, dest, **kw: (Path(dest).write_bytes(b"cli-bytes"), True)[1]),
            ),
            # HQ-POL: patching Path.cwd() does NOT redirect the
            # relative ``build-metadata/`` writes in main() (they
            # resolve against the OS cwd); chdir into the temp root
            # instead so the tree's status files stay clean.
            contextlib.chdir(root),
        ):
            result = download_all_tools.main()
        output = (
            output_file.read_text(encoding="utf-8") if output_file.is_file() else ""
        )
        return result, output

    def test_mismatched_cached_tag_is_not_recorded_as_requested(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result, output = self._run(
                Path(directory), requested={"good": "v1.0.0"}, cached_tag="v0.9.0"
            )
            self.assertNotIn('"good":"v1.0.0"', output.replace(" ", ""))
            self.assertNotEqual(result, 0)

    def test_restored_tag_is_recorded_when_nothing_was_requested(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result, output = self._run(
                Path(directory), requested={}, cached_tag="v0.9.0"
            )
            self.assertEqual(result, 0)
            self.assertIn('"good":"v0.9.0"', output.replace(" ", ""))


# ---------------------------------------------------------------------------
# State: merge conflict visibility (S-04), monotonicity, expected assets
# ---------------------------------------------------------------------------


class StateGuardTests(unittest.TestCase):
    def test_concurrent_change_is_reported_not_silent(self) -> None:
        baseline = {"apk_youtube": "20.0"}
        desired = {"apk_youtube": "21.0"}
        fresh = {"apk_youtube": "20.5"}
        with mock.patch("builtins.print") as printed:
            merged = save_successful_state._merge_concurrent_state(
                baseline, desired, fresh
            )
        self.assertEqual(merged["apk_youtube"], "21.0")
        warnings = " ".join(
            str(call.args[0]) for call in printed.call_args_list if call.args
        )
        self.assertIn("apk_youtube", warnings)
        self.assertIn("concurrently", warnings)

    def test_apk_version_never_regresses(self) -> None:
        baseline = {"apk_youtube": "21.0"}
        state_holder: dict = {}

        def fake_read():
            return dict(baseline)

        def fake_write(state):
            state_holder.update(state)

        with (
            mock.patch.object(
                save_successful_state, "_read_state", side_effect=fake_read
            ),
            mock.patch.object(
                save_successful_state, "_write_state", side_effect=fake_write
            ),
            mock.patch.object(
                save_successful_state,
                "build_outcomes",
                return_value=(set(), set()),
            ),
            mock.patch.object(
                save_successful_state,
                "successful_builds",
                return_value=(set(), {"youtube"}),
            ),
            mock.patch.object(
                save_successful_state, "_morphe_fallback_used", return_value=True
            ),
            mock.patch.object(
                save_successful_state,
                "successful_apk_versions",
                return_value={"youtube": "20.0"},
            ),
            # Withheld pairs come from the gate's exclusions file,
            # which the persist snapshot always restores in
            # production; a missing file now fails closed (RC-E
            # E-VT-4), so the collaborator is faked like the rest.
            mock.patch.object(
                save_successful_state, "withheld_pairs", return_value=set()
            ),
            # main() publishes only when GITHUB_ACTIONS is set, which the
            # GitHub runner always sets — including for the Repository
            # Validation unit-test step. The publish leg performs real git
            # and GitHub API work, which this state-guard test does not
            # exercise; stub it like every other collaborator above.
            mock.patch.object(
                save_successful_state, "_publish_success_outputs_to_main"
            ),
            mock.patch.dict(os.environ, {"SOURCE_TAGS_JSON": "{}"}, clear=False),
        ):
            save_successful_state.main()
        self.assertEqual(state_holder["apk_youtube"], "21.0")


class ReleaseAssetCheckTests(unittest.TestCase):
    def test_collect_apks_quarantines_duplicate_names(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for sub in ("a", "b"):
                folder = root / "all-apks" / sub
                folder.mkdir(parents=True)
                (folder / "Same.apk").write_bytes(b"x")
            collected = prepare_release_assets.collect_apks(
                root / "all-apks", root / "release-apks"
            )
            self.assertEqual(collected, [])
            self.assertFalse((root / "release-apks" / "Same.apk").exists())

    def test_expected_output_apks_only_from_successful_reports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a-x.json").write_text(
                json.dumps(
                    {"app_name": "a", "source": "x", "status": "success", "output_apks": ["A.apk", "B.apk"]}
                ),
                encoding="utf-8",
            )
            (root / "b-y.json").write_text(
                json.dumps({"app_name": "b", "source": "y", "status": "failure", "output_apks": ["C.apk"]}),
                encoding="utf-8",
            )
            self.assertEqual(
                check_release_assets.expected_output_apks(root),
                {"A.apk", "B.apk"},
            )


class ReleaseTagFormatTests(unittest.TestCase):
    def test_fallback_tag_matches_generator_format(self) -> None:
        fixed = release_notes.datetime(2026, 12, 9, 15, 4)
        fake_datetime = mock.Mock(wraps=release_notes.datetime)
        fake_datetime.now = mock.Mock(return_value=fixed)
        env = {"RELEASE_TAG": "", "GITHUB_OUTPUT": ""}
        with (
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch.object(release_notes, "datetime", fake_datetime),
        ):
            self.assertEqual(
                release_notes._release_tag_from_previous_step(),
                "2026.12.09.1504",
            )


if __name__ == "__main__":
    unittest.main()
