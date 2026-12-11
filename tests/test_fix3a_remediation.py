"""FIX-3A regression tests (third-party audit round 3 remediation).

Every test here encodes an audit order and FAILS on the pre-fix code:
the behaviour asserted is the corrected one.  Written as plain
unittest TestCases so the module runs under BOTH pytest and
``unittest discover`` (the CI runner).  Orders covered:
A-C1/B-01, A-C2, A-C3, A-C4, B-03, B-04, B-06, gate D2/D3/D4/D5/D9,
bundle M1/M2/m-1/m-4, VT D1/D5/D6, finalization M-1/M-3/m-1/m-2/m-3,
M-3, M-5, paresh M4.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import apk_identity, apk_language, apk_validation, downloader, run_budget
from src.apk_identity import ApkIdentity
from src.versioning import VersionCandidate


# ---------------------------------------------------------------- B-01


class VersionCodeGateTests(unittest.TestCase):
    def test_raw_candidate_code_mismatch_is_a_mismatch(self) -> None:
        # The audit's reproduction: the raw string carries the code,
        # so the old matches() returned True on the name alone.
        candidate = VersionCandidate(
            name="6.106.7", code="2508", raw="2508 (6.106.7)"
        )
        self.assertFalse(candidate.matches("6.106.7", "2509"))

    def test_raw_candidate_code_match_still_matches(self) -> None:
        candidate = VersionCandidate(
            name="6.106.7", code="2508", raw="2508 (6.106.7)"
        )
        self.assertTrue(candidate.matches("6.106.7", "2508"))

    def test_expected_candidate_reconstructs_code(self) -> None:
        from scripts import download_apks

        raw_candidate = VersionCandidate(
            name="6.106.7", code="2508", raw="2508 (6.106.7)"
        )
        candidate = download_apks._expected_candidate(
            "duolingo", "android", "6.106.7", [raw_candidate]
        )
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.code, "2508")
        self.assertIsNone(candidate.raw)


# ---------------------------------------------------------------- A-C2/A-C3


class BudgetExhaustionTests(unittest.TestCase):
    def setUp(self) -> None:
        run_budget.reset_download_run()

    def tearDown(self) -> None:
        run_budget.reset_download_run()

    def test_attempt_timeout_raises_when_budget_exhausted(self) -> None:
        with run_budget.download_run_budget(0.05):
            time.sleep(0.1)
            with self.assertRaises(TimeoutError):
                downloader._effective_attempt_timeout(chain_remaining=None)

    def test_chain_timeout_keeps_negative_remainder(self) -> None:
        with run_budget.download_run_budget(0.05):
            time.sleep(0.1)
            self.assertLess(downloader._effective_chain_timeout(), 0)

    def test_apkeep_refuses_when_budget_exhausted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with run_budget.download_run_budget(0.05):
                time.sleep(0.1)
                with mock.patch.object(
                    downloader.shutil, "which", return_value="/usr/bin/apkeep"
                ):
                    with self.assertRaises(TimeoutError):
                        downloader.download_with_apkeep(
                            "com.example.app", "1.0", Path(directory)
                        )

    def test_progress_timeout_aborts_on_budget_exhaustion(self) -> None:
        def slow() -> str:
            time.sleep(3)
            return "done"

        started = time.monotonic()
        with run_budget.download_run_budget(0.3):
            with self.assertRaises(TimeoutError):
                downloader._call_with_progress_timeout(slow, 0, "test transfer")
        self.assertLess(time.monotonic() - started, 2.0)

    def test_non_finite_budget_env_is_ignored(self) -> None:
        with mock.patch.dict(os.environ, {"DOWNLOAD_RUN_TIMEOUT": "inf"}):
            run_budget.begin_download_run()
            remaining = run_budget.run_remaining()
        # inf must fall back to the finite default (1200s), not disable.
        self.assertIsNotNone(remaining)
        assert remaining is not None
        self.assertLessEqual(remaining, 1200)


# ---------------------------------------------------------------- gates D2/D3


def _apk_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


class JapaneseGateEvidenceTests(unittest.TestCase):
    def test_plain_apk_junk_ja_filename_is_not_present(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "app.apk"
            apk.write_bytes(
                _apk_bytes(
                    {
                        "AndroidManifest.xml": b"manifest",
                        "resources.arsc": b"table",
                        "assets/config.ja.apk": b"junk",
                    }
                )
            )
            completed = subprocess.CompletedProcess([], 0, "config (en)\n", "")
            with mock.patch.object(
                apk_language, "_find_aapt", return_value="aapt"
            ), mock.patch.object(
                apk_language.subprocess, "run", return_value=completed
            ):
                result = apk_language.inspect_japanese_resources(apk)
            self.assertIs(
                result.status, apk_language.JapaneseResourceStatus.ABSENT
            )

    def test_resourceless_ja_split_does_not_certify_container(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = _apk_bytes(
                {"AndroidManifest.xml": b"m", "resources.arsc": b"table"}
            )
            ja_split = _apk_bytes({"AndroidManifest.xml": b"m"})
            container = Path(directory) / "bundle.apks"
            with zipfile.ZipFile(container, "w") as archive:
                archive.writestr("base.apk", base)
                archive.writestr("config.ja.apk", ja_split)
            completed = subprocess.CompletedProcess([], 0, "config (en)\n", "")
            with mock.patch.object(
                apk_language, "_find_aapt", return_value="aapt"
            ), mock.patch.object(
                apk_language.subprocess, "run", return_value=completed
            ):
                result = apk_language.inspect_japanese_resources(container)
            self.assertIs(
                result.status, apk_language.JapaneseResourceStatus.ABSENT
            )


# ---------------------------------------------------------------- gates D4/D5/D9


class SplitMatchingTests(unittest.TestCase):
    def test_underscore_abi_and_density_forms_cover(self) -> None:
        self.assertTrue(apk_identity._split_covers_category("config.arm64_v8a", "abi"))
        self.assertTrue(apk_identity._split_covers_category("config.xxxhdpi", "density"))
        self.assertTrue(apk_identity._split_covers_category("config.en", "locale"))

    def test_locale_matcher_rejects_feature_foo(self) -> None:
        self.assertFalse(apk_identity._is_locale_split("feature.foo"))

    def test_locale_matcher_accepts_region_forms(self) -> None:
        self.assertTrue(apk_identity._is_locale_split("config.zh_rCN"))
        self.assertTrue(apk_identity._is_locale_split("config.zh-rCN"))
        self.assertTrue(apk_identity._is_locale_split("config.ja"))

    def test_container_identity_inherits_version_code(self) -> None:
        base = ApkIdentity("com.example", "1.0", None, split_name=None)
        split = ApkIdentity(
            "com.example", "1.0", "2508", split_name="config.arm64_v8a"
        )
        result = apk_identity._container_identity(
            Path("set.apks"), [(0, base), (1, split)], None
        )
        self.assertEqual(result.version_code, "2508")

    def test_container_identity_unreadable_manifest_fails_closed(self) -> None:
        base = ApkIdentity("com.example", "1.0", "1", split_name=None)
        with self.assertRaises(apk_identity.ApkIdentityError):
            apk_identity._container_identity(
                Path("set.apks"), [(0, base)], b"\x03\x00\x08\x00\x10"
            )


# ---------------------------------------------------------------- gate D6


class AbiPreservationTests(unittest.TestCase):
    def test_legacy_armeabi_baseline_abi_loss_is_detected(self) -> None:
        baseline = apk_validation.EntryProfile(
            dex_count=1,
            has_resources=True,
            abis=frozenset({"armeabi"}),
        )
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out.apk"
            output.write_bytes(
                _apk_bytes({"classes.dex": b"dex", "resources.arsc": b"table"})
            )
            with self.assertRaises(apk_validation.AbiMismatchError):
                apk_validation.validate_entries_preserved(
                    baseline, output, expected_abi="armeabi-v7a"
                )


# ---------------------------------------------------------------- bundle M1/M2/m-1/m-4


class BundleCacheHardeningTests(unittest.TestCase):
    def test_manifest_rejects_path_traversal(self) -> None:
        from src import patch_bundle_cache

        manifest = json.dumps(
            {
                "source": "src",
                "tag": "v1",
                "files": [
                    {"file": "../evil.jar", "sha256": "a" * 64, "size": 3}
                ],
            }
        )
        self.assertIsNone(
            patch_bundle_cache._parse_manifest(manifest.encode(), "src", "v1")
        )

    def test_manifest_rejects_duplicate_entries(self) -> None:
        from src import patch_bundle_cache

        entry = {"file": "a.jar", "sha256": "a" * 64, "size": 3}
        manifest = json.dumps(
            {"source": "src", "tag": "v1", "files": [entry, entry]}
        )
        self.assertIsNone(
            patch_bundle_cache._parse_manifest(manifest.encode(), "src", "v1")
        )

    def test_manifest_only_tag_does_not_shadow_complete_bundle(self) -> None:
        from src import patch_bundle_cache

        stdout = "\n".join(
            [
                "paresh--v9.9.9--cache-manifest.json",
                "paresh--v1.0.0--patches-1.0.0.mpp",
            ]
        )
        completed = subprocess.CompletedProcess([], 0, stdout, "")
        with mock.patch.object(
            patch_bundle_cache.subprocess, "run", return_value=completed
        ):
            tags = patch_bundle_cache.get_cached_bundle_tags("owner/repo")
        self.assertEqual(tags, {"paresh": "v1.0.0"})

    def test_tag_order_ignores_substring_prerelease(self) -> None:
        from src import patch_bundle_cache

        # "express" contains "pre" but is not a prerelease marker.
        self.assertGreater(
            patch_bundle_cache.tag_order_key("1.0-express"),
            patch_bundle_cache.tag_order_key("1.0-rc1"),
        )
        self.assertLess(
            patch_bundle_cache.tag_order_key("1.2"),
            patch_bundle_cache.tag_order_key("1.2.1"),
        )
        self.assertLess(
            patch_bundle_cache.tag_order_key("1.2.0"),
            patch_bundle_cache.tag_order_key("1.2.1"),
        )

    def test_install_sweeps_stale_cache_files(self) -> None:
        from src import patch_bundle_cache

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source_dir = root / "stage"
            source_dir.mkdir()
            _raw = io.BytesIO()
            with zipfile.ZipFile(_raw, "w") as _archive:
                _archive.writestr("Tool.class", b"jar-bytes")
            payload = _raw.getvalue()
            (source_dir / "tool.jar").write_bytes(payload)
            manifest = {
                "source": "src",
                "tag": "v1",
                "files": [
                    {
                        "file": "tool.jar",
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "size": len(payload),
                    }
                ],
            }
            (source_dir / "cache-manifest.json").write_text(json.dumps(manifest))
            dest = root / "dest"
            dest.mkdir()
            (dest / "stale.jar").write_bytes(b"old")
            staged = {
                "tool.jar": source_dir / "tool.jar",
                "cache-manifest.json": source_dir / "cache-manifest.json",
            }
            patch_bundle_cache._verify_and_install(staged, "src", "v1", dest)
            self.assertEqual((dest / "tool.jar").read_bytes(), payload)
            self.assertFalse((dest / "stale.jar").exists())


# ---------------------------------------------------------------- VT D5/D6


class VirusTotalReportValidationTests(unittest.TestCase):
    def test_derive_verdict_unknown_when_failures_dominate(self) -> None:
        from scripts.virustotal_report import derive_verdict

        engines = {f"e{i}": {} for i in range(10)}
        self.assertEqual(
            derive_verdict(
                malicious=0,
                suspicious=0,
                harmless=0,
                undetected=0,
                engines=engines,
                failure=60,
                timeout=0,
            ),
            "unknown",
        )

    def _entry(self, **overrides) -> dict:
        entry = {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 1,
            "undetected": 60,
            "timeout": 0,
            "failure": 0,
            "unsupported": 0,
            "size": 10,
            "engines": {"e": {"category": "harmless"}},
            "method": "sha256",
            "last_analysis_date": int(time.time()),
        }
        entry.update(overrides)
        return entry

    def test_parse_cache_entry_rejects_list_engines(self) -> None:
        from scripts.virustotal_report import parse_cache_entry

        entry = self._entry(engines=["not", "a", "dict"])
        self.assertIsNone(
            parse_cache_entry(
                "a" * 64, entry, now=time.time(), max_age_seconds=86400
            )
        )

    def test_parse_cache_entry_rejects_future_dates(self) -> None:
        from scripts.virustotal_report import parse_cache_entry

        entry = self._entry(last_analysis_date=int(time.time()) + 100_000)
        self.assertIsNone(
            parse_cache_entry(
                "a" * 64, entry, now=time.time(), max_age_seconds=86400
            )
        )


# ---------------------------------------------------------------- VT B-04


class BaseGateHashBindingTests(unittest.TestCase):
    def _payload(self, sha: str) -> dict:
        return {
            "results": [
                {
                    "file": "app-source-arm64-v8a.apk",
                    "sha256": sha,
                    "malicious": 5,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 60,
                    "timeout": 0,
                    "failure": 0,
                    "unsupported": 0,
                    "size": 10,
                    "engines": {"e": {"category": "malicious"}},
                    "method": "sha256",
                    "last_analysis_date": int(time.time()),
                }
            ],
            "failures": [],
        }

    def test_hash_mismatch_withholds_pair(self) -> None:
        from scripts.virustotal_gate import compute_exclusions

        pairs = [("app", "source")]
        expected_files = {("app", "source"): ["app-source-arm64-v8a.apk"]}
        # The scan entry's hash is NOT the downloaded file's hash:
        # the unsafe verdict belongs to different bytes and must not
        # exclude — instead the pair is withheld as unverified.
        exclusions = compute_exclusions(
            self._payload("b" * 64),
            pairs,
            expected_files=expected_files,
            expected_hashes={
                ("app", "source"): {"app-source-arm64-v8a.apk": "a" * 64}
            },
        )
        self.assertEqual(len(exclusions), 1)
        self.assertIn("SHA-256", exclusions[0].reason)

    def test_hash_match_allows_verdict_attribution(self) -> None:
        from scripts.virustotal_gate import compute_exclusions

        pairs = [("app", "source")]
        expected_files = {("app", "source"): ["app-source-arm64-v8a.apk"]}
        exclusions = compute_exclusions(
            self._payload("a" * 64),
            pairs,
            expected_files=expected_files,
            expected_hashes={
                ("app", "source"): {"app-source-arm64-v8a.apk": "a" * 64}
            },
        )
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "malicious")


# ---------------------------------------------------------------- VT D1


class ScanExitContractTests(unittest.TestCase):
    def test_no_fail_on_failure_does_not_disable_unsafe_check(self) -> None:
        from scripts import scan_virustotal
        from scripts.virustotal_report import ScanResult

        unsafe = ScanResult(
            file="app.apk",
            sha256="a" * 64,
            size=3,
            analysis_id="",
            malicious=4,
            suspicious=0,
            harmless=0,
            undetected=60,
            timeout=0,
            failure=0,
            unsupported=0,
            verdict="unsafe",
            method="sha256",
            engines={},
            permalink="",
            last_analysis_date=int(time.time()),
            reanalyzed=False,
        )
        fake_client = SimpleNamespace(telemetry_snapshot=lambda: {})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scan_dir = root / "apks"
            scan_dir.mkdir()
            (scan_dir / "app.apk").write_bytes(b"apk")
            argv = [
                "scan_virustotal",
                "--directory",
                str(scan_dir),
                "--cache",
                str(root / "cache.json"),
                "--markdown",
                str(root / "report.md"),
                "--json",
                str(root / "report.json"),
                "--no-fail-on-failure",
            ]
            with mock.patch.dict(
                os.environ, {"VIRUSTOTAL_API_KEY": "test-key"}
            ), mock.patch.object(
                scan_virustotal, "_client", lambda *a, **k: fake_client
            ), mock.patch.object(
                scan_virustotal,
                "_scan_all",
                lambda *a, **k: ([unsafe], ["other.apk: scan failed"]),
            ), mock.patch.object(sys, "argv", argv):
                self.assertEqual(scan_virustotal.main(), 1)


# ---------------------------------------------------------------- create_release B-06/m-5


class FinalScanProvenanceTests(unittest.TestCase):
    def test_unrecognised_final_vt_scan_value_raises(self) -> None:
        from scripts import create_release

        with tempfile.TemporaryDirectory() as directory:
            env_path = Path(directory) / "github_output"
            env_path.write_text("")
            with mock.patch.dict(
                os.environ,
                {
                    "FINAL_VT_SCAN": "sometimes",
                    "GITHUB_OUTPUT": str(env_path),
                },
                clear=False,
            ):
                with self.assertRaises(RuntimeError):
                    create_release._final_scan_enabled()

    def test_missing_provenance_withholds_all_when_scan_enabled(self) -> None:
        from scripts import create_release, draft_release
        from scripts.virustotal_gate import FinalReportError

        tag = "2026.12.09.0000"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report_path = root / "virustotal_final_results.json"
            report_path.write_text(json.dumps({"results": [], "failures": []}))

            def fake_download(_t, _repo, _name, dest) -> None:
                Path(dest).write_bytes(report_path.read_bytes())

            cwd = os.getcwd()
            os.chdir(root)
            try:
                with mock.patch.object(
                    draft_release,
                    "list_asset_names",
                    lambda _t, _r: ["virustotal_final_results.json"],
                ), mock.patch.object(
                    draft_release, "download_asset", fake_download
                ):
                    payload = create_release._load_final_scan(
                        tag, "owner/repo", scan_enabled=True
                    )
                    self.assertEqual(payload["results"], [])
                    self.assertTrue(payload["failures"])
            finally:
                os.chdir(cwd)


# ---------------------------------------------------------------- finalization M-1 + tag guard m-3


class CheckReleaseAssetsTests(unittest.TestCase):
    def _run_main(self, root: Path, matrix: list) -> int:
        from scripts import check_release_assets

        output = root / "github_output.txt"
        output.write_text("")
        env = {
            "GITHUB_OUTPUT": str(output),
            "EXPECTED_MATRIX": json.dumps(matrix),
        }
        cwd = os.getcwd()
        os.chdir(root)
        try:
            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
                check_release_assets, "subprocess"
            ):
                os.environ.pop("RELEASE_TAG", None)
                os.environ.pop("GITHUB_REPOSITORY", None)
                return check_release_assets.main()
        finally:
            os.chdir(cwd)

    def _good_pair(self, root: Path) -> None:
        (root / "release-apks").mkdir(exist_ok=True)
        (root / "release-apks" / "good.apk").write_bytes(b"apk")
        results = root / "build-results"
        results.mkdir(exist_ok=True)
        (results / "good-source-build.json").write_text(
            json.dumps(
                {
                    "app_name": "good",
                    "source": "source",
                    "status": "success",
                    "output_apks": ["good.apk"],
                }
            )
        )

    def test_download_failed_pair_counts_as_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._good_pair(root)
            downloads = root / "download-results"
            downloads.mkdir()
            (downloads / "bad-source-download.txt").write_text(
                "app=bad\nsource=source\nstatus=failed\n"
                "category=DOWNLOAD_EXHAUSTED\n"
            )
            matrix = [
                {"app_name": "good", "source": "source"},
                {"app_name": "bad", "source": "source"},
            ]
            self.assertEqual(self._run_main(root, matrix), 0)

    def test_unrecorded_pair_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._good_pair(root)
            matrix = [
                {"app_name": "good", "source": "source"},
                {"app_name": "ghost", "source": "source"},
            ]
            self.assertEqual(self._run_main(root, matrix), 0)


class GenerateReleaseTagGuardTests(unittest.TestCase):
    def test_malformed_matrix_fails_loudly(self) -> None:
        from scripts import generate_release_tag

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            output.write_text("")
            with mock.patch.dict(
                os.environ,
                {
                    "GITHUB_OUTPUT": str(output),
                    "EXPECTED_MATRIX": "not-json",
                },
            ):
                self.assertEqual(generate_release_tag.main(), 1)


# ---------------------------------------------------------------- draft B-06


class DraftAdoptionTests(unittest.TestCase):
    def test_unstamped_draft_is_refused_for_run_owner(self) -> None:
        from scripts import draft_release

        info = {"isDraft": True, "body": "an old body without stamps"}
        with mock.patch.object(
            draft_release, "release_info", return_value=info
        ), mock.patch.object(draft_release, "_draft_body", return_value=""):
            with self.assertRaisesRegex(RuntimeError, "no Morphe-Run-Id"):
                draft_release.ensure_draft(
                    "2026.12.09.0000",
                    "owner/repo",
                    title="transfer draft",
                    run_owner="12345",
                )


# ---------------------------------------------------------------- version order M-3/m-1/m-2 + B-03


class VersionOrderKeyTests(unittest.TestCase):
    def test_non_numeric_leading_uses_digit_runs(self) -> None:
        from scripts.save_successful_state import _version_order_key

        self.assertGreater(
            _version_order_key("build-1031-bundle-play"),
            _version_order_key("21.13.164"),
        )

    def test_substring_decorations_are_not_prerelease(self) -> None:
        from scripts.save_successful_state import _version_order_key

        # Not prereleases: both must outrank a real prerelease of the
        # same core (pre-fix, "rc" in "archive" / "pre" in "premium"
        # put them in the prerelease class, below the rc itself).
        self.assertGreater(
            _version_order_key("1.0.0-archive"), _version_order_key("1.0.0-rc1")
        )
        self.assertGreater(
            _version_order_key("1.0.0-premium"), _version_order_key("1.0.0-rc1")
        )

    def test_build_metadata_digits_do_not_outrank_release(self) -> None:
        from scripts.save_successful_state import _version_order_key

        self.assertFalse(
            _version_order_key("1.2.3+456") > _version_order_key("1.2.3")
        )

    def test_equal_cores_with_padding(self) -> None:
        from scripts.save_successful_state import _version_order_key

        self.assertLess(_version_order_key("1.2"), _version_order_key("1.2.1"))
        self.assertLess(_version_order_key("1.2.0"), _version_order_key("1.2.1"))
        self.assertGreater(
            _version_order_key("1.2.0"), _version_order_key("1.1.9")
        )


class ConcurrentStateMergeTests(unittest.TestCase):
    def test_apk_key_keeps_newer_remote_value(self) -> None:
        from scripts.save_successful_state import _merge_concurrent_state

        baseline = {"apk_foo": "1.0"}
        desired = {"apk_foo": "1.1"}
        fresh = {"apk_foo": "1.2"}
        merged = _merge_concurrent_state(baseline, desired, fresh)
        self.assertEqual(merged["apk_foo"], "1.2")

    def test_apk_key_keeps_newer_local_value(self) -> None:
        from scripts.save_successful_state import _merge_concurrent_state

        baseline = {"apk_foo": "1.0"}
        desired = {"apk_foo": "1.3"}
        fresh = {"apk_foo": "1.2"}
        merged = _merge_concurrent_state(baseline, desired, fresh)
        self.assertEqual(merged["apk_foo"], "1.3")


# ---------------------------------------------------------------- M-3 / M-5 / paresh M4


class ThreadingAndPinsTests(unittest.TestCase):
    def test_download_current_forwards_signer_pin(self) -> None:
        from src import aurora_play

        with mock.patch.object(
            aurora_play, "download_candidate", return_value=Path("x.apk")
        ) as patched:
            aurora_play.download_current(
                "com.example",
                Path("."),
                expected_signing_cert_sha256="ab" * 32,
            )
        self.assertEqual(
            patched.call_args.kwargs["expected_signing_cert_sha256"],
            "ab" * 32,
        )

    def test_pin_lookup_propagates_broken_manifest(self) -> None:
        from scripts import morphe_toolchain_fallback
        from src import tool_manifest

        with mock.patch.object(
            tool_manifest,
            "tool_for_repo",
            side_effect=tool_manifest.ToolManifestError("bad manifest"),
        ):
            with self.assertRaises(tool_manifest.ToolManifestError):
                morphe_toolchain_fallback._pin_for_repository("user/repo")

    def test_paresh_pin_bootstrapped(self) -> None:
        from src import tool_manifest

        pin = tool_manifest.tool_for_repo("Paresh-Maheshwari", "paresh-patches")
        self.assertIsNotNone(pin)
        assert pin is not None
        downloaded = Path.home() / "workspace" / "paresh-pin" / "dl1.mpp"
        if downloaded.is_file():
            digest = hashlib.sha256(downloaded.read_bytes()).hexdigest()
            self.assertEqual(pin.assets["patches-1.20.1.mpp"].sha256, digest)


class ExistingAssetMatchesTests(unittest.TestCase):
    def test_api_digest_match_avoids_download(self) -> None:
        from scripts import update_patch_bundle_cache

        with tempfile.TemporaryDirectory() as directory:
            payload = b"bundle-bytes"
            local = Path(directory) / "patches.mpp"
            local.write_bytes(payload)
            asset = SimpleNamespace(
                digest="sha256:" + hashlib.sha256(payload).hexdigest(),
                url="https://api.github.com/repos/o/r/releases/assets/1",
                browser_download_url="https://invalid.invalid/never",
                name="patches.mpp",
            )
            self.assertIs(
                update_patch_bundle_cache._existing_asset_matches(
                    asset, local, "token"
                ),
                True,
            )


# ---------------------------------------------------------------- run_process M-2


class RunProcessGroupKillTests(unittest.TestCase):
    def test_timeout_kills_grandchildren(self) -> None:
        from src import utils

        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "grandchild.pid"
            script = (
                "import subprocess, sys, pathlib;"
                "p = subprocess.Popen(['sleep', '30']);"
                f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid));"
                "import time; time.sleep(30)"
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                utils.run_process(
                    [sys.executable, "-c", script], timeout=1, capture=True
                )
            pid = int(pid_file.read_text())
            try:
                # A killed grandchild may linger as a zombie until
                # the reaper runs; poll briefly, zombie/gone = dead.
                for _ in range(30):
                    try:
                        stat = Path(f"/proc/{pid}/stat").read_text()
                        state = stat.rsplit(")", 1)[1].split()[0]
                        if state in ("Z", "X"):
                            break
                    except OSError:
                        break
                    time.sleep(0.1)
                else:
                    self.fail(f"grandchild {pid} survived the group kill")
            finally:
                try:
                    os.kill(pid, 9)
                except (ProcessLookupError, PermissionError):
                    pass


# ---------------------------------------------------------------- merge provenance D4


class MergeProvenanceTests(unittest.TestCase):
    def test_consensus_provenance_is_carried(self) -> None:
        from scripts import merge_virustotal_reports

        provenance = {
            "run_id": "42",
            "run_attempt": "1",
            "release_tag": "2026.12.09.0000",
        }
        chunk = {"results": [], "failures": [], "provenance": provenance}
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "chunk.json").write_text(json.dumps(chunk))
            self.assertEqual(
                merge_virustotal_reports.load_chunk_provenance(Path(directory)),
                provenance,
            )


if __name__ == "__main__":
    unittest.main()
