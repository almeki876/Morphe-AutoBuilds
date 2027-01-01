"""Base-APK VirusTotal gate at create_release (final scan abolished).

Owner decision 2026-12-11: patched APKs are not VirusTotal-inspected
(re-signing triggers generic repack detections); only the base APK
gate decides publication.  These tests pin:

* base-clean pairs publish with no final-scan report anywhere;
* a stale legacy final-scan report left on the draft is deleted by
  reconcile, never published, and never withholds a pair;
* the published notes state the inspection scope;
* ``scan_virustotal --no-fail-on-unsafe`` exits 0 with unsafe results
  while the default still exits 1 (and 2 on scan failures).

All gh/draft interaction is mocked; no network, no real ``gh``.
"""

import contextlib
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import create_release, scan_virustotal, virustotal_gate
from scripts.virustotal import ScanResult


def _scan_item(filename, *, malicious=0, suspicious=0, verdict="clean", sha=None):
    return {
        "file": filename,
        "sha256": sha or "a" * 64,
        "size": 1234,
        "analysis_id": "analysis-id",
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": 60,
        "undetected": 10,
        "timeout": 0,
        "failure": 0,
        "unsupported": 0,
        "verdict": verdict,
        "method": "uploaded",
        "engines": {},
        "permalink": f"https://www.virustotal.com/gui/file/{sha or 'a' * 64}",
        "last_analysis_date": int(time.time()) - 60,
        "reanalyzed": False,
    }


def _apk_bytes(name: str) -> bytes:
    """Distinct deterministic bytes per final APK (C5-02 fixtures).

    Distinct content per APK so digest verification sees real bytes.
    """
    return f"final-apk-bytes:{name}".encode()


def _content_sha(name: str) -> str:
    return hashlib.sha256(_apk_bytes(name)).hexdigest()


def _base_payload() -> dict:
    """Both pairs clean at the base scan."""
    return {
        "results": [
            _scan_item("youtube-morphe-arm64-v8a.apk", sha="a" * 64),
            _scan_item("gboard-jason-arm64-v8a.apk", sha="b" * 64),
        ],
        "failures": [],
        # HQ2 #5: complete provenance, as production merge emits.
        "provenance": {
            # Match the ambient run: on a workflow rerun
            # GITHUB_RUN_ATTEMPT is 2+, and a fixture pinned to
            # attempt 1 trips the gate's fail-closed provenance
            # check, withholding every pair (2026-12-12).
            "run_id": os.environ.get("GITHUB_RUN_ID") or "1",
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT") or "1",
            "release_tag": "2026-test",
            "scan_started_at": int(time.time()) - 3600,
        },
    }


def _fixture(root: Path) -> dict[str, Path]:
    artifact_root = root / "all-apks"
    release_dir = root / "release-apks"
    report_root = root / "build-results"
    for app, source, apk_name in (
        ("youtube", "morphe", "YouTube.apk"),
        ("gboard", "jason", "Gboard.apk"),
    ):
        artifact = artifact_root / f"apk-{app}-{source}"
        artifact.mkdir(parents=True)
        (artifact / apk_name).write_bytes(_apk_bytes(apk_name))
        release_dir.mkdir(parents=True, exist_ok=True)
        (release_dir / apk_name).write_bytes(_apk_bytes(apk_name))
        report_root.mkdir(parents=True, exist_ok=True)
        (report_root / f"{app}-{source}.json").write_text(
            json.dumps(
                {"app_name": app, "source": source, "status": "success"}
            ),
            encoding="utf-8",
        )
    vt_report = root / "virustotal_base_results.json"
    vt_report.write_text(json.dumps(_base_payload()), encoding="utf-8")
    # HQ2 #6: production base-input manifests with sha256.
    base_inputs = root / "base-apk-inputs"
    for app, source, sha in (
        ("youtube", "morphe", "a" * 64),
        ("gboard", "jason", "b" * 64),
    ):
        sub = base_inputs / f"{app}-{source}"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / "manifest.json").write_text(
            json.dumps(
                {
                    "app_name": app,
                    "source": source,
                    "path": f"{app}-{source}-arm64-v8a.apk",
                    "sha256": sha,
                }
            ),
            encoding="utf-8",
        )
    notes = root / "release_notes.md"
    notes.write_text("notes", encoding="utf-8")
    return {
        "artifact_root": artifact_root,
        "release_dir": release_dir,
        "report_root": report_root,
        "vt_report": vt_report,
        "base_inputs": base_inputs,
        "notes": notes,
        "cache": root / "virustotal-cache-v1.json",
        "exclusions": root / "virustotal_exclusions.json",
        "sha256sums": root / "SHA256SUMS.txt",
    }


class _DraftHarness:
    """Fake draft-release backend: build jobs already uploaded every APK."""

    def __init__(self, *, stale_final_report: bool = False) -> None:
        self.remote = {
            "YouTube.apk", "Gboard.apk",
            "virustotal_base_results.json",
            "virustotal_base_results.md",
        }
        if stale_final_report:
            self.remote |= {
                "virustotal_final_results.json",
                "virustotal_final_results.md",
            }

    def release_info(self, _tag, _repo, **_kwargs):
        return {
            "isDraft": True,
            "assets": [{"name": name} for name in sorted(self.remote)],
        }

    def list_asset_names(self, _tag, _repo, **_kwargs):
        return sorted(self.remote)

    def download_asset(self, _tag, _repo, name, destination):
        raise AssertionError(f"unexpected download of {name}")

    def delete_asset(self, _tag, _repo, name):
        self.remote.discard(name)
        return True

    def delete_assets(self, _tag, _repo, names):
        for name in names:
            self.remote.discard(name)
        return list(names)

    def upload_asset(self, _tag, _repo, path):
        self.remote.add(Path(path).name)
        return Path(path).name


class CreateReleaseBaseGateTests(unittest.TestCase):
    """End-to-end create_release runs through the base gate only."""

    def _patched(self, root: Path, harness: _DraftHarness):
        """Patch create_release onto the fixture; returns (paths, mocks, stack).

        The caller runs create_release inside the stack so error paths
        can still assert on the mocks.
        """
        paths = _fixture(root)
        stack = contextlib.ExitStack()
        stack.enter_context(
            mock.patch.object(create_release, "RELEASE_DIR", paths["release_dir"])
        )
        stack.enter_context(
            mock.patch.object(create_release, "VT_REPORT", paths["vt_report"])
        )
        stack.enter_context(
            mock.patch.object(create_release, "VT_CACHE", paths["cache"])
        )
        stack.enter_context(
            mock.patch.object(
                create_release, "ARTIFACT_ROOT", paths["artifact_root"]
            )
        )
        stack.enter_context(
            mock.patch.object(create_release, "REPORT_ROOT", paths["report_root"])
        )
        stack.enter_context(
            mock.patch.object(
                create_release, "BASE_INPUTS_DIR", paths["base_inputs"]
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release, "EXCLUSIONS_PATH", paths["exclusions"]
            )
        )
        stack.enter_context(
            mock.patch.object(create_release, "RELEASE_NOTES", paths["notes"])
        )
        stack.enter_context(
            mock.patch.object(create_release, "SHA256SUMS", paths["sha256sums"])
        )
        stack.enter_context(
            mock.patch.object(
                create_release,
                "export_cache",
                side_effect=lambda _report, output: output.write_text(
                    "{}\n", encoding="utf-8"
                )
                or 1,
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release,
                "release_info",
                side_effect=harness.release_info,
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release,
                "list_asset_names",
                side_effect=harness.list_asset_names,
            )
        )
        by_name = {
            path.name: path
            for path in paths.values()
            if isinstance(path, Path)
        }
        # HQ-H-32: the pre-publish digest verification re-reads
        # stored APK digests, so the fake backend must report the
        # local APKs' digests too.
        for apk in paths["release_dir"].glob("*.apk"):
            by_name[apk.name] = apk
        # B-4: the gates write inspection evidence in the cwd and
        # create_release uploads it; the fake backend reports its
        # real digest like the other integrity assets.
        by_name["virustotal_inspections.json"] = Path(
            "virustotal_inspections.json"
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                side_effect=lambda _tag, _repo, **_k: [
                    (
                        name,
                        "sha256:"
                        + hashlib.sha256(by_name[name].read_bytes()).hexdigest()
                        if name in by_name and by_name[name].is_file()
                        else None,
                    )
                    for name in sorted(harness.remote)
                ],
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release,
                "download_asset",
                side_effect=harness.download_asset,
            )
        )
        delete = mock.Mock(side_effect=harness.delete_asset)
        delete_many = mock.Mock(side_effect=harness.delete_assets)
        upload = mock.Mock(side_effect=harness.upload_asset)
        publish = mock.Mock()
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release, "delete_asset", delete
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release, "delete_assets", delete_many
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release, "upload_asset", upload
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release, "upload_assets",
                side_effect=lambda t, r, items: [
                    upload(t, r, p) or (n or p.name) for p, n in items
                ],
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release,
                "remove_transfer_assets",
                return_value=[],
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release,
                "remove_incomplete_assets",
                return_value=[],
            )
        )
        stack.enter_context(
            mock.patch.object(
                create_release.draft_release, "publish_draft", publish
            )
        )
        stack.enter_context(mock.patch.object(create_release, "run"))
        return paths, {
            "delete": delete, "delete_many": delete_many,
            "upload": upload, "publish": publish,
        }, stack

    def _finalize(self, root: Path, harness: _DraftHarness):
        paths, mocks, stack = self._patched(root, harness)
        try:
            create_release.create_release("2026-test", "owner/repo")
        finally:
            stack.close()
        return paths, mocks

    def test_base_clean_pairs_publish_without_final_scan(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness()
            paths, mocks = self._finalize(root, harness)

            mocks["publish"].assert_called_once()
            self.assertIn("YouTube.apk", harness.remote)
            self.assertIn("Gboard.apk", harness.remote)
            self.assertNotIn("virustotal_final_results.json", harness.remote)
            recorded = virustotal_gate.load_exclusions(paths["exclusions"])
            self.assertEqual(recorded, [])
            notes = paths["notes"].read_text(encoding="utf-8")
            self.assertIn("patched APKs are not re-inspected", notes)

    def test_stale_final_report_is_deleted_not_published(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness(stale_final_report=True)
            paths, mocks = self._finalize(root, harness)

            mocks["publish"].assert_called_once()
            self.assertNotIn("virustotal_final_results.json", harness.remote)
            self.assertNotIn("virustotal_final_results.md", harness.remote)
            self.assertIn("YouTube.apk", harness.remote)
            self.assertIn("Gboard.apk", harness.remote)
            recorded = virustotal_gate.load_exclusions(paths["exclusions"])
            self.assertEqual(recorded, [])

    def test_allowed_extras_exclude_final_report(self) -> None:
        allowed = create_release._allowed_extra_assets(
            "2026-test", cache_count=0
        )
        self.assertNotIn("virustotal_final_results.json", allowed)
        self.assertNotIn("virustotal_final_results.md", allowed)


def _scan_result(*, filename, malicious=0, verdict="clean"):
    return ScanResult(
        file=filename,
        sha256="a" * 64,
        size=10,
        analysis_id="analysis-id",
        malicious=malicious,
        suspicious=0,
        harmless=60,
        undetected=10,
        timeout=0,
        failure=0,
        unsupported=0,
        verdict=verdict,
        method="uploaded",
        engines={},
        permalink="https://www.virustotal.com/gui/file/" + "a" * 64,
        last_analysis_date=int(time.time()) - 60,
        reanalyzed=False,
    )


class ScanFailOnUnsafeTests(unittest.TestCase):
    def _run_main(self, directory, *, extra_args, results, failures):
        base = Path(directory) / "base-apks"
        base.mkdir()
        (base / "App.apk").write_bytes(b"apk")
        argv = [
            "scan_virustotal",
            "--directory",
            str(base),
            "--json",
            str(Path(directory) / "out.json"),
            "--markdown",
            str(Path(directory) / "out.md"),
            "--cache",
            str(Path(directory) / "cache.json"),
        ] + extra_args
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.dict(
                os.environ,
                {
                    "VIRUSTOTAL_API_KEY": "test-key",
                    "GITHUB_STEP_SUMMARY": "",
                },
            ),
            mock.patch.object(
                scan_virustotal, "_load_cache", return_value={}
            ),
            mock.patch.object(
                scan_virustotal, "_restore_release_cache", return_value=0
            ),
            mock.patch.object(
                scan_virustotal,
                "_scan_all",
                return_value=(results, failures),
            ),
        ):
            return scan_virustotal.main()

    def test_default_flag_exits_1_on_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code = self._run_main(
                directory,
                extra_args=[],
                results=[
                    _scan_result(
                        filename="App.apk", malicious=3, verdict="malicious"
                    )
                ],
                failures=[],
            )
            self.assertEqual(code, 1)

    def test_no_fail_on_unsafe_exits_0_on_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code = self._run_main(
                directory,
                extra_args=["--no-fail-on-unsafe"],
                results=[
                    _scan_result(
                        filename="App.apk", malicious=3, verdict="malicious"
                    )
                ],
                failures=[],
            )
            self.assertEqual(code, 0)
            # The full reports are still written for the gate to read.
            report = json.loads(
                (Path(directory) / "out.json").read_text(encoding="utf-8")
            )
            self.assertEqual(len(report["results"]), 1)
            self.assertEqual(report["results"][0]["verdict"], "malicious")
            self.assertTrue((Path(directory) / "out.md").is_file())

    def test_default_flag_exits_2_on_scan_failures(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code = self._run_main(
                directory,
                extra_args=[],
                results=[],
                failures=["App.apk: analysis timed out"],
            )
            self.assertEqual(code, 2)

    def test_no_fail_on_unsafe_still_exits_2_on_scan_failures(self) -> None:
        # C5-04: --no-fail-on-unsafe softens unsafe VERDICTS only.
        # Scan failures exit 2 unless --no-fail-on-failure is also
        # given — a VirusTotal outage must not turn the job green.
        with tempfile.TemporaryDirectory() as directory:
            code = self._run_main(
                directory,
                extra_args=["--no-fail-on-unsafe"],
                results=[],
                failures=["App.apk: analysis timed out"],
            )
            self.assertEqual(code, 2)
            report = json.loads(
                (Path(directory) / "out.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                report["failures"], ["App.apk: analysis timed out"]
            )

    def test_no_fail_on_failure_exits_0_on_scan_failures(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code = self._run_main(
                directory,
                extra_args=["--no-fail-on-unsafe", "--no-fail-on-failure"],
                results=[],
                failures=["App.apk: analysis timed out"],
            )
            self.assertEqual(code, 0)

    def test_missing_api_key_still_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "base-apks"
            base.mkdir()
            (base / "App.apk").write_bytes(b"apk")
            env = {
                key: value
                for key, value in os.environ.items()
                if key != "VIRUSTOTAL_API_KEY"
            }
            env["GITHUB_STEP_SUMMARY"] = ""
            argv = [
                "scan_virustotal",
                "--directory",
                str(base),
                "--no-fail-on-unsafe",
            ]
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.dict(os.environ, env, clear=True),
            ):
                self.assertEqual(scan_virustotal.main(), 2)

    def test_parse_args_default_is_fail_on_unsafe(self) -> None:
        with mock.patch.object(sys, "argv", ["scan_virustotal"]):
            self.assertIs(scan_virustotal.parse_args().fail_on_unsafe, True)
        with mock.patch.object(
            sys, "argv", ["scan_virustotal", "--no-fail-on-unsafe"]
        ):
            self.assertIs(
                scan_virustotal.parse_args().fail_on_unsafe, False
            )

    def test_parse_args_default_is_fail_on_failure(self) -> None:
        with mock.patch.object(sys, "argv", ["scan_virustotal"]):
            self.assertIs(scan_virustotal.parse_args().fail_on_failure, True)
        with mock.patch.object(
            sys, "argv", ["scan_virustotal", "--no-fail-on-failure"]
        ):
            self.assertIs(
                scan_virustotal.parse_args().fail_on_failure, False
            )


if __name__ == "__main__":
    unittest.main()
