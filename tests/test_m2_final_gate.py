"""M2-A: final-scan per-pair gate (AO2-01 + AO2-X-02).

The scan-final-apks job uploads ``virustotal_final_results.json/.md``
to the draft, but before this change nothing consumed the JSON: G2's
R-A1 publish check rejected the two files as unexpected assets
(AO2-01), and once that was fixed a malicious final APK would have
published with only a report attached (AO2-X-02).  These tests pin
the remediation:

* the post-scan draft listing passes ``verify_ready_to_publish``
  (AO2-01 regression);
* the final gate withholds a pair whose final APK is malicious, a
  pair with no final-scan entry, and a pair whose scan failed — and
  the withheld APK is deleted from the draft, never published;
* with the scan disabled (no final-results asset on the draft) the
  base-clean pairs publish;
* a corrupt final report raises before any deletion;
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
        "method": "hash lookup",
        "engines": {},
        "permalink": f"https://www.virustotal.com/gui/file/{sha or 'a' * 64}",
        "last_analysis_date": 1700000000,
        "reanalyzed": False,
    }


def _apk_bytes(name: str) -> bytes:
    """Distinct deterministic bytes per final APK (C5-02 fixtures).

    The final gate attributes scan results by SHA-256 of the actual
    bytes, so the fixture must write real, distinct content and the
    payloads must carry the matching digests.
    """
    return f"final-apk-bytes:{name}".encode()


def _content_sha(name: str) -> str:
    return hashlib.sha256(_apk_bytes(name)).hexdigest()


def _base_payload() -> dict:
    """Both pairs clean at the base scan, so only the final gate can bite."""
    return {
        "results": [
            _scan_item("youtube-morphe-arm64-v8a.apk", sha="a" * 64),
            _scan_item("gboard-jason-arm64-v8a.apk", sha="b" * 64),
        ],
        "failures": [],
        # HQ2 #5: complete provenance, as production merge emits.
        "provenance": {
            "run_id": "1",
            "run_attempt": "1",
            "release_tag": "2026-test",
        },
    }


def _final_payload(results, failures=None) -> dict:
    return {"results": results, "failures": failures or []}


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
        "final_report": root / "virustotal_final_results.json",
        "sha256sums": root / "SHA256SUMS.txt",
    }


class _DraftHarness:
    """Fake draft-release backend: build jobs already uploaded every APK."""

    def __init__(
        self,
        *,
        final_results_text: str | None = None,
        final_results_present: bool = True,
    ) -> None:
        # The consolidated base report joins the APKs: the workflow
        # uploads it to the draft before create-release runs.
        self.remote = {
            "YouTube.apk", "Gboard.apk",
            "virustotal_base_results.json",
            "virustotal_base_results.md",
        }
        if final_results_present:
            self.remote |= {
                "virustotal_final_results.json",
                "virustotal_final_results.md",
            }
        self.final_results_text = final_results_text

    def release_info(self, _tag, _repo, **_kwargs):
        return {
            "isDraft": True,
            "assets": [{"name": name} for name in sorted(self.remote)],
        }

    def list_asset_names(self, _tag, _repo, **_kwargs):
        return sorted(self.remote)

    def download_asset(self, _tag, _repo, name, destination):
        assert name == "virustotal_final_results.json"
        assert self.final_results_text is not None
        Path(destination).write_text(
            self.final_results_text, encoding="utf-8"
        )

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


class CreateReleaseFinalGateTests(unittest.TestCase):
    """End-to-end create_release runs through the final gate."""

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
            mock.patch.object(
                create_release, "VT_FINAL_REPORT", paths["final_report"]
            )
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

    def test_malicious_final_result_withholds_pair_and_deletes_apk(self) -> None:
        final = _final_payload(
            [
                _scan_item(
                    "YouTube.apk",
                    malicious=3,
                    verdict="malicious",
                    sha=_content_sha("YouTube.apk"),
                ),
                _scan_item("Gboard.apk", sha=_content_sha("Gboard.apk")),
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness(final_results_text=json.dumps(final))
            paths, mocks = self._finalize(root, harness)

            deleted = {call.args[2] for call in mocks["delete"].call_args_list} | {
                name
                for call in mocks["delete_many"].call_args_list
                for name in call.args[2]
            }
            self.assertIn("YouTube.apk", deleted)
            self.assertNotIn("Gboard.apk", deleted)
            uploaded = {call.args[2].name for call in mocks["upload"].call_args_list}
            self.assertNotIn("YouTube.apk", uploaded)
            # W2-40/HQ-H-32: Gboard's stored digest matches the
            # local bytes, so sync keeps it in place instead of
            # re-uploading (the old assertion pinned the wasteful
            # re-upload that digest-less fake records forced).
            self.assertNotIn("Gboard.apk", uploaded)
            mocks["publish"].assert_called_once()
            self.assertNotIn("YouTube.apk", harness.remote)
            self.assertIn("Gboard.apk", harness.remote)

            # The withheld APK is gone locally too, and its digest
            # never ships.
            self.assertFalse((paths["release_dir"] / "YouTube.apk").exists())
            sums = paths["sha256sums"].read_text(encoding="utf-8")
            self.assertNotIn("YouTube.apk", sums)
            self.assertIn("Gboard.apk", sums)

            # The single exclusions file records the final verdict.
            recorded = virustotal_gate.load_exclusions(paths["exclusions"])
            self.assertEqual(len(recorded), 1)
            self.assertEqual(recorded[0]["app_name"], "youtube")
            self.assertEqual(recorded[0]["verdict"], "malicious")
            self.assertEqual(recorded[0]["final_files"], ["YouTube.apk"])

    def test_pair_with_no_final_scan_entry_is_withheld(self) -> None:
        # Only Gboard was scanned; youtube has no final entry at all.
        final = _final_payload([_scan_item("Gboard.apk", sha=_content_sha("Gboard.apk"))])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness(final_results_text=json.dumps(final))
            paths, mocks = self._finalize(root, harness)

            deleted = {call.args[2] for call in mocks["delete"].call_args_list} | {
                name
                for call in mocks["delete_many"].call_args_list
                for name in call.args[2]
            }
            self.assertIn("YouTube.apk", deleted)
            self.assertNotIn("Gboard.apk", deleted)
            mocks["publish"].assert_called_once()
            recorded = virustotal_gate.load_exclusions(paths["exclusions"])
            self.assertEqual(len(recorded), 1)
            self.assertEqual(recorded[0]["app_name"], "youtube")
            self.assertEqual(recorded[0]["verdict"], "unknown")

    def test_scan_disabled_publishes_base_clean_pairs(self) -> None:
        # No final-results asset on the draft: the scan was disabled,
        # so the final gate is skipped and the base-clean pairs ship.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness(final_results_present=False)
            paths, mocks = self._finalize(root, harness)

            mocks["delete"].assert_not_called()
            uploaded = {call.args[2].name for call in mocks["upload"].call_args_list}
            # Digest-matched APKs are kept in place (W2-40), not
            # re-uploaded; both ship from the draft as-is.
            self.assertNotIn("YouTube.apk", uploaded)
            self.assertNotIn("Gboard.apk", uploaded)
            self.assertIn("YouTube.apk", harness.remote)
            self.assertIn("Gboard.apk", harness.remote)
            mocks["publish"].assert_called_once()
            recorded = virustotal_gate.load_exclusions(paths["exclusions"])
            self.assertEqual(recorded, [])

    # -- C5-05: the final scan must not be skippable silently --------

    def test_enabled_scan_with_missing_report_withholds_all(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness(final_results_present=False)
            paths, mocks, stack = self._patched(root, harness)
            try:
                with mock.patch.dict(os.environ, {"FINAL_VT_SCAN": "true"}):
                    # All withheld + nothing published = loud failure.
                    with self.assertRaises(RuntimeError):
                        create_release.create_release("2026-test", "owner/repo")
            finally:
                stack.close()
            mocks["publish"].assert_not_called()

    def test_disabled_scan_ignores_present_stale_report(self) -> None:
        final = _final_payload(
            [_scan_item("YouTube.apk", sha=_content_sha("YouTube.apk"))]
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness(final_results_text=json.dumps(final))
            paths, mocks, stack = self._patched(root, harness)
            try:
                with mock.patch.dict(os.environ, {"FINAL_VT_SCAN": "false"}):
                    create_release.create_release("2026-test", "owner/repo")
            finally:
                stack.close()
            mocks["publish"].assert_called_once()

    def test_disabled_scan_publishes_and_notes_the_disablement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness(final_results_present=False)
            with mock.patch.dict(os.environ, {"FINAL_VT_SCAN": "false"}):
                paths, mocks = self._finalize(root, harness)
            mocks["publish"].assert_called_once()
            notes = paths["notes"].read_text(encoding="utf-8")
            self.assertIn("disabled", notes)

    def test_provenance_tag_mismatch_withholds_all(self) -> None:
        final = _final_payload(
            [_scan_item("YouTube.apk", sha=_content_sha("YouTube.apk"))]
        )
        final["provenance"] = {"release_tag": "1999-other", "run_id": ""}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness(final_results_text=json.dumps(final))
            paths, mocks, stack = self._patched(root, harness)
            try:
                with self.assertRaises(RuntimeError):
                    create_release.create_release("2026-test", "owner/repo")
            finally:
                stack.close()
            mocks["publish"].assert_not_called()

    def test_corrupt_final_report_withholds_all(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _DraftHarness(final_results_text="{not json")
            paths, mocks, stack = self._patched(root, harness)
            try:
                with self.assertRaises(RuntimeError):
                    create_release.create_release("2026-test", "owner/repo")
            finally:
                stack.close()
            # Corrupt report = unscanned: every pair withheld,
            # nothing published, loud failure instead of green skip.
            mocks["publish"].assert_not_called()


class VerifyReadyToPublishFinalAssetsTests(unittest.TestCase):
    """AO2-01 regression: the post-scan draft listing must publish."""

    def test_post_scan_draft_listing_passes(self) -> None:
        names = [
            "YouTube.apk",
            "Gboard.apk",
            "virustotal-cache-v1.json",
            "SHA256SUMS.txt",
            "virustotal_base_results.json",
            "virustotal_base_results.md",
            "virustotal_final_results.json",
            "virustotal_final_results.md",
            "virustotal_exclusions.json",
        ]
        info = {
            "isDraft": True,
            "assets": [{"name": name} for name in names],
        }
        with (
            mock.patch.object(
                create_release.draft_release, "release_info", return_value=info
            ),
            mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                return_value=[(name, "") for name in names],
            ),
        ):
            # Before the fix this raised on the two final-results
            # files as unexpected non-APK assets.
            create_release.verify_ready_to_publish(
                "tag", "owner/repo", {"YouTube.apk", "Gboard.apk"}
            )


class ComputeFinalExclusionsTests(unittest.TestCase):
    def test_clean_pair_is_not_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = _fixture(Path(directory))
            payload = _final_payload(
                [
                    _scan_item("YouTube.apk", sha=_content_sha("YouTube.apk")),
                    _scan_item("Gboard.apk", sha=_content_sha("Gboard.apk")),
                ]
            )
            exclusions = virustotal_gate.compute_final_exclusions(
                payload,
                [("youtube", "morphe"), ("gboard", "jason")],
                artifact_root=paths["artifact_root"],
            )
            self.assertEqual(exclusions, [])

    def test_stored_verdict_is_not_trusted(self) -> None:
        # The stored string says clean but the counts say malicious:
        # the gate recomputes from counts and withholds.
        with tempfile.TemporaryDirectory() as directory:
            paths = _fixture(Path(directory))
            payload = _final_payload(
                [
                    _scan_item(
                        "YouTube.apk",
                        malicious=3,
                        verdict="clean",
                        sha=_content_sha("YouTube.apk"),
                    ),
                    _scan_item("Gboard.apk", sha=_content_sha("Gboard.apk")),
                ]
            )
            exclusions = virustotal_gate.compute_final_exclusions(
                payload,
                [("youtube", "morphe"), ("gboard", "jason")],
                artifact_root=paths["artifact_root"],
            )
            self.assertEqual(
                [(item.app_name, item.verdict) for item in exclusions],
                [("youtube", "malicious")],
            )

    def test_scan_failure_naming_pair_files_withholds(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = _fixture(Path(directory))
            payload = _final_payload(
                [_scan_item("Gboard.apk", sha=_content_sha("Gboard.apk"))],
                failures=["YouTube.apk: analysis timed out"],
            )
            exclusions = virustotal_gate.compute_final_exclusions(
                payload,
                [("youtube", "morphe"), ("gboard", "jason")],
                artifact_root=paths["artifact_root"],
            )
            self.assertEqual(len(exclusions), 1)
            self.assertEqual(exclusions[0].app_name, "youtube")
            self.assertEqual(exclusions[0].verdict, "unknown")
            self.assertEqual(
                exclusions[0].failures, ["YouTube.apk: analysis timed out"]
            )

    def test_failure_for_another_pair_does_not_exclude(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = _fixture(Path(directory))
            payload = _final_payload(
                [
                    _scan_item("YouTube.apk", sha=_content_sha("YouTube.apk")),
                    _scan_item("Gboard.apk", sha=_content_sha("Gboard.apk")),
                ],
                failures=["Twitch.apk: upload failed"],
            )
            exclusions = virustotal_gate.compute_final_exclusions(
                payload,
                [("youtube", "morphe"), ("gboard", "jason")],
                artifact_root=paths["artifact_root"],
            )
            self.assertEqual(exclusions, [])

    def test_pair_with_no_final_apk_in_tree_is_withheld(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = _fixture(Path(directory))
            payload = _final_payload(
                [
                    _scan_item("YouTube.apk", sha=_content_sha("YouTube.apk")),
                    _scan_item("Gboard.apk", sha=_content_sha("Gboard.apk")),
                ]
            )
            exclusions = virustotal_gate.compute_final_exclusions(
                payload,
                [("twitch", "morphe")],
                artifact_root=paths["artifact_root"],
            )
            self.assertEqual(len(exclusions), 1)
            self.assertEqual(exclusions[0].verdict, "unknown")

    # -- C5-02: attribution is by SHA-256, worst verdict wins --------

    def test_entry_with_wrong_sha_does_not_count(self) -> None:
        # A clean entry naming the file but carrying a different
        # hash (e.g. a same-name replacement) must not publish it.
        with tempfile.TemporaryDirectory() as directory:
            paths = _fixture(Path(directory))
            payload = _final_payload(
                [
                    _scan_item("YouTube.apk", sha="e" * 64),
                    _scan_item("Gboard.apk", sha=_content_sha("Gboard.apk")),
                ]
            )
            exclusions = virustotal_gate.compute_final_exclusions(
                payload,
                [("youtube", "morphe"), ("gboard", "jason")],
                artifact_root=paths["artifact_root"],
            )
            self.assertEqual(len(exclusions), 1)
            self.assertEqual(exclusions[0].app_name, "youtube")
            self.assertIn("SHA-256", exclusions[0].reason)

    def test_duplicate_entries_worst_verdict_wins(self) -> None:
        # Two hash-verified entries for one file: clean first,
        # malicious second.  First-entry-wins would publish it.
        with tempfile.TemporaryDirectory() as directory:
            paths = _fixture(Path(directory))
            payload = _final_payload(
                [
                    _scan_item("YouTube.apk", sha=_content_sha("YouTube.apk")),
                    _scan_item(
                        "YouTube.apk",
                        malicious=3,
                        verdict="malicious",
                        sha=_content_sha("YouTube.apk"),
                    ),
                    _scan_item("Gboard.apk", sha=_content_sha("Gboard.apk")),
                ]
            )
            exclusions = virustotal_gate.compute_final_exclusions(
                payload,
                [("youtube", "morphe"), ("gboard", "jason")],
                artifact_root=paths["artifact_root"],
            )
            self.assertEqual(
                [(item.app_name, item.verdict) for item in exclusions],
                [("youtube", "malicious")],
            )


class LoadFinalReportTests(unittest.TestCase):
    def test_corrupt_reports_raise(self) -> None:
        cases = [
            "{not json",
            "[1, 2]",
            json.dumps({"results": {}, "failures": []}),
            json.dumps({"results": [], "failures": {}}),
            json.dumps({"results": [{"sha256": "a" * 64}], "failures": []}),
            json.dumps({"results": [], "failures": [42]}),
        ]
        for text in cases:
            with self.subTest(text=text[:20]):
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "virustotal_final_results.json"
                    path.write_text(text, encoding="utf-8")
                    with self.assertRaises(virustotal_gate.FinalReportError):
                        virustotal_gate.load_final_report(path)

    def test_missing_report_raises(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(virustotal_gate.FinalReportError):
                virustotal_gate.load_final_report(
                    Path(directory) / "does-not-exist.json"
                )

    def test_valid_report_loads(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "virustotal_final_results.json"
            payload = _final_payload([_scan_item("YouTube.apk")])
            path.write_text(json.dumps(payload), encoding="utf-8")
            self.assertEqual(
                virustotal_gate.load_final_report(path), payload
            )


class MergeExclusionsTests(unittest.TestCase):
    def test_pair_withheld_by_both_gates_appears_once(self) -> None:
        base = [
            virustotal_gate.Exclusion(
                app_name="youtube",
                source="morphe",
                verdict="malicious",
                reason="Base APK verdict: malicious.",
                base_files=["youtube-morphe-arm64-v8a.apk"],
                malicious=3,
            )
        ]
        final = [
            virustotal_gate.Exclusion(
                app_name="youtube",
                source="morphe",
                verdict="unknown",
                reason="The final scan could not be completed.",
                final_files=["YouTube.apk"],
                failures=["YouTube.apk: analysis timed out"],
            ),
            virustotal_gate.Exclusion(
                app_name="gboard",
                source="jason",
                verdict="malicious",
                reason="Final APK verdict: malicious.",
                final_files=["Gboard.apk"],
                malicious=2,
            ),
        ]
        merged = virustotal_gate.merge_exclusions(base, final)
        self.assertEqual(len(merged), 2)
        youtube = next(
            item for item in merged if item.app_name == "youtube"
        )
        # Base verdict (with evidence) wins over final "unknown".
        self.assertEqual(youtube.verdict, "malicious")
        self.assertEqual(youtube.malicious, 3)
        self.assertIn("Base APK verdict", youtube.reason)
        self.assertIn("final scan could not be completed", youtube.reason)
        self.assertEqual(youtube.final_files, ["YouTube.apk"])
        self.assertEqual(
            youtube.failures, ["YouTube.apk: analysis timed out"]
        )
        gboard = next(item for item in merged if item.app_name == "gboard")
        self.assertEqual(gboard.verdict, "malicious")

    def test_final_verdict_adopted_when_base_has_none(self) -> None:
        base = [
            virustotal_gate.Exclusion(
                app_name="youtube",
                source="morphe",
                verdict="unknown",
                reason="No base scan result.",
            )
        ]
        final = [
            virustotal_gate.Exclusion(
                app_name="youtube",
                source="morphe",
                verdict="malicious",
                reason="Final APK verdict: malicious.",
                final_files=["YouTube.apk"],
                malicious=4,
            )
        ]
        merged = virustotal_gate.merge_exclusions(base, final)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].verdict, "malicious")
        self.assertEqual(merged[0].malicious, 4)


class EnforceFinalGateTests(unittest.TestCase):
    def test_final_gate_writes_merged_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = _fixture(root)
            # Base gate first: both pairs clean at the base scan.
            base = virustotal_gate.enforce_release_gate(
                vt_report=paths["vt_report"],
                artifact_root=paths["artifact_root"],
                report_root=paths["report_root"],
                release_dir=paths["release_dir"],
                exclusions_path=paths["exclusions"],
                release_tag="2026-test",
                base_inputs_root=paths["base_inputs"],
            )
            self.assertEqual(base, [])
            final = _final_payload(
                [
                    _scan_item(
                        "YouTube.apk",
                        malicious=3,
                        verdict="malicious",
                        sha=_content_sha("YouTube.apk"),
                    ),
                    _scan_item("Gboard.apk", sha=_content_sha("Gboard.apk")),
                ]
            )
            merged = virustotal_gate.enforce_final_gate(
                final_payload=final,
                artifact_root=paths["artifact_root"],
                report_root=paths["report_root"],
                release_dir=paths["release_dir"],
                exclusions_path=paths["exclusions"],
                release_tag="2026-test",
                existing_exclusions=base,
            )
            self.assertEqual(
                [item.app_name for item in merged], ["youtube"]
            )
            self.assertFalse((paths["release_dir"] / "YouTube.apk").exists())
            self.assertTrue((paths["release_dir"] / "Gboard.apk").exists())
            recorded = virustotal_gate.load_exclusions(paths["exclusions"])
            self.assertEqual(len(recorded), 1)
            self.assertEqual(recorded[0]["app_name"], "youtube")
            self.assertEqual(recorded[0]["final_files"], ["YouTube.apk"])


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
        method="hash lookup",
        engines={},
        permalink="https://www.virustotal.com/gui/file/" + "a" * 64,
        last_analysis_date=1700000000,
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
