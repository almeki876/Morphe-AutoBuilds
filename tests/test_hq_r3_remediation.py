"""HQ-R3 remediation tests: manual-publish gate (HQ-C-09), asset
guard counting (HQ-C-10), HQ-H-29..H-34, HQ-M-31..M-39, HQ-L-19/20/
22/24.  Each test discriminates the named defect: it fails on the
pre-fix tree and passes on the fixed tree.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_release_assets, create_release, draft_release, generate_release_tag

TAG = "2026.12.10.1200"
REPO = "owner/repo"
ENV = {"RELEASE_TAG": TAG, "GITHUB_REPOSITORY": REPO}


class PublishGateTests(unittest.TestCase):
    """HQ-C-09 / FC-M-06: the gate lives in publish_draft itself."""

    def test_publish_draft_refuses_without_acknowledgement(self) -> None:
        with mock.patch.object(draft_release, "run") as run_mock:
            with self.assertRaisesRegex(RuntimeError, "explicit acknowledgement"):
                draft_release.publish_draft(
                    TAG, REPO, title="t", notes_file=Path("notes.md")
                )
        run_mock.assert_not_called()

    def test_publish_draft_with_acknowledgement_publishes(self) -> None:
        # HQ #10: after the edit, publish_draft re-reads the
        # release and requires isDraft=false before returning.
        infos = iter([
            {"isDraft": True, "assets": []},    # gate check
            {"isDraft": False, "assets": []},   # post-edit re-read
            {"isDraft": False, "assets": []},   # verification re-read
        ])
        with mock.patch.object(
            draft_release, "release_info",
            side_effect=lambda *_a, **_k: next(infos),
        ), mock.patch.object(draft_release, "run") as run_mock:
            draft_release.publish_draft(
                TAG, REPO, title="t", notes_file=Path("notes.md"),
                acknowledged=True, expected_target="",
            )
        command = run_mock.call_args.args[0]
        self.assertEqual(command[:3], ["gh", "release", "edit"])
        self.assertIn("--draft=false", command)

    def test_cli_publish_passes_through_gate(self) -> None:
        with mock.patch.dict(os.environ, ENV), mock.patch.object(
            draft_release, "remove_transfer_assets", return_value=[]
        ), mock.patch.object(
            draft_release, "remove_incomplete_assets", return_value=[]
        ), mock.patch.object(
            draft_release, "list_asset_names", return_value=["app.apk"]
        ), mock.patch(
            "scripts.create_release.verify_ready_to_publish"
        ) as verify, mock.patch.object(
            draft_release, "publish_draft"
        ) as publish:
            code = draft_release.main(
                ["publish", "--title", "t", "--notes-file", "n.md",
                 "--i-understand-gates-are-skipped"]
            )
        self.assertEqual(code, 0)
        verify.assert_called_once()
        self.assertTrue(publish.call_args.kwargs["acknowledged"])

    def test_cli_publish_without_flag_still_refused(self) -> None:
        with mock.patch.dict(os.environ, ENV):
            with self.assertRaises(SystemExit):
                draft_release.main(
                    ["publish", "--title", "t", "--notes-file", "n.md"]
                )


class TargetBindingTests(unittest.TestCase):
    """HQ-H-30: targetCommitish is read back and verified at publish."""

    def test_mismatched_target_refused(self) -> None:
        with mock.patch.object(
            draft_release, "release_info",
            return_value={"isDraft": True, "assets": []},
        ), mock.patch.object(
            draft_release, "_draft_target_commitish", return_value="deadbeef"
        ):
            with self.assertRaisesRegex(RuntimeError, "bound to commit"):
                draft_release.verify_publish_preconditions(
                    TAG, REPO, acknowledged=True, expected_target="cafe"
                )

    def test_matching_target_passes(self) -> None:
        with mock.patch.object(
            draft_release, "release_info",
            return_value={"isDraft": True, "assets": []},
        ), mock.patch.object(
            draft_release, "_draft_target_commitish", return_value="cafe"
        ):
            draft_release.verify_publish_preconditions(
                TAG, REPO, acknowledged=True, expected_target="cafe"
            )


class AwaitingPublishMarkerTests(unittest.TestCase):
    """HQ-C-09: marked drafts are exempt from the 24h sweep."""

    def test_is_stale_exempts_marked_draft(self) -> None:
        from datetime import datetime, timezone

        release = {
            "tagName": "2026.12.01.0000", "isDraft": True, "name": "x",
            "createdAt": "2026-12-01T00:00:00Z",
            "body": f"notes\n{draft_release.AWAITING_PUBLISH_MARKER} yes",
        }
        self.assertFalse(
            draft_release.is_stale_run_draft(
                release, TAG, now=datetime(2026, 12, 10, tzinfo=timezone.utc)
            )
        )

    def test_cleanup_keeps_marked_draft(self) -> None:
        from datetime import datetime, timezone

        releases = [{
            "tagName": "2026.12.01.0000", "isDraft": True, "name": "x",
            "createdAt": "2026-12-01T00:00:00Z",
        }]
        with mock.patch.object(
            draft_release, "list_releases", return_value=releases
        ), mock.patch.object(
            draft_release, "_draft_body",
            return_value=f"{draft_release.AWAITING_PUBLISH_MARKER} yes",
        ), mock.patch.object(draft_release, "delete_release") as delete:
            summary = draft_release.cleanup_stale_drafts(
                TAG, REPO, now=datetime(2026, 12, 10, tzinfo=timezone.utc)
            )
        delete.assert_not_called()
        self.assertEqual(summary["awaiting_publish"], ["2026.12.01.0000"])

    def test_mark_stamps_body_once(self) -> None:
        with mock.patch.object(
            draft_release, "_draft_body", return_value="Build in progress."
        ), mock.patch.object(draft_release, "run") as run_mock:
            draft_release.mark_awaiting_manual_publish(TAG, REPO)
        notes = run_mock.call_args.args[0]
        self.assertIn(draft_release.AWAITING_PUBLISH_MARKER, notes[-1])


class UploadDraftGuardTests(unittest.TestCase):
    """HQ-H-29: uploads refuse non-draft targets."""

    def test_upload_to_published_release_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "late.apk"
            path.write_bytes(b"x")
            with mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": False, "assets": []},
            ), mock.patch.object(draft_release, "run") as run_mock:
                with self.assertRaisesRegex(RuntimeError, "already published"):
                    draft_release.upload_asset(TAG, REPO, path)
            run_mock.assert_not_called()


class RetryTests(unittest.TestCase):
    """HQ-H-31: bounded download retries; timeout-proof uploads."""

    def test_download_retries_transient_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "asset.json"
            calls = {"n": 0}

            def fake_run(command, **_kwargs):
                calls["n"] += 1
                if calls["n"] == 1:
                    return mock.Mock(returncode=1, stdout="", stderr="boom")
                (Path(command[command.index("--dir") + 1]) / "asset.json").write_bytes(b"{}")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(
                draft_release, "run", side_effect=fake_run
            ), mock.patch.object(draft_release.time, "sleep"):
                draft_release.download_asset(TAG, REPO, "asset.json", dest)
            self.assertEqual(calls["n"], 2)
            self.assertTrue(dest.is_file())

    def test_download_retries_after_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "asset.json"
            calls = {"n": 0}

            def fake_run(command, **_kwargs):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise subprocess.TimeoutExpired(command, 300)
                (Path(command[command.index("--dir") + 1]) / "asset.json").write_bytes(b"{}")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(
                draft_release, "run", side_effect=fake_run
            ), mock.patch.object(draft_release.time, "sleep"):
                draft_release.download_asset(TAG, REPO, "asset.json", dest)
            self.assertEqual(calls["n"], 2)

    def test_upload_retries_after_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            calls = {"n": 0}

            def fake_run(command, **_kwargs):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise subprocess.TimeoutExpired(command, 300)
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(
                draft_release, "run", side_effect=fake_run
            ), mock.patch.object(draft_release.time, "sleep"):
                draft_release._upload_file(TAG, REPO, path)
            self.assertEqual(calls["n"], 2)

    def test_upload_timeout_scales_with_size(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            big = Path(directory) / "big.apk"
            with big.open("wb") as handle:
                handle.truncate(200 * 1024 * 1024)
            self.assertGreater(draft_release._upload_timeout(big), 300)


class PublishRetryTests(unittest.TestCase):
    """HQ-M-39: an ambiguous publish result is resolved by re-reading."""

    def test_lost_response_counts_as_published(self) -> None:
        infos = iter([
            {"isDraft": True, "assets": []},   # gate check
            {"isDraft": False, "assets": []},  # re-read after failure
            {"isDraft": False, "assets": []},  # HQ #10 verification
        ])
        with mock.patch.object(
            draft_release, "release_info", side_effect=lambda *_a, **_k: next(infos)
        ), mock.patch.object(
            draft_release, "run",
            side_effect=subprocess.CalledProcessError(1, ["gh"]),
        ):
            draft_release.publish_draft(
                TAG, REPO, title="t", notes_file=Path("n.md"),
                acknowledged=True, expected_target="",
            )


class AssetGuardTests(unittest.TestCase):
    """HQ-C-10 + HQ-M-35: correct counting; early tag uniqueness."""

    def test_projection_uses_four_per_target_after_aggregation(self) -> None:
        # LEG-02 + leg-meta: per-target aggregation cut the count
        # from 12 to 4 (incl. the build-status bundle successful
        # legs upload for resume-from-draft), so even a 90-target
        # run fits the draft.  Exact coefficients are pinned once
        # in test_r2a_remediation (PDCA P-68); here the shape is
        # derived from the production constants.
        per_target = generate_release_tag.ASSETS_PER_TARGET_ESTIMATE
        run_level = generate_release_tag.RUN_LEVEL_ASSET_ESTIMATE
        self.assertEqual(
            generate_release_tag.projected_asset_count([{}] * 84),
            84 * per_target + run_level,
        )
        self.assertLess(
            generate_release_tag.projected_asset_count([{}] * 90),
            generate_release_tag.GITHUB_ASSET_LIMIT,
        )
        oversized = (
            generate_release_tag.GITHUB_ASSET_LIMIT - run_level
        ) // per_target + 1
        self.assertGreaterEqual(
            generate_release_tag.projected_asset_count(
                [{}] * oversized
            ),
            generate_release_tag.GITHUB_ASSET_LIMIT,
        )

    def test_existing_tag_refused_before_build(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            env = {
                "GITHUB_OUTPUT": str(output),
                "GITHUB_REPOSITORY": REPO,
            }
            with mock.patch.dict(os.environ, env, clear=True), (
                mock.patch.object(
                    draft_release, "release_info",
                    return_value={"isDraft": False, "assets": []},
                )
            ):
                self.assertEqual(generate_release_tag.main(), 1)
            self.assertFalse(output.exists())


class DigestVerificationTests(unittest.TestCase):
    """HQ-H-32: every APK digest is compared before publish."""

    def _sums(self, root: Path, entries: dict[str, bytes]) -> Path:
        sums = root / "SHA256SUMS.txt"
        sums.write_text(
            "".join(
                f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                for name, data in sorted(entries.items())
            ),
            encoding="utf-8",
        )
        return sums

    def test_matching_digests_pass(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sums = self._sums(Path(directory), {"app.apk": b"apk"})
            records = [("app.apk", "sha256:" + hashlib.sha256(b"apk").hexdigest())]
            with mock.patch.object(
                draft_release, "list_asset_records", return_value=records
            ):
                create_release.verify_apk_digests_against_sums(TAG, REPO, sums)

    def test_mismatched_digest_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sums = self._sums(Path(directory), {"app.apk": b"apk"})
            records = [("app.apk", "sha256:" + "0" * 64)]
            with mock.patch.object(
                draft_release, "list_asset_records", return_value=records
            ):
                with self.assertRaisesRegex(RuntimeError, "not the verified bytes"):
                    create_release.verify_apk_digests_against_sums(TAG, REPO, sums)


class StrippedDraftRecoveryTests(unittest.TestCase):
    """HQ-H-33: re-collect works after transfer deletion."""

    def test_collect_tolerates_stripped_draft(self) -> None:
        names = ["app.apk", "SHA256SUMS.txt"]

        def fake_download(_tag, _repo, name, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(b"payload")

        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=names
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(
                draft_release, "download_asset", side_effect=fake_download
            ):
                collected = draft_release.collect_assets(TAG, REPO, Path(directory))
        self.assertEqual(len(collected["apks"]), 1)

    def test_collect_still_refuses_unstripped_apk_only_draft(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=["app.apk"]
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ):
                with self.assertRaisesRegex(RuntimeError, "no ci-transfer-apk-sources"):
                    draft_release.collect_assets(TAG, REPO, Path(directory))

    def test_check_assets_uses_stripped_sums(self) -> None:
        def fake_download(_tag, _repo, _name, destination):
            destination.write_text(
                f"{'a' * 64}  app.apk\n", encoding="utf-8"
            )

        with mock.patch.dict(os.environ, ENV), mock.patch.object(
            check_release_assets, "release_info",
            return_value={
                "isDraft": True,
                "assets": [{"name": "SHA256SUMS.txt"}, {"name": "app.apk"}],
            },
        ), mock.patch.object(
            check_release_assets, "download_asset", side_effect=fake_download
        ):
            self.assertEqual(
                check_release_assets.stripped_draft_expected_apks(), {"app.apk"}
            )


class ResumeStrengthTests(unittest.TestCase):
    """HQ-H-34: resume verifies at publish-gate strength.

    PDCA P-10: the fixture carries the real shapes -- a final
    APK name attributable to its pair, a tag-matched exclusions
    file, and a VT report with complete provenance and a clean
    entry for the pair -- because resume now re-derives the VT
    decision instead of only parsing JSON.
    """

    APK = "app-arm64-v8a-src-v1.apk"
    COMPLETE = [
        APK, "SHA256SUMS.txt", "virustotal-cache-v1.json",
        "virustotal_exclusions.json", "virustotal_base_results.json",
        "virustotal_base_results.md", "virustotal_final_results.json",
        "virustotal_final_results.md",
    ]

    def _resume(self, names: list[str]) -> None:
        def fake_download(_tag, _repo, name, dest):
            if name == "virustotal_exclusions.json":
                Path(dest).write_text(json.dumps({
                    "version": 1, "release_tag": TAG, "exclusions": [],
                }), encoding="utf-8")
            elif name == "virustotal_base_results.json":
                Path(dest).write_text(json.dumps({
                    "results": [{
                        "file": "app-src-arm64-v8a.apk",
                        "sha256": "b" * 64,
                        "size": 123,
                        "analysis_id": "analysis-app-src",
                        "verdict": "clean",
                        "malicious": 0, "suspicious": 0,
                        "harmless": 25, "undetected": 45,
                        "timeout": 0, "failure": 0, "unsupported": 0,
                        "method": "uploaded",
                        "engines": {},
                        "permalink": "https://example.invalid/vt",
                        "last_analysis_date": int(time.time()),
                        "reanalyzed": False,
                    }],
                    "failures": [],
                    "provenance": {
                        "run_id": "1", "run_attempt": "1",
                        "release_tag": TAG,
                        "scan_started_at": int(time.time()) - 3600,
                    },
                }), encoding="utf-8")
            elif "resume-integrity" in str(dest):
                Path(dest).write_text("{}", encoding="utf-8")
            else:
                Path(dest).write_text(
                    f"{'a' * 64}  {self.APK}\n", encoding="utf-8"
                )

        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            draft_release, "list_asset_names", return_value=list(names)
        ), mock.patch.object(
            draft_release, "download_asset", side_effect=fake_download
        ), mock.patch.object(
            draft_release, "list_asset_records",
            return_value=[(self.APK, "sha256:" + "a" * 64)],
        ), mock.patch.object(
            create_release, "snapshot_persist_inputs",
            return_value=Path(directory) / "persist-inputs",
        ):
            create_release.resume_published_release(TAG, REPO)

    def test_unexpected_extra_asset_refused(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "unexpected asset"):
            self._resume(self.COMPLETE + ["mystery.bin"])

    def test_missing_final_report_resumes(self) -> None:
        # Patched APKs are not VT-inspected (2026-12-11): a release
        # without a final-scan report is complete, not refused.
        names = [n for n in self.COMPLETE if "final" not in n]
        self._resume(names)

    def test_complete_release_resumes(self) -> None:
        self._resume(list(self.COMPLETE))


class TransferDefinitionTests(unittest.TestCase):
    """HQ-M-31 + HQ-L-22: one transfer definition, both sides."""

    def test_removable_definition(self) -> None:
        self.assertTrue(draft_release.is_removable_transfer_asset(
            "ci-transfer-build-status--a--s--f.txt"))
        self.assertTrue(draft_release.is_removable_transfer_asset(
            "ci-transfer-unparseable"))
        self.assertFalse(draft_release.is_removable_transfer_asset(
            "ci-transfer-foo.apk"))
        self.assertFalse(draft_release.is_removable_transfer_asset("app.apk"))

    def test_remove_covers_unparseable_names(self) -> None:
        with mock.patch.object(
            draft_release, "list_asset_names",
            return_value=["ci-transfer-unparseable", "app.apk"],
        ), mock.patch.object(draft_release, "delete_assets") as delete:
            draft_release.remove_transfer_assets(TAG, REPO)
        self.assertEqual(delete.call_args.args[2], ["ci-transfer-unparseable"])

    def test_verify_exempts_kept_prefixed_apk(self) -> None:
        with mock.patch.object(
            draft_release, "release_info",
            return_value={"isDraft": True, "assets": []},
        ), mock.patch.object(
            draft_release, "list_asset_records",
            return_value=[("ci-transfer-foo.apk", "")],
        ):
            create_release.verify_ready_to_publish(
                TAG, REPO, {"ci-transfer-foo.apk"}
            )


class CliUploadIsolationTests(unittest.TestCase):
    """HQ-M-33: one failed upload does not abort the rest."""

    def test_remaining_uploads_attempted(self) -> None:
        attempted: list[str] = []

        def fake_upload(_tag, _repo, path, *, asset_name=None):
            attempted.append(asset_name or path.name)
            if len(attempted) == 1:
                raise RuntimeError("boom")

        with tempfile.TemporaryDirectory() as directory:
            a = Path(directory) / "a.txt"
            b = Path(directory) / "b.txt"
            a.write_text("a")
            b.write_text("b")
            with mock.patch.dict(os.environ, ENV), mock.patch.object(
                draft_release, "upload_assets",
                side_effect=RuntimeError("batch boom"),
            ), mock.patch.object(
                draft_release, "upload_asset", side_effect=fake_upload
            ):
                code = draft_release.main(["upload", "--", str(a), str(b)])
        self.assertEqual(attempted, ["a.txt", "b.txt"])
        self.assertEqual(code, 1)


class SweepVisibilityTests(unittest.TestCase):
    """HQ-M-34: sweep failures surface in the exit code."""

    def test_failed_deletions_exit_nonzero(self) -> None:
        summary = {"deleted": [], "failed": ["2026.12.01.0000"],
                   "awaiting_publish": []}
        with mock.patch.dict(os.environ, ENV), mock.patch.object(
            draft_release, "cleanup_stale_drafts", return_value=summary
        ):
            self.assertEqual(draft_release.main(["cleanup-stale"]), 1)


class SumsFormatTests(unittest.TestCase):
    """HQ-M-37 + HQ-L-24: stored names; strict parsing."""

    def test_sums_use_stored_names(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "My App.apk"
            apk.write_bytes(b"apk")
            out = root / "SHA256SUMS.txt"
            create_release.write_sha256sums([apk], out)
            self.assertIn("My.App.apk", out.read_text(encoding="utf-8"))

    def test_duplicate_entries_rejected(self) -> None:
        text = f"{'a' * 64}  app.apk\n{'b' * 64}  app.apk\n"
        with self.assertRaisesRegex(RuntimeError, "more than once"):
            create_release.parse_sha256sums(text, origin="test")

    def test_sanitized_collision_rejected(self) -> None:
        text = f"{'a' * 64}  a b.apk\n{'b' * 64}  a.b.apk\n"
        with self.assertRaisesRegex(RuntimeError, "colliding"):
            create_release.parse_sha256sums(text, origin="test")


class SumsRepairTests(unittest.TestCase):
    """HQ-M-38: resume can repair a wrong SHA256SUMS."""

    def test_repair_uploads_corrected_sums(self) -> None:
        def fake_download(_tag, _repo, _name, dest):
            Path(dest).write_text(f"{'0' * 64}  app.apk\n", encoding="utf-8")

        with mock.patch.object(
            draft_release, "list_asset_records",
            return_value=[("app.apk", "sha256:" + "a" * 64)],
        ), mock.patch.object(
            draft_release, "download_asset", side_effect=fake_download
        ), mock.patch.object(create_release, "run") as run_mock:
            repaired = create_release._repair_published_sha256sums(
                TAG, REPO, {"app.apk"}
            )
        self.assertTrue(repaired)
        command = run_mock.call_args.args[0]
        self.assertEqual(command[:3], ["gh", "release", "upload"])


class StalePremiseTests(unittest.TestCase):
    """HQ-L-19: the 24h premise is a computed, enforced bound."""

    def test_stale_age_exceeds_worst_case_run(self) -> None:
        self.assertGreater(
            draft_release.MIN_STALE_DRAFT_AGE,
            draft_release.WORST_CASE_RUN_DURATION,
        )


class DraftCreationRetryTests(unittest.TestCase):
    """HQ-L-20: creation retries beyond the old 3 x 2 s."""

    def test_creation_attempts_five_times(self) -> None:
        failure = mock.Mock(returncode=1, stdout="", stderr="boom")
        with mock.patch.object(
            draft_release, "release_info", return_value=None
        ), mock.patch.object(
            draft_release, "run", return_value=failure
        ) as run_mock, mock.patch.object(draft_release.time, "sleep"), (
            mock.patch.object(draft_release.random, "uniform", return_value=0.0)
        ):
            with self.assertRaisesRegex(RuntimeError, "Could not create"):
                draft_release.ensure_draft(TAG, REPO, title="t")
        creates = [
            c for c in run_mock.call_args_list
            if c.args[0][:3] == ["gh", "release", "create"]
        ]
        self.assertEqual(len(creates), draft_release.CREATE_ATTEMPTS)
        self.assertEqual(draft_release.CREATE_ATTEMPTS, 5)


if __name__ == "__main__":
    unittest.main()
