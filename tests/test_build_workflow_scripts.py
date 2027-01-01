from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import yaml

from scripts import create_release, draft_release, install_google_play_clients, report_virustotal_exclusions, resolve_build_tools, resolve_download_result


class ResolveBuildToolsTests(unittest.TestCase):
    def test_supplied_source_tags_skip_resolution(self) -> None:
        with mock.patch.object(resolve_build_tools, "iter_sources", return_value=[{"name": "new"}]), mock.patch.object(
            resolve_build_tools, "resolve_source_tag"
        ) as resolve:
            result = resolve_build_tools.resolve_all({"SOURCE_TAGS_JSON": '{"new":"v1.2.3"}'})
        self.assertEqual(result, {"new": "v1.2.3"})
        resolve.assert_not_called()

    def test_unreachable_source_is_skipped(self) -> None:
        sources = [{"name": "broken"}, {"name": "healthy"}]
        def fake_resolve(source: dict) -> str:
            if source["name"] == "broken":
                raise RuntimeError("HTTP 403: Forbidden")
            return "v1.0.0"

        # HQ-POL: resolve_all() records unresolved sources into
        # build-metadata/ relative to the CWD; run it inside a temp
        # dir so the suite does not rewrite the tree's status files.
        with tempfile.TemporaryDirectory() as directory, contextlib.chdir(directory), mock.patch.object(resolve_build_tools, "iter_sources", return_value=sources), mock.patch.object(
            resolve_build_tools, "resolve_source_tag", side_effect=fake_resolve
        ):
            result = resolve_build_tools.resolve_all({})
        self.assertEqual(result, {"healthy": "v1.0.0"})

    def test_all_sources_unreachable_raises_runtime_error(self) -> None:
        sources = [{"name": "broken"}]
        with tempfile.TemporaryDirectory() as directory, contextlib.chdir(directory), mock.patch.object(resolve_build_tools, "iter_sources", return_value=sources), mock.patch.object(
            resolve_build_tools, "resolve_source_tag", side_effect=RuntimeError("blocked")
        ):
            with self.assertRaisesRegex(RuntimeError, "could not resolve patch tag for any source"):
                resolve_build_tools.resolve_all({})

    def test_cache_key_is_independent_of_source_order(self) -> None:
        resolved = {
            "morphe": "m",
            "anddea": "a",
            "rushiranpise": "r",
            "rookie": "k",
            "tosox": "t",
            "yuzu": "y",
            "dropped": "d",
        }
        first = resolve_build_tools.cache_key("hash", resolved)
        self.assertEqual(first, resolve_build_tools.cache_key("hash", dict(reversed(resolved.items()))))
        self.assertRegex(first, r"^build-tools-hash-[0-9a-f]{20}$")


class InstallGooglePlayClientsTests(unittest.TestCase):
    def test_sha256_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample"
            path.write_bytes(b"abc")
            self.assertEqual(
                install_google_play_clients.sha256_file(path),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            )

    def _client(self) -> install_google_play_clients.Client:
        return install_google_play_clients.Client(
            name="playfetch-test",
            url="https://example.invalid/playfetch-test",
            sha256=hashlib.sha256(b"fake-binary").hexdigest(),
            version_args=("version",),
        )

    def test_install_client_skips_download_when_digest_matches(self) -> None:
        # E7-L3: a present binary with the pinned digest is not
        # re-downloaded; only the version check runs.
        client = self._client()
        with tempfile.TemporaryDirectory() as directory:
            bin_dir = Path(directory)
            target = bin_dir / client.name
            target.write_bytes(b"fake-binary")
            with mock.patch.object(
                install_google_play_clients.subprocess, "run"
            ) as fake_run:
                result = install_google_play_clients.install_client(client, bin_dir)
            self.assertEqual(result, target)
            self.assertEqual(fake_run.call_count, 1)
            self.assertEqual(
                fake_run.call_args.args[0], [str(target), "version"]
            )

    def test_install_client_redownloads_on_digest_mismatch(self) -> None:
        client = self._client()
        with tempfile.TemporaryDirectory() as directory:
            bin_dir = Path(directory)
            target = bin_dir / client.name
            target.write_bytes(b"stale-bytes")
            calls: list[list[str]] = []

            def fake_run(argv: list[str], **_kwargs: object) -> mock.Mock:
                calls.append(argv)
                if argv[0] == "curl":
                    Path(argv[argv.index("-o") + 1]).write_bytes(b"fake-binary")
                return mock.Mock(returncode=0)

            with mock.patch.object(
                install_google_play_clients.subprocess, "run", side_effect=fake_run
            ):
                result = install_google_play_clients.install_client(client, bin_dir)
            self.assertEqual(result, target)
            self.assertEqual(target.read_bytes(), b"fake-binary")
            self.assertTrue(any(call[0] == "curl" for call in calls))
            self.assertTrue(any(call[0] == str(target) for call in calls))

    def test_install_client_raises_and_removes_on_checksum_mismatch(self) -> None:
        # Fail-closed: a post-download mismatch deletes the file and
        # raises, as before.
        client = self._client()
        with tempfile.TemporaryDirectory() as directory:
            bin_dir = Path(directory)
            target = bin_dir / client.name

            def fake_run(argv: list[str], **_kwargs: object) -> mock.Mock:
                if argv[0] == "curl":
                    Path(argv[argv.index("-o") + 1]).write_bytes(b"wrong-bytes")
                return mock.Mock(returncode=0)

            with mock.patch.object(
                install_google_play_clients.subprocess, "run", side_effect=fake_run
            ):
                with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                    install_google_play_clients.install_client(client, bin_dir)
            self.assertFalse(target.exists())

    def test_main_installs_into_repo_tools_bin(self) -> None:
        expected = (
            Path("scripts/install_google_play_clients.py")
            .resolve()
            .parent.parent
            / "tools"
            / "bin"
        )
        existed = expected.is_dir()
        try:
            with tempfile.TemporaryDirectory() as directory:
                gh_path = Path(directory) / "gh-path"
                with mock.patch.dict(
                    os.environ, {"GITHUB_PATH": str(gh_path)}
                ), mock.patch.object(
                    install_google_play_clients, "install_client"
                ) as fake_install:
                    self.assertEqual(install_google_play_clients.main(), 0)
                self.assertEqual(len(fake_install.call_args_list), 2)
                for call in fake_install.call_args_list:
                    self.assertEqual(call.args[1], expected)
                self.assertEqual(
                    gh_path.read_text(encoding="utf-8"), str(expected) + "\n"
                )
        finally:
            # main() creates tools/bin in the tree; remove it again
            # when this test created it (tools/ is gitignored, but
            # the suite must not leave residue behind).
            if not existed and expected.is_dir() and not any(expected.iterdir()):
                expected.rmdir()
                if not any(expected.parent.iterdir()):
                    expected.parent.rmdir()


class GhRunTimeoutTests(unittest.TestCase):
    # E7-L2: the `gh` wrappers in draft_release.py and
    # create_release.py must carry a bounded timeout so one stalled
    # call cannot burn the whole 300-minute create-release job.

    def test_draft_release_run_defaults_to_300s_timeout(self) -> None:
        with mock.patch.object(
            draft_release.subprocess, "run", return_value="ok"
        ) as fake_run:
            draft_release.run(["gh", "api", "x"])
        _, kwargs = fake_run.call_args
        self.assertEqual(kwargs["timeout"], 300)

    def test_draft_release_run_forwards_explicit_timeout(self) -> None:
        with mock.patch.object(
            draft_release.subprocess, "run", return_value="ok"
        ) as fake_run:
            draft_release.run(["gh", "api", "x"], timeout=60)
        _, kwargs = fake_run.call_args
        self.assertEqual(kwargs["timeout"], 60)

    def test_draft_release_run_timeout_expires(self) -> None:
        with mock.patch.object(
            draft_release.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(["gh", "api", "x"], 300),
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                draft_release.run(["gh", "api", "x"])

    def test_create_release_run_defaults_to_300s_timeout(self) -> None:
        with mock.patch.object(
            create_release.subprocess, "run", return_value="ok"
        ) as fake_run:
            create_release.run(["gh", "api", "x"])
        _, kwargs = fake_run.call_args
        self.assertEqual(kwargs["timeout"], 300)

    def test_create_release_run_forwards_explicit_timeout(self) -> None:
        with mock.patch.object(
            create_release.subprocess, "run", return_value="ok"
        ) as fake_run:
            create_release.run(["gh", "api", "x"], timeout=60)
        _, kwargs = fake_run.call_args
        self.assertEqual(kwargs["timeout"], 60)


class ResolveDownloadResultTests(unittest.TestCase):
    def test_japan_success_is_success(self) -> None:
        success, message = resolve_download_result.outcome_message("failure", "success", "skipped")
        self.assertTrue(success)
        self.assertIn("Japanese Tailscale fallback succeeded", message)

    def test_all_fail_is_failure(self) -> None:
        success, _ = resolve_download_result.outcome_message("failure", "failure", "failure")
        self.assertFalse(success)


class CreateReleaseTests(unittest.TestCase):
    def _finalize(self, root: Path, remote_assets: list[dict]):
        release_dir = root / "release-apks"
        release_dir.mkdir()
        apk = release_dir / "app.apk"
        apk.write_bytes(b"apk")
        all_apks = root / "all-apks" / "apk-app-src"
        all_apks.mkdir(parents=True)
        (all_apks / "app.apk").write_bytes(b"apk")
        report = root / "report.json"
        report.write_text("{}", encoding="utf-8")
        cache = root / "cache.json"
        notes = root / "release_notes.md"
        notes.write_text("notes", encoding="utf-8")

        upload = mock.Mock()
        with mock.patch.object(create_release, "RELEASE_DIR", release_dir), mock.patch.object(
            create_release, "ARTIFACT_ROOT", root / "all-apks"
        ), mock.patch.object(create_release, "VT_REPORT", report), mock.patch.object(
            create_release, "VT_CACHE", cache
        ), mock.patch.object(create_release, "RELEASE_NOTES", notes), mock.patch.object(
            create_release, "SHA256SUMS", root / "SHA256SUMS.txt"
        ), mock.patch.object(create_release, "EXCLUSIONS_PATH", root / "exclusions.json"), mock.patch.multiple(
            create_release,
            VT_INSPECTIONS=root / "virustotal_inspections.json",
            VT_REPORT_MD=root / "virustotal_base_results.md",
        ), mock.patch.object(
            create_release.draft_release, "release_info",
            return_value={"isDraft": True, "assets": remote_assets},
        ), mock.patch.object(
            create_release.virustotal_gate, "enforce_release_gate",
            # Production's gate always writes the exclusions file;
            # create_release now refuses to publish without it
            # (RC-C R-A2), so the fake must write it too.
            side_effect=lambda **kwargs: create_release.virustotal_gate.write_exclusions(
                kwargs["exclusions_path"], [], release_tag="2026-test"
            ),
        ), mock.patch.object(
            create_release, "export_cache",
            side_effect=lambda _report, output: output.write_text("{}\n", encoding="utf-8") or 1,
        ), mock.patch.object(
            # The fixture renames the well-known assets, so the
            # allowlist must use the fixture names too (C4-12).
            create_release, "KNOWN_EXTRA_ASSETS",
            {"cache.json", "SHA256SUMS.txt", "exclusions.json", "report.json"},
        ), mock.patch.object(
            create_release.draft_release, "list_asset_names",
            return_value=[
                "app.apk", "cache.json", "SHA256SUMS.txt",
                "exclusions.json", "report.json",
            ],
        ), mock.patch.object(
            create_release.draft_release, "list_asset_records",
            # Digests are computed from the fixture files at call
            # time: SHA256SUMS/exclusions only exist by then (C4-12).
            side_effect=lambda _tag, _repo, **_k: [
                (
                    path.name,
                    "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
                )
                for path in (
                    cache, root / "SHA256SUMS.txt",
                    root / "exclusions.json", report, apk,
                )
                if path.is_file()
            ],
        ), mock.patch.multiple(
            create_release.draft_release,
            upload_asset=upload,
            upload_assets=lambda t, r, items: [
                upload(t, r, p) or (n or p.name) for p, n in items
            ],
        ), mock.patch.object(
            create_release.draft_release, "delete_asset"
        ) as delete, mock.patch.object(
            create_release.draft_release, "remove_transfer_assets", return_value=[]
        ) as cleanup, mock.patch.object(
            create_release.draft_release, "remove_incomplete_assets",
            return_value=[],
        ), mock.patch.object(
            create_release.draft_release, "publish_draft"
        ) as publish, mock.patch.object(create_release, "run") as run:
            create_release.create_release("2026-test", "owner/repo")
        return upload, delete, cleanup, publish, run

    def test_finalize_publishes_existing_draft_without_recreating(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            upload, delete, cleanup, publish, run = self._finalize(
                Path(directory), [{"name": "app.apk", "id": 1}]
            )
            # The APK is already on the draft (uploaded by the build
            # job) and this harness reports a stored digest equal to
            # the local bytes, so it is kept in place (W2-40); the
            # AO-SCR-08 invariant (published bytes are the local ones
            # SHA256SUMS describes) holds by the proven digest match.
            # Nothing is deleted; the VT cache and SHA256SUMS are
            # attached, transfer assets are cleaned and the draft is
            # published with the generated notes.
            uploaded = {call.args[2].name for call in upload.call_args_list}
            # exclusions.json is uploaded too: the gate always writes
            # it and the rebuild job restores the decision from it.
            # A-3: the VT report (report.json here) is uploaded by
            # create_release itself before verification.
            self.assertEqual(
                uploaded,
                {"cache.json", "SHA256SUMS.txt", "exclusions.json",
                 "report.json"},
            )
            delete.assert_not_called()
            cleanup.assert_called_with("2026-test", "owner/repo")  # strip runs pre-upload and again pre-publish (idempotent)
            publish.assert_called_once()
            self.assertEqual(publish.call_args.args[:2], ("2026-test", "owner/repo"))
            commands = [call.args[0] for call in run.call_args_list]
            self.assertFalse(any("create" in cmd for cmd in commands))

    def test_finalize_resume_refuses_incomplete_published_release(self) -> None:
        # W1-29 (C4-07/C3-10) supersedes the old hard refusal: a
        # published release is RESUMED, not refused, so persist can
        # still run for that run.  But a published release that is
        # not the complete product of finalization (here: no assets
        # at all) must still fail loudly instead of being resumed
        # or overwritten.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(
                create_release.draft_release, "release_info",
                return_value={"isDraft": False, "assets": []},
            ), mock.patch.object(
                create_release.draft_release, "list_asset_names",
                return_value=[],
            ):
                with self.assertRaisesRegex(RuntimeError, "published but incomplete"):
                    create_release.create_release("2026-test", "owner/repo")

    def test_finalize_fails_loudly_when_vt_report_missing(self) -> None:
        # Run #9 died here with a bare FileNotFoundError from export_cache
        # after the collect step restored the APKs but no vt-report
        # transfer assets.  The failure must name the missing report and
        # the likely fault instead.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release_dir = root / "release-apks"
            release_dir.mkdir()
            (release_dir / "app.apk").write_bytes(b"apk")
            all_apks = root / "all-apks" / "apk-app-src"
            all_apks.mkdir(parents=True)
            (all_apks / "app.apk").write_bytes(b"apk")
            notes = root / "release_notes.md"
            notes.write_text("notes", encoding="utf-8")
            with mock.patch.object(create_release, "RELEASE_DIR", release_dir), mock.patch.object(
                create_release, "ARTIFACT_ROOT", root / "all-apks"
            ), mock.patch.object(
                create_release, "VT_REPORT", root / "virustotal_base_results.json"
            ), mock.patch.object(
                create_release, "VT_CACHE", root / "cache.json"
            ), mock.patch.object(create_release, "RELEASE_NOTES", notes), mock.patch.object(
                create_release.draft_release, "release_info",
                return_value={"isDraft": True, "assets": [{"name": "app.apk", "id": 1}]},
            ), mock.patch.object(
                # C8-02/D-1: mock the listing too — unmocked it calls
                # the real `gh` and sleeps through real retries
                # (this case alone took ~30s and 6 gh invocations).
                create_release.draft_release, "list_asset_names",
                return_value=["app.apk"],
            ), mock.patch.object(
                create_release.virustotal_gate, "enforce_release_gate", return_value=[]
            ), mock.patch.object(
                create_release.draft_release, "remove_transfer_assets", return_value=[]
            ), mock.patch.object(
                create_release.draft_release, "remove_incomplete_assets",
                return_value=[],
            ), mock.patch.object(create_release.draft_release, "publish_draft") as publish:
                # APKs were built but nothing can publish: loud
                # failure, never green-without-release (2026-12-11).
                with self.assertRaises(RuntimeError):
                    create_release.create_release("2026-test", "owner/repo")
                publish.assert_not_called()


class DraftReleaseTests(unittest.TestCase):
    def test_transfer_asset_name_round_trip(self) -> None:
        name = draft_release.transfer_asset_name(
            draft_release.KIND_BASE_INPUT, "youtube-music", "revanced-anddea", "manifest.json"
        )
        self.assertEqual(
            name,
            "ci-transfer-base-input--youtube-music--revanced-anddea--manifest.json",
        )
        self.assertEqual(
            draft_release.parse_transfer_asset_name(name),
            ("base-input", "youtube-music", "revanced-anddea", "manifest.json"),
        )
        self.assertTrue(draft_release.is_transfer_asset(name))
        self.assertIsNone(draft_release.parse_transfer_asset_name("app.apk"))
        self.assertFalse(draft_release.is_transfer_asset("virustotal_base_results.json"))

    def test_ensure_draft_reuses_existing_draft(self) -> None:
        with mock.patch.object(
            draft_release, "release_info", return_value={"isDraft": True, "assets": []}
        ), mock.patch.object(draft_release, "run") as run:
            info = draft_release.ensure_draft("2026-test", "owner/repo", title="t")
        self.assertTrue(info["isDraft"])
        run.assert_not_called()

    def test_ensure_draft_creates_when_missing(self) -> None:
        created = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(
            draft_release, "release_info",
            side_effect=[None, {"isDraft": True, "assets": []}],
        ), mock.patch.object(draft_release, "run", return_value=created) as run:
            info = draft_release.ensure_draft("2026-test", "owner/repo", title="t")
        self.assertTrue(info["isDraft"])
        command = run.call_args.args[0]
        self.assertIn("--draft", command)
        self.assertIn("2026-test", command)

    def test_ensure_draft_surfaces_gh_create_error(self) -> None:
        """2026-12-11 back run 48699822775: every gh release create
        attempt failed silently -- stderr was swallowed, so the log
        held no inner error and the cause was undiagnosable.  Each
        failed attempt must print a ::warning:: with the gh error,
        and the final RuntimeError must carry the last one."""
        import io
        from contextlib import redirect_stdout

        failure = mock.Mock(
            returncode=1,
            stdout="",
            stderr="HTTP 403: API rate limit exceeded\n",
        )
        buffer = io.StringIO()
        with mock.patch.object(
            draft_release, "release_info", return_value=None
        ), mock.patch.object(
            draft_release, "run", return_value=failure
        ) as run, mock.patch.object(
            draft_release.time, "sleep"
        ), redirect_stdout(buffer):
            with self.assertRaisesRegex(
                RuntimeError, "API rate limit exceeded"
            ):
                draft_release.ensure_draft(
                    "2026-test", "owner/repo", title="t"
                )
        self.assertEqual(run.call_count, draft_release.CREATE_ATTEMPTS)
        output = buffer.getvalue()
        self.assertIn("::warning::", output)
        self.assertIn(
            f"attempt 1/{draft_release.CREATE_ATTEMPTS}", output
        )
        self.assertIn("API rate limit exceeded", output)

    def test_ensure_draft_refuses_published_release(self) -> None:
        with mock.patch.object(
            draft_release, "release_info", return_value={"isDraft": False, "assets": []}
        ):
            with self.assertRaisesRegex(RuntimeError, "already exists and is published"):
                draft_release.ensure_draft("2026-test", "owner/repo", title="t")

    def test_upload_asset_retries_with_clobber_and_rename(self) -> None:
        # `gh release upload <tag> <file>#<name>` does NOT rename the
        # asset: the `#...` part becomes the asset's LABEL while the NAME
        # stays the local file's basename (run #9: every ci-transfer-*
        # upload landed under its plain basename, so collect silently
        # skipped them all).  A renamed upload must therefore stage a copy
        # under exactly the asset name and upload the copy, with no `#`.
        failure = mock.Mock(returncode=1, stdout="", stderr="boom")
        success = mock.Mock(returncode=0, stdout="", stderr="")
        staged_contents: list[str] = []

        def fake_run(command, **_kwargs):
            # The staged copy lives in a TemporaryDirectory that vanishes
            # when upload_asset returns, so read it while it exists.
            staged_contents.append(Path(command[4]).read_text(encoding="utf-8"))
            return failure if len(staged_contents) == 1 else success

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text("{}", encoding="utf-8")
            with mock.patch.object(
                draft_release, "run", side_effect=fake_run
            ) as run, mock.patch.object(draft_release.time, "sleep"), (
                mock.patch.object(
                    draft_release, "release_info",
                    return_value={"isDraft": True, "assets": []},
                )
            ):
                draft_release.upload_asset(
                    "2026-test", "owner/repo", path,
                    asset_name="ci-transfer-base-input--app--src--manifest.json",
                )
        self.assertEqual(run.call_count, 2)
        command = run.call_args.args[0]
        self.assertIn("--clobber", command)
        self.assertFalse(any("#" in part for part in command))
        uploaded = Path(command[4])
        self.assertEqual(
            uploaded.name,
            "ci-transfer-base-input--app--src--manifest.json",
        )
        self.assertEqual(staged_contents, ["{}", "{}"])

    def test_upload_asset_without_rename_uploads_path_directly(self) -> None:
        success = mock.Mock(returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            with mock.patch.object(
                draft_release, "run", return_value=success
            ) as run, mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ):
                draft_release.upload_asset("2026-test", "owner/repo", path)
        command = run.call_args.args[0]
        self.assertIn(str(path), command)
        self.assertFalse(any("#" in part for part in command))

    def test_upload_file_retries_five_times_with_exponential_backoff(self) -> None:
        # HQ-2: ~94 matrix jobs uploading transfer assets to a single
        # draft release can hit transient (secondary) rate limits that
        # clear in tens of seconds; the retry window is now 5 attempts
        # with backoff min(60, 5 * 2**attempt) + jitter (sleep mocked).
        failure = mock.Mock(returncode=1, stdout="", stderr="boom")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            with mock.patch.object(
                draft_release, "run", return_value=failure
            ) as run, mock.patch.object(
                draft_release.time, "sleep"
            ) as sleep, mock.patch.object(
                draft_release.random, "uniform", return_value=0.0
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "Failed to upload release asset"
                ):
                    draft_release._upload_file("2026-test", "owner/repo", path)
        self.assertEqual(draft_release.UPLOAD_ATTEMPTS, 5)
        self.assertEqual(run.call_count, 5)
        delays = [call.args[0] for call in sleep.call_args_list]
        self.assertEqual(delays, [10, 20, 40, 60])

    def test_upload_file_backoff_adds_jitter(self) -> None:
        failure = mock.Mock(returncode=1, stdout="", stderr="boom")
        success = mock.Mock(returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            with mock.patch.object(
                draft_release, "run", side_effect=[failure, success]
            ), mock.patch.object(
                draft_release.time, "sleep"
            ) as sleep, mock.patch.object(
                draft_release.random, "uniform", return_value=2.5
            ) as uniform:
                draft_release._upload_file("2026-test", "owner/repo", path)
        uniform.assert_called_once_with(0, 5)
        self.assertEqual(
            [call.args[0] for call in sleep.call_args_list], [12.5]
        )

    def test_delete_asset_deletes_by_name_not_graphql_id(self) -> None:
        # Run #10's exact failure: `gh release view --json assets` is
        # GraphQL-backed, so asset["id"] is a node id (RA_kwDO...), while
        # `gh api DELETE .../releases/assets/<id>` expects the numeric
        # REST id.  The old code passed the node id and the DELETE exited
        # 1, so pre-publish cleanup failed and the release stayed a
        # draft.  Deletion must go through `gh release delete-asset`
        # by name and never touch the GraphQL id at all.
        with mock.patch.object(draft_release, "run") as run:
            draft_release.delete_asset(
                "2026-test", "owner/repo",
                "ci-transfer-vt-report--app--src--report.json",
            )
        command = run.call_args.args[0]
        self.assertEqual(
            command,
            [
                "gh", "release", "delete-asset", "2026-test",
                "ci-transfer-vt-report--app--src--report.json",
                "--repo", "owner/repo",
                "--yes",
            ],
        )
        self.assertNotIn("api", command)
        self.assertFalse(any("RA_kwDO" in part for part in command))

    def test_delete_asset_retries_once_then_fails_naming_asset(self) -> None:
        # A transient delete failure is retried once; a persistent one
        # raises naming the asset, so the run stops before publishing
        # with transfer assets still attached instead of dying on a
        # bare CalledProcessError carrying only an id.
        name = "ci-transfer-vt-report--app--src--report.json"
        error = subprocess.CalledProcessError(
            1, ["gh", "release", "delete-asset"], stderr="boom"
        )
        with mock.patch.object(
            draft_release, "run", side_effect=error
        ) as run, mock.patch.object(draft_release.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, name):
                draft_release.delete_asset("2026-test", "owner/repo", name)
        self.assertEqual(run.call_count, 2)

    def test_download_asset_raises_when_no_file_appears(self) -> None:
        # A zero exit with no file on disk must not slip through: that is
        # the silent-empty failure run #9 died from downstream.
        success = mock.Mock(returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "vt-chunks" / "app-src" / "report.json"
            with mock.patch.object(
                draft_release, "run", return_value=success
            ):
                with self.assertRaisesRegex(RuntimeError, "no file appeared"):
                    draft_release.download_asset(
                        "2026-test", "owner/repo",
                        "ci-transfer-vt-report--app--src--report.json",
                        destination,
                    )

    def test_download_asset_waits_out_rate_limit(self) -> None:
        # Check Build Viability died 2026-12-10: installation rate
        # limit, 4 short-backoff attempts exhausted. Rate-limited
        # downloads get long waits and more attempts.
        limited = mock.Mock(
            returncode=1, stdout="",
            stderr="HTTP 403: API rate limit exceeded for installation",
        )
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle.tar"

            def fake_run(command, check=False, timeout=300):
                if fake_run.calls < 5:
                    fake_run.calls += 1
                    return limited
                destination.write_bytes(b"tar")
                return mock.Mock(returncode=0, stdout="", stderr="")

            fake_run.calls = 0
            with mock.patch.object(
                draft_release, "run", side_effect=fake_run
            ), mock.patch.object(draft_release.time, "sleep") as sleep:
                draft_release.download_asset(
                    "2026-test", "owner/repo", "bundle.tar", destination
                )
            self.assertTrue(destination.is_file())
            delays = [call.args[0] for call in sleep.call_args_list]
            self.assertTrue(all(delay >= 60 for delay in delays), delays)

    def test_upload_file_waits_out_rate_limit(self) -> None:
        limited = mock.Mock(
            returncode=1, stdout="",
            stderr="HTTP 403: API rate limit exceeded for installation",
        )
        success = mock.Mock(returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            with mock.patch.object(
                draft_release, "run",
                side_effect=[limited] * 6 + [success],
            ) as run, mock.patch.object(
                draft_release.time, "sleep"
            ) as sleep:
                draft_release._upload_file("2026-test", "owner/repo", path)
        self.assertEqual(run.call_count, 7)
        delays = [call.args[0] for call in sleep.call_args_list]
        self.assertTrue(all(delay >= 60 for delay in delays), delays)

    def test_collect_assets_raises_on_apks_without_apk_sources(self) -> None:
        # Run #9's exact state: the draft held the APK under its plain
        # name but no ci-transfer-apk-sources asset, because `gh release
        # upload file#name` sets a label, not the name.  Collect must fail
        # loudly here instead of restoring an unattributed APK and failing
        # far downstream with a misleading error.
        names = ["discord-arm64-v8a-venus-v351.11.-.Stable.apk"]
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=names
            ), mock.patch.object(
                # collect_assets also reads release_info for the
                # resume path; mock it (D-1: no real `gh` in tests).
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "no ci-transfer-apk-sources asset"
                ):
                    draft_release.collect_assets(
                        "2026-test", "owner/repo", Path(directory)
                    )

    def test_collect_assets_quarantines_unrestored_transfer_asset(self) -> None:
        # A listed transfer asset that never lands on disk must fail the
        # step loudly instead of letting later steps report "0 results".
        names = [
            "ci-transfer-build-status--myapp--mysrc--myapp-mysrc-build.txt",
        ]

        def no_download(_tag, _repo, _name, _destination):
            return None

        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=names
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(
                draft_release, "download_asset", side_effect=no_download
            ):
                collected = draft_release.collect_assets(
                    "2026-test", "owner/repo", Path(directory)
                )
                self.assertEqual(collected["build-results"], [])

    def test_collect_assets_quarantines_unparsable_transfer_name(self) -> None:
        names = ["ci-transfer-broken-name"]

        def fake_download(_tag, _repo, name, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(b"x")

        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=names
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(
                draft_release, "download_asset", side_effect=fake_download
            ):
                collected = draft_release.collect_assets(
                    "2026-test", "owner/repo", Path(directory)
                )
                self.assertTrue(collected is not None)

    def test_collect_assets_restores_legacy_layout(self) -> None:
        contents = {
            "ci-transfer-apk-sources--myapp--mysrc--apk-sources.json":
                b'[{"app_name": "myapp", "patch_source": "mysrc", '
                b'"filename": "myapp-arm64-v8a-mysrc-v1.apk"}]',
            "myapp-arm64-v8a-mysrc-v1.apk": b"apk",
            "ci-transfer-build-status--myapp--mysrc--myapp-mysrc-build.txt": b"status=success",
            "ci-transfer-download-status--myapp--mysrc--myapp-mysrc-download.txt": b"status=success",
            "ci-transfer-vt-report--myapp--mysrc--virustotal_base_results.json": b"{}",
            "ci-transfer-base-input--myapp--mysrc--manifest.json": b"{}",
        }

        def fake_download(_tag, _repo, name, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(contents[name])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=list(contents)
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(draft_release, "download_asset", side_effect=fake_download):
                draft_release.collect_assets("2026-test", "owner/repo", root)
            self.assertTrue(
                (root / "all-apks" / "apk-myapp-mysrc" / "myapp-arm64-v8a-mysrc-v1.apk").is_file()
            )
            self.assertTrue(
                (root / "all-apks" / "apk-myapp-mysrc" / "apk-sources.json").is_file()
            )
            self.assertTrue((root / "build-results" / "myapp-mysrc-build.txt").is_file())
            self.assertTrue((root / "failure-results" / "myapp-mysrc-build.txt").is_file())
            self.assertTrue(
                (root / "vt-chunks" / "myapp-mysrc" / "virustotal_base_results.json").is_file()
            )
            self.assertTrue(
                (root / "base-input-artifacts" / "base-input-myapp-mysrc" / "manifest.json").is_file()
            )
            self.assertTrue(
                (root / "base-apk-inputs" / "base-input-myapp-mysrc" / "manifest.json").is_file()
            )

    def test_collect_attributes_apk_via_build_status_record(self) -> None:
        # Production shape (run #11): apk-sources.json names the BASE
        # apk the build consumed, which never equals the signed output's
        # name.  Attribution must come from the build-status record's
        # apk= line, or the APK lands in unattributed/ and the release
        # summary reports the successful build as "Failed: UNKNOWN".
        contents = {
            "ci-transfer-apk-sources--myapp--mysrc--apk-sources.json":
                b'[{"app_name": "myapp", "patch_source": "mysrc", '
                b'"filename": "com.example.base-1.0.apk"}]',
            "myapp-arm64-v8a-mysrc-v1.apk": b"apk",
            "ci-transfer-build-status--myapp--mysrc--myapp-mysrc-build.txt":
                b"app=myapp\nsource=mysrc\nstatus=success\n"
                b"apk=myapp-arm64-v8a-mysrc-v1.apk\n",
            "ci-transfer-build-status--myapp--mysrc--myapp-mysrc.json":
                b'{"app_name": "myapp", "source": "mysrc", '
                b'"output_apks": ["myapp-arm64-v8a-mysrc-v1.apk"]}',
        }

        def fake_download(_tag, _repo, name, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(contents[name])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=list(contents)
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(draft_release, "download_asset", side_effect=fake_download):
                draft_release.collect_assets("2026-test", "owner/repo", root)
            self.assertTrue(
                (root / "all-apks" / "apk-myapp-mysrc" / "myapp-arm64-v8a-mysrc-v1.apk").is_file()
            )
            self.assertFalse((root / "all-apks" / "unattributed").exists())

    def test_collect_assets_only_fetches_requested_groups(self) -> None:
        names = [
            "myapp-arm64-v8a-mysrc-v1.apk",
            "ci-transfer-build-status--myapp--mysrc--myapp-mysrc-build.txt",
        ]
        downloaded: list[str] = []

        def fake_download(_tag, _repo, name, destination):
            downloaded.append(name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(b"x")

        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=names
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(draft_release, "download_asset", side_effect=fake_download):
                draft_release.collect_assets(
                    "2026-test", "owner/repo", Path(directory),
                    only={"build-results"},
                )
        self.assertEqual(
            downloaded,
            ["ci-transfer-build-status--myapp--mysrc--myapp-mysrc-build.txt"],
        )


class WorkflowDelegationTests(unittest.TestCase):
    def test_build_workflow_delegates_large_shell_blocks_to_scripts(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/resolve_build_tools.py", workflow)
        # Two call sites (E7-L3): once per run in download-tools (into
        # the shared tools cache) and once per download-apps leg (into
        # the restored cache; the installer skips the download when
        # the pinned binary is already present).
        self.assertEqual(workflow.count("python3 scripts/install_google_play_clients.py"), 2)
        self.assertIn("python3 scripts/resolve_download_result.py", workflow)
        self.assertIn("python3 -m scripts.create_release", workflow)
        self.assertIn("ensure-draft-release:", workflow)
        self.assertIn("python3 -m scripts.draft_release ensure", workflow)
        self.assertIn("python3 -m scripts.draft_release collect", workflow)
        self.assertIn("prepare-release-tag:", workflow)
        self.assertIn(
            "RELEASE_TAG: ${{ needs.prepare-release-tag.outputs.release_tag }}",
            workflow,
        )
        self.assertNotIn("resolve_tag() {", workflow)
        self.assertNotIn("xargs -0 -r -P 8", workflow)

    def test_verify_mode_input_defaults_to_full(self) -> None:
        # download-probe is an opt-in cheap check; anything that does not
        # explicitly request it (including the daily check-upstream
        # dispatch, which never passes verify_mode) must get the full
        # build behaviour via the declared default.
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        inputs = workflow.split("  workflow_dispatch:", 1)[1].split("\njobs:", 1)[0]
        self.assertIn("verify_mode:", inputs)
        verify_mode = inputs.split("verify_mode:", 1)[1]
        self.assertIn("type: choice", verify_mode)
        self.assertIn("- full", verify_mode)
        self.assertIn("- download-probe", verify_mode)
        self.assertIn("default: 'full'", verify_mode)

    def test_download_probe_skips_tool_failure_reporting(self) -> None:
        # The download-tools job's failure reporter creates/updates
        # [Source Unavailable] issues; a download-probe run must leave no
        # such side effects, like every other reporting step in probe
        # mode.
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        probe = "github.event.inputs.verify_mode != 'download-probe'"
        block = workflow.split("- name: Report Tool Download Failures", 1)[1].split(
            "- name:", 1
        )[0]
        self.assertIn(probe, block)

    def test_download_probe_skips_post_download_steps_and_jobs(self) -> None:
        # In download-probe mode the download legs must stop after the
        # download result is recorded (no VirusTotal scan, no transfer
        # uploads) and the build legs must not build (no patch build,
        # no build artifacts); every downstream job must be skipped,
        # while the download steps themselves stay ungated.
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        probe = "github.event.inputs.verify_mode != 'download-probe'"

        download_apps = workflow.split("  download-apps:", 1)[1].split(
            "\n  build-apps:", 1
        )[0]
        build_apps = workflow.split("  build-apps:", 1)[1].split(
            "\n  report-build-failures:", 1
        )[0]
        for section, step in (
            (download_apps, "Start Concurrent VirusTotal Base APK Scan"),
            (build_apps, "Build APK"),
            (build_apps, "Upload APK to Draft Release"),
        ):
            block = section.split(f"- name: {step}", 1)[1].split("- name:", 1)[0]
            self.assertIn(probe, block, step)
        # The download rounds themselves must not be gated on verify_mode:
        # probing downloadability is the whole point of the mode.
        for step in (
            "Download Base APK (Primary)",
            "Retry Base APK download through Japan",
            "Final provider fallback if Japan path did not succeed",
            "Resolve Download Result",
            "Record Download Result",
        ):
            block = download_apps.split(f"- name: {step}", 1)[1].split("- name:", 1)[0]
            self.assertNotIn("verify_mode", block, step)

        import re

        sections = {}
        matches = list(re.finditer(r"^  ([a-z][a-z0-9-]*):$", workflow, re.M))
        for index, match in enumerate(matches):
            end = matches[index + 1].start() if index + 1 < len(matches) else len(workflow)
            sections[match.group(1)] = workflow[match.start():end]
        for job in (
            "report-build-failures",
            "report-partial-patch-failures",
            "update-base-apk-cache",
            "create-release",
            "persist-successful-state",
            "handle-build-failure",
        ):
            header = sections[job].split("    steps:", 1)[0]
            self.assertIn(probe, header, job)

    def test_asset_transfer_uses_draft_release_not_artifacts(self) -> None:
        # The artifact storage quota is precious; transfer goes through
        # the per-run draft release.  RC4-01 carves out ONE narrow
        # exception: the build leg may not hold the write token its
        # draft uploads need, so its outputs reach the separate
        # upload-build-outputs job as a short-lived (1-day) artifact --
        # uploaded in build-apps, downloaded in upload-build-outputs,
        # and nowhere else.  The ensure step (the only step that
        # creates anything) is gated out of download-probe mode.
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        import re

        matches = list(re.finditer(r"^  ([a-z][a-z0-9-]*):$", workflow, re.M))
        sections = {}
        for index, match in enumerate(matches):
            end = (
                matches[index + 1].start()
                if index + 1 < len(matches)
                else len(workflow)
            )
            sections[match.group(1)] = workflow[match.start() : end]
        # Narrow artifact exceptions, all kilobyte payloads with
        # 1-day retention (tripwire logs: 14 days, evidence only):
        # build-output handover (RC4-01), leg-status (item C),
        # leg-meta + api-count (2026-12-11 API reduction), and the
        # base-APK cache asset snapshot (PDCA P-15: one JSON listing
        # shared to download legs instead of per-leg paging).  The
        # build-output handover is the ONE APK-bearing artifact
        # (PDCA P-93 inventory in SETUP.md); every other APK stays a
        # draft asset, and the leg-meta draft copy remains the
        # resume-from-draft source.
        allowed_upload_names = (
            "build-output-", "leg-status-", "leg-meta-",
            "api-count-", "tripwire-logs-",
            "base-apk-cache-asset-snapshot",
        )
        allowed_download_refs = (
            "pattern: leg-status-*", "pattern: leg-meta-*",
            "pattern: api-count-*", "name: leg-meta-",
            "name: build-output-",
            "name: base-apk-cache-asset-snapshot",
        )
        for job, section in sections.items():
            for chunk in section.split("uses: actions/upload-artifact")[1:]:
                name = re.search(r"name: (\S+)", chunk[:400]).group(1)
                self.assertTrue(
                    name.startswith(allowed_upload_names),
                    f"{job}: artifact upload {name} is not a "
                    "narrow kilobyte exception",
                )
            if "actions/download-artifact" in section:
                for chunk in section.split(
                    "uses: actions/download-artifact"
                )[1:]:
                    ref = re.search(
                        r"(?:pattern|name): (\S+)", chunk[:400]
                    ).group(1)
                    self.assertTrue(
                        any(
                            ref.startswith(prefix.split(": ", 1)[1])
                            for prefix in allowed_download_refs
                        ),
                        f"{job}: artifact download {ref} is not a "
                        "narrow kilobyte exception",
                    )
        self.assertIn(
            "actions/upload-artifact", sections["build-apps"]
        )
        self.assertIn(
            "actions/download-artifact",
            sections["upload-build-outputs"],
        )
        ensure = workflow.split("- name: Ensure Draft Release", 1)[1].split("- name:", 1)[0]
        self.assertIn("verify_mode != 'download-probe'", ensure)
        upload_result = workflow.split("- name: Upload Download Leg Outputs", 1)[1].split("- name:", 1)[0]
        self.assertIn("verify_mode != 'download-probe'", upload_result)

        operations = Path(".github/workflows/operations.yml").read_text(encoding="utf-8")
        rebuild = operations.split("rebuild-release-details:", 1)[1]
        self.assertNotIn("actions/download-artifact", rebuild)
        self.assertIn("scripts.draft_release collect --root . --layout details", rebuild)

    def _job_section(self, workflow: str, job: str) -> str:
        import re

        matches = list(re.finditer(r"^  ([a-z][a-z0-9-]*):$", workflow, re.M))
        for index, match in enumerate(matches):
            if match.group(1) == job:
                end = (
                    matches[index + 1].start()
                    if index + 1 < len(matches)
                    else len(workflow)
                )
                return workflow[match.start():end]
        self.fail(f"job {job} not found")

    def test_report_build_failures_job_is_serialized(self) -> None:
        # D6, as amended by W2-42 / C7-06: overlapping manual runs
        # must not race issue creation. The original fix gave the
        # reporter its own job-level concurrency group — but a
        # job-level group REPLACES the workflow-level build-and-
        # release group for that job, punching a hole in the run
        # serialization. The reporter is now serialized by the
        # workflow-level group itself: it must not declare a
        # job-level group of its own.
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        section = self._job_section(workflow, "report-build-failures")
        header = section.split("    steps:", 1)[0]
        self.assertNotIn("concurrency:", header)
        self.assertIn(
            "concurrency:\n  group: build-and-release\n  cancel-in-progress: false",
            workflow.split("\non:", 1)[0],
        )

    def test_close_resolved_issues_is_not_gated_on_create_release(self) -> None:
        # D3, as amended by AO-WF-08: the closer is its own job and a
        # failed/absent release must not keep resolved issues open, so
        # its condition never gates on the create-release result. But
        # since AO-WF-08 it does NEED create-release for ordering, so
        # the persist-inputs snapshot exists before it consumes build
        # results (collecting the draft raced with finalization's
        # ci-transfer-* deletion). persist-successful-state still does
        # not carry the closer step.
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        section = self._job_section(workflow, "close-resolved-issues")
        header = section.split("    steps:", 1)[0]
        self.assertIn("build-apps", header)
        needs_line = next(
            line for line in header.splitlines() if line.strip().startswith("needs:")
        )
        self.assertIn("create-release", needs_line)
        self.assertNotIn("needs.create-release.result", header)
        self.assertNotIn("persist-successful-state", header)
        self.assertNotIn(
            "verify_mode != 'download-probe'", header
        )  # the job itself runs for probes too
        persist = self._job_section(workflow, "persist-successful-state")
        self.assertNotIn("close_resolved_build_issues", persist)
        # Full builds close from build reports; probes close from job
        # conclusions via the script's --probe-run mode.
        self.assertIn("close_resolved_build_issues.py --directory", section)
        self.assertIn("close_resolved_build_issues.py --probe-run", section)
        self.assertIn("verify_mode == 'download-probe'", section)

    def test_provider_rescue_step_receives_tailscale_exit_node(self) -> None:
        # The final provider rescue re-runs download_apks.py, whose
        # Tailscale retry resolves TS_EXIT_NODE from the environment;
        # the step must pass the repository variable through.
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        rescue = workflow.split("id: download-apk-provider-rescue", 1)[1].split(
            "- name:", 1
        )[0]
        self.assertIn("TS_EXIT_NODE: ${{ vars.TS_EXIT_NODE }}", rescue)
        self.assertIn("python3 -m scripts.run_provider_rescue", rescue)


class CleanupStaleDraftsTests(unittest.TestCase):
    NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    OLD = "2026-12-08T11:00:00Z"  # 49h before NOW

    def setUp(self) -> None:
        # W2-26: the sweep now measures each stale draft's
        # footprint via _paginated_asset_sizes (a gh call); stub it
        # so these tests spawn no real gh (gh-guard invariant).
        sizes = mock.patch.object(
            draft_release,
            "_paginated_asset_sizes",
            return_value=[("asset.apk", 123)],
        )
        sizes.start()
        self.addCleanup(sizes.stop)
        # HQ-C-09: the sweep now reads each candidate's body back to
        # check for the manual-publish marker; stub it unmarked so
        # these tests spawn no real gh.
        body = mock.patch.object(
            draft_release, "_draft_body", return_value="Build in progress."
        )
        body.start()
        self.addCleanup(body.stop)

    RELEASES = [
        # Stale leftover from a failed run: delete.
        {"tagName": "2026.12.09.0956", "isDraft": True, "name": "Discord (Venus)",
         "createdAt": OLD},
        # This run's own draft: keep.
        {"tagName": "2026.12.09.1102", "isDraft": True, "name": "Discord (Venus)",
         "createdAt": OLD},
        # Published release with a run-shaped tag: keep.
        {"tagName": "2026.12.08.1337", "isDraft": False, "name": "Morphe AutoBuilds",
         "createdAt": OLD},
        # Functional cache drafts: keep (untagged-* never matches).
        {"tagName": "untagged-1e0fad86fee58cd7cbbd", "isDraft": True,
         "name": "Automated patch bundle cache", "createdAt": OLD},
        {"tagName": "untagged-223fe049a579ce0809a0", "isDraft": True,
         "name": "Automated base APK cache", "createdAt": OLD},
        # A draft whose title claims a cache name: keep regardless.
        {"tagName": "2026.12.07.1530", "isDraft": True,
         "name": "Automated base APK cache", "createdAt": OLD},
    ]

    def test_sweep_deletes_only_stale_run_drafts(self) -> None:
        deleted: list[str] = []
        with mock.patch.object(
            draft_release, "list_releases", return_value=list(self.RELEASES)
        ), mock.patch.object(
            draft_release, "delete_release",
            side_effect=lambda tag, _repo: deleted.append(tag),
        ):
            summary = draft_release.cleanup_stale_drafts(
                "2026.12.09.1102", "owner/repo", now=self.NOW
            )
        self.assertEqual(deleted, ["2026.12.09.0956"])
        self.assertEqual(summary["deleted"], ["2026.12.09.0956"])
        self.assertEqual(summary["failed"], [])
        # W2-26 size accounting.
        self.assertEqual(
            summary["footprints"],
            {"2026.12.09.0956": {"assets": 1, "bytes": 123}},
        )
        self.assertEqual(summary["reclaimed_bytes"], 123)

    def test_age_threshold_protects_in_flight_drafts(self) -> None:
        # Minute-granular tags + a shared draft namespace: a draft an
        # hour old may belong to a run still in flight and must be
        # kept; only drafts at least 24h old are swept.
        releases = [
            {"tagName": "2026.12.10.1100", "isDraft": True, "name": "Young",
             "createdAt": "2026-12-10T11:00:00Z"},  # 1h before NOW
            {"tagName": "2026.12.09.1100", "isDraft": True, "name": "Old",
             "createdAt": "2026-12-09T11:00:00Z"},  # 25h before NOW
            {"tagName": "2026.12.09.1000", "isDraft": True, "name": "Unknown age"},
        ]
        deleted: list[str] = []
        with mock.patch.object(
            draft_release, "list_releases", return_value=releases
        ), mock.patch.object(
            draft_release, "delete_release",
            side_effect=lambda tag, _repo: deleted.append(tag),
        ):
            draft_release.cleanup_stale_drafts(
                "2026.12.10.1159", "owner/repo", now=self.NOW
            )
        self.assertEqual(deleted, ["2026.12.09.1100"])
        self.assertGreaterEqual(
            draft_release.MIN_STALE_DRAFT_AGE.total_seconds(), 24 * 3600
        )

    def test_sweep_handles_mixed_timestamp_formats(self) -> None:
        # B5: the deleting sweep must normalize every timestamp form
        # before comparing ages.  The +09:00 entry is ~1h old in real
        # (UTC) terms — 20:00 JST == 11:00 UTC — so it is an in-flight
        # draft and must be kept; mis-normalizing its wall clock would
        # misjudge its age.  Naive timestamps are treated as UTC by
        # _release_created_at, so a naive entry >24h old IS stale.
        releases = [
            {"tagName": "2026.12.08.0956", "isDraft": True, "name": "Zulu old",
             "createdAt": "2026-12-08T11:00:00Z"},  # 49h before NOW: delete
            {"tagName": "2026.12.10.2000", "isDraft": True, "name": "JST young",
             "createdAt": "2026-12-10T20:00:00+09:00"},  # 1h before NOW: keep
            {"tagName": "2026.12.08.1000", "isDraft": True, "name": "Naive old",
             "createdAt": "2026-12-08T11:00:00"},  # naive->UTC, 49h old: delete
            {"tagName": "2026.12.10.1130", "isDraft": True, "name": "Zulu fresh",
             "createdAt": "2026-12-10T11:30:00Z"},  # 30m before NOW: keep
        ]
        deleted: list[str] = []
        with mock.patch.object(
            draft_release, "list_releases", return_value=releases
        ), mock.patch.object(
            draft_release, "delete_release",
            side_effect=lambda tag, _repo: deleted.append(tag),
        ):
            summary = draft_release.cleanup_stale_drafts(
                "2026.12.10.1159", "owner/repo", now=self.NOW
            )
        self.assertEqual(deleted, ["2026.12.08.0956", "2026.12.08.1000"])
        self.assertEqual(
            summary["deleted"], ["2026.12.08.0956", "2026.12.08.1000"]
        )
        self.assertEqual(summary["failed"], [])

    def test_delete_failure_is_non_fatal_and_others_continue(self) -> None:
        releases = [
            {"tagName": "2026.12.09.0956", "isDraft": True, "name": "A",
             "createdAt": self.OLD},
            {"tagName": "2026.12.09.1039", "isDraft": True, "name": "B",
             "createdAt": self.OLD},
        ]

        def flaky_delete(tag, _repo):
            if tag.endswith("0956"):
                raise RuntimeError("api down")

        with mock.patch.object(
            draft_release, "list_releases", return_value=releases
        ), mock.patch.object(
            draft_release, "delete_release", side_effect=flaky_delete
        ):
            summary = draft_release.cleanup_stale_drafts(
                "2026.12.09.1102", "owner/repo", now=self.NOW
            )
        self.assertEqual(summary["failed"], ["2026.12.09.0956"])
        self.assertEqual(summary["deleted"], ["2026.12.09.1039"])

    def test_cleanup_stale_cli_surfaces_failure(self) -> None:
        # HQ-M-34 (reverses the old never-fails pin): a permanently
        # failing sweep used to exit 0 behind a warning, so orphaned
        # drafts piled up invisibly.  The CLI now reports ::error::
        # and exits 1; the workflow step is continue-on-error, so
        # the build itself stays green.
        with mock.patch.object(
            draft_release, "list_releases",
            side_effect=RuntimeError("gh missing"),
        ), mock.patch.dict(
            "os.environ",
            {"RELEASE_TAG": "2026.12.09.1102", "GITHUB_REPOSITORY": "o/r"},
        ):
            self.assertEqual(draft_release.main(["cleanup-stale"]), 1)

    def test_delete_release_cleans_up_git_tag(self) -> None:
        # HQ-M-36 (reverses the old keeps-git-tag pin): leaving the
        # tag ref behind let a same-minute re-run re-bind to the old
        # commit.  The sweep deletes the ref with the release.
        with mock.patch.object(draft_release, "run") as run_mock:
            run_mock.return_value.stdout = ""
            draft_release.delete_release("2026.12.09.0956", "owner/repo")
        command = run_mock.call_args.args[0]
        self.assertEqual(command[:3], ["gh", "release", "delete"])
        self.assertIn("2026.12.09.0956", command)
        self.assertIn("--cleanup-tag", command)


class RequireBuildResultsScriptTests(unittest.TestCase):
    SCRIPT = Path(".github/scripts/require-build-results.sh")

    def test_script_exists_and_is_syntactically_valid(self) -> None:
        self.assertTrue(self.SCRIPT.is_file())
        result = subprocess.run(
            ["bash", "-n", str(self.SCRIPT)],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_gate_refuses_when_results_missing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                ["bash", str(self.SCRIPT.resolve())],
                cwd=directory, capture_output=True, text=True,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Per-app build results are missing", result.stdout)

    def test_gate_passes_with_results(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            results_dir = Path(directory) / "build-results"
            results_dir.mkdir()
            (results_dir / "myapp-mysrc-build.txt").write_text(
                "app=myapp\nstatus=success\n", encoding="utf-8"
            )
            result = subprocess.run(
                ["bash", str(self.SCRIPT.resolve())],
                cwd=directory, capture_output=True, text=True,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class PersistInputsWiringTests(unittest.TestCase):
    def test_persist_inputs_flow_through_cache_not_draft(self) -> None:
        # Run #11: persist ran after create-release had deleted every
        # ci-transfer-* asset, so collecting from the draft restored
        # nothing and the gate refused.  The plumbing is now: create-
        # release snapshots -> Actions cache -> persist restores.
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")

        create_release = workflow.split("  create-release:", 1)[1].split(
            "\n  persist-successful-state:", 1
        )[0]
        # W2-41: create-release collects the manifest-only group; the
        # full base-inputs (the APKs themselves) are never downloaded
        # by finalization.
        self.assertIn("base-manifests", create_release)
        self.assertNotIn(
            "vt-chunks,base-inputs", create_release
        )
        self.assertIn("persist-inputs", create_release)
        # Third-party actions are SHA-pinned (06-C1/C2); the trailing
        # "# v6" comment records the pinned major version.
        self.assertIn(
            "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6",
            create_release,
        )
        # R7-B-01 (supersedes AO-X-08's unscoped key): the save key
        # is scoped by run_attempt.  The Actions cache is immutable,
        # so an unscoped key made a "Re-run all jobs" attempt
        # silently restore the previous attempt's snapshot — its own
        # fresh save under the same key is discarded — and persist
        # would advance state for pairs this attempt's VT gate
        # actually withheld.
        save = create_release.split(
            "- name: Save Persist Inputs to Cache", 1
        )[1].split("- name:", 1)[0]
        self.assertIn(
            "key: persist-inputs-${{ github.run_id }}-${{ github.run_attempt }}",
            save,
        )
        # AO-X-02 activation: the VT exclusions file must ride along
        # so persist can refuse to advance withheld pairs.
        self.assertIn("virustotal_exclusions.json", create_release)

        # E3-02: the persist-provider-health fallback job sits
        # between persist and close-resolved-issues; the persist
        # section ends where it begins.  (The fallback DOES collect
        # from the draft -- that is its sound path, since it runs
        # precisely when the cache snapshot path did not complete.)
        persist = workflow.split("  persist-successful-state:", 1)[1].split(
            "\n  persist-provider-health:", 1
        )[0]
        self.assertIn(
            "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6",
            persist,
        )
        self.assertNotIn("draft_release collect", persist)
        # R7-B-01: the restore uses the same attempt-scoped key and
        # falls back to earlier attempts of this run via
        # restore-keys, so "Re-run failed jobs" (where this attempt
        # never saved) still reaches the complete attempt-1 snapshot
        # — AO-X-08's resume intent, kept.
        restore = persist.split(
            "- name: Restore Persist Inputs from Cache", 1
        )[1].split("- name:", 1)[0]
        self.assertIn(
            "key: persist-inputs-${{ github.run_id }}-${{ github.run_attempt }}",
            restore,
        )
        self.assertIn("restore-keys: |", restore)
        self.assertIn("persist-inputs-${{ github.run_id }}-", restore)
        self.assertIn("bash .github/scripts/require-build-results.sh", persist)
        # AO-X-02: persist unpacks the exclusions file to the working
        # directory where save_successful_state.py can consume it.
        self.assertIn("persist-inputs/virustotal_exclusions.json", persist)

    def test_persist_inputs_save_and_restore_keys_agree(self) -> None:
        # R7-B-01: the save key and every restore key must be the
        # identical attempt-scoped string.  A drift between them is
        # exactly the silent-stale-snapshot failure: an exact-key
        # restore that misses would fall back to an earlier
        # attempt's snapshot via restore-keys instead of failing.
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")

        def _cache_key(section: str, step: str) -> str:
            block = section.split(step, 1)[1].split("- name:", 1)[0]
            match = re.search(r"^\s*key: (.+?)\s*$", block, re.MULTILINE)
            self.assertIsNotNone(match, f"no cache key in {step}")
            assert match is not None
            return match.group(1)

        create_release = workflow.split("  create-release:", 1)[1].split(
            "\n  persist-successful-state:", 1
        )[0]
        persist = workflow.split("  persist-successful-state:", 1)[1].split(
            "\n  persist-provider-health:", 1
        )[0]
        close = workflow.split("  close-resolved-issues:", 1)[1]
        save_key = _cache_key(
            create_release, "- name: Save Persist Inputs to Cache"
        )
        persist_key = _cache_key(
            persist, "- name: Restore Persist Inputs from Cache"
        )
        close_key = _cache_key(
            close, "- name: Restore Build Results Snapshot"
        )
        self.assertEqual(save_key, persist_key)
        self.assertEqual(save_key, close_key)
        self.assertIn("github.run_attempt", save_key)
        # Each restore also carries the earlier-attempt prefix
        # fallback (AO-X-08's resume intent): without it, "Re-run
        # failed jobs" would miss outright because this attempt
        # never saved.
        for section, step in (
            (persist, "- name: Restore Persist Inputs from Cache"),
            (close, "- name: Restore Build Results Snapshot"),
        ):
            block = section.split(step, 1)[1].split("- name:", 1)[0]
            self.assertIn("restore-keys: |", block)
            self.assertIn("persist-inputs-${{ github.run_id }}-", block)

    def test_stale_draft_cleanup_step_is_wired_and_non_fatal(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        ensure = workflow.split("  ensure-draft-release:", 1)[1].split(
            "\n  build-apps:", 1
        )[0]
        block = ensure.split("- name: Clean Up Stale Run Drafts", 1)[1]
        self.assertIn("continue-on-error: true", block)
        self.assertIn("python3 -m scripts.draft_release cleanup-stale", block)
        self.assertIn("verify_mode != 'download-probe'", block)


class ResumeReportsExclusionsTests(unittest.TestCase):
    """R7-B-02: the resume path re-reports VT exclusions.

    A run killed after publish but before reporting left the
    exclusion issues unfiled; the resume is the last chance to
    file them.  The recovered exclusions file lives in the persist
    snapshot, so the resume must make it visible to the reporter
    (which reads virustotal_exclusions.json in the working
    directory) before calling it — calling the reporter without
    the file would silently report zero exclusions.
    """

    # PDCA P-10: published resume re-proves the VT decision, so
    # the fixture release carries an attributable APK and a VT
    # report with complete provenance naming the tag.
    APK = "cleanapp-arm64-v8a-src-v1.0.apk"
    VT_REPORT_PAYLOAD = {
        "results": [{
            "file": "cleanapp-src-arm64-v8a.apk",
            "sha256": "b" * 64,
            "size": 123,
            "analysis_id": "analysis-cleanapp-src",
            "verdict": "clean",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 25,
            "undetected": 45,
            "timeout": 0,
            "failure": 0,
            "unsupported": 0,
            "method": "uploaded",
            "engines": {},
            "permalink": "https://example.invalid/vt",
            "last_analysis_date": int(time.time()),
            "reanalyzed": False,
        }],
        "failures": [],
        "provenance": {
            "run_id": "4242", "run_attempt": "1", "release_tag": "t",
            "scan_started_at": int(time.time()) - 3600,
        },
    }

    COMPLETE = [
        APK, "SHA256SUMS.txt",
        "virustotal-cache-v1.json", "virustotal_exclusions.json",
        "virustotal_base_results.json", "virustotal_base_results.md",
        # Legacy final VT report assets (pre-2026-12-11 releases)
        # must not make resume refuse a complete published release.
        "virustotal_final_results.json", "virustotal_final_results.md",
    ]

    EXCLUSIONS_PAYLOAD = {
        "version": 1,
        "release_tag": "t",
        "exclusions": [{
            "app_name": "youtube",
            "source": "morphe",
            "verdict": "malicious",
            "reason": "VirusTotal did not return a clean verdict.",
        }],
    }

    def _resume(self, root: Path, *, recover_exclusions: bool,
                extra: tuple = ()) -> None:
        """Run create_release() on a complete published release.

        The fake snapshot mimics _resume_snapshot_persist_inputs:
        with recover_exclusions it writes the exclusions file into
        persist-inputs/; without it the recovery download fails, so
        no exclusions file reaches the snapshot.
        """
        from contextlib import ExitStack

        def fake_snapshot():
            snapshot = root / "persist-inputs"
            snapshot.mkdir(parents=True, exist_ok=True)
            if recover_exclusions:
                (snapshot / "virustotal_exclusions.json").write_text(
                    json.dumps(self.EXCLUSIONS_PAYLOAD), encoding="utf-8"
                )
            return snapshot

        def fake_download(_tag, _repo, name, dest):
            if "resume-integrity" in str(dest):
                # HQ-H-34 content check: the integrity assets must
                # download and parse as JSON.  (The simulated
                # recovery failure below applies only to the
                # persist-snapshot recovery download.)
                payload = (
                    self.EXCLUSIONS_PAYLOAD
                    if name == "virustotal_exclusions.json"
                    else self.VT_REPORT_PAYLOAD
                    if name == "virustotal_base_results.json"
                    else {}
                )
                Path(dest).write_text(json.dumps(payload), encoding="utf-8")
                return
            if name == "virustotal_exclusions.json":
                raise RuntimeError("asset not found")
            Path(dest).write_text(f"{'a' * 64}  {self.APK}\n", encoding="utf-8")

        patches = [
            mock.patch.object(
                create_release.draft_release, "release_info",
                return_value={
                    "isDraft": False, "tagName": "t",
                    "assets": [{"name": name} for name in self.COMPLETE],
                },
            ),
            mock.patch.object(
                create_release.draft_release, "list_asset_names",
                return_value=list(self.COMPLETE),
            ),
            mock.patch.object(
                create_release.draft_release, "download_asset",
                side_effect=fake_download,
            ),
            mock.patch.object(
                create_release.draft_release, "list_asset_records",
                return_value={self.APK: "sha256:" + "a" * 64},
            ),
            mock.patch.object(create_release.draft_release, "delete_asset"),
            mock.patch.object(create_release.draft_release, "publish_draft"),
            mock.patch.object(
                create_release, "snapshot_persist_inputs",
                side_effect=fake_snapshot,
            ),
            mock.patch.object(
                create_release, "PERSIST_INPUTS_DIR", root / "persist-inputs"
            ),
            mock.patch.object(
                create_release, "EXCLUSIONS_PATH",
                root / "virustotal_exclusions.json",
            ),
            mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}),
        ]
        with ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            for patch in extra:
                stack.enter_context(patch)
            create_release.create_release("t", "o/r")

    def test_resume_snapshot_replaces_empty_tag_placeholder(self) -> None:
        # 2026-12-27: a tracked empty-tag virustotal_exclusions.json
        # in the fresh workspace was copied into the persist
        # snapshot, suppressed recovery from the published release,
        # and the persist job's strict load then stranded every
        # source's state (run 51959119358 attempt 2).  A snapshot
        # copy that does not name this release must be replaced by
        # the release's own exclusions asset.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            snapshot = root / "persist-inputs"
            snapshot.mkdir()
            placeholder = {"version": 1, "release_tag": "", "exclusions": []}
            (snapshot / "virustotal_exclusions.json").write_text(
                json.dumps(placeholder), encoding="utf-8"
            )

            def fake_download(_tag, _repo, _name, dest):
                Path(dest).write_text(
                    json.dumps(self.EXCLUSIONS_PAYLOAD), encoding="utf-8"
                )

            with (
                mock.patch.object(
                    create_release, "snapshot_persist_inputs",
                    return_value=snapshot,
                ),
                mock.patch.object(
                    create_release.draft_release, "download_asset",
                    side_effect=fake_download,
                ),
            ):
                create_release._resume_snapshot_persist_inputs("t", "o/r")
            recovered = json.loads(
                (snapshot / "virustotal_exclusions.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(recovered["release_tag"], "t")
            self.assertEqual(
                recovered["exclusions"][0]["app_name"], "youtube"
            )

    def test_resume_reports_recovered_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = mock.Mock()
            self._resume(
                root, recover_exclusions=True,
                extra=(
                    mock.patch.object(
                        report_virustotal_exclusions, "report", report
                    ),
                ),
            )
            report.assert_called_once_with(
                root / "virustotal_exclusions.json",
                expected_tag="t",
                expected_count=None,
            )
            # The reporter reads the recovered file, not an empty one.
            copied = (root / "virustotal_exclusions.json").read_text(
                encoding="utf-8"
            )
            self.assertIn("youtube", copied)

    def test_resume_still_reports_when_nothing_was_recovered(self) -> None:
        # The exclusions file could not be recovered (and the fresh
        # workspace has none): the reporter is still invoked with
        # the release tag expected (B-5 strict load turns the
        # missing file into a job failure in production; here the
        # reporter is mocked, so the resume wiring is what is
        # asserted).
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = mock.Mock()
            self._resume(
                root, recover_exclusions=False,
                extra=(
                    mock.patch.object(
                        report_virustotal_exclusions, "report", report
                    ),
                ),
            )
            report.assert_called_once_with(
                root / "virustotal_exclusions.json",
                expected_tag="t",
                expected_count=None,
            )
            self.assertFalse(
                (root / "virustotal_exclusions.json").exists()
            )

    def test_resume_surfaces_reporter_failure(self) -> None:
        # B-7: a reporter failure on resume surfaces as an error
        # (create_release records published=true first, so persist
        # still runs); it is no longer a silent warning.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(
                create_release.ExclusionReportError
            ):
                self._resume(
                    root, recover_exclusions=True,
                    extra=(
                        mock.patch.object(
                            create_release, "_report_exclusions",
                            side_effect=create_release.ExclusionReportError(
                                "gh down"
                            ),
                        ),
                    ),
                )


BUILD_JOB_ORDER = [
    "test-gate",  # PDCA P-18 fast test gate, needs-ed by download/resume
    "download-tools",
    "tripwire",
    "prepare-matrix",
    "prepare-release-tag",
    "ensure-draft-release",
    "download-apps",
    "build-apps",
    "upload-build-outputs",
    "report-build-failures",
    "report-partial-patch-failures",
    "update-base-apk-cache",
    "check-build-viability",
    "create-release",
    "resume-draft-release",
    "persist-successful-state",
    "persist-provider-health",
    "close-resolved-issues",
    "handle-build-failure",
    "report-run-summary",
    "refresh-search-site",
]


def _build_job_block(workflow: str, job: str) -> str:
    index = BUILD_JOB_ORDER.index(job)
    block = workflow.split(f"\n  {job}:", 1)[1]
    if index + 1 < len(BUILD_JOB_ORDER):
        block = block.split(f"\n  {BUILD_JOB_ORDER[index + 1]}:", 1)[0]
    return block


class WorkflowHardeningTests(unittest.TestCase):
    """Batch I3 (100-point program): workflow-level hardening of build.yml."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        cls.parsed = yaml.safe_load(cls.workflow)
        cls.operations = Path(".github/workflows/operations.yml").read_text(
            encoding="utf-8"
        )
        cls.build_all = Path(".github/workflows/build-all-apps.yml").read_text(
            encoding="utf-8"
        )

    def test_job_inventory_matches_parsed_workflow(self) -> None:
        # RC-D A4: BUILD_JOB_ORDER is hand-maintained; without this check
        # a job added to build.yml is invisible to every test that
        # iterates the list (timeout, permissions, block extraction).
        self.assertEqual(set(self.parsed["jobs"]), set(BUILD_JOB_ORDER))

    def test_build_runs_are_serialized_without_cancelling(self) -> None:
        # R-01/RC-01: minute-granular tags + a shared transfer draft
        # require serialization; cancel-in-progress must stay false so
        # a running build is never killed by the next dispatch.
        header = self.workflow.split("\non:", 1)[0]
        self.assertIn(
            "concurrency:\n  group: build-and-release\n  cancel-in-progress: false",
            header,
        )

    def test_top_level_permissions_default_to_read(self) -> None:
        header = self.workflow.split("\non:", 1)[0]
        self.assertIn("permissions:\n  contents: read", header)

    def test_every_build_job_has_a_timeout(self) -> None:
        for job in BUILD_JOB_ORDER:
            self.assertIn(
                "timeout-minutes:", _build_job_block(self.workflow, job), job
            )

    def test_create_release_timeout_is_evidence_based(self) -> None:
        # AO-WF-07: the 60-minute cap had no full-run duration
        # evidence; 300 is restored until the phase-duration telemetry
        # in the job summary justifies a reduction. This is a
        # JOB-level rule: E7-L2 gives the long STEPS their own caps
        # (Collect 60, Create Release 120, ...), so the assertion
        # reads only the job header above `steps:`.
        block = _build_job_block(self.workflow, "create-release")
        header = block.split("\n    steps:", 1)[0]
        self.assertIn("timeout-minutes: 300", header)
        self.assertNotIn("timeout-minutes: 60", header)

    def test_create_release_steps_have_timeouts(self) -> None:
        # E7-L2: a stalled step inside the 300-minute job must die
        # on its own cap instead of burning the whole job. The caps
        # are per-step worst-case bounds; the 300-minute job cap
        # above still binds the total.
        block = _build_job_block(self.workflow, "create-release")
        expected = {
            "Collect APKs, Build Results and VirusTotal Chunks from Draft Release": 120,
            "Collect All APKs": 30,
            "Consolidate VirusTotal Reports": 30,
            "Upload Consolidated VirusTotal Report": 15,
            "Check if Any APKs Were Built": 30,
            "Generate Release Notes": 30,
            "Create Release": 120,
            "Snapshot Persist Inputs": 15,
            "Save Persist Inputs to Cache": 15,
            "Display Release Summary": 15,
        }
        for name, minutes in expected.items():
            step = block.split(f"- name: {name}", 1)[1].split("- name: ", 1)[0]
            self.assertIn(f"timeout-minutes: {minutes}", step, name)

    def test_prepare_jobs_are_read_only(self) -> None:
        for job in ("prepare-matrix", "prepare-release-tag"):
            block = _build_job_block(self.workflow, job)
            self.assertIn("permissions:\n      contents: read", block, job)

    def test_persist_job_drops_unused_issues_write(self) -> None:
        block = _build_job_block(self.workflow, "persist-successful-state")
        permissions = block.split("permissions:", 1)[1].split("\n\n", 1)[0]
        self.assertIn("contents: write", permissions)
        self.assertNotIn("issues: write", permissions)

    def test_issue_writers_share_one_serialization_group(self) -> None:
        # Amended by W2-42 / C7-06: the issue writers used to share
        # a job-level "report-build-failures" group, but a job-level
        # group replaces the workflow-level build-and-release lock
        # for that job. They now share serialization through the
        # workflow-level group: none of them may declare a job-level
        # concurrency group (persist-successful-state's cross-workflow
        # main-branch-push group is the one deliberate exception).
        for job in (
            "report-build-failures",
            "report-partial-patch-failures",
            "close-resolved-issues",
            "handle-build-failure",
        ):
            block = _build_job_block(self.workflow, job)
            header = block.split("    steps:", 1)[0]
            self.assertNotIn("concurrency:", header, job)
            self.assertNotIn("group: report-build-failures", block, job)

    def test_base_apk_cache_job_is_serialized(self) -> None:
        # Amended by W2-42 / C7-06: the dedicated base-apk-cache
        # job-level group punched the same hole in the workflow lock;
        # the cache cycle is serialized by the workflow-level group.
        block = _build_job_block(self.workflow, "update-base-apk-cache")
        header = block.split("    steps:", 1)[0]
        self.assertNotIn("concurrency:", header)
        self.assertNotIn("group: base-apk-cache", block)

    def test_failure_reporter_covers_post_release_jobs(self) -> None:
        block = _build_job_block(self.workflow, "handle-build-failure")
        for job in (
            "update-base-apk-cache",
            "persist-successful-state",
            "close-resolved-issues",
        ):
            self.assertIn(f"- {job}", block, job)
            self.assertIn(f"needs.{job}.result == 'failure'", block, job)
        self.assertIn("Persist Successful State", block)
        self.assertIn("Failed Job Log Excerpt", block)
        permissions = block.split("permissions:", 1)[1].split("\n\n", 1)[0]
        self.assertIn("actions: read", permissions)

    def test_cache_update_skip_is_visible(self) -> None:
        block = _build_job_block(self.workflow, "update-base-apk-cache")
        self.assertIn("Warn When Cache Update Was Skipped", block)
        self.assertIn("steps.collect-transfer.outcome != 'success'", block)
        self.assertIn("::warning::Base APK cache update skipped", block)

    def test_vt_in_job_wait_is_capped(self) -> None:
        block = _build_job_block(self.workflow, "download-apps")
        wait = block.split("- name: Wait for Concurrent VirusTotal Scan", 1)[1]
        # 300s (raised from 120s on 2026-12-14): at 120s the upload of
        # a fresh, large base APK was still running at finalization
        # and five legs were withheld as unknown.  Verdicts that
        # finish after the cap are recovered by hash lookup in
        # create-release / resume-draft-release.
        self.assertIn("VT_IN_JOB_WAIT_SECONDS: '300'", wait)
        self.assertIn("still running after", wait)
        self.assertNotIn(
            'while kill -0 "$VT_PID" 2>/dev/null; do', self.workflow
        )
        for job in ("create-release", "resume-draft-release"):
            block = _build_job_block(self.workflow, job)
            self.assertIn("Recover Missing VirusTotal Results", block, job)
            self.assertIn(
                "python3 scripts/recover_virustotal_results.py", block, job
            )

    def test_tools_cache_miss_rebuilds_instead_of_failing(self) -> None:
        self.assertNotIn("fail-on-cache-miss: true", self.workflow)
        block = _build_job_block(self.workflow, "build-apps")
        self.assertIn("id: tools-cache", block)
        self.assertIn("- name: Download Tools on Cache Miss", block)
        self.assertIn("steps.tools-cache.outputs.cache-hit != 'true'", block)

    def test_matrix_values_reach_upload_steps_via_env(self) -> None:
        self.assertNotIn('--app "${{ matrix.app_name }}"', self.workflow)
        self.assertNotIn('--source "${{ matrix.source }}"', self.workflow)

    def test_checkouts_drop_persisted_credentials_except_pushers(self) -> None:
        # RC-D A4: this was a raw count proxy (count == 10), which a new
        # job or an extra checkout could defeat while staying green.
        # Semantic rule over the parsed job graph instead.
        # AC-08 tightened the rule: NO checkout persists credentials
        # any more -- the jobs that push to main configure a one-shot
        # credential helper in the pushing step itself (the token
        # lives only in that step's env), so the former exception for
        # pusher jobs is gone.
        operations = yaml.safe_load(self.operations)
        pushers = {
            "build.yml": {"persist-successful-state"},
            "operations.yml": {
                "update-tool-manifest",
                "refresh-download-links",
                "verify-download-links",
                "rebuild-release-details",
            },
        }
        for label, parsed in (
            ("build.yml", self.parsed),
            ("operations.yml", operations),
        ):
            seen: dict[str, int] = {}
            for job_name, job in parsed["jobs"].items():
                runs = "\n".join(
                    str(step.get("run", "")) for step in job.get("steps", [])
                )
                for step in job.get("steps", []):
                    if not str(step.get("uses", "")).startswith("actions/checkout"):
                        continue
                    seen[job_name] = seen.get(job_name, 0) + 1
                    persist = (step.get("with") or {}).get("persist-credentials")
                    self.assertIs(persist, False, f"{label}:{job_name}")
                if job_name in pushers[label]:
                    # Guard against a vacuous pass: the pusher really
                    # was seen, and it authenticates at push time via
                    # the one-shot credential helper.
                    self.assertIn(job_name, seen, f"{label}:{job_name}")
                    self.assertIn("credential.helper", runs, job_name)

    # --- operations.yml ---

    def test_check_upstream_can_file_issues(self) -> None:
        block = self.operations.split("\n  check-upstream:", 1)[1].split(
            "\n  provider-health:", 1
        )[0]
        permissions = block.split("permissions:", 1)[1].split("\n\n", 1)[0]
        self.assertIn("issues: write", permissions)
        self.assertIn("Open or Update Upstream Check Failure Issue", block)
        self.assertIn("if: failure()", block)

    def test_check_upstream_heavy_chain_is_gated_and_cached(self) -> None:
        block = self.operations.split("\n  check-upstream:", 1)[1].split(
            "\n  provider-health:", 1
        )[0]
        self.assertIn("- name: Decide Check Depth", block)
        for step in (
            "Install Dependencies and Download Tools",
            "Detect Version-Pinned Apps",
            "Connect Version Discovery to Tailscale",
            "Check APK Versions",
        ):
            step_block = block.split(f"- name: {step}", 1)[1].split("- name:", 1)[0]
            self.assertIn("steps.depth.outputs.heavy == 'true'", step_block, step)
        self.assertIn("- name: Restore Cached Tools", block)
        self.assertIn("- name: Save Tools to Cache", block)
        self.assertIn("steps.tool-cache-key.outputs.cache-key", block)

    def test_check_upstream_dispatch_is_deduplicated(self) -> None:
        block = self.operations.split("- name: Start Build for Detected Updates", 1)[
            1
        ].split("- name:", 1)[0]
        # AO-WF-05: coverage-based guard, not existence-only.
        self.assertIn("dispatch_coverage.py", block)
        self.assertIn("dispatched=false", block)
        self.assertIn("dispatched=true", block)
        self.assertLess(block.index("gh run list"), block.index("gh workflow run"))
        # The skipped path renders an explicit summary (AO-WF-05).
        self.assertIn("Summarize Skipped Build Dispatch", self.operations)
        self.assertIn("steps.dispatch.outputs.dispatched == 'false'", self.operations)

    def test_check_upstream_stage_gate_covers_all_stages(self) -> None:
        self.assertNotIn("Fail if APK Version Check Was Unhealthy", self.operations)
        block = self.operations.split("- name: Fail if Any Check Stage Failed", 1)[
            1
        ].split("- name:", 1)[0]
        # All seven stage outcomes (AO-WF-06), including the Tailscale
        # chain whose later steps are "skipped" after a failure.
        for marker in (
            "DL_OUTCOME",
            "PINNED_OUTCOME",
            "APKVER_OUTCOME",
            "APKVER_HEALTH",
            "TS_OUTCOME",
            "TS_EXIT_OUTCOME",
            "EGRESS_OUTCOME",
        ):
            self.assertIn(marker, block, marker)
        # Skipped-after-failure is still detected for the egress
        # chain, but since 2026-12-14 (owner decision) an
        # unreachable exit node degrades the check to the default
        # route instead of failing the job: the Tailscale stages
        # feed `degraded`, never `failed`, and the gate reports the
        # state via warning + outputs for the notification issue.
        self.assertIn('TS_EXIT_OUTCOME" != "success"', block)
        self.assertIn('EGRESS_OUTCOME" != "success"', block)
        self.assertIn('degraded="$degraded tailscale-connect"', block)
        self.assertIn('degraded="$degraded tailscale-exit', block)
        self.assertIn('degraded="$degraded japan-egress', block)
        self.assertNotIn('failed="$failed tailscale', block)
        self.assertNotIn('failed="$failed japan-egress', block)
        self.assertIn("japan_egress_degraded=true", block)
        self.assertIn("japan_egress_degraded=false", block)
        self.assertIn("::warning::Japan exit node unreachable", block)
        # Detection stages still fail the job.
        self.assertIn('failed="$failed tools-download"', block)
        self.assertIn('failed="$failed pinned-detection"', block)
        self.assertIn('failed="$failed apk-version-check"', block)

    def test_check_upstream_egress_degraded_issue_lifecycle(self) -> None:
        # Degraded egress files/updates a notification issue whose
        # wording matches reality (continued on the default route,
        # job did not fail), and recovery closes it. The legacy
        # failure issue closes on any completed check.
        block = self.operations.split("\n  check-upstream:", 1)[1].split(
            "\n  provider-health:", 1
        )[0]
        notify = block.split("- name: Open or Update Japan Egress Degraded Issue", 1)[
            1
        ].split("- name:", 1)[0]
        self.assertIn("steps.stage-gate.outputs.japan_egress_degraded == 'true'", notify)
        self.assertIn("steps.stage-gate.outcome == 'success'", notify)
        self.assertIn(
            "Japan exit node unreachable; upstream check continued on default route",
            notify,
        )
        self.assertIn("continued on the default route", notify)
        close = block.split("- name: Close Recovered Upstream Check Issues", 1)[
            1
        ].split("- name:", 1)[0]
        self.assertIn("steps.stage-gate.outcome == 'success'", close)
        self.assertIn("Automated upstream check failed", close)
        self.assertIn(
            "Japan exit node unreachable; upstream check continued on default route",
            close,
        )
        # Close runs before dispatch so a dispatch failure can
        # still file a fresh failure issue afterwards.
        self.assertLess(
            block.index("- name: Close Recovered Upstream Check Issues"),
            block.index("- name: Start Build for Detected Updates"),
        )

    def test_check_upstream_stage_gate_runs_before_dispatch(self) -> None:
        # AO-WF-06: a failed stage must be able to prevent the build
        # it was supposed to validate.
        gate = self.operations.index("- name: Fail if Any Check Stage Failed")
        dispatch = self.operations.index("- name: Start Build for Detected Updates")
        self.assertLess(gate, dispatch)

    def test_operations_no_longer_uploads_artifacts(self) -> None:
        self.assertNotIn("upload-artifact", self.operations)
        self.assertIn("docs: update bilingual direct APK links [skip ci]", self.operations)

    # --- build-all-apps.yml ---

    def test_build_all_trigger_matches_documented_contains(self) -> None:
        # HQ-C-12 (LEG-06 ruling): the trigger is anchored to the
        # standalone bracketed marker at the subject start; a mere
        # mention never fires a full build.
        self.assertIn(
            "startsWith(github.event.head_commit.message, '[BuildAllApps]')",
            self.build_all,
        )
        self.assertNotIn(
            "contains(github.event.head_commit.message, 'BuildAllApps')",
            self.build_all,
        )
        permissions = self.build_all.split("permissions:", 1)[1].split("\njobs:", 1)[0]
        self.assertNotIn("contents: read", permissions)

    def test_build_all_never_silently_drops_a_request(self) -> None:
        # AO-WF-05: no existence-only early exit, and the summary is
        # rendered only when a dispatch actually happened.
        self.assertNotIn("skipping duplicate full-build dispatch", self.build_all)
        self.assertNotIn("--status in_progress", self.build_all)
        self.assertIn('echo "dispatched=true" >> "$GITHUB_OUTPUT"', self.build_all)
        self.assertIn(
            "steps.dispatch.outputs.dispatched == 'true'", self.build_all
        )


def _extract_folded_if(block: str) -> str:
    """Reconstruct the expression of a job's folded `if: >-` scalar."""
    lines = block.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == "if: >-":
            collected = []
            for following in lines[index + 1:]:
                if following.strip() and not following.startswith("      "):
                    break
                collected.append(following.strip())
            return " ".join(collected)
    raise AssertionError("no folded if: >- found in block")


def _eval_github_condition(
    expression: str,
    results: dict[str, str],
    verify_mode: str = "full",
    inputs: dict[str, str] | None = None,
    outputs: dict[str, dict[str, str]] | None = None,
) -> bool:
    """Evaluate the subset of GitHub expression syntax used by the
    handle-build-failure condition against a job-result scenario.

    RC-D A6: the evaluator previously substituted only always(),
    needs.*.result and verify_mode; a condition using failure(),
    success(), cancelled() or another inputs.* entry crashed or
    mis-evaluated.  Status functions are evaluated against the
    scenario's needs results with GitHub's job-level semantics.
    """
    expr = expression.strip()
    if expr.startswith("${{"):
        expr = expr[3:]
    if expr.endswith("}}"):
        expr = expr[:-2]
    # contains(needs.*.result, 'cancelled') over the scenario world.
    expr = re.sub(
        r"contains\(needs\.\*\.result,\s*'([a-z]+)'\)",
        lambda m: str(any(r == m.group(1) for r in results.values())),
        expr,
    )
    expr = re.sub(
        r"needs\.([a-z0-9-]+)\.outputs\.([a-z_]+)",
        r"OUTPUTS.get('\1', {}).get('\2', '')",
        expr,
    )
    expr = re.sub(r"needs\.([a-z0-9-]+)\.result", r"RESULTS['\1']", expr)
    expr = expr.replace("always()", "True")
    expr = expr.replace(
        "failure()", str(any(r == "failure" for r in results.values()))
    )
    expr = expr.replace(
        "cancelled()", str(any(r == "cancelled" for r in results.values()))
    )
    expr = expr.replace(
        "success()", str(all(r == "success" for r in results.values()))
    )
    all_inputs = {"verify_mode": verify_mode, "resume_draft_tag": "", **(inputs or {})}
    expr = expr.replace("github.event.inputs.verify_mode", "VERIFY_MODE")
    expr = re.sub(
        r"(?:github\.event\.)?inputs\.([a-z_]+)", r"INPUTS['\1']", expr
    )
    expr = expr.replace("!=", "\x00").replace("==", "\x01")
    expr = expr.replace("&&", " and ").replace("||", " or ").replace("!", " not ")
    expr = expr.replace("\x00", "!=").replace("\x01", "==")
    # Default reporter outputs: succeeded with nothing unreported.
    all_outputs = {
        "report-build-failures": {"unreported_failures": "false"},
        **(outputs or {}),
    }
    env = {
        "RESULTS": results,
        "VERIFY_MODE": verify_mode,
        "INPUTS": all_inputs,
        "OUTPUTS": all_outputs,
    }
    # Test-only eval: the input is this repository's own workflow file.
    return bool(eval(expr, {"__builtins__": {}}, env))  # noqa: S307


class HandleBuildFailureConditionTests(unittest.TestCase):
    """AO-WF-01: evaluate the fallback reporter's `if` semantically."""

    JOBS = (
        "test-gate",
        "download-tools",
        "prepare-matrix",
        "prepare-release-tag",
        "ensure-draft-release",
        "download-apps",
        "build-apps",
        "upload-build-outputs",
        "report-build-failures",
        "report-partial-patch-failures",
        "update-base-apk-cache",
        "check-build-viability",
        "create-release",
        "resume-draft-release",
        "persist-successful-state",
        "persist-provider-health",
        "close-resolved-issues",
        "report-run-summary",
        "refresh-search-site",
    )

    @classmethod
    def setUpClass(cls) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        cls.parsed = yaml.safe_load(workflow)
        cls.expression = _extract_folded_if(
            _build_job_block(workflow, "handle-build-failure")
        )

    def test_scenario_world_matches_production_needs(self) -> None:
        # RC-D A6: the scenario world must be exactly the job's needs —
        # a fixed tuple silently diverges when build.yml adds/removes a
        # need, and ancestor results the expression references (or newly
        # should) become unrepresentable.
        needs = self.parsed["jobs"]["handle-build-failure"]["needs"]
        self.assertEqual(set(self.JOBS), set(needs))

    def _fires(self, outputs=None, **overrides: str) -> bool:
        results = {job: "success" for job in self.JOBS}
        results.update(overrides)
        return _eval_github_condition(self.expression, results, outputs=outputs)

    def test_ancestor_failure_with_reporter_skipped_fires(self) -> None:
        # Skip propagation: download-tools fails, so the reporter is
        # skipped (result 'skipped', i.e. != 'success'); the fallback
        # must fire via the first branch.
        self.assertTrue(
            self._fires(
                **{
                    "download-tools": "failure",
                    "report-build-failures": "skipped",
                    "build-apps": "skipped",
                    "create-release": "skipped",
                }
            )
        )

    def test_download_probe_never_fires(self) -> None:
        results = {job: "success" for job in self.JOBS}
        results["build-apps"] = "failure"
        results["report-build-failures"] = "failure"
        self.assertFalse(
            _eval_github_condition(
                self.expression, results, verify_mode="download-probe"
            )
        )

    def test_persist_failure_fires_despite_reporter_success(self) -> None:
        self.assertTrue(
            self._fires(**{"persist-successful-state": "failure"})
        )

    def test_cache_failure_fires_despite_reporter_success(self) -> None:
        self.assertTrue(self._fires(**{"update-base-apk-cache": "failure"}))

    def test_close_failure_fires_despite_reporter_success(self) -> None:
        self.assertTrue(self._fires(**{"close-resolved-issues": "failure"}))

    def test_upload_failure_fires_despite_reporter_success(self) -> None:
        # RC4-01: an upload-build-outputs failure means the build
        # results never reached the draft; like the other post-build
        # infrastructure failures it must file the fallback issue
        # even when the detailed reporter exited 0.
        self.assertTrue(self._fires(**{"upload-build-outputs": "failure"}))

    def test_provider_health_failure_fires_despite_reporter_success(self) -> None:
        # E3-02: the health-fallback job is a post-release job like
        # persist/close; its failure must file the fallback issue too.
        self.assertTrue(self._fires(**{"persist-provider-health": "failure"}))

    def test_build_failure_with_reporter_success_does_not_fire(self) -> None:
        # The detailed reporter already filed per-app issues; the
        # fallback must not duplicate them.
        self.assertFalse(self._fires(**{"build-apps": "failure"}))

    def test_build_failure_with_reporter_failure_fires(self) -> None:
        self.assertTrue(
            self._fires(
                **{
                    "build-apps": "failure",
                    "report-build-failures": "failure",
                }
            )
        )



    def test_reporter_failure_alone_fires(self) -> None:
        # P-13/I-02: the reporter now exits non-zero when issue
        # publishing failed or statuses were not collected, so its
        # failure alone means failures may be unreported; the
        # fallback must fire (the old expectation assumed a reporter
        # failure with nothing behind it).
        self.assertTrue(
            self._fires(**{"report-build-failures": "failure"})
        )

    def test_create_release_failure_fires_despite_reporter_success(self) -> None:
        self.assertTrue(self._fires(**{"create-release": "failure"}))

    def test_cancelled_build_fires(self) -> None:
        self.assertTrue(
            self._fires(
                **{"build-apps": "cancelled", "report-build-failures": "cancelled"}
            )
        )

    def test_resume_failure_fires(self) -> None:
        self.assertTrue(self._fires(**{"resume-draft-release": "failure"}))

    def test_build_failure_with_unreported_failures_fires(self) -> None:
        # Reporter exited 0 but reports unreported failures: counts,
        # not just the result, decide suppression.
        self.assertTrue(
            self._fires(
                outputs={
                    "report-build-failures": {"unreported_failures": "true"}
                },
                **{"build-apps": "failure"},
            )
        )

    def test_build_failure_with_empty_reporter_outputs_fires(self) -> None:
        self.assertTrue(
            self._fires(
                outputs={"report-build-failures": {}},
                **{"build-apps": "failure"},
            )
        )

    def test_all_success_does_not_fire(self) -> None:
        self.assertFalse(self._fires())


class ConcurrencyQueueTests(unittest.TestCase):
    """AO-WF-02: queued work must not be silently replaced."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")

    def test_workflow_group_keeps_pending_dispatches(self) -> None:
        header = self.workflow.split("\non:", 1)[0]
        self.assertIn(
            "concurrency:\n  group: build-and-release\n"
            "  cancel-in-progress: false\n  queue: max",
            header,
        )

    def test_job_groups_keep_pending_work(self) -> None:
        # AO-WF-02, as amended by W2-42 / C7-06: pending work must
        # not be silently replaced. The listed jobs used to carry
        # their own groups with queue: max — but a job-level group
        # replaces the workflow-level lock for that job. They now
        # inherit the workflow-level build-and-release group, which
        # itself declares queue: max + cancel-in-progress: false
        # (asserted above), so the guarantee is unchanged. The one
        # job that keeps its own group (persist-successful-state,
        # cross-workflow main-branch-push) must keep queue: max.
        for job in (
            "report-build-failures",
            "report-partial-patch-failures",
            "update-base-apk-cache",
            "create-release",
            "close-resolved-issues",
            "handle-build-failure",
        ):
            block = _build_job_block(self.workflow, job)
            header = block.split("    steps:", 1)[0]
            self.assertNotIn("concurrency:", header, job)
        persist = _build_job_block(self.workflow, "persist-successful-state")
        self.assertIn("queue: max", persist)
        self.assertIn("cancel-in-progress: false", persist)


class VtFinalizeScanTests(unittest.TestCase):
    """AO-WF-03: no partial VT cache/report may be saved or uploaded."""

    SCRIPT = Path(".github/scripts/finalize-vt-scan.sh")

    @staticmethod
    def _alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        stat = Path(f"/proc/{pid}/stat")
        if stat.exists():
            return stat.read_text(encoding="utf-8").rsplit(") ", 1)[1][0] != "Z"
        return True

    def _run_finalize(self, directory: Path, pid: str | None) -> tuple[subprocess.CompletedProcess, Path]:
        output = Path(directory) / "github-output.txt"
        env = dict(os.environ)
        env["GITHUB_OUTPUT"] = str(output)
        if pid is None:
            env.pop("VT_PID", None)
        else:
            env["VT_PID"] = pid
        result = subprocess.run(
            ["bash", str(self.SCRIPT)],
            env=env, capture_output=True, text=True, timeout=60,
        )
        return result, output

    def test_script_is_syntactically_valid(self) -> None:
        result = subprocess.run(
            ["bash", "-n", str(self.SCRIPT)], capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_slow_scanner_is_terminated_and_reported_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            child_pid_file = root / "child.pid"
            scanner = root / "fake-scanner.sh"
            scanner.write_text(
                "#!/usr/bin/env bash\n"
                f"sleep 60 & echo $! > {child_pid_file}\n"
                # Simulate a partially written cache file.
                "echo '{\"partial\":' > vt-results.json\n"
                "wait\n",
                encoding="utf-8",
            )
            proc = subprocess.Popen(["bash", str(scanner)], cwd=directory)
            try:
                for _ in range(50):
                    if child_pid_file.exists():
                        break
                    self.assertIsNone(proc.poll(), "fake scanner exited early")
                    time.sleep(0.1)
                child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
                result, output = self._run_finalize(root, str(proc.pid))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    "vt_completed=false", output.read_text(encoding="utf-8")
                )
                proc.wait(timeout=10)
                self.assertFalse(self._alive(child_pid), "scanner child survived")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)

    def test_finished_scanner_reports_complete(self) -> None:
        proc = subprocess.Popen(["bash", "-c", "exit 0"])
        proc.wait(timeout=10)
        with tempfile.TemporaryDirectory() as directory:
            result, output = self._run_finalize(Path(directory), str(proc.pid))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "vt_completed=true", output.read_text(encoding="utf-8")
            )

    def test_no_scanner_reports_complete(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result, output = self._run_finalize(Path(directory), None)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "vt_completed=true", output.read_text(encoding="utf-8")
            )

    def test_downstream_steps_wait_for_finalize(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        block = _build_job_block(workflow, "download-apps")
        wait = block.index("- name: Wait for Concurrent VirusTotal Scan")
        finalize = block.index("- name: Finalize VirusTotal Scan")
        upload = block.index("- name: Upload Download Leg Outputs")
        self.assertLess(wait, finalize)
        self.assertLess(finalize, upload)
        # Fresh rule: no VT hash-cache save step exists.
        self.assertNotIn("Save VirusTotal Hash Cache", block)
        self.assertNotIn("Restore VirusTotal Hash Cache", block)
        # The leg upload always runs; the VT chunk (which carries
        # pending analysis_ids) rides whenever it exists, even
        # when the scan was terminated at the cap.
        upload_step = block.split(
            "- name: Upload Download Leg Outputs", 1
        )[1].split("- name:", 1)[0]
        self.assertIn(
            "VT_COMPLETED: ${{ steps.vt-finalize.outputs.vt_completed }}",
            upload_step,
        )
        self.assertIn(
            "if [ -f vt-results/virustotal_base_results.json ]; then",
            upload_step,
        )


def _load_dispatch_coverage():
    path = Path(".github/scripts/dispatch_coverage.py")
    spec = importlib.util.spec_from_file_location("dispatch_coverage", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DispatchCoverageTests(unittest.TestCase):
    """AO-WF-05 / AO-X-09: the check-upstream guard compares inputs."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.coverage = _load_dispatch_coverage()

    def _requested(self, sources="", apps="", apks=()):
        return {
            "sources": set(filter(None, sources.split(","))),
            "apps": set(filter(None, apps.split(","))),
            "apks": set(apks),
        }

    def _run(self, status, title, database_id=1):
        return {"databaseId": database_id, "status": status, "displayTitle": title}

    def test_parse_run_inputs(self) -> None:
        parsed = self.coverage.parse_run_inputs(
            'Build and Release APKs [sources=morphe,anddea apps=discord '
            'apks=["youtube"] all=false]'
        )
        self.assertEqual(parsed["sources"], {"morphe", "anddea"})
        self.assertEqual(parsed["apps"], {"discord"})
        self.assertEqual(parsed["apks"], {"youtube"})
        self.assertFalse(parsed["all"])
        self.assertIsNone(self.coverage.parse_run_inputs("Build and Release APKs"))

    def test_superset_run_covers_subset_request(self) -> None:
        runs = [
            self._run(
                "in_progress",
                "Build [sources=morphe,anddea apps= apks=[] all=false]",
            )
        ]
        found = self.coverage.find_covering_run(runs, self._requested(sources="morphe"))
        self.assertIsNotNone(found)

    def test_narrower_run_does_not_cover(self) -> None:
        runs = [
            self._run(
                "in_progress",
                "Build [sources=morphe apps= apks=[] all=false]",
            )
        ]
        found = self.coverage.find_covering_run(
            runs, self._requested(sources="morphe,anddea")
        )
        self.assertIsNone(found)

    def test_full_build_covers_everything(self) -> None:
        runs = [self._run("queued", "Build [sources= apps= apks=[] all=true]")]
        found = self.coverage.find_covering_run(
            runs, self._requested(sources="morphe", apps="discord", apks=("youtube",))
        )
        self.assertIsNotNone(found)

    def test_pending_run_counts_as_live(self) -> None:
        # AO-X-09: a run held by the concurrency group is "pending";
        # the old in_progress/queued-only probe missed it.
        runs = [self._run("pending", "Build [sources= apps= apks=[] all=true]")]
        found = self.coverage.find_covering_run(runs, self._requested(sources="morphe"))
        self.assertIsNotNone(found)

    def test_completed_run_does_not_cover(self) -> None:
        runs = [self._run("completed", "Build [sources= apps= apks=[] all=true]")]
        found = self.coverage.find_covering_run(runs, self._requested(sources="morphe"))
        self.assertIsNone(found)

    def test_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runs_file = Path(directory) / "runs.json"
            runs_file.write_text(
                json.dumps(
                    [
                        self._run(
                            "queued",
                            "Build [sources=morphe apps= apks=[] all=false]",
                            database_id=4242,
                        )
                    ]
                ),
                encoding="utf-8",
            )
            rc = self.coverage.main(
                ["--runs", str(runs_file), "--sources", "morphe"]
            )
            self.assertEqual(rc, 0)
            rc = self.coverage.main(
                ["--runs", str(runs_file), "--sources", "anddea"]
            )
            self.assertEqual(rc, 1)
            rc = self.coverage.main(
                ["--runs", str(Path(directory) / "missing.json"), "--sources", "morphe"]
            )
            self.assertEqual(rc, 1)
            # End-to-end through the interpreter, as the workflow runs
            # it: stdout carries the covering run's databaseId.
            script = Path(".github/scripts/dispatch_coverage.py").resolve()
            result = subprocess.run(
                [
                    sys.executable, str(script),
                    "--runs", str(runs_file), "--sources", "morphe",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "4242")


class PostReleaseWiringTests(unittest.TestCase):
    """Cross-domain workflow wiring: AO-X-01, AO-SCR-01, AO-WF-07/08."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = Path(".github/workflows/build.yml").read_text(encoding="utf-8")

    def test_persist_is_gated_on_skip_release(self) -> None:
        # AO-X-01: a zero-APK run makes create-release succeed with
        # skip_release=true and saves no snapshot; persist must not
        # run (and fail spuriously) in that case.
        create_release = _build_job_block(self.workflow, "create-release")
        # HQ4 #11: effective skip falls back to the fallback step's
        # output when check-apks crashed and wrote none.
        self.assertIn(
            "skip_release: ${{ steps.check-apks.outputs.skip_release || "
            "steps.check-fallback.outputs.skip_release }}",
            create_release,
        )
        persist = _build_job_block(self.workflow, "persist-successful-state")
        condition = _extract_folded_if(persist)
        self.assertIn(
            "needs.create-release.outputs.skip_release == 'false'", condition
        )

    def test_create_release_step_receives_expected_matrix(self) -> None:
        # AO-SCR-01 (workflow half): check_release_assets.py already
        # receives EXPECTED_MATRIX; the Create Release step must too.
        block = _build_job_block(self.workflow, "create-release")
        step = block.split("- name: Create Release", 1)[1].split("- name:", 1)[0]
        self.assertIn(
            "EXPECTED_MATRIX: ${{ needs.prepare-matrix.outputs.matrix }}", step
        )

    def test_create_release_records_phase_durations(self) -> None:
        # AO-WF-07 telemetry.
        block = _build_job_block(self.workflow, "create-release")
        for marker in (
            "Mark Finalization Start",
            "Mark Collect Phase Done",
            "Mark VT Consolidation Phase Done",
            "Report Finalization Phase Durations",
            "GITHUB_STEP_SUMMARY",
        ):
            self.assertIn(marker, block, marker)

    def test_close_consumes_snapshot_after_create_release(self) -> None:
        # AO-WF-08: close no longer depends solely on the draft whose
        # transfer assets finalization deletes.
        block = _build_job_block(self.workflow, "close-resolved-issues")
        self.assertIn("create-release", block.split("steps:", 1)[0])
        restore = block.index("- name: Restore Build Results Snapshot")
        close = block.index("- name: Close Resolved Issues")
        self.assertLess(restore, close)
        snapshot = block.split("- name: Restore Build Results Snapshot", 1)[1].split(
            "- name:", 1
        )[0]
        self.assertIn(
            "key: persist-inputs-${{ github.run_id }}-${{ github.run_attempt }}",
            snapshot,
        )
        # R7-B-01: the close job restores the same attempt-scoped
        # key, with the earlier-attempt prefix fallback for
        # "Re-run failed jobs" (no fresh save in this attempt).
        self.assertIn("restore-keys: |", snapshot)
        self.assertIn("persist-inputs-${{ github.run_id }}-", snapshot)
        # Leg-status artifact collection remains as the fallback
        # when the snapshot cache misses.
        collect = block.split("- name: Collect Leg Status Artifacts", 1)[1].split(
            "- name:", 1
        )[0]
        self.assertIn("collect_leg_artifacts.py", collect)
    def test_rerun_after_publish_guard_wired_into_leg_jobs(self) -> None:
        # 2026-12-27 audit100 A5: attempt > 1 leg/finalization jobs
        # prove the tag is still a draft before any work; attempt 1
        # pays no API call (run_attempt condition).
        for job in (
            "download-apps",
            "build-apps",
            "upload-build-outputs",
            "create-release",
        ):
            block = _build_job_block(self.workflow, job)
            self.assertIn(
                "- name: Refuse Re-run Against Published Release", block, job
            )
            self.assertIn("github.run_attempt > 1", block, job)
            self.assertIn(
                "python3 -m scripts.draft_release assert-draft", block, job
            )
            # Guard precedes the expensive steps of the job.
            guard = block.index("Refuse Re-run Against Published Release")
            checkout = block.index("- name: Checkout Repository")
            self.assertLess(checkout, guard, job)


if __name__ == "__main__":
    unittest.main()
