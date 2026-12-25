"""W1-E regression tests: download time bounds, subprocess timeouts,
toolchain-fallback integrity verification, and dispenser pinning.

Covers W1-23 (run budget), W1-25 (run_process + direct subprocess
timeouts), W1-19 (fail-closed known-good verification) and W1-21
(dispenser commit pin).
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import morphe_toolchain_fallback as fallback
from scripts import save_successful_state
from src import downloader, local_gplaydl_dispenser as dispenser, run_budget, utils


class RunBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        run_budget.reset_download_run()
        self._env = mock.patch.dict("os.environ", {}, clear=False)
        self._env.start()
        import os

        os.environ.pop("DOWNLOAD_RUN_TIMEOUT", None)

    def tearDown(self) -> None:
        self._env.stop()
        run_budget.reset_download_run()

    def test_twenty_minute_default(self) -> None:
        # Unanchored: no budget yet. Once a run begins without an env
        # override, the built-in 1200s default applies (CI overrides
        # it per download step).
        self.assertIsNone(run_budget.run_remaining())
        run_budget.begin_download_run()
        remaining = run_budget.run_remaining()
        self.assertIsNotNone(remaining)
        self.assertGreater(remaining, 1100)
        self.assertLessEqual(remaining, 1200)

    def test_begin_anchors_deadline(self) -> None:
        with mock.patch.dict("os.environ", {"DOWNLOAD_RUN_TIMEOUT": "60"}):
            run_budget.begin_download_run()
            remaining = run_budget.run_remaining()
            self.assertIsNotNone(remaining)
            self.assertGreater(remaining, 50)
            self.assertLessEqual(remaining, 60)

    def test_first_anchor_wins(self) -> None:
        with mock.patch.dict("os.environ", {"DOWNLOAD_RUN_TIMEOUT": "60"}):
            run_budget.begin_download_run()
        with mock.patch.dict("os.environ", {"DOWNLOAD_RUN_TIMEOUT": "5"}):
            run_budget.begin_download_run()
            remaining = run_budget.run_remaining()
            self.assertIsNotNone(remaining)
            self.assertGreater(remaining, 30)

    def test_zero_disables(self) -> None:
        with mock.patch.dict("os.environ", {"DOWNLOAD_RUN_TIMEOUT": "0"}):
            run_budget.begin_download_run()
            self.assertIsNone(run_budget.run_remaining())

    def test_context_manager_keeps_earlier_deadline_and_restores(self) -> None:
        with run_budget.download_run_budget(60):
            outer = run_budget.run_remaining()
            self.assertIsNotNone(outer)
            with run_budget.download_run_budget(3600):
                # The earlier (outer) deadline still governs.
                self.assertAlmostEqual(run_budget.run_remaining(), outer, delta=2)
        self.assertIsNone(run_budget.run_remaining())


class DownloaderBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        run_budget.reset_download_run()

    def tearDown(self) -> None:
        run_budget.reset_download_run()

    def test_chain_timeout_is_configured_cap_without_budget(self) -> None:
        self.assertEqual(
            downloader._effective_chain_timeout(), downloader._chain_timeout()
        )

    def test_chain_timeout_capped_by_run_budget(self) -> None:
        with run_budget.download_run_budget(100):
            capped = downloader._effective_chain_timeout()
            self.assertLessEqual(capped, 100.0)
            self.assertGreater(capped, 90.0)

    def test_attempt_timeout_capped_by_chain_remaining(self) -> None:
        # The run budget enters through _effective_chain_timeout; the
        # per-attempt bound is then the attempt cap intersected with
        # whatever chain budget remains.
        self.assertEqual(
            downloader._effective_attempt_timeout(None), downloader._attempt_timeout()
        )
        self.assertEqual(downloader._effective_attempt_timeout(100), 100.0)
        self.assertEqual(downloader._effective_attempt_timeout(50), 50)

    def test_call_with_budget_times_out(self) -> None:
        with run_budget.download_run_budget(0.3):
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                downloader.call_with_budget(lambda: time.sleep(30), "sleepy tool")
            self.assertLess(time.monotonic() - started, 10)

    def test_call_with_budget_passthrough(self) -> None:
        self.assertEqual(downloader.call_with_budget(lambda: 42, "fast tool"), 42)
        with run_budget.download_run_budget(60):
            self.assertEqual(downloader.call_with_budget(lambda: 7, "fast tool"), 7)


class RunProcessTimeoutTests(unittest.TestCase):
    def test_fast_command_completes(self) -> None:
        output = utils.run_process(
            [sys.executable, "-c", "print('w1e-ok')"], capture=True
        )
        self.assertEqual(output, "w1e-ok")

    def test_timeout_kills_and_raises(self) -> None:
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            utils.run_process(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                timeout=0.5,
            )
        self.assertLess(time.monotonic() - started, 15)


CLI_BYTES = b"fake known-good cli jar bytes"
PATCH_BYTES = b"fake known-good patch bundle bytes"
CLI_ASSET = "morphe-desktop-9.9.8-all.jar"
PATCH_ASSET = "patches-9.9.9.mpp"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FallbackVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.destination = self.root / "known-good"

    def _state(self, *, cli_tag="v9.9.8", patch_tag="v9.9.9", digests=True) -> Path:
        state: dict = {"morphe_cli": cli_tag, "morphe": patch_tag}
        if digests:
            state["morphe_toolchain_digests"] = {
                "cli_tag": cli_tag,
                "patch_tag": patch_tag,
                "cli_sha256": _sha256(CLI_BYTES),
                "patch_sha256": _sha256(PATCH_BYTES),
            }
        path = self.root / "last-tags.json"
        path.write_text(json.dumps(state), encoding="utf-8")
        return path

    def _sources(self) -> Path:
        path = self.root / "morphe.json"
        path.write_text(
            json.dumps(
                [
                    {"user": "example", "repo": "unrelated"},
                    {"user": "MorpheApp", "repo": "morphe-desktop"},
                    {"user": "MorpheApp", "repo": "morphe-patches"},
                ]
            ),
            encoding="utf-8",
        )
        return path

    def _prepare(self, state: Path, *, cli_bytes=CLI_BYTES, patch_bytes=PATCH_BYTES):
        def release(user: str, repo: str, tag: str) -> dict:
            name = CLI_ASSET if repo == "morphe-desktop" else PATCH_ASSET
            return {
                "tag_name": tag,
                "assets": [
                    {"name": name, "browser_download_url": f"https://example.invalid/{name}"}
                ],
            }

        def download(url: str, target: Path) -> bool:
            data = cli_bytes if url.endswith(CLI_ASSET) else patch_bytes
            Path(target).write_bytes(data)
            return True

        with mock.patch("src.utils.detect_github_release", side_effect=release), mock.patch(
            "scripts.download_all_tools.download_asset", side_effect=download
        ):
            return fallback.prepare_known_good_tools(
                state_path=state,
                source_path=self._sources(),
                destination=self.destination,
            )

    def test_prepare_verifies_against_recorded_digests(self) -> None:
        metadata = self._prepare(self._state())
        self.assertEqual(metadata["cli_tag"], "v9.9.8")
        self.assertTrue((self.destination / CLI_ASSET).is_file())
        self.assertTrue((self.destination / PATCH_ASSET).is_file())

    def test_prepare_rejects_tampered_download(self) -> None:
        with self.assertRaises(RuntimeError):
            self._prepare(self._state(), cli_bytes=b"tampered jar bytes")
        self.assertFalse((self.destination / CLI_ASSET).exists())

    def test_prepare_fails_closed_without_any_anchor(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "cannot be verified"):
            self._prepare(self._state(digests=False))

    def test_prepare_rejects_bytes_not_matching_manifest_pin(self) -> None:
        # The current last-tags pair has morphe_cli == the manifest pin:
        # bytes that are not the pinned jar must be rejected even
        # though a digest entry exists for another pair.
        from src import tool_manifest

        pin = tool_manifest.get_tool("morphe-cli").version
        state = self._state(cli_tag=pin)
        with self.assertRaises(RuntimeError):
            self._prepare(state)

    def test_cached_known_good_is_rehashed(self) -> None:
        state = self._state()
        self._prepare(state)
        self.assertTrue(
            fallback._valid_cached_known_good(
                self.destination, "v9.9.8", "v9.9.9", state
            )
        )
        (self.destination / CLI_ASSET).write_bytes(b"tampered cached bytes")
        self.assertFalse(
            fallback._valid_cached_known_good(
                self.destination, "v9.9.8", "v9.9.9", state
            )
        )

    def test_known_good_digests_ignores_other_pair(self) -> None:
        state = self._state()
        data = json.loads(state.read_text(encoding="utf-8"))
        data["morphe_toolchain_digests"]["cli_tag"] = "v0.0.1"
        state.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(fallback.known_good_digests(state), {})

    def test_annotate_primary_success_records_digests(self) -> None:
        tools = self.root / "tools"
        tools.mkdir()
        (tools / CLI_ASSET).write_bytes(CLI_BYTES)
        (tools / PATCH_ASSET).write_bytes(PATCH_BYTES)
        report_path = self.root / "build-report.json"
        report_path.write_text(
            json.dumps({"source": "morphe", "status": "success"}), encoding="utf-8"
        )
        fallback.annotate_primary_success(report_path, tools)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["toolchain_primary_cli_sha256"], _sha256(CLI_BYTES))
        self.assertEqual(report["toolchain_primary_patch_sha256"], _sha256(PATCH_BYTES))

    def test_proven_primary_digests_require_agreement(self) -> None:
        results = self.root / "results"
        results.mkdir()
        report = {
            "source": "morphe",
            "status": "success",
            "toolchain_fallback_used": False,
            "toolchain_primary_cli_sha256": _sha256(CLI_BYTES),
            "toolchain_primary_patch_sha256": _sha256(PATCH_BYTES),
        }
        (results / "build-report.json").write_text(json.dumps(report), encoding="utf-8")
        self.assertEqual(
            save_successful_state._morphe_proven_primary_digests(results),
            (_sha256(CLI_BYTES), _sha256(PATCH_BYTES)),
        )
        report["toolchain_primary_cli_sha256"] = "not-a-digest"
        (results / "build-report.json").write_text(json.dumps(report), encoding="utf-8")
        self.assertIsNone(save_successful_state._morphe_proven_primary_digests(results))


class DispenserPinTests(unittest.TestCase):
    def test_default_ref_is_a_commit_sha(self) -> None:
        self.assertIsNotNone(
            re.fullmatch(r"[0-9a-f]{40}", dispenser.DEFAULT_UPSTREAM_REF)
        )

    def test_clone_upstream_verifies_pinned_head(self) -> None:
        sha = "a" * 40
        commands: list[list[str]] = []

        def fake_must_run(command, **kwargs):
            commands.append(command)
            if "rev-parse" in command:
                return sha + "\n"
            return ""

        with mock.patch.object(dispenser, "_must_run", side_effect=fake_must_run):
            dispenser._clone_upstream("https://example.invalid/repo.git", sha, Path("/tmp/x"))
        flat = [" ".join(command) for command in commands]
        self.assertTrue(any("fetch" in c and sha in c for c in flat))
        self.assertTrue(any("checkout" in c and sha in c for c in flat))
        self.assertFalse(any("--branch" in c for c in flat))

    def test_clone_upstream_rejects_wrong_head(self) -> None:
        sha = "a" * 40

        def fake_must_run(command, **kwargs):
            if "rev-parse" in command:
                return "b" * 40 + "\n"
            return ""

        with mock.patch.object(dispenser, "_must_run", side_effect=fake_must_run):
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                dispenser._clone_upstream(
                    "https://example.invalid/repo.git", sha, Path("/tmp/x")
                )

    def test_clone_upstream_branch_ref_uses_branch_clone(self) -> None:
        commands: list[list[str]] = []

        def fake_must_run(command, **kwargs):
            commands.append(command)
            return ""

        with mock.patch.object(dispenser, "_must_run", side_effect=fake_must_run):
            dispenser._clone_upstream(
                "https://example.invalid/repo.git", "dev-branch", Path("/tmp/x")
            )
        self.assertEqual(len(commands), 1)
        self.assertIn("--branch", commands[0])
        self.assertIn("dev-branch", commands[0])


if __name__ == "__main__":
    unittest.main()
