"""HQ-A1 remediation batch (2026-12-10, local only).

Discriminating tests for:
- HQ-C-01 deterministic-rejection fail-fast (candidate walk + leg
  outcome marker consumed by the workflow stage conditions);
- HQ-C-03 leg-level run budget spanning all download stages;
- HQ-C-06 Range resume engaging on the direct_url / provider
  candidate paths, and the 206 tail-write corruption hazard;
- HQ-H-04 APKMirror ETA abort recalibration;
- HQ-H-14 provider breaker not counting our own gates' rejections.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import requests

from scripts import download_apks
from src import downloader, provider_breaker, run_budget
from src.versioning import VersionCandidate


class _CodedError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _platform_patches(provider_module):
    config = {"name": "hq-app", "package": "com.example.hq", "cache": False}
    return (
        mock.patch("src.downloader.providers.load_config", return_value=config),
        mock.patch.dict(
            "src.downloader.providers.MODULES", {"apkpure": provider_module}
        ),
        mock.patch(
            "src.downloader.apk_cache.is_valid_apk_archive", return_value=True
        ),
        mock.patch("src.downloader.apk_identity.validate_identity"),
        mock.patch(
            "src.downloader.apk_validation.validate_required_abi",
            return_value=frozenset(),
        ),
        mock.patch("src.downloader.provenance.record"),
    )


def _run_platform(provider_module, candidates, fetch_side_effect):
    patches = _platform_patches(provider_module)
    with mock.patch(
        "src.downloader.download_resource", side_effect=fetch_side_effect
    ) as fetch:
        for patcher in patches:
            patcher.start()
        try:
            result = downloader.download_platform(
                "hq-app",
                "apkpure",
                "cli.jar",
                "patches.rvp",
                "arm64-v8a",
                version_candidates=candidates,
            )
        finally:
            for patcher in reversed(patches):
                patcher.stop()
    return result, fetch


class DeterministicFailFastTests(unittest.TestCase):
    def _provider(self):
        provider_module = mock.Mock()
        provider_module.get_download_link_for_candidate = (
            lambda candidate, app_name, config: "https://example.invalid/x.apk"
        )
        return provider_module

    def test_identity_rejection_stops_candidate_walk(self) -> None:
        calls: list[str] = []

        def fetch(url, **kwargs):
            calls.append(kwargs.get("name", ""))
            raise _CodedError("APK_SIGNER_MISMATCH")

        result, _ = _run_platform(
            self._provider(),
            [VersionCandidate(name="1.0"), VersionCandidate(name="2.0")],
            fetch,
        )
        self.assertIsNone(result.filepath)
        self.assertEqual(result.code, "APK_SIGNER_MISMATCH")
        self.assertEqual(len(calls), 1)  # second candidate never fetched

    def test_transient_failure_still_walks_candidates(self) -> None:
        calls: list[str] = []

        def fetch(url, **kwargs):
            calls.append(kwargs.get("name", ""))
            raise ValueError("transient boom")

        result, _ = _run_platform(
            self._provider(),
            [VersionCandidate(name="1.0"), VersionCandidate(name="2.0")],
            fetch,
        )
        self.assertIsNone(result.filepath)
        self.assertEqual(len(calls), 2)

    def test_candidate_fetch_passes_deterministic_resume_name(self) -> None:
        # HQ-C-06: the provider-candidate path must hand download_resource
        # a target name, otherwise Range resume never engages.
        def fetch(url, **kwargs):
            raise ValueError("stop after capture")

        _, fetch_mock = _run_platform(
            self._provider(), [VersionCandidate(name="1.0")], fetch
        )
        name = fetch_mock.call_args.kwargs.get("name")
        self.assertIsNotNone(name)
        self.assertIn("1.0", name)
        self.assertTrue(name.endswith(".apk"))

    def test_direct_url_fetch_passes_deterministic_resume_name(self) -> None:
        # HQ-C-06: the direct_url path must also hand download_resource
        # a target name so Range resume engages there.
        from src import apk_identity, providers

        config = {
            "direct_url": "https://example.invalid/app.apk",
            "package": "com.example.app",
            "version": "3.2.1",
        }
        captured: dict = {}

        def fake_download(url, **kwargs):
            captured.update(kwargs)
            return Path("payload.apk")

        identity = apk_identity.ApkIdentity("com.example.app", "3.2.1", "77")
        with mock.patch.object(
            providers, "load_config", return_value=dict(config)
        ), mock.patch.object(providers, "MODULES", {}), mock.patch.object(
            providers, "signing_cert_sha256", return_value=None
        ), mock.patch.object(
            downloader.apk_cache, "restore", return_value=None
        ), mock.patch.object(
            downloader.apk_cache, "is_valid_apk_archive", return_value=True
        ), mock.patch.object(
            downloader.apk_cache, "stage", return_value=None
        ), mock.patch.object(
            downloader, "download_resource", side_effect=fake_download
        ), mock.patch.object(
            apk_identity, "validate_identity", return_value=identity
        ), mock.patch.object(
            downloader.apk_validation,
            "validate_required_abi",
            return_value=set(),
        ), mock.patch.object(
            downloader.provenance, "record", return_value=None
        ):
            result = downloader.download_platform(
                "myapp", "github", "cli", "bundle", version_candidates=[]
            )
        self.assertEqual(result[1], "3.2.1")
        self.assertIsNotNone(captured.get("name"))
        self.assertTrue(captured["name"].endswith(".apk"))

    def test_leg_outcome_marks_identity_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            try:
                output_file = Path(directory) / "github-output.txt"
                with mock.patch.dict(
                    os.environ, {"GITHUB_OUTPUT": str(output_file)}
                ):
                    download_apks._write_leg_outcome("APK_PACKAGE_MISMATCH")
                recorded = json.loads(
                    Path("download-leg-outcome.json").read_text(encoding="utf-8")
                )
                self.assertTrue(recorded["deterministic_rejection"])
                self.assertEqual(
                    recorded["download_error_code"], "APK_PACKAGE_MISMATCH"
                )
                self.assertIn(
                    "deterministic_rejection=true",
                    output_file.read_text(encoding="utf-8"),
                )
                with mock.patch.dict(
                    os.environ, {"GITHUB_OUTPUT": str(output_file)}
                ):
                    download_apks._write_leg_outcome("APK_DOWNLOAD_FAILED")
                recorded = json.loads(
                    Path("download-leg-outcome.json").read_text(encoding="utf-8")
                )
                self.assertFalse(recorded["deterministic_rejection"])
            finally:
                os.chdir(previous)


class LegBudgetTests(unittest.TestCase):
    def tearDown(self) -> None:
        run_budget.reset_download_run()

    def test_env_leg_deadline_caps_new_stage_budget(self) -> None:
        deadline = time.time() + 30
        with mock.patch.dict(
            os.environ,
            {run_budget.LEG_DEADLINE_ENV: str(deadline)},
        ):
            run_budget.reset_download_run()
            run_budget.begin_download_run(9999)  # per-stage ask is ignored
            remaining = run_budget.run_remaining()
        self.assertIsNotNone(remaining)
        self.assertLessEqual(remaining, 30)
        self.assertGreater(remaining, 25)

    def test_expired_leg_deadline_leaves_no_budget(self) -> None:
        with mock.patch.dict(
            os.environ,
            {run_budget.LEG_DEADLINE_ENV: str(time.time() - 5)},
        ):
            run_budget.reset_download_run()
            run_budget.begin_download_run(9999)
            remaining = run_budget.run_remaining()
        self.assertIsNotNone(remaining)
        self.assertLessEqual(remaining, 0)

    def test_workspace_file_hands_deadline_to_next_stage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            try:
                with mock.patch.dict(os.environ, {"GITHUB_RUN_ID": "12345"}):
                    os.environ.pop(run_budget.LEG_DEADLINE_ENV, None)
                    run_budget.reset_download_run()
                    run_budget.begin_download_run(30)
                    self.assertTrue(
                        Path(run_budget.LEG_DEADLINE_FILENAME).is_file()
                    )
                    # A later stage (new process) asking for a huge
                    # fresh budget still lands on the leg deadline.
                    run_budget.reset_download_run()
                    run_budget.begin_download_run(9999)
                    remaining = run_budget.run_remaining()
                self.assertIsNotNone(remaining)
                self.assertLessEqual(remaining, 30)
                self.assertGreater(remaining, 25)
            finally:
                run_budget.reset_download_run()
                os.chdir(previous)


class _Response:
    def __init__(self, body, status_code=200, headers=None):
        self._body = body
        self.status_code = status_code
        self.url = "https://example.invalid/app.apk"
        self.headers = {"content-length": str(len(body))}
        if headers:
            self.headers.update(headers)

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}", response=self)

    def iter_content(self, chunk_size):
        for offset in range(0, len(self._body), chunk_size):
            yield self._body[offset : offset + chunk_size]

    def close(self) -> None:
        pass


class ResumeHazardTests(unittest.TestCase):
    def test_206_tail_is_never_written_to_a_renamed_fresh_file(self) -> None:
        # The requested name is a bare archive suffix (".apks"), so
        # download_resource renames the resolved file to
        # "download.apks" -- a different path than the part the Range
        # was negotiated against.  A 206 carries only the tail: it
        # must abort, never land as a tail-only "wb" file whose size
        # matches the 206 Content-Length.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            part = root / "..apks.part"
            part.write_bytes(b"hello ")
            Path(f"{part}.meta.json").write_text(
                json.dumps(
                    {
                        "url": "https://example.invalid/app.apk",
                        "validator": '"v1"',
                    }
                ),
                encoding="utf-8",
            )

            def fake_get(url, **kwargs):
                return _Response(
                    b"world",
                    status_code=206,
                    headers={
                        "content-range": "bytes 6-10/11",
                        "etag": '"v1"',
                    },
                )

            previous = os.getcwd()
            os.chdir(root)
            try:
                with mock.patch(
                    "src.downloader.utils.cf_aware_get", side_effect=fake_get
                ), mock.patch(
                    "src.downloader.utils.retry_after_seconds",
                    return_value=0,
                ):
                    with self.assertRaises(IOError):
                        downloader.download_resource(
                            "https://example.invalid/app.apk",
                            name=".apks",
                            validate_apk=False,
                        )
                # No tail-only file was produced under the resolved name.
                self.assertFalse((root / "download.apks").exists())
            finally:
                os.chdir(previous)


class EtaRuleTests(unittest.TestCase):
    def tearDown(self) -> None:
        run_budget.reset_download_run()

    def test_eta_limit_derives_from_run_budget(self) -> None:
        run_budget.reset_download_run()
        self.assertEqual(downloader._eta_limit_seconds(180.0), 360.0)
        with run_budget.download_run_budget(600):
            limit = downloader._eta_limit_seconds(180.0)
        self.assertGreater(limit, 500)
        self.assertLessEqual(limit, 600)

    def test_healthy_large_download_within_run_budget_not_killed(
        self,
    ) -> None:
        # ~1 MiB at ~160 KiB/s: the old 2x180s-style rule (here the
        # stall window is 0.6 s, so a 1.2 s ETA cap) projects several
        # seconds and would abort; the run budget (60 s) allows it.
        body = bytes(1024 * 1024)

        def stream(chunk_size):
            for offset in range(0, len(body), 8192):
                yield body[offset : offset + 8192]
                time.sleep(0.05)

        class Resp(_Response):
            def iter_content(self, chunk_size):
                yield from stream(chunk_size)

        response = Resp(body)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with run_budget.download_run_budget(60):
                with mock.patch(
                    "src.downloader.utils.cf_aware_get", return_value=response
                ):
                    result = downloader._call_with_progress_timeout(
                        lambda: downloader.download_resource(
                            "https://example.invalid/app.apk",
                            name=str(root / "app.apk"),
                            validate_apk=False,
                        ),
                        0.6,
                        "healthy-large",
                        progress_dir=root,
                    )
            self.assertEqual(result, root / "app.apk")
            self.assertEqual((root / "app.apk").stat().st_size, len(body))

    def test_trickle_below_throughput_floor_still_trips(self) -> None:
        # The stall guard is retained: a ~20 KiB/s trickle (below the
        # throughput floor) for a 512 KiB body still aborts even with
        # a generous run budget.
        body = bytes(512 * 1024)

        def stream(chunk_size):
            for offset in range(0, len(body), 2048):
                yield body[offset : offset + 2048]
                time.sleep(0.1)

        class Resp(_Response):
            def iter_content(self, chunk_size):
                yield from stream(chunk_size)

        response = Resp(body)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with run_budget.download_run_budget(600):
                with mock.patch(
                    "src.downloader.utils.cf_aware_get", return_value=response
                ):
                    with self.assertRaises(TimeoutError):
                        downloader._call_with_progress_timeout(
                            lambda: downloader.download_resource(
                                "https://example.invalid/app.apk",
                                name=str(root / "app.apk"),
                                validate_apk=False,
                            ),
                            1.0,
                            "trickle",
                            progress_dir=root,
                        )


class ProviderBreakerCauseTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._patch = mock.patch.dict(
            os.environ,
            {"PROVIDER_HEALTH_STATE_PATH": str(Path(self._tmp.name) / "s.json")},
        )
        self._patch.start()
        provider_breaker.reset_for_tests()

    def tearDown(self) -> None:
        provider_breaker.reset_for_tests()
        self._patch.stop()
        self._tmp.cleanup()

    def test_identity_cause_is_not_counted_as_provider_failure(self) -> None:
        for _ in range(5):
            provider_breaker.record_outcome(
                "apkmirror", False, cause="identity"
            )
        entry = provider_breaker.current_state()["providers"].get("apkmirror")
        self.assertTrue(entry is None or entry["consecutive_failures"] == 0)
        # A genuine provider failure still counts.
        provider_breaker.record_outcome("apkmirror", False)
        entry = provider_breaker.current_state()["providers"]["apkmirror"]
        self.assertEqual(entry["consecutive_failures"], 1)

    def test_persist_merge_skips_self_inflicted_records(self) -> None:
        state = provider_breaker.empty_state()
        records = [
            {
                "provider": "apkmirror",
                "success": False,
                "cause": "identity",
                "at": "2026-12-10T00:00:00+00:00",
                "run_id": "1",
                "app": "a",
                "source": "s",
            }
        ]
        provider_breaker.apply_outcome_records(state, records)
        entry = state["providers"].get("apkmirror")
        self.assertTrue(entry is None or entry["consecutive_failures"] == 0)


if __name__ == "__main__":
    unittest.main()
