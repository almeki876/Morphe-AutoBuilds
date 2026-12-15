import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import download_apks
from src import providers
from src.versioning import VersionCandidate


class SmartDownloadRoutingTests(unittest.TestCase):
    def _metadata(self, root: str, app: str, **values) -> None:
        path = Path(root) / "app-metadata"
        path.mkdir(parents=True, exist_ok=True)
        payload = {"package": "example.package", **values}
        (path / f"{app}.json").write_text(json.dumps(payload), encoding="utf-8")

    def test_auto_policy_does_not_handoff_before_providers(self) -> None:
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            os.environ,
            {"GITHUB_ACTIONS": "true", "APP_NAME": "example"},
            clear=False,
        ):
            self._metadata(directory, "example", source_policy="provider-chain")
            old = Path.cwd()
            os.chdir(directory)
            metadata_dir = Path(directory) / "app-metadata"
            patcher = mock.patch.object(
                providers, "APP_METADATA_DIR", metadata_dir
            )
            patcher.start()
            self.addCleanup(patcher.stop)
            try:
                with mock.patch.object(download_apks, "_tailscale_fallback_active") as active:
                    download_apks._request_japan_first_handoff("example")
                active.assert_not_called()
            finally:
                os.chdir(old)

    def test_japan_first_requests_tailscale_before_network(self) -> None:
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            os.environ,
            {"GITHUB_ACTIONS": "true", "APP_NAME": "example"},
            clear=False,
        ):
            self._metadata(
                directory,
                "example",
                source_policy="provider-chain",
                egress_policy="japan-first",
            )
            old = Path.cwd()
            os.chdir(directory)
            metadata_dir = Path(directory) / "app-metadata"
            patcher = mock.patch.object(
                providers, "APP_METADATA_DIR", metadata_dir
            )
            patcher.start()
            self.addCleanup(patcher.stop)
            try:
                with mock.patch.object(download_apks, "_tailscale_fallback_active", return_value=False):
                    with self.assertRaisesRegex(RuntimeError, "japan-first"):
                        download_apks._request_japan_first_handoff("example")
            finally:
                os.chdir(old)

    def test_japan_first_continues_when_tailscale_is_active(self) -> None:
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            os.environ,
            {"GITHUB_ACTIONS": "true", "APP_NAME": "example"},
            clear=False,
        ):
            self._metadata(
                directory,
                "example",
                source_policy="provider-chain",
                egress_policy="japan-first",
            )
            old = Path.cwd()
            os.chdir(directory)
            metadata_dir = Path(directory) / "app-metadata"
            patcher = mock.patch.object(
                providers, "APP_METADATA_DIR", metadata_dir
            )
            patcher.start()
            self.addCleanup(patcher.stop)
            try:
                with mock.patch.object(download_apks, "_tailscale_fallback_active", return_value=True):
                    download_apks._request_japan_first_handoff("example")
            finally:
                os.chdir(old)

    def test_exact_cache_hit_short_circuits_network_origins(self) -> None:
        candidate = VersionCandidate(name="1.2.3", code="123")
        cached = Path("cached-example-v1.2.3.apk")
        with mock.patch.object(download_apks.apk_cache, "restore", return_value=cached) as restore, \
             mock.patch.object(download_apks, "_validate_downloaded_identity") as gate, \
             mock.patch.object(download_apks, "_record_cached_download"):
            result = download_apks._restore_cached_candidate(
                "example", "example.package", "arm64-v8a", [candidate]
            )
        self.assertEqual(result, (cached, "1.2.3"))
        # AO2-SRC-02: the per-app arch must reach the cache restore so
        # arch-unknown legacy assets cannot restore as hits here.
        restore.assert_called_once()
        self.assertEqual(restore.call_args.kwargs.get("arch"), "arm64-v8a")
        # R7-D-3: the identity gate itself must be exercised on the
        # cache-hit path, with the candidate and the arch — mutation
        # M08 (dropping this call) kept both suites green because the
        # call was never asserted. Since the 2026-12-10 ruling, no
        # require_japanese argument is passed.
        gate.assert_called_once_with(
            "example",
            cached,
            "example.package",
            candidate,
            arch="arm64-v8a",
            # HQ #7: exact-cache candidates are explicit versions and
            # gate strictly (name AND resolved versionCode).
            explicit_version=True,
            # Cache hits have no downloading provider; the wiring
            # passes provider="unknown" for signer-observation
            # attribution.
            provider="unknown",
        )

    def test_cache_hit_identity_mismatch_evicts_and_moves_on(self) -> None:
        # R7-D-3: when the gate rejects a restored candidate, the
        # local file is unlinked, the remote asset is evicted, and
        # the next candidate is tried — none of which can happen if
        # the gate call is removed (M08).
        bad = VersionCandidate(name="1.2.3", code="123")
        good = VersionCandidate(name="1.2.4", code="124")
        bad_file = mock.Mock()
        good_file = Path("cached-example-v1.2.4.apk")

        def gate_side_effect(app, path, package, candidate, **kwargs):
            if candidate is bad:
                raise download_apks.apk_identity.ApkIdentityError("mismatch")

        with mock.patch.object(
            download_apks.apk_cache, "restore", side_effect=[bad_file, good_file]
        ), mock.patch.object(
            download_apks, "_validate_downloaded_identity", side_effect=gate_side_effect
        ) as gate, mock.patch.object(
            download_apks.apk_cache, "evict"
        ) as evict, mock.patch.object(
            download_apks.providers, "require_japanese", return_value=False
        ), mock.patch.object(download_apks, "_record_cached_download"):
            result = download_apks._restore_cached_candidate(
                "example", "example.package", "arm64-v8a", [bad, good]
            )
        self.assertEqual(result, (good_file, "1.2.4"))
        self.assertEqual(gate.call_count, 2)
        bad_file.unlink.assert_called_once_with(missing_ok=True)
        evict.assert_called_once_with("example.package", "1.2.3")


if __name__ == "__main__":
    unittest.main()
