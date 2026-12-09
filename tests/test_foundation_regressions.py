"""Regressions from the foundation audit of utils/downloader/browser_fallback.

Each test pins a defect class that previously shipped: treating the plain
response returned by ``cf_aware_get`` as a context manager, network calls
without any timeout, and error handlers that can throw and mask the
original failure.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src import browser_fallback, downloader, utils


class _PlainResponse:
    """Stand-in for a curl_cffi response: deliberately no __enter__/__exit__."""

    def __init__(self, payload):
        self._payload = payload
        self.closed = False

    def raise_for_status(self) -> None:
        pass

    def json(self):
        return self._payload

    def close(self) -> None:
        self.closed = True


class DownloadFromBundleTests(unittest.TestCase):
    def test_bundle_download_does_not_use_response_as_context_manager(self) -> None:
        response = _PlainResponse(
            {"patches": [{"url": "https://example.com/p.mpp", "name": "p"}]}
        )
        with (
            mock.patch.object(
                downloader.utils, "cf_aware_get", return_value=response
            ),
            mock.patch.object(
                downloader,
                "download_resource",
                return_value=Path("p.mpp"),
            ) as download,
            mock.patch.object(
                downloader.utils,
                "detect_github_release",
                side_effect=RuntimeError("no cli"),
            ),
        ):
            files, name = downloader.download_from_bundle(
                {"bundle_url": "https://example.com/bundle.json", "name": "src"}
            )

        self.assertEqual(files, [Path("p.mpp")])
        self.assertEqual(name, "src")
        download.assert_called_once_with("https://example.com/p.mpp")
        self.assertTrue(response.closed)


class DetectGitlabReleaseTimeoutTests(unittest.TestCase):
    def test_gitlab_release_lookup_uses_a_timeout(self) -> None:
        payload = json.dumps(
            [
                {
                    "tag_name": "v1",
                    "name": "v1",
                    "assets": {"links": [], "sources": []},
                    "created_at": "2026-01-01T00:00:00Z",
                }
            ]
        ).encode("utf-8")

        class _HttpResponse:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return payload

        with mock.patch(
            "urllib.request.urlopen", return_value=_HttpResponse()
        ) as urlopen:
            release = utils.detect_gitlab_release("user", "repo", "latest")

        self.assertEqual(release["tag_name"], "v1")
        _, kwargs = urlopen.call_args
        self.assertEqual(kwargs.get("timeout"), 30)


class DownloadWithApkeepTimeoutTests(unittest.TestCase):
    def test_apkeep_subprocess_runs_with_a_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output_dir = Path(directory)

            def fake_run(command, **kwargs):
                (output_dir / "com.example_1.0.apk").write_bytes(b"apk")
                return None

            with (
                mock.patch.object(
                    downloader.shutil, "which", return_value="/usr/bin/apkeep"
                ),
                mock.patch.object(
                    downloader.subprocess, "run", side_effect=fake_run
                ) as run,
            ):
                result = downloader.download_with_apkeep(
                    "com.example", "1.0", output_dir
                )

            self.assertEqual(result, output_dir / "com.example_1.0.apk")
            _, kwargs = run.call_args
            self.assertIn("timeout", kwargs)
            self.assertGreater(kwargs["timeout"], 0)


class BrowserFallbackDeadDriverTests(unittest.TestCase):
    def test_challenge_failure_survives_dead_driver_session(self) -> None:
        class DeadDriver:
            def get(self, url):
                raise RuntimeError("browser challenge persisted")

            @property
            def current_url(self):
                raise RuntimeError("session deleted")

            def quit(self):
                pass

        candidate = utils.VersionCandidate(name="1.0")
        with (
            mock.patch.object(
                browser_fallback, "_new_driver", return_value=DeadDriver()
            ),
            mock.patch.object(
                browser_fallback, "_uptodown_names", return_value=["some-app"]
            ),
        ):
            with self.assertRaises(browser_fallback.BrowserFallbackError) as ctx:
                browser_fallback.resolve_uptodown_download(
                    "some-app", "com.example", candidate
                )

        self.assertIn("browser challenge persisted", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
