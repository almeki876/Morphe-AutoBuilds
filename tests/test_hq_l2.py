"""HQ-L2 batch: liveness, crash surfacing, withheld display, scoping.

Discriminating tests for HQ-H-01/H-39/C-08/H-40/M-58..M-65/L-45..L-50.
Liveness is exercised against a real local HTTP server, not mocks of
the checker itself.
"""

import http.server
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from scripts import generate_app_status_md as status
from scripts import verify_download_links as vdl
from scripts.generate_direct_download_md import render as render_direct
from scripts.generate_obtainium_md import _filter_target

REPO = Path(__file__).resolve().parent.parent


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200 if self.path == "/live.apk" else 404)
        self.end_headers()

    def do_GET(self):
        self.do_HEAD()

    def log_message(self, *_args):
        pass


class LivenessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_live_and_dead_urls_distinguished(self):
        alive, detail = vdl.check_url_liveness(f"http://127.0.0.1:{self.port}/live.apk")
        self.assertTrue(alive, detail)
        alive, detail = vdl.check_url_liveness(f"http://127.0.0.1:{self.port}/gone.apk")
        self.assertFalse(alive)
        self.assertIn("404", detail)

    def test_dead_entry_reported_as_dead_not_drift(self):
        checker = lambda url: (False, "HTTP 404") if "gone" in url else (True, "HTTP 200")
        problems = vdl.Problems()
        releases = [
            {
                "tag_name": "2099.01.01.0000",
                "published_at": "2099-01-01T00:00:00Z",
                "assets": [
                    {
                        "name": "youtube-arm64-v8a-morphe-v1.0.apk",
                        "browser_download_url": "https://example.invalid/gone.apk",
                    }
                ],
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "my-patch-config.json").write_text(
                json.dumps({"patch_list": [{"app_name": "youtube", "source": "morphe"}]}),
                encoding="utf-8",
            )
            vdl._check_liveness(releases, root, problems, url_checker=checker)
        self.assertTrue(any("[dead]" in i for i in problems.items), problems.items)
        self.assertFalse(any(i.startswith("[drift]") for i in problems.items), problems.items)


class CrashSurfacingTests(unittest.TestCase):
    def test_missing_history_returns_2_and_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "verify-problems.md"
            result = subprocess.run(
                [
                    sys.executable, "-m", "scripts.verify_download_links",
                    "--root", tmp, "--history", "nope.json",
                    "--report", str(report), "--no-liveness",
                ],
                cwd=REPO, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertTrue(report.is_file())
            body = report.read_text(encoding="utf-8")
            self.assertIn("fingerprint=", body)
            self.assertIn("crashed", body)

    def test_obtainium_main_bad_payload_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "catalog.md"
            bad.write_text(
                "# C\n\n## [Morphe](https://example.invalid/m)\n\n"
                "### X\n\n<a href=\"https://apps.obtainium.imranr.dev/redirect?r=bad\">x</a>\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [
                    sys.executable, "-m", "scripts.generate_obtainium_md",
                    "--output", str(bad), "--config", str(Path(tmp) / "c.json"),
                    "--sources", str(Path(tmp) / "s"),
                ],
                cwd=REPO, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)


class ScopingTests(unittest.TestCase):
    TARGETS = [("youtube", "morphe")]

    def test_prerelease_only_asset_does_not_satisfy(self):
        releases = [
            {
                "tag_name": "t1", "prerelease": True,
                "published_at": "2026-12-09T00:00:00Z",
                "assets": [{"name": "youtube-arm64-v8a-morphe-v1.apk"}],
            }
        ]
        self.assertEqual(vdl.plausible_releases(releases), [])
        self.assertEqual(len(vdl._stable_releases(releases)), 0)
        self.assertEqual(
            len(vdl._stable_releases(releases, include_prereleases=True)), 1
        )

    def test_ancient_release_outside_plausible_window(self):
        releases = [
            {"tag_name": "new", "published_at": "2026-12-09T00:00:00Z", "assets": []},
            {"tag_name": "old", "published_at": "2025-01-01T00:00:00Z", "assets": []},
        ]
        scoped = vdl.plausible_releases(releases)
        self.assertEqual([r["tag_name"] for r in scoped], ["new"])

    def test_nonstandard_filter_shape_attributed(self):
        filt = r"youtube.*morphe.*\.apk"
        self.assertEqual(_filter_target(filt, self.TARGETS), ("youtube", "morphe"))
        filt2 = r"^youtube\-(?!music\-).*\-morphe\-.*\.apk$"
        self.assertEqual(_filter_target(filt2, self.TARGETS), ("youtube", "morphe"))

    def test_obtainium_json_drift_function(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "obtainium-apps.json").write_text("{}\n", encoding="utf-8")
            drift = vdl.check_obtainium_json_drift(root)
            self.assertTrue(any("missing" in d for d in drift), drift)


class AppStatusTests(unittest.TestCase):
    TARGETS = [("youtube", "morphe"), ("discord", "venus")]

    def test_withheld_never_ok(self):
        outcomes = {("youtube", "morphe"): "success", ("discord", "venus"): "success"}
        page = status.render(
            {}, self.TARGETS, {}, "en", outcomes,
            exclusions={("youtube", "morphe")},
        )
        self.assertIn("Withheld (VirusTotal)", page)
        self.assertNotIn("| YouTube | Morphe | — | — | OK |", page)
        # No publication evidence in this fixture: history success
        # alone is Status unknown, not OK (audit100 B2).
        self.assertIn("| Discord | venus | — | — | Status unknown |", page)

    def test_unknown_status_mapped_not_raw(self):
        page = status.render({}, self.TARGETS, {}, "en", {("youtube", "morphe"): "unrecorded"})
        self.assertIn("Not yet built", page)
        page2 = status.render({}, self.TARGETS, {}, "ja", {("youtube", "morphe"): "weird-internal"})
        self.assertIn("状態不明", page2)
        self.assertNotIn("weird-internal", page2)

    def test_per_source_version_and_issue_link(self):
        details = {
            ("youtube", "morphe"): {
                "status": "failure", "version": "21.0",
                "run_url": "", "issue_url": "https://example.invalid/issues/7",
                "category": "",
            }
        }
        outcomes = {("youtube", "morphe"): "failure"}
        page = status.render({}, self.TARGETS, {}, "en", outcomes, details=details)
        self.assertIn("`21.0`", page)
        self.assertIn("https://example.invalid/issues/7", page)

    def test_timestamp_and_stale_flag(self):
        page = status.render(
            {}, self.TARGETS, {}, "en", {}, generated_at="2026-12-10 00:00 JST", stale=True
        )
        self.assertIn("Generated: 2026-12-10 00:00 JST", page)
        self.assertIn("Stale", page)


class DirectDownloadTests(unittest.TestCase):
    PAYLOAD = [
        {
            "tag_name": "2026.12.09.1200",
            "published_at": "2026-12-09T03:00:00Z",
            "assets": [
                {
                    "name": "youtube-arm64-v8a-morphe-v21.0.apk",
                    "browser_download_url": "https://example.invalid/yt.apk",
                }
            ],
        }
    ]

    def test_age_shown_and_withheld_hides_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "my-patch-config.json"
            config.write_text(
                json.dumps({"patch_list": [{"app_name": "youtube", "source": "morphe"}]}),
                encoding="utf-8",
            )
            page = render_direct(
                self.PAYLOAD, source_root=root / "sources",
                config_path=config, language="en",
                exclusions={("youtube", "morphe")},
            )
            self.assertIn("day(s) old", page)
            self.assertIn("Withheld by the VirusTotal gate", page)
            self.assertNotIn("https://example.invalid/yt.apk", page)


if __name__ == "__main__":
    unittest.main()
