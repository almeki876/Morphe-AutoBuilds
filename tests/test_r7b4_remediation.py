"""R7-B remediation tests (audit3r7-b): status parser, prune order,
atomic producer writes, provenance fail-open.

- R7-B-08 [Major]: report_build_failure._read_status scanned all lines
  last-wins, so a log tail could overwrite the real header.
- R7-B-09 [Medium]: base-APK prune order was upload-timestamp order;
  a re-staged old version could outrank the semantically newest one.
- R7-B-10 [Medium]: producer status/report writes were in-place;
  a timeout kill mid-write left a torn file for always() upload.
- R7-B-12 [Minor]: provenance._read_entries failed open silently on
  corrupt JSON and the pending flush depended on atexit.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import (  # noqa: E402
    record_build_status,
    record_download_status,
    report_build_failure,
    update_base_apk_cache,
)
from scripts.save_successful_state import _version_order_key  # noqa: E402
from src import atomic_write, cache_policy, provenance  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- R7-B-08


class ReadStatusHeaderOnlyTests(unittest.TestCase):
    def _read(self, body: str) -> dict[str, str]:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "status.txt"
            path.write_text(body, encoding="utf-8")
            return report_build_failure._read_status(path)

    def test_audit_probe_fixture_log_tail_cannot_overwrite_header(self) -> None:
        # The audit's probe fixture: real header (app=realapp,
        # status=failed) followed by a log tail containing
        # status=success / app=wrongapp.  Pre-fix this returned
        # app=wrongapp, status=success.
        body = (
            "app=realapp\n"
            "source=mysrc\n"
            "status=failed\n"
            "\n"
            "traceback_or_error_tail<<EOF\n"
            "something broke\n"
            "status=success\n"
            "app=wrongapp\n"
            "EOF\n"
        )
        values = self._read(body)
        self.assertEqual(values["app"], "realapp")
        self.assertEqual(values["status"], "failed")
        self.assertEqual(values["source"], "mysrc")
        # The heredoc extraction itself is unchanged: the tail is
        # still captured as the log, just not parsed as fields.
        self.assertIn("status=success", values["log"])
        self.assertIn("app=wrongapp", values["log"])

    def test_header_fields_after_blank_line_are_ignored(self) -> None:
        body = (
            "app=realapp\n"
            "status=failed\n"
            "\n"
            "app=wrongapp\n"
            "status=success\n"
        )
        values = self._read(body)
        self.assertEqual(values["app"], "realapp")
        self.assertEqual(values["status"], "failed")

    def test_marker_without_blank_line_stops_header_parse(self) -> None:
        # Producer files put the heredoc marker right after the header
        # (no blank line in the redaction fixture shape): the marker
        # line itself must end the header.
        body = (
            "app=realapp\n"
            "source=mysrc\n"
            "status=failed\n"
            "traceback_or_error_tail<<EOF\n"
            "app=wrongapp\n"
            "status=success\n"
            "EOF\n"
            "error_lines<<EOF\n"
            "some error\n"
            "EOF\n"
        )
        values = self._read(body)
        self.assertEqual(values["app"], "realapp")
        self.assertEqual(values["status"], "failed")
        self.assertEqual(values["error_lines"], "some error")

    def test_header_fields_before_marker_still_read(self) -> None:
        body = (
            "app=myapp\n"
            "source=mysrc\n"
            "status=failed\n"
            "category=APK_DOWNLOAD_FAILED\n"
            "version=1.2.3\n"
            "\n"
            "traceback_or_error_tail<<EOF\n"
            "boom\n"
            "EOF\n"
        )
        values = self._read(body)
        self.assertEqual(values["category"], "APK_DOWNLOAD_FAILED")
        self.assertEqual(values["version"], "1.2.3")


# ---------------------------------------------------------------- R7-B-09


class VersionOrderKeyAgreementTests(unittest.TestCase):
    # Shared fixture list: the two implementations of the version
    # order key must agree on every entry (R7-B-09: cache_policy
    # duplicates save_successful_state's key; this test is the
    # agreement enforcement — change one without the other and it
    # fails).
    FIXTURES = (
        "2.0.3-rc0",
        "2.0.3",
        "2.0.3-rc1",
        "26.16.0+rc2-2026.09.08",
        "26.16.0",
        "6.6 build 020",
        "6.6.7",
        "1.21.0-release-arm64-v8a",
        "1.21.0",
        "21.13.165",
        "21.13.164",
        "build-1031-bundle-play",
        "1.0.0-archive",
        "1.0.0-rc1",
        "1.0.0-premium",
        "1.2.3+456",
        "1.2.3",
        "1.2",
        "1.2.1",
        "1.2.0",
        "1.1.9",
        "1.0.0",
        "1.5.0",
        "2.0.0",
        "v1",
        "v2",
        "",
    )

    def test_cache_policy_key_agrees_with_save_successful_state(self) -> None:
        for fixture in self.FIXTURES:
            self.assertEqual(
                cache_policy.version_order_key(fixture),
                _version_order_key(fixture),
                fixture,
            )

    def test_key_orders_prerelease_below_release(self) -> None:
        self.assertLess(
            cache_policy.version_order_key("2.0.3-rc0"),
            cache_policy.version_order_key("2.0.3"),
        )
        self.assertLess(
            cache_policy.version_order_key("1.21.0-release-arm64-v8a"),
            cache_policy.version_order_key("1.21.0"),
        )


class PruneVersionOrderTests(unittest.TestCase):
    def _group(self, owner, version, order, *, complete=False, size=100):
        return cache_policy.VersionGroup(
            owner=owner,
            version=version,
            order=order,
            names=[f"{owner}-{version}.apk"],
            size=size,
            complete=complete,
        )

    def test_restaged_old_version_does_not_outrank_newest(self) -> None:
        # 1.0.0 was re-staged, so its upload timestamp is the newest;
        # the semantically newest version is 2.0.0.  Pre-fix the
        # timestamp order evicted 2.0.0 past the keep cap.
        groups = [
            self._group("pkg", "1.0.0", 9999.0),
            self._group("pkg", "1.5.0", 500.0),
            self._group("pkg", "2.0.0", 1.0),
        ]
        doomed = cache_policy.plan_version_prune(groups, keep_versions=2)
        self.assertEqual(doomed, ["pkg-1.0.0.apk"])

    def test_prune_evicts_semantically_oldest_first(self) -> None:
        groups = [
            self._group("pkg", "1.0.0", 9999.0),
            self._group("pkg", "1.5.0", 500.0),
            self._group("pkg", "2.0.0", 1.0),
        ]
        doomed = cache_policy.plan_version_prune(groups, keep_versions=1)
        self.assertEqual(
            sorted(doomed), ["pkg-1.0.0.apk", "pkg-1.5.0.apk"]
        )

    def test_newest_complete_protection_follows_version_not_timestamp(self) -> None:
        groups = [
            self._group("pkg", "1.0.0", 9999.0, complete=True),
            self._group("pkg", "1.5.0", 500.0),
            self._group("pkg", "2.0.0", 1.0, complete=True),
        ]
        doomed = cache_policy.plan_version_prune(groups, keep_versions=1)
        # The protected set is 2.0.0 (newest by version); pre-fix the
        # timestamp-newest 1.0.0 was protected and 2.0.0 was evicted.
        self.assertNotIn("pkg-2.0.0.apk", doomed)
        self.assertEqual(
            sorted(doomed), ["pkg-1.0.0.apk", "pkg-1.5.0.apk"]
        )

    def test_size_cap_evicts_semantically_oldest(self) -> None:
        groups = [
            self._group("pkg", "1.0.0", 9999.0, size=500),
            self._group("pkg", "2.0.0", 1.0, size=500),
        ]
        doomed = cache_policy.plan_version_prune(
            groups, keep_versions=5, max_total_bytes=600
        )
        self.assertEqual(doomed, ["pkg-1.0.0.apk"])

    def test_group_sort_key_timestamp_is_only_a_tiebreak(self) -> None:
        older = self._group("pkg", "1.0.0", 9999.0)
        newer = self._group("pkg", "2.0.0", 1.0)
        self.assertGreater(
            cache_policy.group_sort_key(newer),
            cache_policy.group_sort_key(older),
        )
        same_a = self._group("pkg", "2.0.0", 1.0)
        same_b = self._group("pkg", "2.0.0", 2.0)
        self.assertGreater(
            cache_policy.group_sort_key(same_b),
            cache_policy.group_sort_key(same_a),
        )

    def test_newest_by_owner_prefers_version_over_timestamp(self) -> None:
        groups = [
            self._group("pkg", "1.0.0", 9999.0),
            self._group("pkg", "2.0.0", 1.0),
            self._group("other", "3.0.0", 5.0),
        ]
        newest = update_base_apk_cache.newest_by_owner(groups)
        self.assertEqual(newest["pkg"].version, "2.0.0")
        self.assertEqual(newest["other"].version, "3.0.0")


# ---------------------------------------------------------------- R7-B-10


class AtomicWriteTests(unittest.TestCase):
    def test_success_writes_content_and_leaves_no_part_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "out.txt"
            atomic_write.write_text_atomic(path, "hello\n")
            self.assertEqual(path.read_text(encoding="utf-8"), "hello\n")
            self.assertEqual(list(Path(directory).glob("*.part")), [])

    def test_failed_temp_write_leaves_destination_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "out.txt"
            path.write_text("sentinel\n", encoding="utf-8")
            original = Path.write_text

            def flaky(self, data, encoding=None, errors=None):
                if self.name.endswith(".part"):
                    self.write_bytes(b"partial-torn")
                    raise RuntimeError("disk full (simulated)")
                return original(self, data, encoding=encoding, errors=errors)

            with mock.patch.object(Path, "write_text", flaky):
                with self.assertRaises(RuntimeError):
                    atomic_write.write_text_atomic(path, "new content\n")
            # The destination still holds the old complete content;
            # the torn bytes never reached it.
            self.assertEqual(path.read_text(encoding="utf-8"), "sentinel\n")
            self.assertNotIn("partial-torn", path.read_bytes().decode())


class RecordStatusAtomicTests(unittest.TestCase):
    def _env(self, **extra):
        env = {
            "APP_NAME": "example",
            "SOURCE": "testsrc",
            "SOURCE_NAME": "Test Source",
            "RUN_URL": "https://example.invalid/run/1",
        }
        env.update(extra)
        return env

    def test_record_download_status_failure_leaves_no_partial_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "download-status" / "example-testsrc-download.txt"
            target.parent.mkdir(parents=True)
            target.write_text("sentinel\n", encoding="utf-8")
            old_cwd = os.getcwd()
            try:
                os.chdir(root)
                with (
                    mock.patch.dict(os.environ, self._env(DOWNLOAD_STATUS="failure")),
                    mock.patch.object(
                        record_download_status,
                        "write_text_atomic",
                        side_effect=RuntimeError("killed mid-write"),
                    ),
                ):
                    with self.assertRaises(RuntimeError):
                        record_download_status.main()
            finally:
                os.chdir(old_cwd)
            self.assertEqual(target.read_text(encoding="utf-8"), "sentinel\n")

    def test_record_download_status_success_writes_status(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_cwd = os.getcwd()
            try:
                os.chdir(root)
                with mock.patch.dict(
                    os.environ, self._env(DOWNLOAD_STATUS="failure")
                ):
                    self.assertEqual(record_download_status.main(), 0)
            finally:
                os.chdir(old_cwd)
            body = (
                root / "download-status" / "example-testsrc-download.txt"
            ).read_text(encoding="utf-8")
            self.assertIn("app=example\n", body)
            self.assertIn("status=failure\n", body)
            self.assertEqual(list(root.rglob("*.part")), [])

    def test_record_build_status_failure_leaves_no_partial_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "build-status" / "example-testsrc-build.txt"
            target.parent.mkdir(parents=True)
            target.write_text("sentinel\n", encoding="utf-8")
            old_cwd = os.getcwd()
            try:
                os.chdir(root)
                with (
                    mock.patch.dict(os.environ, self._env(BUILD_STATUS="failure")),
                    mock.patch.object(
                        record_build_status,
                        "write_text_atomic",
                        side_effect=RuntimeError("killed mid-write"),
                    ),
                ):
                    with self.assertRaises(RuntimeError):
                        record_build_status.main()
            finally:
                os.chdir(old_cwd)
            self.assertEqual(target.read_text(encoding="utf-8"), "sentinel\n")

    def test_record_build_status_success_writes_status(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_cwd = os.getcwd()
            try:
                os.chdir(root)
                with mock.patch.dict(os.environ, self._env(BUILD_STATUS="failure")):
                    self.assertEqual(record_build_status.main(), 0)
            finally:
                os.chdir(old_cwd)
            body = (
                root / "build-status" / "example-testsrc-build.txt"
            ).read_text(encoding="utf-8")
            self.assertIn("app=example\n", body)
            self.assertIn("status=failure\n", body)
            self.assertEqual(list(root.rglob("*.part")), [])

    def test_record_build_status_imports_without_project_deps(self) -> None:
        # record_build_status.py runs from a pristine checkout in a
        # job with no project dependencies installed: importing it
        # must not pull in the src package (whose __init__ imports
        # curl_cffi).  Simulate the missing dep in a subprocess.
        driver = (
            "import sys\n"
            "class _Blocker:\n"
            "    def find_module(self, name, path=None):\n"
            "        return self if name.split('.')[0] == 'curl_cffi' else None\n"
            "    def load_module(self, name):\n"
            "        raise ImportError('curl_cffi blocked for test')\n"
            "sys.meta_path.insert(0, _Blocker())\n"
            "import sys as _sys\n"
            "_sys.path.insert(0, '.')\n"
            "from scripts import record_build_status\n"
            "print('import ok')\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", driver],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("import ok", result.stdout)


class DownloadApksAtomicTests(unittest.TestCase):
    def _run_main(self, root: Path, *, fail_write: bool = False):
        from scripts import download_apks

        apk = root / "input.apk"
        apk.write_bytes(b"fake apk payload")

        def fake_download(app_name, source, arch):
            return apk, "1.2.3"

        old_cwd = os.getcwd()
        try:
            os.chdir(root)
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "APP_NAME": "example",
                        "SOURCE": "testsrc",
                        "ARCH": "universal",
                    },
                ),
                mock.patch.object(download_apks, "_download", fake_download),
                mock.patch.object(
                    download_apks.provider_breaker,
                    "flush_outcomes",
                    lambda *args, **kwargs: None,
                ),
                mock.patch.object(
                    download_apks.apk_identity,
                    "read_identity",
                    lambda target: mock.Mock(version_code="123"),
                ),
                mock.patch.object(
                    download_apks,
                    "write_text_atomic",
                    side_effect=RuntimeError("killed mid-write")
                    if fail_write
                    else download_apks.write_text_atomic,
                ),
            ):
                download_apks.main()
        finally:
            os.chdir(old_cwd)

    def test_metadata_and_manifest_written_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._run_main(root)
            metadata = json.loads(
                (root / "build-metadata" / "apk-sources.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertIsInstance(metadata, list)
            manifest = json.loads(
                (root / "base-apk-input" / "manifest.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(manifest["version"], "1.2.3")
            self.assertEqual(manifest["version_code"], "123")
            self.assertEqual(list(root.rglob("*.part")), [])

    def test_failed_write_leaves_no_partial_metadata_or_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata = root / "build-metadata" / "apk-sources.json"
            metadata.parent.mkdir(parents=True)
            # Valid JSON (main() parses the existing file before
            # writing); the atomic write must still leave it intact.
            metadata.write_text('[{"app_name": "sentinel"}]\n', encoding="utf-8")
            with self.assertRaises(RuntimeError):
                self._run_main(root, fail_write=True)
            self.assertEqual(
                metadata.read_text(encoding="utf-8"),
                '[{"app_name": "sentinel"}]\n',
            )
            self.assertFalse((root / "base-apk-input" / "manifest.json").exists())


# ---------------------------------------------------------------- R7-B-12


class ProvenanceCorruptReadTests(unittest.TestCase):
    def setUp(self) -> None:
        provenance._PENDING_ENTRIES.clear()

    def tearDown(self) -> None:
        provenance._PENDING_ENTRIES.clear()

    def _record(self, metadata: Path, shared: Path, cache_dir: Path) -> None:
        from src import apk_cache

        fake_apk = metadata.parent.parent / "fake.apk"
        fake_apk.write_bytes(b"fake apk payload")
        with (
            mock.patch.object(apk_cache, "CACHE_DIR", cache_dir),
            mock.patch.object(provenance, "METADATA_PATH", metadata),
            mock.patch.object(provenance, "SHARED_ORIGIN_PATH", shared),
            mock.patch.dict("os.environ", {"SOURCE": "testsrc"}, clear=False),
        ):
            provenance.record(
                "example",
                "1.2.3",
                "cache",
                fake_apk,
                "universal",
                config={"package": "com.example.app"},
            )

    def test_corrupt_json_warns_quarantines_and_still_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache_dir = root / "cache"
            cache_dir.mkdir()
            metadata = root / "build-metadata" / "apk-sources.json"
            metadata.parent.mkdir(parents=True)
            metadata.write_text("{not json at all", encoding="utf-8")
            shared = root / "base-apk-input" / "origin.json"
            with self.assertLogs(level="WARNING") as logs:
                self._record(metadata, shared, cache_dir)
            joined = "\n".join(logs.output)
            self.assertIn("corrupt", joined.lower())
            quarantined = list(root.rglob("apk-sources.json.corrupt-*"))
            self.assertEqual(len(quarantined), 1)
            self.assertEqual(
                quarantined[0].read_text(encoding="utf-8"), "{not json at all"
            )
            entries = json.loads(metadata.read_text(encoding="utf-8"))
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["app_name"], "example")
            self.assertEqual(entries[0]["version"], "1.2.3")

    def test_non_list_json_is_treated_as_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache_dir = root / "cache"
            cache_dir.mkdir()
            metadata = root / "build-metadata" / "apk-sources.json"
            metadata.parent.mkdir(parents=True)
            metadata.write_text('{"app_name": "stale"}', encoding="utf-8")
            shared = root / "base-apk-input" / "origin.json"
            with self.assertLogs(level="WARNING") as logs:
                self._record(metadata, shared, cache_dir)
            self.assertIn("corrupt", "\n".join(logs.output).lower())
            self.assertEqual(len(list(root.rglob("apk-sources.json.corrupt-*"))), 1)
            entries = json.loads(metadata.read_text(encoding="utf-8"))
            self.assertEqual(entries[0]["app_name"], "example")

    def test_missing_file_stays_silent_and_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache_dir = root / "cache"
            cache_dir.mkdir()
            metadata = root / "build-metadata" / "apk-sources.json"
            shared = root / "base-apk-input" / "origin.json"
            self._record(metadata, shared, cache_dir)
            self.assertEqual(list(root.rglob("*.corrupt-*")), [])
            entries = json.loads(metadata.read_text(encoding="utf-8"))
            self.assertEqual(len(entries), 1)

    def test_no_atexit_dependency(self) -> None:
        # The pending flush must not depend on interpreter shutdown:
        # provenance no longer imports atexit at all, and the flush
        # is an explicit public function.
        self.assertFalse(hasattr(provenance, "atexit"))
        self.assertTrue(callable(provenance.flush_pending_entries))


class ProvenanceKillSimulationTests(unittest.TestCase):
    def _run_driver(self, root: Path, driver: str) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["REPO_ROOT"] = str(ROOT)
        env["SOURCE"] = "testsrc"
        return subprocess.run(
            [sys.executable, "-c", driver],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def test_record_persists_without_atexit(self) -> None:
        # os._exit skips atexit handlers entirely: the entry must
        # already be on disk because record() persists synchronously.
        driver = (
            "import os, sys\n"
            "sys.path.insert(0, os.environ['REPO_ROOT'])\n"
            "from pathlib import Path\n"
            "from src import provenance\n"
            "apk = Path('fake.apk')\n"
            "apk.write_bytes(b'fake apk payload')\n"
            "provenance.record('example', '1.2.3', 'cache', apk, 'universal',\n"
            "                  config={'package': 'com.example.app'})\n"
            "os._exit(0)\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self._run_driver(root, driver)
            self.assertEqual(result.returncode, 0, result.stderr)
            entries = json.loads(
                (root / "build-metadata" / "apk-sources.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["app_name"], "example")

    def test_download_main_flush_persists_entry_without_atexit(self) -> None:
        # download_apks.main() rewrites apk-sources.json after
        # _download() records provenance, stripping the just-recorded
        # entry; the explicit flush after the rewrite must re-assert
        # it.  os._exit proves no atexit handler is involved.
        driver = (
            "import os, sys\n"
            "sys.path.insert(0, os.environ['REPO_ROOT'])\n"
            "from pathlib import Path\n"
            "from unittest import mock\n"
            "os.environ['APP_NAME'] = 'example'\n"
            "os.environ['SOURCE'] = 'testsrc'\n"
            "os.environ['ARCH'] = 'universal'\n"
            "from scripts import download_apks\n"
            "from src import provenance\n"
            "apk = Path('input.apk')\n"
            "apk.write_bytes(b'fake apk payload')\n"
            "def fake_download(app_name, source, arch):\n"
            "    provenance.record(app_name, '1.2.3', 'cache', apk, arch,\n"
            "                      config={'package': 'com.example.app'})\n"
            "    return apk, '1.2.3'\n"
            "download_apks._download = fake_download\n"
            "download_apks.provider_breaker.flush_outcomes = lambda *a, **k: None\n"
            "download_apks.apk_identity.read_identity = lambda t: mock.Mock(version_code='123')\n"
            "download_apks.main()\n"
            "os._exit(0)\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self._run_driver(root, driver)
            self.assertEqual(result.returncode, 0, result.stderr)
            entries = json.loads(
                (root / "build-metadata" / "apk-sources.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["app_name"], "example")
            self.assertEqual(entries[0]["version"], "1.2.3")


if __name__ == "__main__":
    unittest.main()
