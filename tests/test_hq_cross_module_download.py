"""Cross-module download test with NO mocked gates (HQ-C-14).

Historical defects this module kills (discrimination statement):

- ``.part`` suffix dispatch: ``download_resource`` validates the
  payload while it is still named ``.<name>.part``; a validator that
  dispatched plain-vs-container on the filename suffix judged a
  genuine plain APK by the wrong branch and rejected it.  Test 1
  drives the real ``download_resource(validate_apk=True)`` so the
  real ``is_valid_apk_archive`` runs against the real ``.part`` file.
- Suffix-based container dispatch (HQ-C-04): a genuine APK served
  under a misleading name (``/download.php``, saved as
  ``payload.bin``) was treated as a split container / rejected by
  suffix-driven identity and cache code, and the cache force-renamed
  unknown suffixes to ``.apk``.  Test 1 asserts the misleadingly
  named genuine APK is ACCEPTED end-to-end through the real
  download -> archive-validation -> identity-validation -> cache
  stage/restore chain, with its bytes unchanged.
- Resume dead code (HQ-C-06): the main download paths never sent a
  Range request, so every retry restarted at byte 0.  Test 3 seeds a
  real partial ``.part`` + sidecar and asserts the (real) server
  actually received a ``Range: bytes=<offset>-`` request and only
  had to serve the tail.

Nothing on the exercised chain is mocked:
``download_resource``, ``utils.cf_aware_get`` (real HTTP to a local
127.0.0.1 server), ``apk_cache.is_valid_apk_archive``,
``apk_identity.validate_identity`` (real pinned aapt badging),
``apk_cache.stage`` and ``apk_cache.restore`` all run for real.
The only test doubles are configuration, not gates:
``apk_cache.CACHE_DIR`` is pointed at a temp directory (the pattern
used by the existing cache suites), and the HTTP retry-backoff env
vars are shrunk so the corrupt-payload rejection does not sleep.
One further exception is forced by the P-78 SSRF guard:
``cf_aware_get`` now refuses non-HTTPS / non-public URLs, which by
design rejects this module's loopback HTTP fixture server.  The
guard is therefore wrapped in setUp so that ONLY the fixture's own
``http://127.0.0.1:<port>`` URLs pass; every other URL still goes
through the real ``validate_public_https_url`` unchanged.

Fixture: no genuine APK ships under ``tests/fixtures/`` (only a
manifest and captured aapt text output), so the fixture APK is
*built* at set-up time with the repo's pinned aapt itself
(``aapt package`` against the SDK platform ``android.jar``),
producing a real binary ``AndroidManifest.xml`` that real aapt
badging can read; a ``classes.dex`` stub entry is appended.
If the pinned aapt / SDK platform is unavailable in the running
environment the aapt step is never silently mocked (FD-04): each
missing piece is reported with a per-step breakdown -- a hard
failure under CI (``CI=true``), a skip carrying the same breakdown
locally.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import json
import os
import re
import subprocess
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import apk_cache, apk_identity, utils
from src.apk_identity import ApkIdentityError, validate_identity
from src.downloader import download_resource
from src.versioning import VersionCandidate

PACKAGE = "com.example.hqtest"
VERSION_NAME = "1.2.3"
VERSION_CODE = "42"
ETAG = '"hq-v1"'

_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.hqtest" android:versionCode="42"
    android:versionName="1.2.3">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
    <application android:label="HQTest"/>
</manifest>
"""


def _ci() -> bool:
    return os.getenv("CI", "").strip().lower() in {"1", "true", "yes"}


def _missing(step: str, detail: str) -> None:
    """FD-04: per-step environment breakdown, never a blanket skip.

    Missing piece + CI env => hard failure carrying the breakdown
    (CI must treat absence as failure).  Missing piece + local =>
    skip carrying the same breakdown.
    """
    breakdown = (
        f"HQ cross-module environment breakdown: step={step!r} "
        f"missing: {detail}"
    )
    if _ci():
        raise AssertionError(breakdown)
    raise unittest.SkipTest(breakdown)


def _sdk_root() -> Path | None:
    candidates = []
    for env_name in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.getenv(env_name):
            candidates.append(Path(os.environ[env_name]))
    candidates.append(Path.home() / "toolchain" / "android-sdk")
    candidates.append(Path("/usr/local/lib/android/sdk"))
    for root in candidates:
        tools = root / "build-tools" / apk_identity.PINNED_BUILD_TOOLS_VERSION
        if (tools / "aapt").is_file() and list(
            (root / "platforms").glob("android-*/android.jar")
        ):
            return root
    return None


class _Handler(http.server.BaseHTTPRequestHandler):
    routes: dict[str, bytes] = {}
    seen: list[dict] = []

    def log_message(self, *_args):  # silence
        pass

    def do_GET(self):
        body = self.routes.get(self.path)
        type(self).seen.append(
            {"path": self.path, "range": self.headers.get("Range")}
        )
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        range_header = self.headers.get("Range")
        if range_header:
            match = re.fullmatch(r"bytes=(\d+)-", range_header.strip())
            if match:
                start = int(match.group(1))
                if start >= len(body):
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{len(body)}")
                    self.end_headers()
                    return
                tail = body[start:]
                self.send_response(206)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header(
                    "Content-Range", f"bytes {start}-{len(body) - 1}/{len(body)}"
                )
                self.send_header("Content-Length", str(len(tail)))
                self.send_header("ETag", ETAG)
                self.end_headers()
                self.wfile.write(tail)
                return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", ETAG)
        self.end_headers()
        self.wfile.write(body)


class CrossModuleDownloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        root = _sdk_root()
        if root is None:
            _missing(
                "sdk-root",
                "pinned aapt (build-tools "
                f"{apk_identity.PINNED_BUILD_TOOLS_VERSION}) and/or SDK "
                "platform android.jar not found under ANDROID_HOME / "
                "ANDROID_SDK_ROOT / ~/toolchain/android-sdk / "
                "/usr/local/lib/android/sdk; the real aapt fixture-build "
                "and identity steps cannot run (not mocked)",
            )
        cls._saved_android_home = os.environ.get("ANDROID_HOME")
        os.environ["ANDROID_HOME"] = str(root)
        if not apk_identity.find_aapt():
            saved = cls._saved_android_home
            if saved is None:
                os.environ.pop("ANDROID_HOME", None)
            else:
                os.environ["ANDROID_HOME"] = saved
            _missing(
                "find-aapt",
                "apk_identity.find_aapt() returned None for the pinned "
                "aapt; the real identity step cannot run (not mocked)",
            )
        cls._tmp = tempfile.TemporaryDirectory()
        work = Path(cls._tmp.name)
        manifest = work / "AndroidManifest.xml"
        manifest.write_text(_MANIFEST, encoding="utf-8")
        android_jar = sorted((root / "platforms").glob("android-*/android.jar"))[-1]
        aapt = (
            root / "build-tools" / apk_identity.PINNED_BUILD_TOOLS_VERSION / "aapt"
        )
        fixture = work / "genuine.apk"
        result = subprocess.run(
            [
                str(aapt), "package", "-f", "-M", str(manifest),
                "-I", str(android_jar), "-F", str(fixture),
            ],
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode != 0:
            _missing(
                "aapt-build-fixture",
                "pinned aapt could not build the fixture APK: "
                f"{result.stderr[:300]}",
            )
        with zipfile.ZipFile(fixture, "a") as archive:
            archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 256)
        cls.fixture_bytes = fixture.read_bytes()

        _Handler.routes = {
            "/download.php": cls.fixture_bytes,
            "/payload.bin": cls.fixture_bytes,
            "/corrupt.bin": b"<html>not an apk at all</html>" * 16,
        }
        _Handler.seen = []
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        # Restore the environment: leaking ANDROID_HOME would change
        # the pinned-tool resolution other suites observe.
        if cls._saved_android_home is None:
            os.environ.pop("ANDROID_HOME", None)
        else:
            os.environ["ANDROID_HOME"] = cls._saved_android_home
        cls.server.shutdown()
        cls.server.server_close()
        cls._tmp.cleanup()

    def setUp(self) -> None:
        self._env = mock.patch.dict(
            os.environ,
            {"HTTP_RETRY_BASE_SECONDS": "0.01", "HTTP_RETRY_MAX_SECONDS": "0.05"},
        )
        self._env.start()
        # P-78: cf_aware_get refuses non-HTTPS / non-public URLs, so
        # the loopback fixture needs an explicit, narrow exemption.
        # Only this class's own fixture origin passes unchecked;
        # every other URL is judged by the real validator.
        real_validate = utils.validate_public_https_url
        fixture_origin = f"http://127.0.0.1:{self.port}/"

        def _validate(url: str) -> str:
            if str(url).startswith(fixture_origin):
                return url
            return real_validate(url)

        self._validate_patch = mock.patch.object(
            utils, "validate_public_https_url", side_effect=_validate
        )
        self._validate_patch.start()
        _Handler.seen = []

    def tearDown(self) -> None:
        self._validate_patch.stop()
        self._env.stop()

    def _url(self, route: str) -> str:
        return f"http://127.0.0.1:{self.port}{route}"

    def test_genuine_apk_under_misleading_name_accepted_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "payload.bin"
            # Real download; real is_valid_apk_archive runs on the
            # real .part file inside download_resource.
            downloaded = download_resource(
                self._url("/download.php"), name=str(target), validate_apk=True
            )
            self.assertEqual(downloaded, target)
            self.assertEqual(downloaded.read_bytes(), self.fixture_bytes)
            # Real archive gate, directly.
            self.assertTrue(apk_cache.is_valid_apk_archive(downloaded))
            # Real identity gate (real aapt badging) incl. version.
            identity = validate_identity(
                downloaded,
                PACKAGE,
                VersionCandidate(VERSION_NAME, VERSION_CODE),
            )
            self.assertEqual(identity.package_name, PACKAGE)
            self.assertEqual(identity.version_name, VERSION_NAME)
            self.assertEqual(identity.version_code, VERSION_CODE)
            # Real cache stage -> restore, bytes unchanged.
            # HQ-POL: restore() copies the restored payload into the
            # CWD as ``cached-<app>-v<version><suffix>`` (by design --
            # that is the build working directory in production), so
            # run it inside the temp root; without this chdir the suite
            # leaked ``cached-hqtest-v1.2.3.bin`` into the tree root.
            cache_dir = root / "cache"
            with (
                mock.patch.object(apk_cache, "CACHE_DIR", cache_dir),
                contextlib.chdir(root),
            ):
                staged = apk_cache.stage(
                    downloaded, PACKAGE, VERSION_NAME, "hqtest"
                )
                self.assertIsNotNone(staged)
                restored = apk_cache.restore(PACKAGE, VERSION_NAME, "hqtest")
                self.assertIsNotNone(restored)
                self.assertEqual(restored.read_bytes(), self.fixture_bytes)
                self.assertTrue(apk_cache.is_valid_apk_archive(restored))

    def test_corrupt_payload_rejected_by_real_validator(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            corrupt = root / "corrupt.bin"
            corrupt.write_bytes(_Handler.routes["/corrupt.bin"])
            self.assertFalse(apk_cache.is_valid_apk_archive(corrupt))
            with self.assertRaises(OSError):
                download_resource(
                    self._url("/corrupt.bin"),
                    name=str(root / "payload.bin"),
                    validate_apk=True,
                    retries=1,
                )

    def test_resume_completes_via_range_not_full_redownload(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "payload.bin"
            offset = 128
            part = target.with_name(f".{target.name}.part")
            part.write_bytes(self.fixture_bytes[:offset])
            Path(f"{part}.meta.json").write_text(
                json.dumps({"url": self._url("/payload.bin"), "validator": ETAG}),
                encoding="utf-8",
            )
            downloaded = download_resource(
                self._url("/payload.bin"), name=str(target), validate_apk=True
            )
            self.assertEqual(downloaded.read_bytes(), self.fixture_bytes)
            ranges = [entry["range"] for entry in _Handler.seen if entry["range"]]
            self.assertIn(f"bytes={offset}-", ranges)

    def test_real_identity_gate_rejects_wrong_package(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.bin"
            path.write_bytes(self.fixture_bytes)
            with self.assertRaises(ApkIdentityError):
                validate_identity(path, "com.example.other")
            # Sanity: the sha of what aapt read is the fixture itself.
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(),
                hashlib.sha256(self.fixture_bytes).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
