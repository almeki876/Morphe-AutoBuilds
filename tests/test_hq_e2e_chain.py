"""TRUE end-to-end provider-chain test (FD-03).

Existing provider-chain tests in ``tests/test_download_apks.py``
mock ``apk_identity.validate_identity`` and
``apk_cache.is_valid_apk_archive`` on the success paths, so the
chain they prove is ``_download`` orchestration only -- the gates
themselves could be broken (or bypassed) and those tests would
still pass.

This module drives the REAL ``scripts.download_apks._download``
with a single direct/local provider entry whose ``direct_url``
points at a local 127.0.0.1 HTTP server serving a real aapt-built
APK.  Downstream of the fetch EVERY gate is real and unmocked:

- ``src.downloader.download_platform`` (real direct_url leg),
- ``src.downloader.download_resource`` (real HTTP, real
  ``is_valid_apk_archive`` on the ``.part`` file),
- ``apk_cache.is_valid_apk_archive`` (structural gate, again in
  ``download_platform`` and in ``apk_cache.stage``),
- ``apk_identity.validate_identity`` (real pinned-aapt badging:
  package, versionName, versionCode) -- invoked TWICE on the
  success path, once inside ``download_platform._gate_downloaded``
  and once via ``download_apks._validate_downloaded_identity``,
- ``apk_validation.validate_required_entries`` /
  ``validate_required_abi`` (structural / ABI gates),
- ``apk_cache.stage`` (real, inside ``download_platform``) and
  ``apk_cache.restore`` (real, asserted after the download).

The only patches are CONFIGURATION / tool discovery, never gates:
the app's configured package, patch candidates, provider priority,
the provider's ``direct_url`` config, the (absent) signer pin /
required entries, Play enablement flags, ``_find_tools`` (no real
CLI/bundle download in a unit environment) and
``apk_cache.CACHE_DIR`` pointed at a temp directory (the pattern
used by the existing cache suites).  ``validate_identity``,
``is_valid_apk_archive``, ``stage`` and ``restore`` are never
patched -- a test below asserts exactly that.

Negative: the same server serves an APK whose manifest package is
``com.example.wrong`` while the app is configured for
``com.example.hqtest``; the real identity gate must reject it
through the same ``_download`` path (no path is returned and the
rejection surfaces as an identity error).

Environment handling mirrors FD-04: a missing environment piece
(pinned aapt / SDK platform) is a hard failure under CI
(``CI=true``) and a skip with the same breakdown locally.
"""

from __future__ import annotations

import http.server
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from scripts import download_apks
from src import apk_cache, apk_identity, downloader, providers, utils
from src.versioning import VersionCandidate

PACKAGE = "com.example.hqtest"
WRONG_PACKAGE = "com.example.wrong"
VERSION_NAME = "1.2.3"
VERSION_CODE = "42"
APP = "hqe2e"
PLATFORM = "directlocal"


def _manifest(package: str) -> str:
    return f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package}" android:versionCode="{VERSION_CODE}"
    android:versionName="{VERSION_NAME}">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
    <application android:label="HQTest"/>
</manifest>
"""


def _ci() -> bool:
    return os.getenv("CI", "").strip().lower() in {"1", "true", "yes"}


def _missing(step: str, detail: str) -> None:
    breakdown = f"FD-03 E2E environment breakdown: step={step!r} missing: {detail}"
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

    def log_message(self, *_args):
        pass

    def do_GET(self):
        body = self.routes.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _sign_apk(tools: Path, work: Path, fixture: Path) -> Path:
    """Sign the fixture APK (HQ signer minimum, C-5).

    The acquisition gates now require a valid, uniform, non-empty
    signer set even without a pin, so an unsigned fixture is
    rejected before the identity gate this module exists to prove.
    Sign with a throwaway keystore via the pinned apksigner.
    """
    keytool = shutil.which("keytool")
    apksigner = tools / "apksigner"
    zipalign = tools / "zipalign"
    if not keytool or not apksigner.is_file():
        _missing("sign-fixture",
                 "keytool/apksigner not available to sign the fixture")
    keystore = work / "fixture.keystore"
    if not keystore.is_file():
        result = subprocess.run(
            [keytool, "-genkeypair", "-keystore", str(keystore),
             "-storepass", "fixture-pass", "-keypass", "fixture-pass",
             "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048",
             "-validity", "3650", "-dname", "CN=HQ Fixture"],
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode != 0:
            _missing("sign-fixture",
                     f"keytool failed: {result.stderr[:300]}")
    aligned = fixture.with_suffix(".aligned.apk")
    if zipalign.is_file():
        result = subprocess.run(
            [str(zipalign), "-f", "4", str(fixture), str(aligned)],
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode != 0:
            _missing("sign-fixture",
                     f"zipalign failed: {result.stderr[:300]}")
    else:
        aligned = fixture
    signed = fixture.with_suffix(".signed.apk")
    result = subprocess.run(
        [str(apksigner), "sign", "--ks", str(keystore),
         "--ks-pass", "pass:fixture-pass",
         "--key-pass", "pass:fixture-pass",
         "--out", str(signed), str(aligned)],
        capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        _missing("sign-fixture",
                 f"apksigner failed: {result.stderr[:300]}")
    return signed


def _build_apk(aapt: Path, android_jar: Path, work: Path, package: str) -> bytes:
    subdir = work / package
    subdir.mkdir(parents=True, exist_ok=True)
    manifest = subdir / "AndroidManifest.xml"
    manifest.write_text(_manifest(package), encoding="utf-8")
    fixture = work / f"fixture-{package}.apk"
    result = subprocess.run(
        [str(aapt), "package", "-f", "-M", str(manifest),
         "-I", str(android_jar), "-F", str(fixture)],
        capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        _missing("aapt-build-fixture",
                 f"pinned aapt could not build fixture for {package}: "
                 f"{result.stderr[:300]}")
    with zipfile.ZipFile(fixture, "a") as archive:
        archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 256)
    return _sign_apk(aapt.parent, work, fixture).read_bytes()


class ProviderChainEndToEndTests(unittest.TestCase):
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
                "/usr/local/lib/android/sdk",
            )
        cls._saved_android_home = os.environ.get("ANDROID_HOME")
        os.environ["ANDROID_HOME"] = str(root)
        if not apk_identity.find_aapt():
            saved, cls._saved_android_home = cls._saved_android_home, None
            if saved is None:
                os.environ.pop("ANDROID_HOME", None)
            else:
                os.environ["ANDROID_HOME"] = saved
            _missing("find-aapt", "apk_identity.find_aapt() returned None "
                                  "for the pinned aapt")
        cls._tmp = tempfile.TemporaryDirectory()
        work = Path(cls._tmp.name)
        android_jar = sorted((root / "platforms").glob("android-*/android.jar"))[-1]
        aapt = root / "build-tools" / apk_identity.PINNED_BUILD_TOOLS_VERSION / "aapt"
        cls.good_bytes = _build_apk(aapt, android_jar, work, PACKAGE)
        cls.wrong_bytes = _build_apk(aapt, android_jar, work, WRONG_PACKAGE)
        _Handler.routes = {"/good.apk": cls.good_bytes, "/wrong.apk": cls.wrong_bytes}
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "_saved_android_home", None) is None:
            os.environ.pop("ANDROID_HOME", None)
        else:
            os.environ["ANDROID_HOME"] = cls._saved_android_home
        if hasattr(cls, "server"):
            cls.server.shutdown()
            cls.server.server_close()
        if hasattr(cls, "_tmp"):
            cls._tmp.cleanup()

    def _run_download(self, route: str, work: Path) -> tuple[Path, str]:
        """Real _download with config-only patches; gates unmocked."""
        url = f"http://127.0.0.1:{self.port}{route}"
        config = {"package": PACKAGE, "version": VERSION_NAME,
                  "direct_url": url}
        candidate = VersionCandidate(VERSION_NAME, VERSION_CODE)
        patches = [
            mock.patch.object(download_apks, "_find_tools",
                              return_value=([], Path("cli.jar"), Path("patches.mpp"))),
            mock.patch.object(providers, "configured_package", return_value=PACKAGE),
            mock.patch.object(providers, "resolve_patch_candidates",
                              side_effect=lambda a, p, c: c),
            mock.patch.object(providers, "download_priority", return_value=(PLATFORM,)),
            mock.patch.object(providers, "load_config", return_value=config),
            mock.patch.object(providers, "signing_cert_sha256", return_value=None),
            mock.patch.object(providers, "required_apk_entries", return_value=()),
            mock.patch.object(providers, "google_play_only", return_value=False),
            mock.patch.object(providers, "google_play_first", return_value=False),
            mock.patch.object(download_apks.aurora_play, "google_play_enabled",
                              return_value=False),
            mock.patch.object(download_apks.utils,
                              "get_supported_version_candidates",
                              return_value=[candidate]),
            mock.patch.object(apk_cache, "CACHE_DIR", work / "cache"),
            mock.patch.dict(os.environ,
                            {"HTTP_RETRY_BASE_SECONDS": "0.01",
                             "HTTP_RETRY_MAX_SECONDS": "0.05",
                             # Signer observations must stay inside the
                             # test's temp dir: the default registry is
                             # the committed tree file, and this
                             # fixture's throwaway keystore differs on
                             # every run, so recording it there both
                             # dirties the tree and makes a later run
                             # (or the gh-guard nested run) see a
                             # signer "change" for hqe2e.
                             "MORPHE_SIGNER_REGISTRY":
                                 str(work / "signer-observations.json"),
                             "MORPHE_SIGNER_DELTA_PATH":
                                 str(work / "signer-delta.json")}),
        ]
        # P-78: the download layer refuses non-HTTPS / non-public
        # URLs, so the loopback fixture needs an explicit, narrow
        # exemption. Only this class's own fixture origin passes
        # unchecked; every other URL is judged by the real
        # validator (same pattern as test_hq_cross_module_download).
        real_validate = utils.validate_public_https_url
        fixture_origin = f"http://127.0.0.1:{self.port}/"

        def _validate(candidate_url: str) -> str:
            if str(candidate_url).startswith(fixture_origin):
                return candidate_url
            return real_validate(candidate_url)

        patches.append(mock.patch.object(
            utils, "validate_public_https_url", side_effect=_validate))
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        previous = Path.cwd()
        os.chdir(work)
        self.addCleanup(os.chdir, previous)
        return download_apks._download(APP, "test-source", "universal")

    def test_gates_are_not_mocked(self) -> None:
        for fn in (apk_identity.validate_identity,
                   apk_cache.is_valid_apk_archive,
                   apk_cache.stage, apk_cache.restore,
                   downloader.download_platform,
                   downloader.download_resource):
            self.assertNotIsInstance(fn, mock.Mock, fn)

    def test_real_download_through_all_real_gates(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            path, version = self._run_download("/good.apk", work)
            self.assertEqual(version, VERSION_NAME)
            self.assertEqual(path.read_bytes(), self.good_bytes)
            # Real structural gate on the returned file.
            self.assertTrue(apk_cache.is_valid_apk_archive(path))
            # Real cache stage performed by download_platform: a
            # staged asset exists and restores byte-identically
            # through the real restore path.
            restored = apk_cache.restore(PACKAGE, VERSION_NAME, APP)
            self.assertIsNotNone(restored)
            self.assertEqual(restored.read_bytes(), self.good_bytes)

    def test_wrong_package_rejected_by_real_identity_gate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            with self.assertRaises(RuntimeError) as ctx:
                self._run_download("/wrong.apk", work)
            message = str(ctx.exception)
            # The real identity gate inside download_platform rejects
            # it (ApkIdentityError: package mismatch), _download
            # surfaces that verdict and returns no path.
            self.assertIn("ApkIdentityError", message)
            self.assertIn("package mismatch", message)
            self.assertIn(WRONG_PACKAGE, message)
            # Nothing was staged for the configured package.
            self.assertIsNone(apk_cache.restore(PACKAGE, VERSION_NAME, APP))


if __name__ == "__main__":
    unittest.main()
