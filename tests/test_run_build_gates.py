"""AO-X-11 / AO-SRC-03 / AO-SRC-05: run_build-level gate tests.

Previously every new ``__main__`` gate was covered only as a unit
piece or by source inspection; no test executed ``run_build``. These
tests run it with the patcher/downloader stubbed and pin: the CLI
verdict gate in situ, the APK_TOO_LARGE gate, the APKEditor merge
delegation, the single Japanese policy across acquisition paths, and
the delegated production download route still passing the input gate
(PDCA P-55).
"""

import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from src import apk_identity, apk_validation, browser_fallback, downloader, play_version_resolver, providers, utils, versioning
from src import __main__ as build_main
from src.apk_identity import ApkIdentity, ApkIdentityError
from src.versioning import VersionCandidate


class _Harness:
    def __init__(self, root: Path, result_payload: dict):
        self.root = root
        self.result_payload = result_payload
        self.patch_called = False
        self.identity_kwargs: list[dict] = []
        self.platform_kwargs: list[dict] = []

    def fake_patch(self, cli, bundle, input_apk, output_apk, *args, **kwargs):
        self.patch_called = True
        Path(output_apk).write_bytes(b"patched")
        kwargs["result_file"].write_text(json.dumps(self.result_payload))

    def fake_sign(self, output_apk, signed_apk, app_name):
        Path(signed_apk).write_bytes(b"signed")

    def fake_identity(self, path, package, candidate=None, **kwargs):
        self.identity_kwargs.append(kwargs)
        return ApkIdentity(package, "1.0", "1")

    def patches(self):
        cli = self.root / "morphe-cli.jar"
        cli.write_bytes(b"jar")
        bundle = self.root / "bundle.mpp"
        bundle.write_bytes(b"mpp")
        return [
            mock.patch.object(
                build_main, "_load_patch_config",
                return_value=build_main.PatchConfig("myapp", "mysource"),
            ),
            mock.patch.object(
                downloader, "download_required",
                return_value=([cli, bundle], "mysource"),
            ),
            mock.patch.object(providers, "configured_package", return_value="com.example.app"),
            mock.patch.object(providers, "signing_cert_sha256", return_value=None),
            mock.patch.object(providers, "required_apk_entries", return_value=()),
            mock.patch.object(providers, "merge_split_bundles_with_apkeditor", return_value=False),
            mock.patch.object(apk_identity, "validate_identity", side_effect=self.fake_identity),
            mock.patch.object(apk_validation, "validate_required_abi", return_value={"arm64-v8a"}),
            mock.patch.object(apk_validation, "validate_apk", return_value=set()),
            # RC-C C-A3: entry_profile must yield a real fingerprint —
            # returning None used to silently disable the content-loss
            # check, and now fails the build closed. Model the real shape.
            mock.patch.object(
                apk_validation,
                "entry_profile",
                return_value=apk_validation.EntryProfile(
                    dex_count=1, has_resources=True, abis=frozenset({"arm64-v8a"})
                ),
            ),
            mock.patch.object(apk_validation, "validate_entries_preserved", return_value=None),
            mock.patch.object(build_main, "_needs_force", return_value=False),
            mock.patch.object(build_main, "_build_patch_flags", return_value=([], [])),
            mock.patch.object(build_main, "_build_option_flags", return_value=[]),
            mock.patch.object(build_main, "_patch_morphe", side_effect=self.fake_patch),
            mock.patch.object(build_main, "_strip_libs", return_value=None),
            mock.patch.object(build_main, "_align_apk", return_value=None),
            mock.patch.object(build_main, "_sign_apk", side_effect=self.fake_sign),
            mock.patch.object(build_main.manifest_split_fix, "strip_required_splits", return_value=[]),
            mock.patch.object(build_main.manifest_split_fix, "required_split_attributes", return_value=[]),
            mock.patch.object(build_main.manifest_split_fix, "store_native_libs", return_value=[]),
            mock.patch.object(build_main.manifest_split_fix, "uninstallable_native_libs", return_value=[]),
            mock.patch.object(build_main.version_code_floor, "apply_floor", return_value=("com.example.myapp", 1, 0)),
            mock.patch.object(build_main.version_code_floor, "verify_floor", return_value=("com.example.myapp", 1)),
            # PDCA P-46: the identity gate's live versionCode
            # resolution reached real provider sites through
            # curl_cffi (apkcombo/aptoide/uptodown/f-droid/...),
            # bypassing the socket guard.  Stub both resolvers to
            # "no live code" -- the name-only degradation these
            # tests already exercised when the sites answered.
            mock.patch.object(
                versioning, "discovered_version_code",
                return_value=None, autospec=True,
            ),
            mock.patch.object(
                play_version_resolver, "resolve_version_code",
                return_value=None, autospec=True,
            ),
        ]


def _getenv(values: dict):
    def fake(name, default=None):
        return values.get(name, default)
    return fake


_SUCCESS = {"success": True, "appliedPatches": ["A"], "failedPatches": [], "stepResults": []}


class RunBuildGateTests(unittest.TestCase):
    def _run(self, harness: _Harness, env: dict, extra_patches=()):
        old_cwd = Path.cwd()
        os.chdir(harness.root)
        try:
            stack = harness.patches() + [mock.patch.object(build_main, "getenv", side_effect=_getenv(env))] + list(extra_patches)
            for patcher in stack:
                patcher.start()
            try:
                return build_main.run_build("myapp", "mysource", "arm64-v8a")
            finally:
                for patcher in reversed(stack):
                    patcher.stop()
        finally:
            os.chdir(old_cwd)

    def _preloaded(self, root: Path, name: str = "input.apk", data: bytes = b"apk-bytes") -> dict:
        source = root / name
        source.write_bytes(data)
        return {"PRE_DOWNLOADED_APK": str(source), "PRE_DOWNLOADED_VERSION": "1.0"}

    def test_happy_path_builds_signed_apk(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            harness = _Harness(Path(directory), _SUCCESS)
            result = self._run(harness, self._preloaded(Path(directory)))
            self.assertTrue((Path(directory) / result).is_file())
            self.assertTrue(harness.patch_called)

    def test_cli_failure_verdict_fails_build_and_cleans_output(self) -> None:
        payload = {"success": False, "appliedPatches": ["A"], "failedPatches": [], "stepResults": []}
        with tempfile.TemporaryDirectory() as directory:
            harness = _Harness(Path(directory), payload)
            with self.assertRaises(build_main.BuildFailure) as caught:
                self._run(harness, self._preloaded(Path(directory)))
            self.assertEqual(caught.exception.category, "PATCH_APPLY_FAILED")
            signed = Path(directory) / "myapp-arm64-v8a-mysource-v1.0.apk"
            self.assertFalse(signed.exists())

    def test_too_large_input_fails_before_patching(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "big.apk"
            with open(source, "wb") as handle:
                handle.truncate(2 * 1024 * 1024 * 1024 + 1)
            harness = _Harness(root, _SUCCESS)

            def sparse_copy(src, dst):
                with open(dst, "wb") as handle:
                    handle.truncate(Path(src).stat().st_size)

            env = {"PRE_DOWNLOADED_APK": str(source), "PRE_DOWNLOADED_VERSION": "1.0"}
            with self.assertRaises(build_main.BuildFailure) as caught:
                self._run(
                    harness,
                    env,
                    extra_patches=[
                        mock.patch.object(
                            build_main.shutil, "copy2", side_effect=sparse_copy
                        )
                    ],
                )
            self.assertEqual(caught.exception.category, "APK_TOO_LARGE")
            self.assertFalse(harness.patch_called)

    def test_split_bundle_merges_and_revalidates(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle_path = root / "input.apkm"
            import io

            module = io.BytesIO()
            with zipfile.ZipFile(module, "w") as apk:
                apk.writestr("AndroidManifest.xml", b"manifest")
                apk.writestr("classes.dex", b"dex")
                apk.writestr("resources.arsc", b"arsc")
            with zipfile.ZipFile(bundle_path, "w") as archive:
                archive.writestr("base.apk", module.getvalue())
            editor = root / "APKEditor.jar"
            editor.write_bytes(b"jar")

            def fake_run(command, **kwargs):
                output = Path(command[command.index("-o") + 1])
                output.write_bytes(module.getvalue())
                return SimpleNamespace(returncode=0, stdout="ok")

            harness = _Harness(root, _SUCCESS)
            env = {"PRE_DOWNLOADED_APK": str(bundle_path), "PRE_DOWNLOADED_VERSION": "1.0"}
            result = self._run(
                harness,
                env,
                extra_patches=[
                    mock.patch.object(providers, "signing_cert_sha256", return_value="ab" * 32),
                    mock.patch.object(providers, "merge_split_bundles_with_apkeditor", return_value=True),
                    mock.patch.object(downloader, "download_apkeditor", return_value=editor),
                    mock.patch.object(apk_validation, "assert_valid_apk_archive", return_value=None),
                    mock.patch.object(browser_fallback.subprocess, "run", side_effect=fake_run),
                    mock.patch.object(
                        apk_identity, "read_identity",
                        return_value=ApkIdentity("com.example.myapp", "1.0", "1"),
                    ),
                ],
            )
            self.assertTrue((root / result).is_file())
            # Identity gate ran pre-merge (container) and post-merge,
            # plus the W1-27 re-verification of the patched output and
            # of the signed deliverable.
            self.assertEqual(len(harness.identity_kwargs), 4)
            # Signer pin is verified pre-merge on the container, but
            # never on the merged file: merging breaks the original
            # signature, so re-checking it there always fails.
            self.assertEqual(
                harness.identity_kwargs[0].get("expected_signing_cert_sha256"),
                "ab" * 32,
            )
            self.assertNotIn(
                "expected_signing_cert_sha256", harness.identity_kwargs[1]
            )

    def test_no_japanese_policy_is_passed_to_gates(self) -> None:
        # 2026-12-10 legislative ruling: the Japanese-resources
        # requirement is abolished — the identity gates receive no
        # require_japanese argument.  PDCA P-55: the download itself
        # is delegated to the production route, so run_build passes
        # no download policy of its own either.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _Harness(root, _SUCCESS)
            apk_file = root / "downloaded.apk"
            apk_file.write_bytes(b"apk")
            download_calls: list[tuple] = []

            def fake_download(app_name, source, arch):
                download_calls.append((app_name, source, arch))
                return apk_file, "1.0"

            result = self._run(
                harness,
                {},
                extra_patches=[
                    mock.patch.object(providers, "require_japanese", return_value=False),
                    mock.patch.object(utils, "get_supported_version_candidates", return_value=[VersionCandidate(name="1.0", code="1")]),
                    mock.patch.object(build_main, "_download_input_apk", side_effect=fake_download),
                ],
            )
            self.assertTrue((root / result).is_file())
            self.assertEqual(download_calls, [("myapp", "mysource", "arm64-v8a")])
            self.assertTrue(harness.identity_kwargs)
            self.assertTrue(
                all(
                    "require_japanese" not in kw
                    for kw in harness.identity_kwargs
                )
            )

    def test_delegated_download_still_passes_identity_gate(self) -> None:
        # PDCA P-55: run_build no longer downloads through its own
        # chain; whatever the production route returns still passes
        # the input identity gate here before patching.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            downloaded = root / "downloaded.apk"
            with zipfile.ZipFile(downloaded, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
            order: list[str] = []

            def identity(path, package, candidate=None, **kwargs):
                order.append("gate")
                return ApkIdentity(package, "1.0", "1")

            harness = _Harness(root, _SUCCESS)
            result = self._run(
                harness,
                {},
                extra_patches=[
                    mock.patch.object(utils, "get_supported_version_candidates", return_value=[VersionCandidate(name="1.0", code="1")]),
                    mock.patch.object(build_main, "_download_input_apk", return_value=(downloaded, "1.0")),
                    mock.patch.object(apk_identity, "validate_identity", side_effect=identity),
                ],
            )
            self.assertTrue((root / result).is_file())
            self.assertTrue(order)
            self.assertEqual(order[0], "gate")

    def test_pre_downloaded_gate_candidate_carries_version_code(self) -> None:
        # W1-05: the pre-downloaded path must gate on versionCode too,
        # using the code the download leg recorded in the manifest.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _Harness(root, _SUCCESS)
            candidates: list = []

            def identity(path, package, candidate=None, **kwargs):
                candidates.append(candidate)
                return ApkIdentity(package, "1.0", "456")

            env = self._preloaded(root)
            env["PRE_DOWNLOADED_VERSION_CODE"] = "456"
            result = self._run(
                harness,
                env,
                extra_patches=[
                    mock.patch.object(
                        apk_identity, "validate_identity", side_effect=identity
                    )
                ],
            )
            self.assertTrue((root / result).is_file())
            self.assertTrue(candidates)
            self.assertEqual(candidates[0].name, "1.0")
            self.assertEqual(candidates[0].code, "456")
            # Strict candidate: no patch-CLI ``raw`` relaxation.
            self.assertIsNone(candidates[0].raw)

    def test_abi_unavailable_is_classified_for_universal_retry(self) -> None:
        # W1-26: an ABI-availability failure must NOT surface as
        # APK_VALIDATION_FAILED (main() treats that category as
        # arch-independent and skips the universal retry).
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _Harness(root, _SUCCESS)
            with self.assertRaises(build_main.BuildFailure) as caught:
                self._run(
                    harness,
                    self._preloaded(root),
                    extra_patches=[
                        mock.patch.object(
                            apk_validation,
                            "validate_required_abi",
                            side_effect=apk_validation.AbiMismatchError(
                                "no native libraries for requested ABI"
                            ),
                        )
                    ],
                )
            self.assertEqual(caught.exception.category, "APK_ABI_UNAVAILABLE")
            self.assertFalse(harness.patch_called)

    def test_output_identity_mismatch_fails_before_signing(self) -> None:
        # W1-27: if the patched output no longer matches the gated
        # identity, the build fails instead of signing the wrong APK.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            harness = _Harness(root, _SUCCESS)
            calls: list[Path] = []

            def identity(path, package, candidate=None, **kwargs):
                calls.append(Path(path))
                if len(calls) >= 2:
                    raise ApkIdentityError("output is a different app")
                return ApkIdentity(package, "1.0", "1")

            with self.assertRaises(build_main.BuildFailure) as caught:
                self._run(
                    harness,
                    self._preloaded(root),
                    extra_patches=[
                        mock.patch.object(
                            apk_identity, "validate_identity", side_effect=identity
                        )
                    ],
                )
            self.assertEqual(caught.exception.category, "APK_VALIDATION_FAILED")
            self.assertIn("patched output identity mismatch", caught.exception.message)
            self.assertTrue(harness.patch_called)
            signed = root / "myapp-arm64-v8a-mysource-v1.0.apk"
            self.assertFalse(signed.exists())

    def test_delegated_download_gate_rejection_fails_build(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            downloaded = root / "downloaded.apk"
            with zipfile.ZipFile(downloaded, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")

            harness = _Harness(root, _SUCCESS)
            with self.assertRaises(build_main.BuildFailure) as caught:
                self._run(
                    harness,
                    {},
                    extra_patches=[
                        mock.patch.object(utils, "get_supported_version_candidates", return_value=[VersionCandidate(name="1.0", code="1")]),
                        mock.patch.object(build_main, "_download_input_apk", return_value=(downloaded, "1.0")),
                        mock.patch.object(apk_identity, "validate_identity", side_effect=ApkIdentityError("signing certificate mismatch")),
                    ],
                )
            self.assertEqual(caught.exception.category, "APK_VALIDATION_FAILED")
            self.assertFalse(harness.patch_called)


if __name__ == "__main__":
    unittest.main()
