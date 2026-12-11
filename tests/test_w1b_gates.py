"""W1-B regression tests: identity & language gates.

Covers W1-03 (base-less split sets / filename language verdicts),
W1-04 (required-split completeness), W1-05 (versionCode threading at
the download leg), W1-06 (cache-restore policy parity), W1-07
(cross-module consistency), W1-08 (signer pin at download/staging
legs) and W1-26 (ABI classification helpers). The run_build-level
parts of W1-05/W1-26/W1-27 live in test_run_build_gates.py.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import apk_identity, apk_validation, providers
from src.apk_identity import ApkIdentity, ApkIdentityError, parse_badging, read_identity
from src.apk_language import JapaneseResourceStatus, inspect_japanese_resources
from src.manifest_split_fix import required_split_types, split_attribute_values
from src.versioning import VersionCandidate

_FIXTURE_MANIFEST = (
    Path(__file__).parent
    / "fixtures"
    / "apk_identity"
    / "countdown-base-AndroidManifest.xml"
)


def _container(root: Path, modules: dict[str, bytes], name: str = "bundle.apks") -> Path:
    path = root / name
    with zipfile.ZipFile(path, "w") as archive:
        for entry, payload in modules.items():
            archive.writestr(entry, payload)
    return path


def _module_bytes(*entries: str) -> bytes:
    import io

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for entry in entries:
            archive.writestr(entry, b"x")
    return buffer.getvalue()


class ParseBadgingSplitTests(unittest.TestCase):
    def test_split_token_is_captured(self) -> None:
        output = (
            "package: name='com.example.app' versionCode='306' "
            "versionName='' split='config.ja'\n"
        )
        identity = parse_badging(output)
        self.assertEqual(identity.split_name, "config.ja")
        self.assertEqual(identity.version_code, "306")

    def test_base_badging_has_no_split(self) -> None:
        output = (
            "package: name='com.example.app' versionCode='306' "
            "versionName='3.2.0' platformBuildVersionName='15'\n"
        )
        identity = parse_badging(output)
        self.assertIsNone(identity.split_name)


class ContainerIdentityTests(unittest.TestCase):
    """W1-03 / W1-07: read_identity container rules."""

    def _read(self, root: Path, modules: dict[str, bytes], side_effect):
        path = _container(root, modules)
        with mock.patch(
            "src.apk_identity.find_aapt", return_value="aapt"
        ), mock.patch(
            "src.apk_identity._read_plain_apk_identity", side_effect=side_effect
        ):
            return read_identity(path)

    def test_unreadable_base_master_apk_is_not_substituted_by_split(self) -> None:
        # R7-B-05: the C-A10 guard only fired for a base module named
        # exactly ``base.apk``. A corrupted ``base-master.apk`` let a
        # parseable sibling substitute its identity for the container
        # -- the audit probe was a corrupted base-master.apk plus a
        # foreign monolithic APK filed as a config split, which
        # read_identity silently returned as the container's identity
        # (net.i.akihiro.halauncher 2.0.3.0 / 2000300).
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(
                ApkIdentityError, "base-master.apk.*unreadable"
            ):
                self._read(
                    root,
                    {
                        "base-master.apk": b"corrupt",
                        "split_config.arm64_v8a.apk": b"foreign",
                    },
                    [
                        ApkIdentityError("corrupt manifest"),
                        ApkIdentity(
                            "net.i.akihiro.halauncher", "2.0.3.0", "2000300"
                        ),
                    ],
                )

    def test_unreadable_base_prefixed_apk_is_not_substituted_by_split(self) -> None:
        # R7-B-05: the guard covers every priority-1 base name
        # (``base-*``), not just ``base-master.apk``.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(
                ApkIdentityError, "base-foo.apk.*unreadable"
            ):
                self._read(
                    root,
                    {
                        "base-foo.apk": b"corrupt",
                        "split_config.arm64_v8a.apk": b"foreign",
                    },
                    [
                        ApkIdentityError("corrupt manifest"),
                        ApkIdentity(
                            "net.i.akihiro.halauncher", "2.0.3.0", "2000300"
                        ),
                    ],
                )

    def test_healthy_base_master_container_resolves(self) -> None:
        # R7-B-05: the extended guard must not reject a healthy
        # base-master container.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            identity = self._read(
                root,
                {
                    "base-master.apk": b"base",
                    "split_config.arm64_v8a.apk": b"abi",
                },
                [
                    ApkIdentity("com.example.app", "1.0", "1"),
                    ApkIdentity(
                        "com.example.app",
                        "1.0",
                        "1",
                        split_name="config.arm64_v8a",
                    ),
                ],
            )
        self.assertEqual(identity.package_name, "com.example.app")
        self.assertEqual(identity.version_name, "1.0")
        self.assertEqual(identity.version_code, "1")

    def test_unreadable_config_split_does_not_trigger_base_guard(self) -> None:
        # R7-B-05: the guard covers base modules only. A splits-only
        # container with an unreadable config split keeps the existing
        # behaviour: _container_identity judges the readable modules
        # (here: no base module at all).
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ApkIdentityError, "no base module"):
                self._read(
                    root,
                    {
                        "config.ja.apk": b"ja",
                        "config.arm64_v8a.apk": b"abi",
                    },
                    [
                        ApkIdentityError("corrupt manifest"),
                        ApkIdentity(
                            "com.example.app", "", "1", split_name="config.ja"
                        ),
                    ],
                )

    def test_container_without_base_module_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ApkIdentityError, "no base module"):
                self._read(
                    root,
                    {"config.ja.apk": b"ja", "config.arm64_v8a.apk": b"abi"},
                    [
                        ApkIdentity("com.example.app", "", "1", split_name="config.ja"),
                        ApkIdentity(
                            "com.example.app", "", "1", split_name="config.arm64_v8a"
                        ),
                    ],
                )

    def test_base_module_declaring_split_base_resolves(self) -> None:
        # Bundle-built bases can declare split='base'; that is the
        # base module, not a config split (2026-12-11 brave/claude).
        with tempfile.TemporaryDirectory() as directory:
            identity = self._read(
                Path(directory),
                {"base.apk": b"base", "config.ja.apk": b"ja"},
                [
                    ApkIdentity(
                        "com.example.app", "1.0", "1", split_name="base"
                    ),
                    ApkIdentity(
                        "com.example.app", "", "1", split_name="config.ja"
                    ),
                ],
            )
        self.assertEqual(identity.version_name, "1.0")

    def test_named_module_requirement_matches_module_name(self) -> None:
        # Brave: requiredSplitTypes chrome__module is satisfied by
        # the split named 'chrome', not a 'module' category.
        satisfied = apk_identity._required_split_satisfied
        self.assertTrue(satisfied("chrome__module", ["chrome", "config.ja"]))
        self.assertTrue(satisfied("chrome__module", ["chrome__module"]))
        self.assertFalse(satisfied("chrome__module", ["config.ja"]))
        self.assertTrue(satisfied("base__abi", ["config.arm64_v8a"]))
        self.assertFalse(satisfied("base__abi", ["config.ja"]))

    def test_container_mixing_packages_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ApkIdentityError, "mixes packages"):
                self._read(
                    root,
                    {"base.apk": b"base", "config.ja.apk": b"ja"},
                    [
                        ApkIdentity("com.example.app", "1.0", "1"),
                        ApkIdentity(
                            "com.other.app", "1.0", "1", split_name="config.ja"
                        ),
                    ],
                )

    def test_container_mixing_version_codes_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ApkIdentityError, "mixes version codes"):
                self._read(
                    root,
                    {"base.apk": b"base", "config.ja.apk": b"ja"},
                    [
                        ApkIdentity("com.example.app", "1.0", "100"),
                        ApkIdentity(
                            "com.example.app", "1.0", "200", split_name="config.ja"
                        ),
                    ],
                )

    def test_container_mixing_version_names_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ApkIdentityError, "mixes version names"):
                self._read(
                    root,
                    {"base.apk": b"base", "config.ja.apk": b"ja"},
                    [
                        ApkIdentity("com.example.app", "1.0", "100"),
                        ApkIdentity(
                            "com.example.app", "2.0", "100", split_name="config.ja"
                        ),
                    ],
                )

    def test_nameless_base_inherits_split_version_name(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            identity = self._read(
                root,
                {"base.apk": b"base", "config.arm64_v8a.apk": b"abi"},
                [
                    ApkIdentity("com.example.app", "", "306"),
                    ApkIdentity(
                        "com.example.app",
                        "3.2.0",
                        "306",
                        split_name="config.arm64_v8a",
                    ),
                ],
            )
        self.assertEqual(identity.version_name, "3.2.0")
        self.assertEqual(identity.version_code, "306")

    def test_lone_split_module_fails_validation(self) -> None:
        # W1-03: validate_identity must refuse a split module passed as
        # a standalone APK, however plausible its package name looks.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.ja.apk"
            path.write_bytes(b"split")
            split = ApkIdentity(
                "com.example.app", "", "1", split_name="config.ja"
            )
            with mock.patch(
                "src.apk_identity.read_identity", return_value=split
            ):
                with self.assertRaisesRegex(
                    ApkIdentityError, "not a standalone base APK"
                ):
                    apk_identity.validate_identity(path, "com.example.app", None)


class RequiredSplitCompletenessTests(unittest.TestCase):
    """W1-04: requiredSplitTypes from the real base manifest fixture."""

    def test_fixture_manifest_requirements_parse(self) -> None:
        data = _FIXTURE_MANIFEST.read_bytes()
        self.assertEqual(
            split_attribute_values(data)["requiredSplitTypes"],
            "base__abi,base__density",
        )
        self.assertEqual(
            required_split_types(data), ["base__abi", "base__density"]
        )

    def _modules(self, include_density: bool) -> dict[str, bytes]:
        """Container modules whose base carries the real binary manifest.

        ``read_identity`` reads modules in priority/alphabetical order,
        so the mocked identity side effects below are ordered: arm64
        split, density split (when present), base module last.
        """
        import io

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "AndroidManifest.xml", _FIXTURE_MANIFEST.read_bytes()
            )
        modules = {
            "me.gira.widget.countdown.apk": buffer.getvalue(),
            "config.arm64_v8a.apk": _module_bytes("AndroidManifest.xml"),
        }
        if include_density:
            modules["config.xxhdpi.apk"] = _module_bytes("AndroidManifest.xml")
        return modules

    _ARM64 = ApkIdentity(
        "me.gira.widget.countdown", "", "306", split_name="config.arm64_v8a"
    )
    _DENSITY = ApkIdentity(
        "me.gira.widget.countdown", "", "306", split_name="config.xxhdpi"
    )
    _BASE = ApkIdentity("me.gira.widget.countdown", "3.2.0", "306")

    def test_missing_required_density_split_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = _container(root, self._modules(include_density=False))
            with mock.patch(
                "src.apk_identity.find_aapt", return_value="aapt"
            ), mock.patch(
                "src.apk_identity._read_plain_apk_identity",
                side_effect=[self._ARM64, self._BASE],
            ):
                with self.assertRaisesRegex(
                    ApkIdentityError, "missing a required split"
                ):
                    read_identity(path)

    def test_complete_required_splits_pass(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = _container(root, self._modules(include_density=True))
            with mock.patch(
                "src.apk_identity.find_aapt", return_value="aapt"
            ), mock.patch(
                "src.apk_identity._read_plain_apk_identity",
                side_effect=[self._ARM64, self._DENSITY, self._BASE],
            ):
                identity = read_identity(path)
        self.assertEqual(identity.version_name, "3.2.0")
        self.assertEqual(identity.version_code, "306")


class ContainerLanguageTests(unittest.TestCase):
    """W1-03: filename-based language verdicts."""

    def _apk(self, root: Path, name: str, *entries: str) -> Path:
        path = root / name
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            for entry in entries:
                archive.writestr(entry, b"resource")
        return path

    def test_ja_filename_does_not_override_aapt_absent(self) -> None:
        # A config.ja.apk WITH a resource table is judged by aapt; its
        # name must not turn an ABSENT verdict into PRESENT.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = self._apk(root, "base.apk", "resources.arsc")
            ja = self._apk(root, "config.ja.apk", "resources.arsc")
            path = root / "bundle.apks"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("base.apk", base.read_bytes())
                archive.writestr("config.ja.apk", ja.read_bytes())
            completed = subprocess.CompletedProcess([], 0, "config en\n", "")
            with mock.patch(
                "src.apk_language._find_aapt", return_value="aapt"
            ), mock.patch(
                "src.apk_language.subprocess.run", return_value=completed
            ):
                result = inspect_japanese_resources(path)
        self.assertIs(result.status, JapaneseResourceStatus.ABSENT)

    def test_unreadable_ja_module_is_unverified_not_present(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = self._apk(root, "base.apk", "resources.arsc")
            path = root / "bundle.apks"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("base.apk", base.read_bytes())
                archive.writestr("config.ja.apk", b"this is not a zip")
            completed = subprocess.CompletedProcess([], 0, "config en\n", "")
            with mock.patch(
                "src.apk_language._find_aapt", return_value="aapt"
            ), mock.patch(
                "src.apk_language.subprocess.run", return_value=completed
            ):
                result = inspect_japanese_resources(path)
        self.assertIs(result.status, JapaneseResourceStatus.UNVERIFIED)


class AbiClassificationTests(unittest.TestCase):
    """W1-26: AbiMismatchError + the shared abi_satisfied rule."""

    def _apk_with_entries(self, root: Path, *entries: str) -> Path:
        path = root / "app.apk"
        with zipfile.ZipFile(path, "w") as archive:
            for entry in entries:
                archive.writestr(entry, b"x")
        return path

    def test_abi_satisfied_mirrors_strip_libs(self) -> None:
        self.assertTrue(apk_validation.abi_satisfied({"armeabi"}, "armeabi-v7a"))
        self.assertTrue(apk_validation.abi_satisfied({"armeabi-v7a"}, "armeabi-v7a"))
        self.assertTrue(apk_validation.abi_satisfied(set(), "arm64-v8a"))
        self.assertTrue(apk_validation.abi_satisfied({"x86"}, "universal"))
        self.assertTrue(apk_validation.abi_satisfied({"x86"}, None))
        self.assertFalse(apk_validation.abi_satisfied({"x86"}, "arm64-v8a"))

    def test_validate_apk_raises_abi_mismatch_category(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = self._apk_with_entries(
                root, "AndroidManifest.xml", "classes.dex", "lib/x86/libfoo.so"
            )
            with self.assertRaises(apk_validation.AbiMismatchError):
                apk_validation.validate_apk(path, expected_abi="arm64-v8a")
            # Still an ApkValidationError for legacy catch sites.
            with self.assertRaises(apk_validation.ApkValidationError):
                apk_validation.validate_apk(path, expected_abi="arm64-v8a")

    def test_validate_apk_accepts_legacy_armeabi_for_v7a(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = self._apk_with_entries(
                root,
                "AndroidManifest.xml",
                "classes.dex",
                "lib/armeabi/libfoo.so",
            )
            abis = apk_validation.validate_apk(path, expected_abi="armeabi-v7a")
        self.assertEqual(abis, {"armeabi"})

    def test_validate_required_abi_raises_abi_mismatch_category(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = self._apk_with_entries(root, "lib/x86_64/libfoo.so")
            with self.assertRaises(apk_validation.AbiMismatchError):
                apk_validation.validate_required_abi(path, "arm64-v8a")

    def test_pure_abi_loss_in_entries_preserved_is_abi_category(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = self._apk_with_entries(
                root, "classes.dex", "resources.arsc", "lib/x86/libfoo.so"
            )
            baseline = apk_validation.EntryProfile(
                dex_count=1,
                has_resources=True,
                abis=frozenset({"arm64-v8a"}),
            )
            with self.assertRaises(apk_validation.AbiMismatchError):
                apk_validation.validate_entries_preserved(
                    baseline, path, expected_abi="arm64-v8a"
                )


class CacheRestorePolicyTests(unittest.TestCase):
    """W1-06: download_apks cache-restore parity."""

    def test_restore_does_not_consult_japanese_policy(self) -> None:
        # 2026-12-10 legislative ruling: the Japanese-resources
        # requirement is abolished — restore parity no longer involves
        # a Japanese policy at all.
        from scripts import download_apks

        candidate = VersionCandidate(name="1.2.3", code="123")
        with tempfile.TemporaryDirectory() as directory:
            cached = Path(directory) / "cached.apk"
            cached.write_bytes(b"apk")
            with mock.patch.object(
                download_apks.providers, "require_japanese", return_value=False
            ) as policy, mock.patch.object(
                download_apks.providers, "google_play_only", return_value=True
            ), mock.patch.object(
                download_apks.apk_cache, "restore", return_value=cached
            ) as restore, mock.patch.object(
                download_apks, "_validate_downloaded_identity"
            ) as validate, mock.patch.object(
                download_apks, "_record_cached_download"
            ):
                result = download_apks._restore_cached_candidate(
                    "example", "com.example.app", "arm64-v8a", [candidate]
                )
        self.assertEqual(result, (cached, "1.2.3"))
        policy.assert_not_called()
        self.assertNotIn("require_japanese", restore.call_args.kwargs)
        self.assertNotIn("require_japanese", validate.call_args.kwargs)

    def test_codeless_candidate_restores_with_file_code(self) -> None:
        # viber 26.1.2.0 (run 48785185303): no resolver produced a
        # versionCode, the cached base APK was skipped, and every
        # provider then failed.  Restore must adopt the cached
        # file's own manifest code and gate strictly on it.
        from scripts import download_apks

        candidate = VersionCandidate(name="26.1.2.0")
        with tempfile.TemporaryDirectory() as directory:
            cached = Path(directory) / "cached.apk"
            cached.write_bytes(b"apk")
            with mock.patch.object(
                download_apks.versioning,
                "discovered_version_code",
                return_value=None,
            ), mock.patch.object(
                download_apks.apk_cache, "restore", return_value=cached
            ), mock.patch.object(
                download_apks.apk_identity,
                "read_identity",
                return_value=ApkIdentity(
                    "com.viber.voip", "26.1.2.0", "2610200"
                ),
            ), mock.patch.object(
                download_apks, "_validate_downloaded_identity"
            ) as validate, mock.patch.object(
                download_apks, "_record_cached_download"
            ):
                result = download_apks._restore_cached_candidate(
                    "viber", "com.viber.voip", "arm64-v8a", [candidate]
                )
        self.assertEqual(result, (cached, "26.1.2.0"))
        gated = validate.call_args.args[3]
        self.assertEqual(gated.code, "2610200")
        self.assertTrue(validate.call_args.kwargs["explicit_version"])

    def test_rejected_restore_evicts_remote_asset(self) -> None:
        from scripts import download_apks

        candidate = VersionCandidate(name="1.2.3", code="123")
        with tempfile.TemporaryDirectory() as directory:
            cached = Path(directory) / "cached.apk"
            cached.write_bytes(b"apk")
            with mock.patch.object(
                download_apks.apk_cache, "restore", return_value=cached
            ), mock.patch.object(
                download_apks,
                "_validate_downloaded_identity",
                side_effect=ApkIdentityError("stale"),
            ), mock.patch.object(
                download_apks.apk_cache, "evict", return_value=1
            ) as evict:
                result = download_apks._restore_cached_candidate(
                    "example", "com.example.app", "arm64-v8a", [candidate]
                )
        self.assertIsNone(result)
        evict.assert_called_once_with("com.example.app", "1.2.3")
        self.assertFalse(cached.exists())


class SignerPinLegTests(unittest.TestCase):
    """W1-08: signer pin at download/staging legs."""

    PIN = "ab" * 32

    def test_download_leg_applies_signer_pin(self) -> None:
        from scripts import download_apks

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plain.bin"
            path.write_bytes(b"not a zip")
            with mock.patch.object(
                download_apks.providers,
                "signing_cert_sha256",
                return_value=self.PIN,
            ), mock.patch.object(
                download_apks.apk_identity, "validate_identity"
            ) as validate, mock.patch.object(
                download_apks.providers, "required_apk_entries", return_value=()
            ):
                validate.return_value = ApkIdentity("com.example.app", "1.0", "1")
                download_apks._validate_downloaded_identity(
                    "example",
                    path,
                    "com.example.app",
                    VersionCandidate(name="1.0"),
                )
        self.assertEqual(
            validate.call_args.kwargs["expected_signing_cert_sha256"], self.PIN
        )

    def test_staging_leg_applies_signer_pin(self) -> None:
        from scripts import stage_shared_base_apk_cache as stage

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = root / "inputs"
            inputs.mkdir()
            results = root / "results"
            results.mkdir()
            (results / "r.json").write_text(
                '{"status": "success", "app_name": "example", "source": "mysource"}',
                encoding="utf-8",
            )
            (inputs / "app.apk").write_bytes(b"apk")
            (inputs / "manifest.json").write_text(
                '{"app_name": "example", "source": "mysource", '
                '"version": "1.0", "path": "app.apk"}',
                encoding="utf-8",
            )
            seen: dict = {}

            def fake_validate(path, package, candidate=None, **kwargs):
                seen.update(kwargs)
                return ApkIdentity(package, "1.0", "1")

            with mock.patch.object(stage, "INPUT_ROOT", inputs), mock.patch.object(
                stage, "BUILD_RESULT_ROOT", results
            ), mock.patch.object(
                stage.providers, "configured_package", return_value="com.example.app"
            ), mock.patch.object(
                stage.providers, "require_japanese", return_value=True
            ), mock.patch.object(
                stage.providers, "signing_cert_sha256", return_value=self.PIN
            ), mock.patch.object(
                stage.apk_identity, "validate_identity", side_effect=fake_validate
            ), mock.patch.object(
                stage.apk_cache, "stage", return_value=root / "staged.apk"
            ):
                self.assertEqual(stage.main(), 0)
        self.assertEqual(seen.get("expected_signing_cert_sha256"), self.PIN)

    def test_aurora_fallback_applies_signer_pin_only_when_set(self) -> None:
        from src import aurora_play

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dl.apk"
            path.write_bytes(b"apk")
            candidate = VersionCandidate(name="1.0", code="1")
            with mock.patch.object(
                aurora_play.apk_identity, "validate_identity"
            ) as validate:
                validate.return_value = ApkIdentity("com.example.app", "1.0", "1")
                aurora_play._validate_current_fallback(
                    path,
                    "com.example.app",
                    candidate,
                    "label",
                    expected_signing_cert_sha256=self.PIN,
                )
                self.assertEqual(
                    validate.call_args.kwargs["expected_signing_cert_sha256"],
                    self.PIN,
                )
                aurora_play._validate_current_fallback(
                    path, "com.example.app", candidate, "label"
                )
                # Historical call shape preserved when unpinned.
                self.assertNotIn(
                    "expected_signing_cert_sha256", validate.call_args.kwargs
                )
                self.assertNotIn("require_japanese", validate.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
