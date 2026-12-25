import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from scripts import download_apks
from src import apk_identity, apk_validation, downloader, providers
from src import __main__ as build_main
from src.apk_identity import ApkIdentity


class AppMetadataTests(unittest.TestCase):
    def test_aliexpress_uses_apkeditor_for_split_bundles(self) -> None:
        self.assertTrue(
            providers.merge_split_bundles_with_apkeditor("aliexpress")
        )

    # NOTE: ibs_paint was removed from build targets on 2026-12-09 (owner
    # decision; no viable Morphe-format patch source exists — see
    # hidden_files/100pt/fix-K.md), so its data-driven metadata test was
    # removed together with app-metadata/ibs_paint.json.

    def test_metadata_supplies_package_and_play_only_policy(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "metadata-only-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.app",
                        "source_policy": "google-play-only",
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                self.assertEqual(
                    providers.configured_package("metadata-only-example"),
                    "com.example.app",
                )
                self.assertTrue(providers.google_play_only("metadata-only-example"))

    def test_unknown_source_policy_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "bad-policy-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.bad",
                        "source_policy": "some-special-case",
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                with self.assertRaisesRegex(ValueError, "invalid source_policy"):
                    providers.load_app_metadata("bad-policy-example")

    def test_colon_separated_cert_pin_is_accepted_and_normalized(self) -> None:
        # AO-SRC-06: apksigner --print-certs prints colon-separated
        # digests; recording a pin in that natural format must work.
        cert = "ab" * 32
        colon_pin = ":".join(cert[i : i + 2] for i in range(0, 64, 2))
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "pinned-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.app",
                        "signing_cert_sha256": colon_pin,
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                metadata = providers.load_app_metadata("pinned-example")
                self.assertEqual(metadata["signing_cert_sha256"], colon_pin)
                self.assertEqual(
                    providers.signing_cert_sha256("pinned-example"), cert
                )

    def test_non_boolean_require_japanese_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "bad-ja-example.json").write_text(
                json.dumps(
                    {"package": "com.example.app", "require_japanese": "yes"}
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                with self.assertRaisesRegex(ValueError, "require_japanese"):
                    providers.load_app_metadata("bad-ja-example")

    def test_non_boolean_bundle_merge_setting_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "bad-merge-setting.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.bad",
                        "merge_split_bundles_with_apkeditor": "yes",
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                with self.assertRaisesRegex(
                    ValueError, "merge_split_bundles_with_apkeditor"
                ):
                    providers.load_app_metadata("bad-merge-setting")

    def test_excluded_providers_remove_provider_from_download_priority(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "no-uptodown-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.nouptodown",
                        "excluded_providers": ["uptodown"],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                self.assertEqual(
                    providers.excluded_providers("no-uptodown-example"),
                    ("uptodown",),
                )
                priority = providers.download_priority("no-uptodown-example")
                self.assertNotIn("uptodown", priority)
                self.assertIn("apkmirror", priority)
                self.assertEqual(providers.excluded_providers("other-app"), ())

    def test_discord_excludes_uptodown(self) -> None:
        # Uptodown removed its Discord listing entirely (API 404, locale
        # pages 410), so every build would otherwise burn the provider's
        # search budget before failing. Aptoide does not catalogue
        # com.discord at all (app/get APP-1 404, empty listAppVersions),
        # so it is excluded on the same factual basis.
        self.assertEqual(
            providers.excluded_providers("discord"), ("aptoide", "uptodown")
        )
        self.assertNotIn("uptodown", providers.download_priority("discord"))
        self.assertNotIn("aptoide", providers.download_priority("discord"))
        self.assertIn("apkmirror", providers.download_priority("discord"))
        self.assertEqual(
            providers.load_app_metadata("discord")["source_policy"],
            "provider-chain",
        )

    def test_countdown_widget_has_uptodown_route(self) -> None:
        # Issue #1711 (2026-12-25 provider-health 80/81): countdown-widget
        # excludes APKMirror/APKPure and had no provider config at all, so
        # its only attemptable module routes were the package-search
        # fallbacks (F-Droid/Aptoide/APKCombo), none of which catalogue
        # me.gira.widget.countdown. Uptodown does list it (3.2.0, matching
        # the recorded APK version), but Uptodown is not an auto-config
        # provider, so without a hand config it never entered the chain.
        self.assertEqual(
            providers.excluded_providers("countdown-widget"),
            ("apkmirror", "apkpure"),
        )
        self.assertIn("uptodown", providers.download_priority("countdown-widget"))
        config = providers.load_config("countdown-widget", "uptodown")
        self.assertEqual(config["name"], "countdown-widget")
        self.assertEqual(config["package"], "me.gira.widget.countdown")

    def test_every_app_has_a_catalogued_provider_route(self) -> None:
        # Mechanical sweep for the #1711 shape: an app whose only
        # attemptable module providers are the package-search fallbacks
        # (F-Droid/Aptoide/APKCombo) has no provider that actually
        # catalogues it, so provider-health fails and a Play outage
        # would leave no download route. Every patch-list app must keep
        # at least one catalogued route (APKMirror/APKPure package
        # search, or a hand-configured Uptodown/GitHub/Softonic listing).
        catalogued = {"apkmirror", "apkpure", "uptodown", "github", "softonic"}
        root = Path(__file__).resolve().parent.parent
        config = json.loads(
            (root / "my-patch-config.json").read_text(encoding="utf-8")
        )
        apps = list(
            dict.fromkeys(item["app_name"] for item in config["patch_list"])
        )
        missing = [
            app
            for app in apps
            if not catalogued.intersection(providers.download_priority(app))
        ]
        self.assertEqual(missing, [])

    def test_unknown_excluded_provider_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "bad-exclusion-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.bad",
                        "excluded_providers": ["not-a-provider"],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                with self.assertRaisesRegex(ValueError, "excluded_providers"):
                    providers.load_app_metadata("bad-exclusion-example")

    def test_non_list_excluded_providers_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "bad-exclusion-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.bad",
                        "excluded_providers": "uptodown",
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                with self.assertRaisesRegex(ValueError, "excluded_providers"):
                    providers.load_app_metadata("bad-exclusion-example")

    def test_google_play_first_is_preferred_but_not_exclusive(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "play-first-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.playfirst",
                        "source_policy": "google-play-first",
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                self.assertTrue(providers.google_play_first("play-first-example"))
                self.assertFalse(providers.google_play_only("play-first-example"))

    def test_identity_resolution_order_honors_excluded_providers(self) -> None:
        # Identity (versionCode) resolution consults its own provider
        # order; an excluded provider must not be consulted there
        # either -- it would burn the dead provider's budget on every
        # candidate.
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "no-aptoide-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.noaptoide",
                        "excluded_providers": ["aptoide"],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                order = providers.identity_resolution_order("no-aptoide-example")
                self.assertNotIn("aptoide", order)
                self.assertIn("apkpure", order)
                # Without an app context the full default order is used.
                self.assertIn("aptoide", providers.identity_resolution_order())

    def test_signing_cert_pin_is_validated_and_exposed(self) -> None:
        cert = "AB" * 32
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            (metadata_dir / "pinned-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.pinned",
                        "signing_cert_sha256": cert,
                    }
                ),
                encoding="utf-8",
            )
            (metadata_dir / "bad-pin-example.json").write_text(
                json.dumps(
                    {
                        "package": "com.example.badpin",
                        "signing_cert_sha256": "xyz",
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                self.assertEqual(
                    providers.signing_cert_sha256("pinned-example"),
                    cert.lower(),
                )
                self.assertIsNone(providers.signing_cert_sha256("other-app"))
                with self.assertRaisesRegex(ValueError, "signing_cert_sha256"):
                    providers.load_app_metadata("bad-pin-example")


def _write_metadata(directory: Path, app_name: str, payload: dict) -> None:
    (directory / f"{app_name}.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )


class CombinedMetadataFixtureTests(unittest.TestCase):
    """RC-D E6: real metadata files combine keys (package +
    source_policy + egress_policy + excluded_providers + ...); the
    pre-existing fixtures were mostly single-key, and egress_policy
    never appeared in any fixture at all.
    """

    COMBINED = {
        "package": "jp.example.transit",
        "source_policy": "google-play-first",
        "egress_policy": "japan-first",
        "excluded_providers": ["apkpure"],
    }

    def test_combined_keys_flow_through_all_consumers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            _write_metadata(metadata_dir, "combo-example", self.COMBINED)
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                metadata = providers.load_app_metadata("combo-example")
                self.assertEqual(metadata["egress_policy"], "japan-first")
                self.assertEqual(
                    providers.configured_package("combo-example"),
                    "jp.example.transit",
                )
                self.assertTrue(providers.google_play_first("combo-example"))
                self.assertFalse(providers.google_play_only("combo-example"))
                self.assertEqual(
                    providers.excluded_providers("combo-example"), ("apkpure",)
                )
                self.assertNotIn(
                    "apkpure", providers.download_priority("combo-example")
                )
                self.assertNotIn(
                    "apkpure",
                    providers.identity_resolution_order("combo-example"),
                )
                # The egress consumer lives in scripts/download_apks.py.
                self.assertEqual(
                    download_apks._egress_policy("combo-example"), "japan-first"
                )

    def test_full_house_fixture(self) -> None:
        cert = "ab" * 32
        payload = {
            "package": "com.example.fullhouse",
            "source_policy": "google-play-only",
            "egress_policy": "auto",
            "excluded_providers": ["uptodown"],
            "merge_split_bundles_with_apkeditor": True,
            "require_japanese": False,
            "required_apk_entries": ["lib/arm64-v8a/libfull.so"],
            "signing_cert_sha256": cert.upper(),
        }
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            _write_metadata(metadata_dir, "full-house", payload)
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                self.assertTrue(
                    providers.merge_split_bundles_with_apkeditor("full-house")
                )
                self.assertFalse(providers.require_japanese("full-house"))
                self.assertEqual(
                    providers.required_apk_entries("full-house"),
                    ("lib/arm64-v8a/libfull.so",),
                )
                self.assertEqual(
                    providers.signing_cert_sha256("full-house"), cert
                )
                self.assertTrue(providers.google_play_only("full-house"))
                self.assertEqual(
                    download_apks._egress_policy("full-house"), "auto"
                )

    def test_unknown_egress_policy_fallback_is_visible(self) -> None:
        # Adjudication (RC-D E6): _egress_policy's fallback to "auto"
        # is NOT silent — it emits a logging.warning naming the bad
        # value. What IS missing is loader-side validation:
        # load_app_metadata accepts the typo verbatim (only
        # scripts/validate_repository.py rejects unknown egress values,
        # for the real app-metadata/ files). So a typo in a real file
        # is caught by repository validation, and at runtime the
        # downgrade is at least visible in the log; both halves are
        # pinned here so neither can regress unnoticed.
        payload = dict(self.COMBINED, egress_policy="japan-frist")
        with tempfile.TemporaryDirectory() as directory:
            metadata_dir = Path(directory)
            _write_metadata(metadata_dir, "typo-example", payload)
            with mock.patch.object(providers, "APP_METADATA_DIR", metadata_dir):
                self.assertEqual(
                    providers.load_app_metadata("typo-example")["egress_policy"],
                    "japan-frist",
                )
                with self.assertLogs(level="WARNING") as logs:
                    result = download_apks._egress_policy("typo-example")
                self.assertEqual(result, "auto")
                self.assertIn("Unknown egress_policy='japan-frist'", "\n".join(logs.output))
                self.assertIn("falling back to auto", "\n".join(logs.output))


class MergeFlagRunBuildBehaviorTests(unittest.TestCase):
    """RC-D E6: the merge flag's BEHAVIOR (not just its declaration).

    run_build's compound branch (src/__main__.py) sends a Morphe split
    bundle to _prepare_bundle_input when the flag is false and to
    _merge_bundle_with_apkeditor when it is true. These tests drive
    the real run_build with the flag supplied by a real metadata
    fixture through the real providers chain (APP_METADATA_DIR is
    patched; merge_split_bundles_with_apkeditor is NOT mocked), with
    the rest of the build stubbed exactly as in
    tests/test_run_build_gates.py.
    """

    def _run_build(self, root: Path, app_name: str, bundle: Path, extra):
        def fake_patch(cli, bundle_, input_apk, output_apk, *a, **kw):
            Path(output_apk).write_bytes(b"patched")
            kw["result_file"].write_text(
                json.dumps(
                    {
                        "success": True,
                        "appliedPatches": ["A"],
                        "failedPatches": [],
                        "stepResults": [],
                    }
                )
            )

        def fake_sign(output_apk, signed_apk, app):
            Path(signed_apk).write_bytes(b"signed")

        cli = root / "morphe-cli.jar"
        cli.write_bytes(b"jar")
        mpp = root / "bundle.mpp"
        mpp.write_bytes(b"mpp")
        stack = [
            mock.patch.object(
                build_main,
                "_load_patch_config",
                return_value=build_main.PatchConfig(app_name, "mysource"),
            ),
            mock.patch.object(
                downloader,
                "download_required",
                return_value=([cli, mpp], "mysource"),
            ),
            mock.patch.object(
                providers, "configured_package", return_value="com.example.app"
            ),
            mock.patch.object(providers, "signing_cert_sha256", return_value=None),
            mock.patch.object(providers, "required_apk_entries", return_value=()),
            mock.patch.object(
                apk_identity,
                "validate_identity",
                side_effect=lambda path, package, candidate=None, **kw: ApkIdentity(
                    package, "1.0", "1"
                ),
            ),
            mock.patch.object(
                apk_validation, "validate_required_abi", return_value={"arm64-v8a"}
            ),
            mock.patch.object(apk_validation, "validate_apk", return_value=set()),
            mock.patch.object(
                apk_validation,
                "entry_profile",
                return_value=apk_validation.EntryProfile(
                    dex_count=1,
                    has_resources=True,
                    abis=frozenset({"arm64-v8a"}),
                ),
            ),
            mock.patch.object(
                apk_validation, "validate_entries_preserved", return_value=None
            ),
            mock.patch.object(build_main, "_needs_force", return_value=False),
            mock.patch.object(build_main, "_build_patch_flags", return_value=([], [])),
            mock.patch.object(build_main, "_build_option_flags", return_value=[]),
            mock.patch.object(build_main, "_patch_morphe", side_effect=fake_patch),
            mock.patch.object(build_main, "_strip_libs", return_value=None),
            mock.patch.object(build_main, "_align_apk", return_value=None),
            mock.patch.object(build_main, "_sign_apk", side_effect=fake_sign),
            mock.patch.object(
                build_main.manifest_split_fix,
                "strip_required_splits",
                return_value=[],
            ),
            mock.patch.object(
                build_main.manifest_split_fix,
                "required_split_attributes",
                return_value=[],
            ),
            mock.patch.object(
                build_main.manifest_split_fix,
                "store_native_libs",
                return_value=[],
            ),
            mock.patch.object(
                build_main.manifest_split_fix,
                "uninstallable_native_libs",
                return_value=[],
            ),
            mock.patch.object(
                build_main.version_code_floor,
                "apply_floor",
                return_value=("com.example.myapp", 1, 0),
            ),
            mock.patch.object(
                build_main.version_code_floor,
                "verify_floor",
                return_value=("com.example.myapp", 1),
            ),
            mock.patch.object(
                build_main,
                "getenv",
                side_effect=lambda name, default=None: {
                    "PRE_DOWNLOADED_APK": str(bundle),
                    "PRE_DOWNLOADED_VERSION": "1.0",
                }.get(name, default),
            ),
        ] + list(extra)
        old_cwd = Path.cwd()
        os.chdir(root)
        try:
            for patcher in stack:
                patcher.start()
            try:
                return build_main.run_build(app_name, "mysource", "arm64-v8a")
            finally:
                for patcher in reversed(stack):
                    patcher.stop()
        finally:
            os.chdir(old_cwd)

    def _bundle(self, root: Path) -> Path:
        bundle = root / "input.apkm"
        with zipfile.ZipFile(bundle, "w") as archive:
            archive.writestr("base.apk", b"base")
        return bundle

    def test_merge_flag_true_routes_bundle_to_apkeditor_merge(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata_dir = root / "meta"
            metadata_dir.mkdir()
            _write_metadata(
                metadata_dir,
                "merge-app",
                {
                    "package": "com.example.app",
                    "merge_split_bundles_with_apkeditor": True,
                },
            )
            merged = root / "merged.apk"
            merged.write_bytes(b"merged")
            merge_mock = mock.MagicMock(return_value=merged)
            prepare_mock = mock.MagicMock()
            with mock.patch.object(
                providers, "APP_METADATA_DIR", metadata_dir
            ):
                result = self._run_build(
                    root,
                    "merge-app",
                    self._bundle(root),
                    extra=[
                        mock.patch.object(
                            build_main,
                            "_merge_bundle_with_apkeditor",
                            merge_mock,
                        ),
                        mock.patch.object(
                            build_main, "_prepare_bundle_input", prepare_mock
                        ),
                    ],
                )
            self.assertTrue((root / result).is_file())
            merge_mock.assert_called_once()
            prepare_mock.assert_not_called()

    def test_merge_flag_absent_routes_bundle_to_cli_prepare(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata_dir = root / "meta"
            metadata_dir.mkdir()
            _write_metadata(
                metadata_dir, "plain-app", {"package": "com.example.app"}
            )
            bundle = self._bundle(root)
            merge_mock = mock.MagicMock()
            prepare_mock = mock.MagicMock(return_value=bundle)
            with mock.patch.object(
                providers, "APP_METADATA_DIR", metadata_dir
            ):
                result = self._run_build(
                    root,
                    "plain-app",
                    bundle,
                    extra=[
                        mock.patch.object(
                            build_main,
                            "_merge_bundle_with_apkeditor",
                            merge_mock,
                        ),
                        mock.patch.object(
                            build_main, "_prepare_bundle_input", prepare_mock
                        ),
                    ],
                )
            self.assertTrue((root / result).is_file())
            prepare_mock.assert_called_once()
            merge_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
