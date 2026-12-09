import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts import download_apks, resolve_pre_downloaded_apk
from src.apk_identity import ApkIdentity, ApkIdentityError
from src import browser_fallback, downloader
from src.versioning import VersionCandidate


class DownloadResourceTests(unittest.TestCase):
    def _xapk_payload(self) -> bytes:
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("base.apk", b"APK module")
        return payload.getvalue()

    def test_dotfile_archive_survives_download_and_artifact_resolution(self) -> None:
        url = "https://downloads.example.invalid/file"
        payload = self._xapk_payload()
        response = SimpleNamespace(
            headers={},
            url=url,
            raise_for_status=lambda: None,
            iter_content=lambda chunk_size: [payload],
            close=lambda: None,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env_file = root / "github-env"
            with (
                mock.patch(
                    "src.downloader.utils.cf_aware_get",
                    return_value=response,
                ),
                mock.patch(
                    "src.downloader.utils.extract_filename",
                    return_value=str(root / ".xapk"),
                ),
            ):
                downloaded = downloader.download_resource(
                    url,
                    validate_apk=True,
                    require_japanese=False,
                )

            self.assertEqual(downloaded.name, "download.xapk")
            self.assertEqual(downloaded.read_bytes(), payload)

            previous_cwd = Path.cwd()
            try:
                os.chdir(root)
                with (
                    mock.patch.dict(
                        os.environ,
                        {
                            "APP_NAME": "example",
                            "SOURCE": "test-provider",
                            "GITHUB_ENV": str(env_file),
                        },
                    ),
                    mock.patch(
                        "scripts.download_apks._configured_arch",
                        return_value="universal",
                    ),
                    mock.patch(
                        "scripts.download_apks._download",
                        return_value=(downloaded, "1.2.3"),
                    ),
                ):
                    download_apks.main()
                    self.assertEqual(resolve_pre_downloaded_apk.main(), 0)
            finally:
                os.chdir(previous_cwd)

            artifact_apk = (
                root
                / "base-apk-input"
                / "example-test-provider-universal.xapk"
            )
            self.assertTrue(artifact_apk.is_file())
            self.assertEqual(
                env_file.read_text(encoding="utf-8").splitlines(),
                [
                    f"PRE_DOWNLOADED_APK={Path('base-apk-input') / artifact_apk.name}",
                    "PRE_DOWNLOADED_VERSION=1.2.3",
                ],
            )


class DownloadApksTests(unittest.TestCase):
    def setUp(self) -> None:
        resolver = mock.patch(
            "scripts.download_apks.providers.resolve_patch_candidates",
            side_effect=lambda app_name, package, candidates: candidates,
        )
        resolver.start()
        self.addCleanup(resolver.stop)

    def test_explicit_patch_candidate_is_primary_play_release(self) -> None:
        newest = VersionCandidate(name="9.9.9", code="999")
        older = VersionCandidate(name="9.8.0", code="980")
        self.assertIs(
            download_apks._preferred_play_candidate(
                "example", "com.example.app", [newest, older]
            ),
            newest,
        )

    def test_any_patch_compatibility_requests_current_play_release(self) -> None:
        self.assertIsNone(
            download_apks._preferred_play_candidate("example", "com.example.app", [])
        )

    @mock.patch("scripts.download_apks._cache_snapshot", return_value=set())
    @mock.patch("scripts.download_apks.providers.load_config", return_value={})
    @mock.patch("scripts.download_apks.providers.download_priority", return_value=["github"])
    @mock.patch("scripts.download_apks.providers.configured_package", return_value="com.adguard.android")
    @mock.patch("scripts.download_apks.utils.get_supported_version_candidates", return_value=[])
    @mock.patch("scripts.download_apks._find_tools", return_value=([], Path("cli.jar"), Path("patches.mpp")))
    @mock.patch("scripts.download_apks.downloader.download_platform")
    @mock.patch("scripts.download_apks.aurora_play.download_candidate")
    @mock.patch("scripts.download_apks.apk_identity.validate_identity")
    def test_adguard_skips_play_and_uses_github_provider(
        self,
        validate_identity: mock.Mock,
        play_download: mock.Mock,
        download_platform: mock.Mock,
        find_tools: mock.Mock,
        supported_versions: mock.Mock,
        configured_package: mock.Mock,
        download_priority: mock.Mock,
        load_config: mock.Mock,
        cache_snapshot: mock.Mock,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            github_apk = Path(directory) / "adguard.apk"
            github_apk.write_bytes(b"apk")
            download_platform.return_value = (github_apk, "4.9.2")
            validate_identity.return_value = ApkIdentity(
                "com.adguard.android", "4.9.2", "40090200"
            )

            path, version = download_apks._download("adguard", "source", "universal")

        self.assertEqual(path, github_apk)
        self.assertEqual(version, "4.9.2")
        play_download.assert_not_called()
        download_platform.assert_called_once()

    @mock.patch("scripts.download_apks._cache_snapshot", return_value=set())
    @mock.patch("scripts.download_apks.providers.load_config", return_value={})
    @mock.patch(
        "scripts.download_apks.providers.download_priority",
        return_value=["github", "apkpure"],
    )
    @mock.patch("scripts.download_apks.providers.configured_package", return_value="com.adguard.android")
    @mock.patch("scripts.download_apks.utils.get_supported_version_candidates", return_value=[])
    @mock.patch("scripts.download_apks._find_tools", return_value=([], Path("cli.jar"), Path("patches.mpp")))
    @mock.patch("scripts.download_apks.downloader.download_platform")
    @mock.patch("scripts.download_apks.aurora_play.download_candidate")
    @mock.patch("scripts.download_apks.apk_identity.validate_identity")
    def test_adguard_falls_back_to_mirror_when_github_fails(
        self,
        validate_identity: mock.Mock,
        play_download: mock.Mock,
        download_platform: mock.Mock,
        find_tools: mock.Mock,
        supported_versions: mock.Mock,
        configured_package: mock.Mock,
        download_priority: mock.Mock,
        load_config: mock.Mock,
        cache_snapshot: mock.Mock,
    ) -> None:
        # HQ-1: adguard's GitHub config is primary but no longer
        # exclusive, so a GitHub failure must fall through the provider
        # chain to a mirror instead of refusing the fallback.
        with tempfile.TemporaryDirectory() as directory:
            mirror_apk = Path(directory) / "adguard.apk"
            mirror_apk.write_bytes(b"apk")

            def fake_download(_app_name, platform, *_args, **_kwargs):
                if platform == "github":
                    return (None, None)
                return (mirror_apk, "4.9.2")

            download_platform.side_effect = fake_download
            validate_identity.return_value = ApkIdentity(
                "com.adguard.android", "4.9.2", "40090200"
            )

            path, version = download_apks._download("adguard", "source", "universal")

        self.assertEqual(path, mirror_apk)
        self.assertEqual(version, "4.9.2")
        self.assertEqual(download_platform.call_count, 2)
        play_download.assert_not_called()

    @mock.patch("scripts.download_apks.downloader.download_with_apkeep")
    @mock.patch("scripts.download_apks.downloader.download_with_justapk")
    @mock.patch("scripts.download_apks.providers.download_priority")
    @mock.patch("scripts.download_apks.providers.google_play_first", return_value=True)
    @mock.patch("scripts.download_apks.providers.google_play_only", return_value=True)
    @mock.patch("scripts.download_apks.providers.configured_package", return_value="com.example.jp")
    @mock.patch("scripts.download_apks.utils.get_supported_version_candidates", return_value=[])
    @mock.patch("scripts.download_apks._find_tools", return_value=([], Path("cli.jar"), Path("patches.mpp")))
    @mock.patch("scripts.download_apks.downloader.download_platform")
    @mock.patch(
        "scripts.download_apks.aurora_play.download_candidate",
        side_effect=RuntimeError("purchase failed"),
    )
    def test_google_play_only_failure_never_uses_non_play_sources(
        self,
        play_download: mock.Mock,
        download_platform: mock.Mock,
        find_tools: mock.Mock,
        supported_versions: mock.Mock,
        configured_package: mock.Mock,
        play_only: mock.Mock,
        play_first: mock.Mock,
        download_priority: mock.Mock,
        justapk: mock.Mock,
        apkeep: mock.Mock,
    ) -> None:
        with self.assertRaisesRegex(RuntimeError, "Google Play-only source failed"):
            download_apks._download("example", "source", "arm64-v8a")

        # AO2-X-05: the per-app arch now reaches the Play route.
        play_download.assert_called_once_with(
            "com.example.jp",
            None,
            Path("."),
            require_japanese=True,
            arch="arm64-v8a",
        )
        download_priority.assert_not_called()
        download_platform.assert_not_called()
        justapk.assert_not_called()
        apkeep.assert_not_called()

    @mock.patch("src.provenance.record")
    @mock.patch("scripts.download_apks.apk_cache.stage")
    @mock.patch("scripts.download_apks.apk_cache.is_valid_apk_archive", return_value=True)
    @mock.patch("scripts.download_apks.providers.download_priority", return_value=["apkmirror"])
    @mock.patch("scripts.download_apks.providers.configured_package", return_value="com.example.app")
    @mock.patch("scripts.download_apks.utils.get_supported_version_candidates")
    @mock.patch("scripts.download_apks._find_tools")
    @mock.patch("scripts.download_apks.downloader.download_platform")
    @mock.patch("scripts.download_apks.aurora_play.download_candidate")
    @mock.patch("scripts.download_apks.apk_identity.validate_identity")
    def test_provider_chain_uses_provider_before_google_play(
        self,
        validate_identity: mock.Mock,
        play_download: mock.Mock,
        download_platform: mock.Mock,
        find_tools: mock.Mock,
        supported_versions: mock.Mock,
        configured_package: mock.Mock,
        download_priority: mock.Mock,
        is_valid_apk_archive: mock.Mock,
        stage: mock.Mock,
        record: mock.Mock,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            play = Path(directory) / "play.apks"
            play.write_bytes(b"play")
            candidate = VersionCandidate(name="1.2.3", code="123")
            find_tools.return_value = ([], Path("cli.jar"), Path("patches.mpp"))
            supported_versions.return_value = [candidate]
            provider_apk = Path(directory) / "provider.apk"
            provider_apk.write_bytes(b"provider")
            download_platform.return_value = (provider_apk, "1.2.3")
            validate_identity.return_value = ApkIdentity("com.example.app", "1.2.3", "123")

            path, version = download_apks._download("example", "source", "arm64-v8a")

        self.assertEqual(path, provider_apk)
        self.assertEqual(version, "1.2.3")
        download_platform.assert_called_once()
        play_download.assert_not_called()

    @mock.patch("src.provenance.record")
    @mock.patch("scripts.download_apks.apk_cache.stage")
    @mock.patch("scripts.download_apks.apk_cache.is_valid_apk_archive", return_value=True)
    @mock.patch("scripts.download_apks.providers.download_priority", return_value=[])
    @mock.patch("scripts.download_apks.providers.configured_package", return_value="com.google.android.apps.recorder")
    @mock.patch("scripts.download_apks.utils.get_supported_version_candidates", return_value=[])
    @mock.patch("scripts.download_apks._find_tools", return_value=([], Path("cli.jar"), Path("patches.mpp")))
    @mock.patch("scripts.download_apks.downloader.download_platform")
    @mock.patch("scripts.download_apks.aurora_play.download_candidate")
    @mock.patch("scripts.download_apks.apk_identity.validate_identity")
    def test_google_play_uses_version_code_when_manifest_version_name_is_empty(
        self,
        validate_identity: mock.Mock,
        play_download: mock.Mock,
        download_platform: mock.Mock,
        find_tools: mock.Mock,
        supported_versions: mock.Mock,
        configured_package: mock.Mock,
        download_priority: mock.Mock,
        is_valid_apk_archive: mock.Mock,
        stage: mock.Mock,
        record: mock.Mock,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            play = Path(directory) / "recorder.apks"
            play.write_bytes(b"play")
            play_download.return_value = play
            validate_identity.return_value = ApkIdentity(
                "com.google.android.apps.recorder", "", "42422313"
            )

            path, version = download_apks._download(
                "google-recorder", "rookie", "arm64-v8a"
            )

        self.assertEqual(path, play)
        self.assertEqual(version, "42422313")
        # AO2-X-05: the per-app arch must reach the Play route.
        play_download.assert_called_once()
        self.assertEqual(play_download.call_args.kwargs.get("arch"), "arm64-v8a")
        stage.assert_called_once_with(
            play,
            "com.google.android.apps.recorder",
            "42422313",
            "aurora-google-play",
            # Batch O: staging now receives the Japanese policy value
            # (providers.require_japanese), not google_play_only.
            require_japanese=True,
        )
        download_platform.assert_not_called()
        record.assert_called_once()

    @mock.patch("src.provenance.record")
    @mock.patch("scripts.download_apks.apk_cache.stage")
    @mock.patch("scripts.download_apks._cache_snapshot", return_value=set())
    @mock.patch("scripts.download_apks._new_cache_entries", return_value=set())
    @mock.patch("scripts.download_apks.providers.load_config", return_value={})
    @mock.patch("scripts.download_apks.providers.download_priority", return_value=["first"])
    @mock.patch("scripts.download_apks.providers.configured_package", return_value="com.example.app")
    @mock.patch("scripts.download_apks.utils.get_supported_version_candidates")
    @mock.patch("scripts.download_apks._find_tools")
    @mock.patch("scripts.download_apks.downloader.remove_apk_origin")
    @mock.patch("scripts.download_apks.downloader.download_platform")
    @mock.patch("scripts.download_apks.aurora_play.download_candidate")
    @mock.patch("scripts.download_apks.apk_cache.is_valid_apk_archive", return_value=True)
    @mock.patch("scripts.download_apks.apk_identity.validate_identity")
    def test_provider_version_mismatch_tries_google_play_rescue(
        self,
        validate_identity: mock.Mock,
        is_valid_apk_archive: mock.Mock,
        play_download: mock.Mock,
        download_platform: mock.Mock,
        remove_origin: mock.Mock,
        find_tools: mock.Mock,
        supported_versions: mock.Mock,
        configured_package: mock.Mock,
        download_priority: mock.Mock,
        load_config: mock.Mock,
        new_cache_entries: mock.Mock,
        cache_snapshot: mock.Mock,
        stage: mock.Mock,
        record: mock.Mock,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wrong = root / "wrong.apk"
            correct = root / "correct.apk"
            wrong.write_bytes(b"wrong")
            correct.write_bytes(b"correct")
            candidate = VersionCandidate(name="1.2.3")

            find_tools.return_value = ([], Path("cli.jar"), Path("patches.mpp"))
            supported_versions.return_value = [candidate]
            download_platform.return_value = (wrong, "1.2.3")
            play_download.return_value = correct
            validate_identity.side_effect = [
                ApkIdentityError(
                    "APK version mismatch: expected 1.2.3, actual 999 (9.9.9)"
                ),
                ApkIdentity("com.example.app", "1.2.3", "123"),
            ]

            path, version = download_apks._download("example", "source", "arm64-v8a")

        self.assertEqual(path, correct)
        self.assertEqual(version, "1.2.3")
        self.assertFalse(wrong.exists())
        download_platform.assert_called_once()
        remove_origin.assert_called_once_with("example", "arm64-v8a")
        play_download.assert_called_once()
        stage.assert_called_once()
        record.assert_called_once()

    @mock.patch("scripts.download_apks.apk_cache.restore", return_value=None)
    @mock.patch("scripts.download_apks._new_cache_entries", return_value=set())
    @mock.patch("scripts.download_apks._cache_snapshot", return_value=set())
    @mock.patch("scripts.download_apks.aurora_play.google_play_enabled", return_value=False)
    @mock.patch(
        "scripts.download_apks.providers.download_priority",
        return_value=["first", "second"],
    )
    @mock.patch(
        "scripts.download_apks.providers.configured_package",
        return_value="com.example.app",
    )
    @mock.patch("scripts.download_apks.utils.get_supported_version_candidates")
    @mock.patch("scripts.download_apks._find_tools")
    @mock.patch("scripts.download_apks.downloader.remove_apk_origin")
    @mock.patch("scripts.download_apks.downloader.download_platform")
    @mock.patch("scripts.download_apks.apk_identity.validate_identity")
    def test_non_japanese_provider_download_rejected_and_falls_through(
        self,
        validate_identity: mock.Mock,
        download_platform: mock.Mock,
        remove_origin: mock.Mock,
        find_tools: mock.Mock,
        supported_versions: mock.Mock,
        configured_package: mock.Mock,
        download_priority: mock.Mock,
        play_enabled: mock.Mock,
        cache_snapshot: mock.Mock,
        new_cache_entries: mock.Mock,
        restore: mock.Mock,
    ) -> None:
        # Batch O regression: "example" is a non-Play app whose policy is
        # require_japanese=True (the default). Pre-fix, _download validated
        # provider downloads with require_japanese=play_only (False), so a
        # non-Japanese file passed download and died at the build gate.
        japanese_error = (
            "APK has no Japanese resources but Japanese support is "
            "required: aapt completed but no Japanese resource "
            "configuration was found"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bad = root / "bad.apk"
            good = root / "good.apk"
            bad.write_bytes(b"bad")
            good.write_bytes(b"good")
            candidate = VersionCandidate(name="1.2.3", code="123")
            find_tools.return_value = ([], Path("cli.jar"), Path("patches.mpp"))
            supported_versions.return_value = [candidate]

            def fake_platform(app_name, platform, *args, **kwargs):
                # The download itself must be Japanese-checked too.
                self.assertIs(kwargs.get("require_japanese"), True)
                if platform == "first":
                    return downloader.DownloadResult(bad, "1.2.3")
                return downloader.DownloadResult(good, "1.2.3")

            download_platform.side_effect = fake_platform

            def fake_validate(path, package, cand, *, require_japanese):
                if Path(path) == bad:
                    self.assertIs(require_japanese, True)
                    raise ApkIdentityError(japanese_error)
                return ApkIdentity("com.example.app", "1.2.3", "123")

            validate_identity.side_effect = fake_validate

            path, version = download_apks._download(
                "example", "source", "arm64-v8a"
            )

            self.assertEqual(path, good)
            self.assertEqual(version, "1.2.3")
            self.assertFalse(bad.exists())
            self.assertEqual(download_platform.call_count, 2)
            remove_origin.assert_called_once_with("example", "arm64-v8a")

            # When every provider serves a non-Japanese file, the final
            # error names the Japanese reason per provider.
            bad2 = root / "bad2.apk"
            bad3 = root / "bad3.apk"
            bad2.write_bytes(b"bad2")
            bad3.write_bytes(b"bad3")
            download_platform.side_effect = lambda app_name, platform, *a, **k: (
                downloader.DownloadResult(
                    bad2 if platform == "first" else bad3, "1.2.3"
                )
            )
            validate_identity.side_effect = lambda *a, **k: (_ for _ in ()).throw(
                ApkIdentityError(japanese_error)
            )
            with self.assertRaises(RuntimeError) as raised:
                download_apks._download("example", "source", "arm64-v8a")
            message = str(raised.exception)
            self.assertIn(f"first: {japanese_error}", message)
            self.assertIn(f"second: {japanese_error}", message)

    @mock.patch("src.provenance.record")
    @mock.patch("scripts.download_apks.apk_cache.stage")
    @mock.patch("scripts.download_apks.apk_cache.is_valid_apk_archive", return_value=True)
    @mock.patch("scripts.download_apks.providers.download_priority", return_value=[])
    @mock.patch("scripts.download_apks.providers.configured_package", return_value="com.example.app")
    @mock.patch("scripts.download_apks.utils.get_supported_version_candidates")
    @mock.patch("scripts.download_apks._find_tools")
    @mock.patch("scripts.download_apks.downloader.download_with_apkeep")
    @mock.patch("scripts.download_apks.downloader.download_with_justapk")
    @mock.patch("scripts.download_apks.aurora_play.download_candidate")
    @mock.patch("scripts.download_apks.apk_identity.validate_identity")
    def test_google_play_failure_keeps_non_browser_fallbacks(
        self,
        validate_identity: mock.Mock,
        play_download: mock.Mock,
        download_with_justapk: mock.Mock,
        download_with_apkeep: mock.Mock,
        find_tools: mock.Mock,
        supported_versions: mock.Mock,
        configured_package: mock.Mock,
        download_priority: mock.Mock,
        is_valid_apk_archive: mock.Mock,
        stage: mock.Mock,
        record: mock.Mock,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wrong = root / "wrong.apk"
            correct = root / "correct.apk"
            wrong.write_bytes(b"wrong")
            correct.write_bytes(b"correct")

            find_tools.return_value = ([], Path("cli.jar"), Path("patches.mpp"))
            supported_versions.return_value = [VersionCandidate(name="1.2.3")]
            play_download.side_effect = RuntimeError("anonymous auth unavailable")
            download_with_justapk.return_value = wrong
            download_with_apkeep.return_value = correct
            validate_identity.side_effect = [
                ApkIdentityError(
                    "APK version mismatch: expected 1.2.3, actual 999 (9.9.9)"
                ),
                ApkIdentity("com.example.app", "1.2.3", "123"),
            ]

            path, version = download_apks._download("example", "source", "arm64-v8a")

        self.assertEqual(path, correct)
        self.assertEqual(version, "1.2.3")
        self.assertFalse(wrong.exists())
        download_with_justapk.assert_called_once()
        download_with_apkeep.assert_called_once()
        stage.assert_called_once_with(
            correct,
            "com.example.app",
            "1.2.3",
            "apkeep",
            # Batch O: see test_google_play_uses_version_code... above.
            require_japanese=True,
        )
        record.assert_called_once()

    def test_excluded_uptodown_still_uses_apkmirror_browser_route(self) -> None:
        """viber excludes Uptodown, but APKMirror carries it: the browser
        stage must skip only the Uptodown route, resolve through APKMirror,
        and record the serving route (not a fixed "browser-uptodown")."""
        candidate = VersionCandidate(name="26.1.2.0", code="1261020")
        spec = browser_fallback.BrowserDownload(
            url="https://www.apkmirror.com/viber.apk",
            headers={"Cookie": "session=1"},
            source="browser-apkmirror",
        )
        with tempfile.TemporaryDirectory() as directory:
            browser_apk = Path(directory) / "viber.apk"
            browser_apk.write_bytes(b"apk")
            moved = Path("viber.apk")
            try:
                with (
                    mock.patch.object(
                        download_apks, "_find_tools",
                        return_value=([], Path("cli.jar"), Path("patches.mpp")),
                    ),
                    mock.patch.object(
                        download_apks.providers, "configured_package",
                        return_value="com.viber.voip",
                    ),
                    mock.patch.object(
                        download_apks.utils, "get_supported_version_candidates",
                        return_value=[candidate],
                    ),
                    mock.patch.object(
                        download_apks.apk_cache, "restore", return_value=None
                    ),
                    mock.patch.object(
                        download_apks.providers, "download_priority",
                        return_value=[],
                    ),
                    mock.patch.object(
                        download_apks.aurora_play, "download_candidate",
                        side_effect=RuntimeError("play failed"),
                    ),
                    mock.patch.object(
                        download_apks.downloader, "download_with_justapk",
                        side_effect=RuntimeError("no justapk result"),
                    ),
                    mock.patch.object(
                        download_apks.downloader, "download_with_apkeep",
                        side_effect=RuntimeError("no apkeep result"),
                    ),
                    mock.patch.object(
                        download_apks.downloader, "download_from_fdroid_archive",
                        side_effect=RuntimeError("not on fdroid"),
                    ),
                    mock.patch.object(
                        download_apks.providers, "excluded_providers",
                        return_value=("uptodown",),
                    ),
                    mock.patch.object(
                        download_apks.browser_fallback,
                        "resolve_uptodown_download",
                    ) as uptodown_resolve,
                    mock.patch.object(
                        download_apks.browser_fallback,
                        "resolve_apkmirror_download",
                        return_value=spec,
                    ) as apkmirror_resolve,
                    mock.patch.object(
                        download_apks.downloader, "download_resource",
                        return_value=browser_apk,
                    ) as download_resource,
                    mock.patch.object(
                        download_apks.browser_fallback, "_normalize_apk_bundle",
                        side_effect=lambda path: path,
                    ),
                    mock.patch.object(
                        download_apks.apk_cache, "is_valid_apk_archive",
                        return_value=True,
                    ),
                    mock.patch.object(
                        download_apks.apk_identity, "validate_identity",
                        return_value=ApkIdentity(
                            "com.viber.voip", "26.1.2.0", "1261020"
                        ),
                    ),
                    mock.patch.object(download_apks.apk_cache, "stage") as stage,
                    mock.patch("src.provenance.record") as record,
                ):
                    path, version = download_apks._download(
                        "viber", "source", "universal"
                    )
            finally:
                moved.unlink(missing_ok=True)

        self.assertEqual(path, moved)
        self.assertEqual(version, "26.1.2.0")
        uptodown_resolve.assert_not_called()
        apkmirror_resolve.assert_called_once_with(
            "viber", "com.viber.voip", candidate
        )
        download_resource.assert_called_once_with(
            spec.url, headers=spec.headers, validate_apk=False
        )
        stage.assert_called_once_with(
            moved,
            "com.viber.voip",
            "26.1.2.0",
            "browser-apkmirror",
            # Batch O: see test_google_play_uses_version_code... above.
            require_japanese=True,
        )
        record.assert_called_once_with(
            "viber",
            "26.1.2.0",
            "browser-apkmirror",
            moved,
            "universal",
            config={"package": "com.viber.voip"},
        )

    def test_browser_routes_follow_download_priority(self) -> None:
        """An APKMirror-primary app (twitch-android-tv) must reach the
        APKMirror browser route first instead of burning attempts on
        Uptodown's challenge-prone pages."""
        candidate = VersionCandidate(name="13.0.0.2", code="130002")
        spec = browser_fallback.BrowserDownload(
            url="https://www.apkmirror.com/twitch.apk",
            headers={},
            source="browser-apkmirror",
        )
        with tempfile.TemporaryDirectory() as directory:
            downloaded = Path(directory) / "twitch.apk"
            downloaded.write_bytes(b"apk")
            with (
                mock.patch.object(
                    download_apks.providers, "excluded_providers",
                    return_value=(),
                ),
                mock.patch.object(
                    download_apks.providers, "download_priority",
                    return_value=("apkmirror", "uptodown"),
                ),
                mock.patch.object(
                    download_apks.browser_fallback, "resolve_uptodown_download",
                ) as uptodown_resolve,
                mock.patch.object(
                    download_apks.browser_fallback, "resolve_apkmirror_download",
                    return_value=spec,
                ) as apkmirror_resolve,
                mock.patch.object(
                    download_apks.downloader, "download_resource",
                    return_value=downloaded,
                ),
                mock.patch.object(
                    download_apks.browser_fallback, "_normalize_apk_bundle",
                    side_effect=lambda path: path,
                ),
            ):
                path, source = download_apks._download_browser_candidate(
                    "twitch-android-tv",
                    "tv.twitch.android.app",
                    candidate,
                    Path(directory),
                )
        self.assertEqual(path, downloaded)
        self.assertEqual(source, "browser-apkmirror")
        apkmirror_resolve.assert_called_once()
        uptodown_resolve.assert_not_called()

    def test_browser_helper_reports_resolver_source(self) -> None:
        """The helper returns BrowserDownload.source verbatim, so an
        Uptodown-served file is still attributed to browser-uptodown."""
        candidate = VersionCandidate(name="1.2.3", code="123")
        spec = browser_fallback.BrowserDownload(
            url="https://files.uptodown.com/file.apk",
            headers={},
            source="browser-uptodown",
        )
        with tempfile.TemporaryDirectory() as directory:
            downloaded = Path(directory) / "app.apk"
            downloaded.write_bytes(b"apk")
            with (
                mock.patch.object(
                    download_apks.providers, "excluded_providers",
                    return_value=(),
                ),
                mock.patch.object(
                    download_apks.providers, "download_priority",
                    return_value=("uptodown", "apkmirror"),
                ),
                mock.patch.object(
                    download_apks.browser_fallback, "resolve_uptodown_download",
                    return_value=spec,
                ) as uptodown_resolve,
                mock.patch.object(
                    download_apks.browser_fallback, "resolve_apkmirror_download",
                ) as apkmirror_resolve,
                mock.patch.object(
                    download_apks.downloader, "download_resource",
                    return_value=downloaded,
                ),
                mock.patch.object(
                    download_apks.browser_fallback, "_normalize_apk_bundle",
                    side_effect=lambda path: path,
                ),
            ):
                path, source = download_apks._download_browser_candidate(
                    "example", "com.example.app", candidate, Path(directory)
                )

        self.assertEqual(path, downloaded)
        self.assertEqual(source, "browser-uptodown")
        uptodown_resolve.assert_called_once_with(
            "example", "com.example.app", candidate
        )
        apkmirror_resolve.assert_not_called()


class FinalTailscaleRetryWiringTests(unittest.TestCase):
    """The final provider retry must resolve the configured TS_EXIT_NODE.

    Regression: _enable_unique_japan_exit_node resolved with an empty
    request, so the configured node never arrived and automatic
    selection failed whenever zero or multiple peers advertised
    exit-node capability ("no exit node was configured").
    """

    STATUS = {
        "Peer": {
            "a": {
                "HostName": "galaxy-a21-1",
                "DNSName": "galaxy-a21-1.tailnet.ts.net.",
                "ExitNodeOption": True,
                "TailscaleIPs": ["100.64.0.10"],
            },
            "b": {
                "HostName": "other-box",
                "DNSName": "other-box.tailnet.ts.net.",
                "ExitNodeOption": True,
                "TailscaleIPs": ["100.64.0.11"],
            },
        }
    }

    def _run_with_env(self, env: dict) -> list:
        commands: list = []

        def fake_run(cmd, **kwargs):
            commands.append(cmd)
            if "status" in cmd:
                return SimpleNamespace(
                    stdout=json.dumps(self.STATUS), returncode=0
                )
            return SimpleNamespace(stdout="", returncode=0)

        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
            download_apks.shutil, "which", return_value="/usr/bin/tailscale"
        ), mock.patch.object(download_apks.subprocess, "run", side_effect=fake_run):
            download_apks._enable_unique_japan_exit_node()
        return commands

    def test_configured_exit_node_is_selected(self) -> None:
        commands = self._run_with_env({"TS_EXIT_NODE": "galaxy-a21-1"})
        set_calls = [cmd for cmd in commands if "set" in cmd]
        self.assertEqual(
            set_calls,
            [
                [
                    "sudo",
                    "/usr/bin/tailscale",
                    "set",
                    "--exit-node=100.64.0.10",
                    "--exit-node-allow-lan-access=true",
                ]
            ],
        )

    def test_missing_config_is_ambiguous_with_multiple_exit_nodes(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            os.environ.pop("TS_EXIT_NODE", None)
            with self.assertRaisesRegex(
                RuntimeError, "no exit node was configured"
            ):
                self._run_with_env({})


if __name__ == "__main__":
    unittest.main()
