"""Cache-first hybrid + old-arch catalog drop (owner decisions 2026-12-26).

Hybrid principle: fetch what the bundle specifies -- the latest
compatible version first, through the providers; an older cached
version may only win after that round fails, and then only with a
warning log + download-status note.  Old secondary-arch catalog
links are all dropped by the generator, not labelled.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import download_apks, record_download_status
from scripts.generate_direct_download_md import render
from src import apk_cache, downloader, provider_breaker
from src.apk_identity import ApkIdentity
from src.versioning import VersionCandidate

LATEST = VersionCandidate(name="2.0", code="200")
OLDER = VersionCandidate(name="1.0", code="100")


class CacheHybridTests(unittest.TestCase):
    def setUp(self) -> None:
        state_dir = tempfile.TemporaryDirectory()
        self.addCleanup(state_dir.cleanup)
        env = mock.patch.dict(
            os.environ,
            {
                "PROVIDER_HEALTH_STATE_PATH": str(
                    Path(state_dir.name) / "provider-health-state.json"
                )
            },
        )
        env.start()
        self.addCleanup(env.stop)
        provider_breaker.reset_for_tests()
        self.addCleanup(provider_breaker.reset_for_tests)

    def _run(self, root: Path, *, restore_side_effect, provider_result,
             has_cached=True):
        latest_apk = root / "latest.apk"
        latest_apk.write_bytes(b"latest")
        if provider_result == "success":
            platform = mock.Mock(return_value=(latest_apk, "2.0"))
        else:
            platform = mock.Mock(return_value=(None, None))
        restore = mock.Mock(side_effect=restore_side_effect)
        has = mock.Mock(return_value=has_cached)
        with (
            mock.patch.object(
                download_apks.providers, "configured_package",
                return_value="com.example.app",
            ),
            mock.patch.object(
                download_apks.providers, "resolve_patch_candidates",
                side_effect=lambda app, package, candidates: candidates,
            ),
            mock.patch.object(
                download_apks, "_find_tools",
                return_value=([], Path("cli.jar"), Path("patches.mpp")),
            ),
            mock.patch.object(
                download_apks.utils, "get_supported_version_candidates",
                return_value=[LATEST, OLDER],
            ),
            mock.patch.object(
                download_apks, "_restore_cached_candidate", restore
            ),
            mock.patch.object(download_apks.apk_cache, "has_cached", has),
            mock.patch.object(
                download_apks.providers, "google_play_first",
                return_value=False,
            ),
            mock.patch.object(
                download_apks.providers, "provider_order",
                return_value=("first",),
            ),
            mock.patch.object(
                download_apks.providers, "download_priority",
                return_value=["first"],
            ),
            mock.patch.object(
                download_apks.providers, "load_config", return_value={}
            ),
            mock.patch.object(
                download_apks.aurora_play, "google_play_enabled",
                return_value=False,
            ),
            mock.patch.object(
                download_apks.downloader, "download_platform", platform
            ),
            mock.patch.object(
                download_apks, "_cache_snapshot", return_value=set()
            ),
            mock.patch.object(
                download_apks.apk_identity, "validate_identity",
                return_value=ApkIdentity("com.example.app", "2.0", "200"),
            ),
        ):
            result = download_apks._download("example", "source", "arm64-v8a")
        return result, restore, platform, has

    def test_latest_uncached_old_cached_provider_success_publishes_latest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_apk = root / "old.apk"
            old_apk.write_bytes(b"old")

            def restore(app, package, arch, candidates):
                if candidates == [OLDER]:
                    return old_apk, "1.0"
                return None

            (path, version), restore_mock, platform, _has = self._run(
                root, restore_side_effect=restore, provider_result="success"
            )
        self.assertEqual(version, "2.0")
        self.assertEqual(path.name, "latest.apk")
        # The provider round was scoped to the latest candidate only,
        # and the older cache was never restored.
        self.assertEqual(
            platform.call_args.kwargs["version_candidates"], [LATEST]
        )
        for call in restore_mock.call_args_list:
            self.assertEqual(call.args[3], [LATEST])

    def test_provider_failure_falls_back_to_old_cache_with_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_apk = root / "old.apk"
            old_apk.write_bytes(b"old")

            def restore(app, package, arch, candidates):
                if candidates == [OLDER]:
                    return old_apk, "1.0"
                return None

            with self.assertLogs(level="WARNING") as logs:
                (path, version), _restore, platform, _has = self._run(
                    root, restore_side_effect=restore,
                    provider_result="failure",
                )
        self.assertEqual((path, version), (old_apk, "1.0"))
        self.assertEqual(
            platform.call_args.kwargs["version_candidates"], [LATEST]
        )
        joined = "\n".join(logs.output)
        self.assertIn("published below compatible maximum: 1.0 < 2.0", joined)
        self.assertIn(
            "below_compatible_maximum=1.0 compatible_maximum=2.0", joined
        )

    def test_latest_cached_is_immediate_hit_without_providers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cached = root / "cached.apk"
            cached.write_bytes(b"cached")

            def restore(app, package, arch, candidates):
                self.assertEqual(candidates, [LATEST])
                return cached, "2.0"

            (path, version), _restore, platform, has = self._run(
                root, restore_side_effect=restore, provider_result="failure"
            )
        self.assertEqual((path, version), (cached, "2.0"))
        platform.assert_not_called()
        has.assert_not_called()

    def test_japan_handoff_is_not_a_latest_failure(self):
        # A japan-first leg has not run any provider round when the
        # handoff fires; falling back to the old cache there would
        # suppress the workflow Japan stage.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_apk = root / "old.apk"
            old_apk.write_bytes(b"old")
            restore_calls = []

            def restore(app, package, arch, candidates):
                restore_calls.append(list(candidates))
                if candidates == [OLDER]:
                    return old_apk, "1.0"
                return None

            # Direct shape: platform round raises the handoff marker.
            def platform_raise(*args, **kwargs):
                error = RuntimeError("requesting the workflow Tailscale retry")
                error.japan_handoff = True
                raise error

            with tempfile.TemporaryDirectory() as directory2:
                root2 = Path(directory2)
                with self.assertRaises(RuntimeError):
                    self._run_handoff(root2, restore, platform_raise)
            self.assertNotIn([OLDER], restore_calls)

    def _run_handoff(self, root, restore, platform_side_effect):
        with (
            mock.patch.object(
                download_apks.providers, "configured_package",
                return_value="com.example.app",
            ),
            mock.patch.object(
                download_apks.providers, "resolve_patch_candidates",
                side_effect=lambda app, package, candidates: candidates,
            ),
            mock.patch.object(
                download_apks, "_find_tools",
                return_value=([], Path("cli.jar"), Path("patches.mpp")),
            ),
            mock.patch.object(
                download_apks.utils, "get_supported_version_candidates",
                return_value=[LATEST, OLDER],
            ),
            mock.patch.object(
                download_apks, "_restore_cached_candidate",
                side_effect=restore,
            ),
            mock.patch.object(
                download_apks.apk_cache, "has_cached", return_value=True
            ),
            mock.patch.object(
                download_apks.providers, "google_play_first",
                return_value=False,
            ),
            mock.patch.object(
                download_apks.providers, "provider_order",
                return_value=("first",),
            ),
            mock.patch.object(
                download_apks.providers, "download_priority",
                return_value=["first"],
            ),
            mock.patch.object(
                download_apks.aurora_play, "google_play_enabled",
                return_value=False,
            ),
            mock.patch.object(
                download_apks.downloader, "download_platform",
                side_effect=platform_side_effect,
            ),
            mock.patch.object(
                download_apks, "_cache_snapshot", return_value=set()
            ),
        ):
            return download_apks._download("example", "source", "arm64-v8a")


class HasCachedTests(unittest.TestCase):
    def test_has_cached_is_name_only_and_arch_scoped(self):
        with tempfile.TemporaryDirectory() as directory:
            cache_dir = Path(directory)
            name = apk_cache.make_asset_name(
                "com.example.app", "1.0", "100", "example",
                "a" * 64,
                apk_cache.delivery_profile("first", "arm64-v8a"),
                ".apk",
            )
            (cache_dir / name).write_bytes(b"not a real apk")
            with (
                mock.patch.object(apk_cache, "CACHE_DIR", cache_dir),
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": ""}),
            ):
                self.assertTrue(
                    apk_cache.has_cached(
                        "com.example.app", "1.0", "example",
                        arch="arm64-v8a",
                    )
                )
                self.assertFalse(
                    apk_cache.has_cached(
                        "com.example.app", "1.0", "example",
                        arch="armeabi-v7a",
                    )
                )
                self.assertFalse(
                    apk_cache.has_cached(
                        "com.example.app", "2.0", "example",
                        arch="arm64-v8a",
                    )
                )


class BelowMaximumStatusTests(unittest.TestCase):
    def test_download_status_carries_below_maximum_note(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "download.log").write_text(
                "WARNING published below compatible maximum: 1.0 < 2.0 "
                "below_compatible_maximum=1.0 compatible_maximum=2.0\n",
                encoding="utf-8",
            )
            previous = Path.cwd()
            try:
                os.chdir(root)
                with mock.patch.dict(
                    os.environ,
                    {
                        "APP_NAME": "example",
                        "SOURCE": "source",
                        "SOURCE_NAME": "Source",
                        "DOWNLOAD_STATUS": "success",
                        "RUN_URL": "https://example.invalid/run/1",
                    },
                ):
                    self.assertEqual(record_download_status.main(), 0)
            finally:
                os.chdir(previous)
            body = (
                root / "download-status" / "example-source-download.txt"
            ).read_text(encoding="utf-8")
        self.assertIn("status=success", body)
        self.assertIn("below_compatible_maximum=1.0", body)
        self.assertIn("compatible_maximum=2.0", body)
        self.assertIn(
            "note=published below compatible maximum: 1.0 < 2.0", body
        )

    def test_below_maximum_marker_with_space_versions(self):
        # Netflix-style versions contain spaces; a \S+ capture used
        # to drop the marker (and the below-maximum note) entirely.
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "download.log"
            log.write_text(
                "WARNING published below compatible maximum: "
                "13.0.1 build 25028 < 13.2.2 build 27250 "
                "below_compatible_maximum=13.0.1 build 25028 "
                "compatible_maximum=13.2.2 build 27250\n",
                encoding="utf-8",
            )
            fields = record_download_status.below_compatible_maximum_fields(log)
        self.assertEqual(fields["below_compatible_maximum"],
                         "13.0.1 build 25028")
        self.assertEqual(fields["compatible_maximum"],
                         "13.2.2 build 27250")


class OldArchCatalogDropTests(unittest.TestCase):
    def _render(self, language="en"):
        releases = [
            {
                "tag_name": "2026.12.25.2310",
                "published_at": "2026-12-25T14:10:00Z",
                "assets": [
                    {"name": "photomath-arm64-v8a-rookie-v8.48.0.apk",
                     "browser_download_url": "https://example.invalid/photomath-new.apk"},
                    {"name": "prime-video-android-tv-armeabi-v7a-ajstrick81-v6.24.7.apk",
                     "browser_download_url": "https://example.invalid/prime-new.apk"},
                    {"name": "brave-arm64-v8a-dh6k-v1.101.68.apk",
                     "browser_download_url": "https://example.invalid/brave-new.apk"},
                    {"name": "lonely-universal-rookie-v1.0.apk",
                     "browser_download_url": "https://example.invalid/lonely.apk"},
                ],
            },
            {
                "tag_name": "2026.08.20.0000",
                "published_at": "2026-08-20T00:00:00Z",
                "assets": [
                    {"name": "photomath-universal-rookie-v8.47.1.apk",
                     "browser_download_url": "https://example.invalid/photomath-old.apk"},
                    {"name": "prime-video-android-tv-arm64-v8a-ajstrick81-v6.23.23.apk",
                     "browser_download_url": "https://example.invalid/prime-old.apk"},
                    {"name": "brave-universal-dh6k-v1.94.119.apk",
                     "browser_download_url": "https://example.invalid/brave-old.apk"},
                    {"name": "brave-x86_64-dh6k-v1.94.119.apk",
                     "browser_download_url": "https://example.invalid/brave-x86-old.apk"},
                ],
            },
        ]
        targets = [
            ("photomath", "rookie"),
            ("prime-video-android-tv", "ajstrick81"),
            ("brave", "dh6k"),
            ("lonely", "rookie"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "my-patch-config.json"
            config.write_text(json.dumps({"patch_list": [
                {"app_name": app, "source": source}
                for app, source in targets
            ]}))
            return render(
                releases, source_root=root, config_path=config,
                language=language,
            )

    def test_all_old_arch_links_dropped_current_kept(self):
        for language in ("en", "ja"):
            output = self._render(language)
            for old in ("photomath-old", "prime-old", "brave-old",
                        "brave-x86-old", "v8.47.1", "v1.94.119"):
                self.assertNotIn(old, output, language)
            for new in ("photomath-new", "prime-new", "brave-new"):
                self.assertIn(new, output, language)
            self.assertNotIn("旧版", output)
            self.assertNotIn("· old", output)

    def test_leg_with_only_old_asset_keeps_its_link(self):
        # The newest asset of a leg is never stale against itself:
        # dropping is for superseded arches, not whole legs.
        output = self._render()
        self.assertIn("lonely.apk", output)


class AllLegsCoverageTests(unittest.TestCase):
    """Mechanical sweep: every leg, every download path.

    Owner 2026-12-26: apply bundle-specified latest fetching to
    ALL apps/legs; no leg may remain on a silent cache-first old
    path.  These tests fail if a new leg bypasses the hybrid
    route or a new cache-restore caller appears ungated.
    """

    ROOT = Path(__file__).resolve().parents[1]

    def test_every_configured_leg_uses_the_hybrid_download_route(self):
        config = json.loads(
            (self.ROOT / "my-patch-config.json").read_text(encoding="utf-8")
        )
        legs = [
            (item["app_name"], item["source"])
            for item in config["patch_list"]
        ]
        self.assertGreaterEqual(len(legs), 80)
        self.assertEqual(len(legs), len(set(legs)))
        # The only production download steps in the build workflow
        # run download_apks.py (primary/Japan) or the rescue
        # wrapper, which itself runs download_apks.py; the local
        # build entrypoint delegates to the same _download.
        workflow = (
            self.ROOT / ".github/workflows/build.yml"
        ).read_text(encoding="utf-8")
        self.assertEqual(workflow.count("scripts/download_apks.py"), 2)
        self.assertIn("scripts.run_provider_rescue", workflow)
        rescue = (
            self.ROOT / "scripts/run_provider_rescue.py"
        ).read_text(encoding="utf-8")
        self.assertIn('"scripts/download_apks.py"', rescue)
        main_py = (self.ROOT / "src/__main__.py").read_text(encoding="utf-8")
        self.assertIn("download_apks._download(app_name, source, arch)", main_py)

    def test_cache_restore_callers_are_only_the_gated_ones(self):
        callers = []
        for root in ("src", "scripts"):
            for path in sorted((self.ROOT / root).rglob("*.py")):
                text = path.read_text(encoding="utf-8")
                if "apk_cache.restore(" in text:
                    callers.append(
                        (str(path.relative_to(self.ROOT)),
                         text.count("apk_cache.restore("))
                    )
        self.assertEqual(
            callers,
            [("src/downloader.py", 1), ("scripts/download_apks.py", 1)],
        )
        download_apks_text = (
            self.ROOT / "scripts/download_apks.py"
        ).read_text(encoding="utf-8")
        # Body cache restore is first-candidate-only; the older
        # fallback is the hybrid wrapper's, after the latest round.
        self.assertIn("candidates[:1]", download_apks_text)
        downloader_text = (
            self.ROOT / "src/downloader.py"
        ).read_text(encoding="utf-8")
        self.assertIn("candidate_index == 0", downloader_text)

    def test_download_platform_never_returns_older_cache_hit(self):
        config = {"name": "err-app", "package": "com.example.err"}
        module = mock.Mock()

        def resolver(candidate, app_name, cfg):
            raise ConnectionError("provider down")

        module.get_download_link_for_candidate = resolver
        restore_versions = []

        def fake_restore(package, version, app_name, arch=None,
                         version_code=None):
            restore_versions.append(version)
            return Path("cached-old.apk") if version == "1.0" else None

        with (
            mock.patch.object(
                downloader.providers, "load_config", return_value=config
            ),
            mock.patch.dict(
                downloader.providers.MODULES, {"errprov": module}
            ),
            mock.patch.object(
                downloader.apk_cache, "restore", side_effect=fake_restore
            ),
            mock.patch.object(downloader.provenance, "record"),
        ):
            result = downloader.download_platform(
                "err-app", "errprov", "cli.jar", "patches.rvp",
                "arm64-v8a",
                version_candidates=[LATEST, OLDER],
            )
        self.assertIsNone(result.filepath)
        # Only the latest candidate was even offered to the cache.
        self.assertEqual(restore_versions, ["2.0"])


if __name__ == "__main__":
    unittest.main()
