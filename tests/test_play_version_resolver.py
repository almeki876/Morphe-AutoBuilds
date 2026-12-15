import os
import threading
import time
import types
import unittest
from unittest.mock import patch

from bs4 import BeautifulSoup

from src import apkmirror, apkpure, play_version_resolver, providers, versioning
from src.versioning import VersionCandidate


class PlayVersionResolverTests(unittest.TestCase):
    def setUp(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()

    def tearDown(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()

    def test_any_uses_current_play_release(self) -> None:
        self.assertIsNone(play_version_resolver.resolve_candidate("com.example.app", None))

    def test_reuses_runtime_discovered_version_code(self) -> None:
        versioning.remember_version_code("com.example.app", "2.3.4", "23401")
        resolved = play_version_resolver.resolve_candidate(
            "com.example.app",
            VersionCandidate(name="2.3.4", raw="2.3.4 (4 patches)"),
        )
        self.assertEqual(resolved.name, "2.3.4")
        self.assertEqual(resolved.code, "23401")

    def test_uses_any_provider_that_implements_identity_resolver(self) -> None:
        def resolver(package, candidates):
            self.assertEqual(package, "com.example.app")
            self.assertEqual([candidate.name for candidate in candidates], ["9.8.7"])
            return [VersionCandidate(name="9.8.7", code="98742")]

        fake_module = types.SimpleNamespace(resolve_candidate_identities=resolver)
        modules = {"future-provider": fake_module}

        with patch.object(providers, "IDENTITY_MODULES", modules), patch.object(
            providers, "IDENTITY_RESOLUTION_PRIORITY", tuple()
        ):
            resolved = play_version_resolver.resolve_candidate(
                "com.example.app",
                VersionCandidate(name="9.8.7", raw="9.8.7 (3 patches)"),
            )

        self.assertEqual(resolved.code, "98742")
        self.assertEqual(resolved.name, "9.8.7")

    def test_raw_patch_code_is_verified_instead_of_trusted(self) -> None:
        def resolver(package, candidates):
            self.assertEqual(candidates[0].code, "111")
            return [VersionCandidate(name="4.5.6", code="45699")]

        fake_module = types.SimpleNamespace(resolve_candidate_identities=resolver)
        with patch.object(providers, "IDENTITY_MODULES", {"metadata": fake_module}), patch.object(
            providers, "IDENTITY_RESOLUTION_PRIORITY", ("metadata",)
        ):
            resolved = play_version_resolver.resolve_candidate(
                "com.example.app",
                VersionCandidate(name="4.5.6", code="111", raw="111 (4.5.6)"),
            )
        self.assertEqual(resolved.code, "45699")

    def test_explicit_version_never_silently_becomes_current_release(self) -> None:
        with (
            patch.object(providers, "IDENTITY_MODULES", {}),
            patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", tuple()),
            patch(
                "src.google_play_metadata.resolve_candidate_identities",
                side_effect=lambda package, candidates: candidates,
            ),
        ):
            with self.assertRaises(play_version_resolver.VersionCodeResolutionError):
                play_version_resolver.resolve_candidate(
                    "com.example.app",
                    VersionCandidate(name="5.6.7", raw="5.6.7 (2 patches)"),
                )

    def test_resolves_version_code_from_raw_cli_version_codes_metadata(self) -> None:
        raw = (
            "1.261023.20 [versionCodes: ARM64_V8A=26102320, ARMEABI_V7A=26102320, "
            "X86_64=26102320, X86=26102320] (1 patch)"
        )
        resolved = play_version_resolver.resolve_candidate(
            "com.anthropic.claude",
            VersionCandidate(name="1.261023.20", raw=raw),
        )
        self.assertIsNotNone(resolved)
        assert resolved is not None
        self.assertEqual(resolved.name, "1.261023.20")
        self.assertEqual(resolved.code, "26102320")
        self.assertEqual(
            versioning.discovered_version_code("com.anthropic.claude", "1.261023.20"),
            "26102320",
        )

    def test_resolves_discord_version_code_from_venus_cli_metadata(self) -> None:
        # Venus (the Discord patch bundle) prints the per-ABI versionCode
        # table in its CLI line; the ARM64 entry is the Android
        # versionCode the Play route must request exactly.
        raw = (
            "351.11 - Stable [versionCodes: ARM64_V8A=351011, "
            "ARMEABI_V7A=351011, X86_64=351011, X86=351011] (78 patches)"
        )
        resolved = play_version_resolver.resolve_candidate(
            "com.discord",
            VersionCandidate(name="351.11 - Stable", raw=raw),
        )
        self.assertIsNotNone(resolved)
        assert resolved is not None
        self.assertEqual(resolved.code, "351011")
        self.assertEqual(
            versioning.discovered_version_code("com.discord", "351.11 - Stable"),
            "351011",
        )

    def test_discord_identity_is_dynamic_not_pinned(self) -> None:
        # The APKPure config must not hardcode a version pin: the identity
        # (351.11 - Stable / 351011) is resolved at runtime from live
        # sources (Venus CLI metadata, provider listings, discovered
        # codes), and the winning source is recorded.
        config = providers.load_config("discord", "apkpure")
        self.assertIsNone(versioning.pinned_candidate(config or {}))
        versioning.remember_version_code(
            "com.discord", "351.11 - Stable", "351011"
        )
        resolved = play_version_resolver.resolve_candidate(
            "com.discord",
            VersionCandidate(name="351.11 - Stable", raw="351.11 - Stable"),
        )
        self.assertIsNotNone(resolved)
        assert resolved is not None
        self.assertEqual(resolved.code, "351011")
        self.assertEqual(
            play_version_resolver.resolution_source(
                "com.discord", "351.11 - Stable"
            ),
            "discovered-cache",
        )

    def test_public_history_falls_back_to_exact_current_play_metadata(self) -> None:
        requested = VersionCandidate(name="32.13.2.100", raw="32.13.2.100")
        with (
            patch.object(providers, "IDENTITY_MODULES", {}),
            patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", tuple()),
            patch(
                "src.google_play_metadata.resolve_candidate_identities",
                return_value=[
                    VersionCandidate(
                        name="32.13.2.100",
                        code="1241320216",
                        raw=requested.raw,
                    )
                ],
            ),
        ):
            resolved = play_version_resolver.resolve_candidate(
                "com.amazon.mShop.android.shopping",
                requested,
            )
        self.assertEqual(resolved.code, "1241320216")


class ApkPureIdentityResolverTests(unittest.TestCase):
    def setUp(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()

    def tearDown(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()

    def test_history_rows_accept_canonical_top_level_response(self) -> None:
        payload = {
            "version_list": [
                {
                    "package_name": "com.example.app",
                    "version_name": "7.8.9",
                    "version_code": 78942,
                }
            ]
        }
        rows = apkpure._history_rows_from_payload(payload)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["version_code"], 78942)

    def test_history_rows_accept_gateway_wrapped_response(self) -> None:
        payload = {
            "code": 0,
            "data": {
                "version_list": [
                    {
                        "package_name": "com.example.app",
                        "version_name": "7.8.9",
                        "version_code": 78942,
                    }
                ]
            },
        }
        rows = apkpure._history_rows_from_payload(payload)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["version_name"], "7.8.9")

    def test_history_rows_reject_unrelated_nested_lists(self) -> None:
        payload = {
            "data": {
                "items": [
                    {
                        "version_name": "7.8.9",
                        "version_code": 78942,
                    }
                ]
            }
        }
        self.assertEqual(apkpure._history_rows_from_payload(payload), [])

    def test_history_api_headers_do_not_inherit_web_referer(self) -> None:
        self.assertNotIn("Referer", apkpure.HISTORY_HEADERS)
        self.assertEqual(apkpure.HISTORY_HEADERS["Ual-Access-Businessid"], "projecta")

    def test_history_metadata_enriches_exact_version_name(self) -> None:
        rows = [
            {
                "package_name": "com.example.app",
                "version_name": "7.8.9",
                "version_code": 78942,
            },
            {
                "package_name": "com.example.app",
                "version_name": "7.8.8",
                "version_code": 78842,
            },
        ]
        with patch.object(apkpure, "_history_entries", return_value=rows):
            resolved = apkpure.resolve_candidate_identities(
                "com.example.app",
                [VersionCandidate(name="7.8.9", raw="7.8.9 (5 patches)")],
            )
        self.assertEqual(resolved[0].name, "7.8.9")
        self.assertEqual(resolved[0].code, "78942")
        self.assertEqual(
            versioning.discovered_version_code("com.example.app", "7.8.9"),
            "78942",
        )

    def test_history_metadata_rejects_different_package(self) -> None:
        rows = [
            {
                "package_name": "com.other.app",
                "version_name": "7.8.9",
                "version_code": 78942,
            }
        ]
        # The rejected row leaves the candidate pending, so the
        # resolver falls through to the CMS archive and then the
        # detail API.  Both are extra history routes, not the route
        # under test: mock them empty instead of letting the test
        # pass only because a real fetch happened to fail.
        with (
            patch.object(apkpure, "_history_entries", return_value=rows),
            patch.object(apkpure, "_cms_history_entries", return_value=[]),
            patch.object(apkpure, "_detail_identity", return_value=None),
        ):
            requested = VersionCandidate(name="7.8.9", raw="7.8.9 (5 patches)")
            resolved = apkpure.resolve_candidate_identities(
                "com.example.app", [requested]
            )
        self.assertEqual(resolved, [requested])


class ApkMirrorIdentityResolverTests(unittest.TestCase):
    def setUp(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()

    def tearDown(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()

    @staticmethod
    def _release_page():
        html = """
        <html><body>
          <div class="table-row">
            <a href="/apk/example/example-app/example-app-7-8-9-release/v7-apk-download/">7.8.9 (78901) APK armeabi-v7a Android 10+ nodpi</a>
          </div>
          <div class="table-row">
            <a href="/apk/example/example-app/example-app-7-8-9-release/v8-apk-download/">7.8.9 (78902) APK arm64-v8a Android 10+ nodpi</a>
          </div>
        </body></html>
        """
        soup = BeautifulSoup(html, "html.parser")
        text = "Example App 7.8.9 com.example.app"
        return soup, "https://www.apkmirror.com/apk/example/example-app/", text

    def _resolve(self, candidates):
        config = {
            "org": "example",
            "name": "example-app",
            "package": "com.example.app",
            "arch": "arm64-v8a",
        }
        with (
            patch.object(
                apkmirror, "_config_for_package", return_value=("example-app", config)
            ),
            patch.object(
                apkmirror,
                "_discover_release",
                return_value="https://www.apkmirror.com/apk/example/example-app/example-app-7-8-9-release/",
            ),
            patch.object(apkmirror, "_release_page", return_value=self._release_page()),
        ):
            return apkmirror.resolve_candidate_identities("com.example.app", candidates)

    def test_variant_row_enriches_exact_version_name(self) -> None:
        resolved = self._resolve([VersionCandidate(name="7.8.9", raw="7.8.9 (5 patches)")])
        # The arm64-v8a row wins the shared variant scoring, as in downloads.
        self.assertEqual(resolved[0].name, "7.8.9")
        self.assertEqual(resolved[0].code, "78902")
        self.assertEqual(
            versioning.discovered_version_code("com.example.app", "7.8.9"),
            "78902",
        )

    def test_missing_release_leaves_candidate_unchanged(self) -> None:
        requested = VersionCandidate(name="7.8.9", raw="7.8.9 (5 patches)")
        with (
            patch.object(apkmirror, "_config_for_package", return_value=None),
            patch.object(apkmirror, "_discover_release", return_value=None),
        ):
            resolved = apkmirror.resolve_candidate_identities(
                "com.example.app", [requested]
            )
        self.assertEqual(resolved, [requested])

    def test_play_resolver_uses_apkmirror_identity(self) -> None:
        config = {
            "org": "example",
            "name": "example-app",
            "package": "com.example.app",
            "arch": "arm64-v8a",
        }
        with (
            patch.object(providers, "IDENTITY_MODULES", {"apkmirror": apkmirror}),
            patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", tuple()),
            patch.object(
                apkmirror, "_config_for_package", return_value=("example-app", config)
            ),
            patch.object(
                apkmirror,
                "_discover_release",
                return_value="https://www.apkmirror.com/apk/example/example-app/example-app-7-8-9-release/",
            ),
            patch.object(apkmirror, "_release_page", return_value=self._release_page()),
        ):
            resolved = play_version_resolver.resolve_candidate(
                "com.example.app",
                VersionCandidate(name="7.8.9", raw="7.8.9 (5 patches)"),
            )
        self.assertEqual(resolved.code, "78902")


class PlayVersionResolverHardeningTests(unittest.TestCase):
    """Ledger aggregation, in-run memoisation, and timeout isolation."""

    def setUp(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()
        play_version_resolver.clear_resolution_cache()
        # Never let the real Play metadata fallback run in these tests.
        metadata = patch(
            "src.google_play_metadata.resolve_candidate_identities",
            side_effect=lambda package, candidates: list(candidates),
        )
        metadata.start()
        self.addCleanup(metadata.stop)

    def tearDown(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()
        play_version_resolver.clear_resolution_cache()

    def _install_providers(self, modules) -> None:
        for patcher in (
            patch.object(providers, "IDENTITY_MODULES", modules),
            patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", tuple()),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_failure_error_aggregates_every_provider_reason(self) -> None:
        def blocked(package, candidates):
            raise RuntimeError("host blocked by bot protection")

        def no_code(package, candidates):
            return [VersionCandidate(name="9.9.9")]

        def wrong_release(package, candidates):
            return [VersionCandidate(name="9.9.8", code="12345")]

        self._install_providers(
            {
                "alpha": types.SimpleNamespace(resolve_candidate_identities=blocked),
                "beta": types.SimpleNamespace(resolve_candidate_identities=no_code),
                "gamma": types.SimpleNamespace(resolve_candidate_identities=wrong_release),
            }
        )
        with self.assertRaises(play_version_resolver.VersionCodeResolutionError) as raised:
            play_version_resolver.resolve_candidate(
                "com.example.app",
                VersionCandidate(name="9.9.9", raw="9.9.9 (1 patch)"),
            )
        message = str(raised.exception)
        self.assertIn("alpha: error", message)
        self.assertIn("RuntimeError", message)
        self.assertIn("beta: no-code", message)
        self.assertIn("gamma: mismatch", message)
        self.assertIn("google-play-metadata: no-code", message)

    def test_deterministic_failure_is_memoised_within_the_run(self) -> None:
        calls = []

        def no_code(package, candidates):
            calls.append(package)
            return list(candidates)

        self._install_providers(
            {"only": types.SimpleNamespace(resolve_candidate_identities=no_code)}
        )
        candidate = VersionCandidate(name="9.9.9", raw="9.9.9 (1 patch)")
        with self.assertRaises(play_version_resolver.VersionCodeResolutionError):
            play_version_resolver.resolve_candidate("com.example.app", candidate)
        with self.assertRaises(play_version_resolver.VersionCodeResolutionError) as raised:
            play_version_resolver.resolve_candidate("com.example.app", candidate)
        self.assertEqual(len(calls), 1)
        self.assertIn("cached in-run failure", str(raised.exception))

    def test_transient_failure_is_not_memoised(self) -> None:
        calls = []

        def flaky(package, candidates):
            calls.append(package)
            if len(calls) == 1:
                raise RuntimeError("temporary network failure")
            return [VersionCandidate(name="9.9.9", code="999001")]

        self._install_providers(
            {"flaky": types.SimpleNamespace(resolve_candidate_identities=flaky)}
        )
        candidate = VersionCandidate(name="9.9.9", raw="9.9.9 (1 patch)")
        with self.assertRaises(play_version_resolver.VersionCodeResolutionError):
            play_version_resolver.resolve_candidate("com.example.app", candidate)
        resolved = play_version_resolver.resolve_candidate("com.example.app", candidate)
        self.assertEqual(resolved.code, "999001")
        self.assertEqual(len(calls), 2)

    def test_success_is_memoised_and_remembered_for_the_fast_path(self) -> None:
        calls = []

        def resolver(package, candidates):
            calls.append(package)
            # Deliberately does not call remember_version_code itself.
            return [VersionCandidate(name="9.9.9", code="999001")]

        self._install_providers(
            {"only": types.SimpleNamespace(resolve_candidate_identities=resolver)}
        )
        candidate = VersionCandidate(name="9.9.9", raw="9.9.9 (1 patch)")
        resolved = play_version_resolver.resolve_candidate("com.example.app", candidate)
        self.assertEqual(resolved.code, "999001")
        # The resolver guarantees the discovered-code table is updated.
        self.assertEqual(
            versioning.discovered_version_code("com.example.app", "9.9.9"), "999001"
        )
        again = play_version_resolver.resolve_candidate("com.example.app", candidate)
        self.assertEqual(again.code, "999001")
        self.assertEqual(len(calls), 1)

    def test_provider_timeout_is_isolated_and_later_provider_wins(self) -> None:
        gate = threading.Event()
        self.addCleanup(gate.set)

        def slow(package, candidates):
            gate.wait(30)
            return [VersionCandidate(name="9.9.9", code="111111")]

        def fast(package, candidates):
            return [VersionCandidate(name="9.9.9", code="999001")]

        self._install_providers(
            {
                "slow": types.SimpleNamespace(resolve_candidate_identities=slow),
                "fast": types.SimpleNamespace(resolve_candidate_identities=fast),
            }
        )
        started = time.monotonic()
        with patch.dict(os.environ, {"PLAY_RESOLUTION_PROVIDER_TIMEOUT": "1"}):
            resolved = play_version_resolver.resolve_candidate(
                "com.example.app",
                VersionCandidate(name="9.9.9", raw="9.9.9 (1 patch)"),
            )
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(resolved.code, "999001")

    def test_total_budget_skips_remaining_providers(self) -> None:
        gate = threading.Event()
        self.addCleanup(gate.set)
        calls = []

        def slow(package, candidates):
            gate.wait(30)
            return list(candidates)

        def never_reached(package, candidates):
            calls.append(package)
            return [VersionCandidate(name="9.9.9", code="999001")]

        self._install_providers(
            {
                "slow": types.SimpleNamespace(resolve_candidate_identities=slow),
                "later": types.SimpleNamespace(resolve_candidate_identities=never_reached),
            }
        )
        env = {
            "PLAY_RESOLUTION_PROVIDER_TIMEOUT": "30",
            "PLAY_RESOLUTION_TOTAL_TIMEOUT": "1",
        }
        started = time.monotonic()
        with patch.dict(os.environ, env):
            with self.assertRaises(play_version_resolver.VersionCodeResolutionError) as raised:
                play_version_resolver.resolve_candidate(
                    "com.example.app",
                    VersionCandidate(name="9.9.9", raw="9.9.9 (1 patch)"),
                )
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(calls, [])
        message = str(raised.exception)
        self.assertIn("slow: timeout", message)
        self.assertIn("later: skipped", message)

    def test_metadata_exception_still_raises_resolution_error(self) -> None:
        self._install_providers({})
        with patch(
            "src.google_play_metadata.resolve_candidate_identities",
            side_effect=RuntimeError("metadata exploded"),
        ):
            with self.assertRaises(play_version_resolver.VersionCodeResolutionError) as raised:
                play_version_resolver.resolve_candidate(
                    "com.example.app",
                    VersionCandidate(name="9.9.9", raw="9.9.9 (1 patch)"),
                )
        message = str(raised.exception)
        self.assertIn("google-play-metadata: error", message)
        self.assertIn("metadata exploded", message)


class PlayVersionResolverParallelTests(unittest.TestCase):
    """Host-group batching: concurrent probes, serial adoption.

    Providers on provably distinct hosts may be probed in parallel, but
    classification and adoption stay in registry priority order, so the
    ledger and the adopted identity match the serial walk. Providers on
    the same host, and providers whose host is unknown, stay serial.
    """

    def setUp(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()
        play_version_resolver.clear_resolution_cache()
        metadata = patch(
            "src.google_play_metadata.resolve_candidate_identities",
            side_effect=lambda package, candidates: list(candidates),
        )
        metadata.start()
        self.addCleanup(metadata.stop)

    def tearDown(self) -> None:
        versioning._DISCOVERED_VERSION_CODES.clear()
        play_version_resolver.clear_resolution_cache()

    @staticmethod
    def _module(resolver, group: str | None = None) -> types.SimpleNamespace:
        namespace = types.SimpleNamespace(resolve_candidate_identities=resolver)
        if group is not None:
            namespace.IDENTITY_HOST_GROUP = group
        return namespace

    def _install_providers(self, modules) -> None:
        for patcher in (
            patch.object(providers, "IDENTITY_MODULES", modules),
            patch.object(providers, "IDENTITY_RESOLUTION_PRIORITY", tuple()),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _resolve(self) -> VersionCandidate:
        return play_version_resolver.resolve_candidate(
            "com.example.app",
            VersionCandidate(name="9.9.9", raw="9.9.9 (1 patch)"),
        )

    def test_distinct_hosts_probe_concurrently_and_priority_wins(self) -> None:
        intervals: dict[str, tuple[float, float]] = {}
        a_finished_when_b_started: list[bool] = []
        a_done = threading.Event()

        def slow_first(package, candidates):
            start = time.monotonic()
            time.sleep(1.0)
            a_done.set()
            intervals["aaa"] = (start, time.monotonic())
            return [VersionCandidate(name="9.9.9", code="111111")]

        def fast_second(package, candidates):
            start = time.monotonic()
            a_finished_when_b_started.append(a_done.is_set())
            time.sleep(0.2)
            intervals["bbb"] = (start, time.monotonic())
            return [VersionCandidate(name="9.9.9", code="222222")]

        self._install_providers(
            {
                "aaa": self._module(slow_first, "a.example"),
                "bbb": self._module(fast_second, "b.example"),
            }
        )
        started = time.monotonic()
        with patch.dict(os.environ, {"PLAY_RESOLUTION_PARALLEL": "1"}):
            resolved = self._resolve()
        elapsed = time.monotonic() - started

        # The higher-priority provider wins even though it finished last.
        self.assertEqual(resolved.code, "111111")
        # bbb really probed while aaa was still running (concurrency),
        # and finished first, yet was not adopted.
        self.assertEqual(a_finished_when_b_started, [False])
        self.assertLess(intervals["bbb"][1], intervals["aaa"][1])
        self.assertLess(elapsed, 1.7)

    def test_same_host_group_stays_serial(self) -> None:
        a_done = threading.Event()
        b_saw_a_done: list[bool] = []

        def first(package, candidates):
            time.sleep(0.3)
            a_done.set()
            return [VersionCandidate(name="9.9.9")]

        def second(package, candidates):
            b_saw_a_done.append(a_done.is_set())
            return [VersionCandidate(name="9.9.9", code="222222")]

        self._install_providers(
            {
                "aaa": self._module(first, "shared.example"),
                "bbb": self._module(second, "shared.example"),
            }
        )
        with patch.dict(os.environ, {"PLAY_RESOLUTION_PARALLEL": "1"}):
            resolved = self._resolve()
        self.assertEqual(resolved.code, "222222")
        self.assertEqual(b_saw_a_done, [True])

    def test_parallel_disabled_env_restores_serial_walk(self) -> None:
        a_done = threading.Event()
        b_saw_a_done: list[bool] = []

        def first(package, candidates):
            time.sleep(0.3)
            a_done.set()
            return [VersionCandidate(name="9.9.9")]

        def second(package, candidates):
            b_saw_a_done.append(a_done.is_set())
            return [VersionCandidate(name="9.9.9", code="222222")]

        self._install_providers(
            {
                "aaa": self._module(first, "a.example"),
                "bbb": self._module(second, "b.example"),
            }
        )
        with patch.dict(os.environ, {"PLAY_RESOLUTION_PARALLEL": "0"}):
            resolved = self._resolve()
        self.assertEqual(resolved.code, "222222")
        self.assertEqual(b_saw_a_done, [True])

    def test_unknown_host_provider_is_a_serial_barrier(self) -> None:
        a_done = threading.Event()
        x_done = threading.Event()
        seen: dict[str, bool] = {}

        def first(package, candidates):
            time.sleep(0.2)
            a_done.set()
            return [VersionCandidate(name="9.9.9")]

        def unknown(package, candidates):
            seen["x_saw_a_done"] = a_done.is_set()
            time.sleep(0.2)
            x_done.set()
            return [VersionCandidate(name="9.9.9")]

        def last(package, candidates):
            seen["b_saw_x_done"] = x_done.is_set()
            return [VersionCandidate(name="9.9.9", code="333333")]

        self._install_providers(
            {
                "aaa": self._module(first, "a.example"),
                "xxx": self._module(unknown),
                "bbb": self._module(last, "b.example"),
            }
        )
        with patch.dict(os.environ, {"PLAY_RESOLUTION_PARALLEL": "1"}):
            resolved = self._resolve()
        self.assertEqual(resolved.code, "333333")
        # Nothing after the unknown-host provider started early, even
        # though aaa and bbb are on provably distinct hosts.
        self.assertEqual(seen, {"x_saw_a_done": True, "b_saw_x_done": True})

    def test_ledger_matches_serial_walk_on_failure(self) -> None:
        def blocked(package, candidates):
            raise RuntimeError("host blocked by bot protection")

        def no_code(package, candidates):
            return [VersionCandidate(name="9.9.9")]

        def wrong_release(package, candidates):
            return [VersionCandidate(name="9.9.8", code="12345")]

        self._install_providers(
            {
                "alpha": self._module(blocked, "a.example"),
                "beta": self._module(no_code, "b.example"),
                "gamma": self._module(wrong_release, "c.example"),
            }
        )
        messages = {}
        for label, flag in (("parallel", "1"), ("serial", "0")):
            play_version_resolver.clear_resolution_cache()
            versioning._DISCOVERED_VERSION_CODES.clear()
            with patch.dict(os.environ, {"PLAY_RESOLUTION_PARALLEL": flag}):
                with self.assertRaises(
                    play_version_resolver.VersionCodeResolutionError
                ) as raised:
                    self._resolve()
            messages[label] = str(raised.exception)
        self.assertEqual(messages["parallel"], messages["serial"])
        self.assertIn("alpha: error", messages["parallel"])
        self.assertIn("beta: no-code", messages["parallel"])
        self.assertIn("gamma: mismatch", messages["parallel"])

    def test_parallel_timeout_isolated_and_later_provider_wins(self) -> None:
        gate = threading.Event()
        self.addCleanup(gate.set)

        def slow(package, candidates):
            gate.wait(30)
            return [VersionCandidate(name="9.9.9", code="111111")]

        def fast(package, candidates):
            return [VersionCandidate(name="9.9.9", code="999001")]

        self._install_providers(
            {
                "aaa": self._module(slow, "a.example"),
                "bbb": self._module(fast, "b.example"),
            }
        )
        started = time.monotonic()
        env = {
            "PLAY_RESOLUTION_PARALLEL": "1",
            "PLAY_RESOLUTION_PROVIDER_TIMEOUT": "1",
        }
        with patch.dict(os.environ, env):
            resolved = self._resolve()
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(resolved.code, "999001")

    def test_parallel_timeout_appears_in_ledger(self) -> None:
        gate = threading.Event()
        self.addCleanup(gate.set)

        def slow(package, candidates):
            gate.wait(30)
            return [VersionCandidate(name="9.9.9", code="111111")]

        def no_code(package, candidates):
            return [VersionCandidate(name="9.9.9")]

        self._install_providers(
            {
                "aaa": self._module(slow, "a.example"),
                "bbb": self._module(no_code, "b.example"),
            }
        )
        env = {
            "PLAY_RESOLUTION_PARALLEL": "1",
            "PLAY_RESOLUTION_PROVIDER_TIMEOUT": "1",
        }
        with patch.dict(os.environ, env):
            with self.assertRaises(
                play_version_resolver.VersionCodeResolutionError
            ) as raised:
                self._resolve()
        message = str(raised.exception)
        self.assertIn("aaa: timeout (aaa timed out after 1s)", message)
        self.assertIn("bbb: no-code", message)


if __name__ == "__main__":
    unittest.main()
