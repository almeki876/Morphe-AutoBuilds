"""PDCA batch-7 regression tests (version / patch-selection correctness).

Covers P-17 (disabled patches on the success-path gate), P-34
(empty patches-list selection), P-35 (name-only downgrade / equivalent
spellings), P-37 (upstream tag order), P-38 (per-leg version pinning),
P-55 (single download route), P-73 (deterministic candidate sort) and
P-74 (patches-list.json type drift).  Each test pins the reversal of
the behaviour the B/A/G investigation probes reproduced.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_upstream_sources, detect_version_pinned
from src import __main__ as build_main
from src.__main__ import BuildFailure, PatchConfig, _build_patch_flags
from src.utils import get_highest_version, normalize_version
from src.versioning import (
    VersionCandidate,
    candidate_order_key,
    classify_release_change,
    parse_candidate,
    version_name_order_key,
)

YT = {"com.google.android.youtube": []}


def _flags(patches, config=None):
    config = config or PatchConfig(app_name="youtube", source="revanced-anddea")
    with tempfile.TemporaryDirectory() as directory:
        tools_dir = Path(directory)
        source_dir = tools_dir / "revanced-anddea"
        source_dir.mkdir()
        (source_dir / "patches-list.json").write_text(
            json.dumps({"version": "1.0", "patches": patches}), encoding="utf-8"
        )
        return _build_patch_flags(
            "youtube", "revanced-anddea", "v5plus", config, tools_dir
        )


class DisabledPatchGateTests(unittest.TestCase):
    """P-17: explicitly disabled patches are not build failures."""

    def test_disabled_patch_reported_failed_is_not_a_failure(self) -> None:
        failure = build_main._semantic_patch_failure(
            ["Disabled Patch"],
            [],
            ["Working Patch"],
            1,
            disabled_patches=["Disabled Patch"],
        )
        self.assertIsNone(failure)

    def test_disabled_filter_is_case_insensitive(self) -> None:
        failure = build_main._semantic_patch_failure(
            ["disabled patch"],
            [],
            ["Working Patch"],
            1,
            disabled_patches=["Disabled Patch"],
        )
        self.assertIsNone(failure)

    def test_non_disabled_failure_still_fails(self) -> None:
        failure = build_main._semantic_patch_failure(
            ["Disabled Patch", "Broken Patch"],
            [],
            ["Working Patch"],
            2,
            disabled_patches=["Disabled Patch"],
        )
        self.assertIsNotNone(failure)
        self.assertIn("Broken Patch", failure[1])
        self.assertNotIn("Disabled Patch", failure[1])


class EmptySelectionTests(unittest.TestCase):
    """P-34: patches-list route selecting nothing must fail loud."""

    def test_all_use_false_fails(self) -> None:
        with self.assertRaises(BuildFailure) as caught:
            _flags([{"name": "A", "use": False, "compatiblePackages": YT}])
        self.assertEqual(caught.exception.category, "PATCH_SELECTION_FAILED")

    def test_only_other_package_fails(self) -> None:
        with self.assertRaises(BuildFailure):
            _flags(
                [
                    {
                        "name": "A",
                        "use": True,
                        "compatiblePackages": {"com.other.app": []},
                    }
                ]
            )

    def test_all_disabled_fails(self) -> None:
        config = PatchConfig(
            app_name="youtube", source="revanced-anddea", disable=["a"]
        )
        with self.assertRaises(BuildFailure):
            _flags([{"name": "A", "use": True, "compatiblePackages": YT}], config)

    def test_bundle_default_route_still_returns_empty(self) -> None:
        # No patches-list.json and no force_enable: bundle-default
        # selection is the designed route for most legs and must not
        # be broken by the patches-list guard.
        config = PatchConfig(app_name="no-such-app", source="no-such-source")
        with tempfile.TemporaryDirectory() as directory:
            enables, disables = _build_patch_flags(
                "no-such-app", "no-such-source", "v5plus", config, Path(directory)
            )
        self.assertEqual((enables, disables), ([], []))


class PatchListTypeDriftTests(unittest.TestCase):
    """P-74: type-drifted patches-list.json fails closed."""

    def test_string_use_does_not_enable(self) -> None:
        with self.assertRaises(BuildFailure):
            _flags([{"name": "A", "use": "false", "compatiblePackages": YT}])

    def test_string_default_fails(self) -> None:
        with self.assertRaises(BuildFailure):
            _flags([{"name": "A", "default": "true", "compatiblePackages": YT}])

    def test_empty_name_fails(self) -> None:
        with self.assertRaises(BuildFailure):
            _flags([{"name": "", "use": True, "compatiblePackages": YT}])

    def test_duplicate_name_fails(self) -> None:
        with self.assertRaises(BuildFailure):
            _flags(
                [
                    {"name": "A", "use": True, "compatiblePackages": YT},
                    {"name": "a", "use": True, "compatiblePackages": YT},
                ]
            )

    def test_non_object_entry_fails(self) -> None:
        with self.assertRaises(BuildFailure):
            _flags(["notadict"])

    def test_malformed_compatible_packages_fails(self) -> None:
        with self.assertRaises(BuildFailure):
            _flags(
                [
                    {
                        "name": "A",
                        "use": True,
                        "compatiblePackages": ["com.google.android.youtube"],
                    }
                ]
            )

    def test_missing_use_still_defaults_on(self) -> None:
        enables, _ = _flags([{"name": "A", "compatiblePackages": YT}])
        self.assertEqual(enables, ["-e", "A"])


class ClassifyReleaseChangeTests(unittest.TestCase):
    """P-35: name-only rollback is a downgrade; spellings are equal."""

    def _classify(self, prev: str, cur: str) -> str:
        prev_c = parse_candidate(prev)
        cur_c = parse_candidate(cur)
        self.assertIsNotNone(prev_c)
        self.assertIsNotNone(cur_c)
        return classify_release_change(prev_c, cur_c)

    def test_name_only_rollback_is_downgrade(self) -> None:
        self.assertEqual(self._classify("2.0", "1.0"), "downgrade")
        self.assertEqual(self._classify("100 (2.0)", "1.0"), "downgrade")
        self.assertEqual(self._classify("2.0", "99 (1.0)"), "downgrade")
        self.assertEqual(
            self._classify(
                "build-1031-bundle-play", "build-1025-bundle-play"
            ),
            "downgrade",
        )

    def test_equivalent_spellings_are_unchanged(self) -> None:
        self.assertEqual(self._classify("4.14", "4.14.0"), "unchanged")
        self.assertEqual(self._classify("4.14.0", "4.14"), "unchanged")
        self.assertEqual(
            self._classify("1.21.0-release", "1.21.0"), "unchanged"
        )
        self.assertEqual(
            self._classify("1.21.0", "1.21.0-release"), "unchanged"
        )

    def test_newer_name_is_still_an_update(self) -> None:
        self.assertEqual(self._classify("1.0", "2.0"), "updated")
        self.assertEqual(self._classify("8.8.6", "8.8.7"), "updated")
        self.assertEqual(
            self._classify("1.2.3-rc1", "1.2.3"), "updated"
        )
        self.assertEqual(
            self._classify("1.2.3", "1.2.3-rc1"), "downgrade"
        )

    def test_codes_still_decide_when_both_known(self) -> None:
        prev = VersionCandidate(name="2.0", code="100")
        cur = VersionCandidate(name="1.0", code="200")
        self.assertEqual(classify_release_change(prev, cur), "updated")
        same_code = VersionCandidate(name="1.0", code="100")
        self.assertEqual(classify_release_change(prev, same_code), "unchanged")


class UpstreamTagOrderTests(unittest.TestCase):
    """P-37: version order beats publication time for upstream tags."""

    def test_hotfix_published_later_does_not_outrank_newer_line(self) -> None:
        key_new = check_upstream_sources._release_order_key(
            "v2.0.0", "2026-12-01T00:00:00Z"
        )
        key_hotfix = check_upstream_sources._release_order_key(
            "v1.9.1", "2026-12-14T00:00:00Z"
        )
        self.assertGreater(key_new, key_hotfix)

    def test_same_version_tie_breaks_on_publication_time(self) -> None:
        older = check_upstream_sources._release_order_key(
            "v2.0.0", "2026-12-01T00:00:00Z"
        )
        newer = check_upstream_sources._release_order_key(
            "v2.0.0", "2026-12-14T00:00:00Z"
        )
        self.assertGreater(newer, older)

    def test_tag_order_key_ignores_leading_v(self) -> None:
        self.assertEqual(
            version_name_order_key("v2.0.0"), version_name_order_key("2.0.0")
        )
        self.assertLess(
            version_name_order_key("v1.9.1"), version_name_order_key("v2.0.0")
        )


class PerLegPinningTests(unittest.TestCase):
    """P-38: pinning is judged per (app, source) leg."""

    def _legs(self, versions_by_source):
        def fake_supported(package, cli, bundle):
            return versions_by_source[bundle]

        with mock.patch.object(
            detect_version_pinned, "get_package", return_value="com.example.app"
        ), mock.patch.object(
            detect_version_pinned,
            "get_source_tool_name",
            side_effect=lambda source: source,
        ), mock.patch.object(
            detect_version_pinned,
            "find_cli_and_bundle",
            side_effect=lambda tool: (Path("cli.jar"), Path(tool)),
        ), mock.patch.object(
            detect_version_pinned.utils,
            "get_supported_version",
            side_effect=fake_supported,
        ):
            return detect_version_pinned.classify_legs(
                "example", list(versions_by_source)
            )

    def test_mixed_legs_are_reported_per_source(self) -> None:
        legs = self._legs({"pinned-src": "1.2.3", "free-src": None})
        self.assertEqual(legs["pinned-src"], ("pinned", False))
        self.assertEqual(legs["free-src"], ("free", False))

    def test_mixed_app_is_not_pinned_as_a_whole(self) -> None:
        with mock.patch.object(
            detect_version_pinned,
            "classify_legs",
            return_value={"a": ("pinned", False), "b": ("free", False)},
        ):
            self.assertEqual(
                detect_version_pinned.classify_app("example", ["a", "b"]),
                ("free", False),
            )

    def test_all_pinned_app_is_pinned(self) -> None:
        with mock.patch.object(
            detect_version_pinned,
            "classify_legs",
            return_value={"a": ("pinned", False), "b": ("pinned", False)},
        ):
            self.assertEqual(
                detect_version_pinned.classify_app("example", ["a", "b"]),
                ("pinned", False),
            )

    def test_unproven_leg_keeps_app_under_watch(self) -> None:
        # gboard shape: one proven-pinned leg, the rest unrecorded.
        with mock.patch.object(
            detect_version_pinned,
            "classify_legs",
            return_value={
                "a": ("pinned", False),
                "b": ("free", True),
                "c": ("free", True),
            },
        ):
            self.assertEqual(
                detect_version_pinned.classify_app("gboard", ["a", "b", "c"]),
                ("free", True),
            )


class CandidateSortTests(unittest.TestCase):
    """P-73: candidate order is deterministic, code breaks ties."""

    def test_same_name_higher_code_first_regardless_of_input_order(self) -> None:
        low = VersionCandidate(name="1.0", code="100")
        high = VersionCandidate(name="1.0", code="200")
        for ordered in ([low, high], [high, low]):
            result = sorted(ordered, key=candidate_order_key, reverse=True)
            self.assertEqual([c.code for c in result], ["200", "100"])

    def test_build_metadata_does_not_outrank_release(self) -> None:
        self.assertLessEqual(
            normalize_version("26.22.0+rc3-2026.12.02"),
            normalize_version("26.22.0"),
        )
        self.assertEqual(
            get_highest_version(["26.22.0+rc3-2026.12.02", "26.22.0"]),
            "26.22.0",
        )

    def test_prerelease_date_suffix_does_not_outrank_release(self) -> None:
        self.assertLess(
            normalize_version("26.16.0-rc2-2026.09.08"),
            normalize_version("26.16.0"),
        )


class SingleDownloadRouteTests(unittest.TestCase):
    """P-55: run_build downloads only via the production route."""

    def test_run_build_has_no_private_download_chain(self) -> None:
        import inspect

        source = inspect.getsource(build_main.run_build)
        self.assertIn("_download_input_apk", source)
        self.assertNotIn("download_with_fallback_chain", source)
        self.assertNotIn("download_platform", source)
        self.assertNotIn("filter_chain", source)

    def test_download_input_apk_delegates_and_flushes(self) -> None:
        fake_module = mock.Mock()
        fake_module._download.return_value = (Path("input.apk"), "1.0")
        with mock.patch.dict(
            "sys.modules", {"scripts.download_apks": fake_module}
        ), mock.patch.object(
            build_main.provider_breaker, "flush_outcomes"
        ) as flush, mock.patch.object(
            build_main.run_budget, "begin_download_run"
        ):
            result = build_main._download_input_apk("claude", "src", "arm64-v8a")
        self.assertEqual(result, (Path("input.apk"), "1.0"))
        fake_module._download.assert_called_once_with(
            "claude", "src", "arm64-v8a"
        )
        flush.assert_called_once()

    def test_download_failure_becomes_build_failure(self) -> None:
        fake_module = mock.Mock()
        fake_module._download.side_effect = RuntimeError(
            "Source policy for claude requires Google Play"
        )
        with mock.patch.dict(
            "sys.modules", {"scripts.download_apks": fake_module}
        ), mock.patch.object(
            build_main.provider_breaker, "flush_outcomes"
        ), mock.patch.object(build_main.run_budget, "begin_download_run"):
            with self.assertRaises(BuildFailure) as caught:
                build_main._download_input_apk("claude", "src", "arm64-v8a")
        self.assertEqual(caught.exception.category, "APK_DOWNLOAD_FAILED")
        self.assertIn("requires Google Play", caught.exception.message)


if __name__ == "__main__":
    unittest.main()
