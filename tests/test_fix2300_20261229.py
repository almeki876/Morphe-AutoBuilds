"""2026-12-28 23:00 slot failures: twitch cache, snapshot, slug, capcut."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import detect_version_pinned, generate_search_site
from src import apk_cache, cli_compat, utils


class SharedPackageCacheCodeTests(unittest.TestCase):
    def _has(self, version_code):
        with tempfile.TemporaryDirectory() as directory:
            cache_dir = Path(directory)
            name = apk_cache.make_asset_name(
                "tv.twitch.android.app", "13.0.0.2", "1100000018", None,
                "a" * 64,
                apk_cache.delivery_profile("apkmirror", "arm64-v8a"),
                ".apk",
            )
            (cache_dir / name).write_bytes(b"not a real apk")
            with (
                mock.patch.object(apk_cache, "CACHE_DIR", cache_dir),
                mock.patch.object(
                    apk_cache, "_apps_for_package",
                    return_value=("twitch", "twitch-android-tv"),
                ),
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": ""}),
            ):
                return apk_cache.has_cached(
                    "tv.twitch.android.app", "13.0.0.2",
                    "twitch-android-tv", arch="arm64-v8a",
                    version_code=version_code,
                )

    def test_unknown_app_asset_hits_only_on_exact_code(self):
        self.assertTrue(self._has("1100000018"))
        self.assertFalse(self._has("999"))
        self.assertFalse(self._has(None))


class SnapshotWorkflowTests(unittest.TestCase):
    def test_no_slurp_with_jq_anywhere(self):
        root = Path(__file__).parent.parent
        for wf in (root / ".github" / "workflows").glob("*.yml"):
            for line in wf.read_text(encoding="utf-8").splitlines():
                self.assertFalse(
                    "--slurp" in line and "--jq" in line,
                    f"{wf.name}: --slurp with --jq is rejected by gh: {line}",
                )


class AppSlugTests(unittest.TestCase):
    def test_underscore_slug_normalizes(self):
        self.assertEqual(
            generate_search_site._app_slug("smart_launcher"),
            "smart-launcher",
        )
        self.assertEqual(
            generate_search_site._app_slug("photoshop-mix"),
            "adobe-photoshop-mix",
        )


class UnsupportedPackageTests(unittest.TestCase):
    def test_no_patch_supports_is_unsupported_not_lookup_failure(self):
        output = "WARN: No compatible versions found in: patches.mpp\n"
        with (
            mock.patch.object(
                cli_compat, "detect_cli_kind",
                return_value=cli_compat.MORPHE),
            mock.patch.object(utils, "run_process", return_value=output),
            mock.patch.object(
                utils, "_package_has_patches", return_value=False),
        ):
            with self.assertRaises(utils.UnsupportedPackageError):
                utils.get_supported_version_candidates(
                    "com.lemon.lvoverseas", "cli.jar", "patches.mpp")

    def test_classify_unsupported_never_free(self):
        with (
            mock.patch.object(
                detect_version_pinned, "get_package",
                return_value="com.lemon.lvoverseas"),
            mock.patch.object(
                detect_version_pinned, "get_source_tool_name",
                return_value="kazexor"),
            mock.patch.object(
                detect_version_pinned, "find_cli_and_bundle",
                return_value=(Path("cli.jar"), Path("patches.mpp"))),
            mock.patch.object(
                utils, "get_supported_version",
                side_effect=utils.UnsupportedPackageError("no patch")),
        ):
            legs = detect_version_pinned.classify_legs(
                "capcut", ["kazexor"])
        self.assertEqual(legs, {"kazexor": ("unsupported", False)})




class UnsupportedDownstreamTests(unittest.TestCase):
    def test_unproven_has_patches_is_lookup_error_not_unsupported(self):
        output = "WARN: No compatible versions found in: patches.mpp\n"
        with (
            mock.patch.object(
                cli_compat, "detect_cli_kind",
                return_value=cli_compat.MORPHE),
            mock.patch.object(utils, "run_process", return_value=output),
            mock.patch.object(
                utils, "_package_has_patches", return_value=None),
        ):
            with self.assertRaises(
                    utils.SupportedVersionLookupError) as ctx:
                utils.get_supported_version_candidates(
                    "com.example", "cli.jar", "patches.mpp")
        self.assertNotIsInstance(
            ctx.exception, utils.UnsupportedPackageError)

    def test_main_unsupported_app_not_free_or_failed(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "my-patch-config.json").write_text(json.dumps(
                {"patch_list": [
                    {"app_name": "capcut", "source": "kazexor"},
                    {"app_name": "b", "source": "s"},
                ]}), encoding="utf-8")
            out = root / "out.txt"
            classify = mock.Mock(side_effect=lambda app, sources: {
                source: (("unsupported", False) if app == "capcut"
                         else ("free", False))
                for source in sources})
            previous = Path.cwd()
            try:
                os.chdir(root)
                with mock.patch.dict(
                        os.environ, {"GITHUB_OUTPUT": str(out)}), \
                        mock.patch.object(
                            detect_version_pinned, "classify_legs",
                            classify):
                    self.assertEqual(detect_version_pinned.main(), 0)
            finally:
                os.chdir(previous)
            values = dict(
                line.split("=", 1)
                for line in out.read_text(encoding="utf-8").splitlines())
        self.assertEqual(json.loads(values["unsupported_apps"]), ["capcut"])
        self.assertEqual(json.loads(values["unsupported_legs"]),
                         ["capcut:kazexor"])
        self.assertNotIn("capcut", json.loads(values["free_version_apps"]))
        self.assertNotIn("capcut", json.loads(values["lookup_failed_apps"]))

    def test_monitored_apps_excludes_unsupported(self):
        from scripts import check_apk_versions
        patch_list = [{"app_name": "capcut"}, {"app_name": "b"}]
        self.assertEqual(
            check_apk_versions.monitored_apps(
                patch_list, set(), {"capcut"}),
            ["b"],
        )


class AggregateLegsTests(unittest.TestCase):
    def test_aggregate_unsupported_pinned_free(self):
        agg = detect_version_pinned.aggregate_legs
        self.assertEqual(agg({"s": ("unsupported", False)}),
                         ("unsupported", False))
        self.assertEqual(
            agg({"a": ("pinned", False), "b": ("unsupported", False)}),
            ("pinned", False))
        self.assertEqual(
            agg({"a": ("free", False), "b": ("unsupported", False)}),
            ("free", False))

    def test_new_apps_filter_drops_unsupported(self):
        from scripts import check_apk_versions
        kept, dropped = check_apk_versions.filter_new_apps(
            ["capcut", "b"], {"capcut"})
        self.assertEqual(kept, ["b"])
        self.assertEqual(dropped, ["capcut"])


if __name__ == "__main__":
    unittest.main()
