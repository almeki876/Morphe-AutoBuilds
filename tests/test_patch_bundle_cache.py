import fnmatch
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src import patch_bundle_cache
from scripts import update_patch_bundle_cache

REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeGhReleaseDownload:
    """Simulate `gh release download` at the subprocess seam.

    Records every invocation and, like real gh, writes only the
    remote assets matching the --pattern argument into --dir
    (overwriting on --clobber). Nothing is pre-seeded in dest_dir by
    the tests: if production never calls gh, nothing is restored.
    """

    def __init__(self, remote_assets: dict[str, bytes]) -> None:
        self.remote_assets = remote_assets
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, cmd, **kwargs):
        self.calls.append((list(cmd), kwargs))
        dest = Path(cmd[cmd.index("--dir") + 1])
        pattern = cmd[cmd.index("--pattern") + 1]
        dest.mkdir(parents=True, exist_ok=True)
        for name, data in self.remote_assets.items():
            if fnmatch.fnmatchcase(name, pattern):
                (dest / name).write_bytes(data)
        return mock.Mock(returncode=0, stdout="", stderr="")


class PatchBundleCacheTests(unittest.TestCase):
    def test_file_classification(self) -> None:
        self.assertTrue(patch_bundle_cache.is_patch_bundle_file("patches-1.0.0.mpp"))
        self.assertTrue(patch_bundle_cache.is_patch_bundle_file("bundle.rvp"))
        self.assertTrue(patch_bundle_cache.is_patch_bundle_file("revanced-patches-4.0.jar"))
        self.assertTrue(patch_bundle_cache.is_patch_bundle_file("patches-list.json"))
        self.assertFalse(patch_bundle_cache.is_patch_bundle_file("morphe-cli.jar"))
        self.assertFalse(patch_bundle_cache.is_patch_bundle_file("something.txt"))

        self.assertTrue(patch_bundle_cache.is_cacheable_tool_file("morphe-cli.jar"))
        self.assertTrue(patch_bundle_cache.is_cacheable_tool_file("patches-1.0.0.mpp"))
        self.assertFalse(patch_bundle_cache.is_cacheable_tool_file("cli-sources.jar"))
        self.assertFalse(patch_bundle_cache.is_cacheable_tool_file("cli-javadoc.jar"))

    def test_asset_name_roundtrip(self) -> None:
        name = patch_bundle_cache.make_asset_name("morphe", "v2.4.0", "patches.mpp")
        # RC-A A3-F2: tag/filename components are base64url-encoded so
        # GitHub upload sanitization cannot corrupt them on round-trip.
        self.assertEqual(name, "morphe--b64_djIuNC4w--b64_cGF0Y2hlcy5tcHA")
        parsed = patch_bundle_cache.parse_asset_name(name)
        self.assertEqual(parsed, ("morphe", "v2.4.0", "patches.mpp"))
        # Legacy raw names remain readable.
        self.assertEqual(
            patch_bundle_cache.parse_asset_name("morphe--v2.4.0--patches.mpp"),
            ("morphe", "v2.4.0", "patches.mpp"),
        )

        self.assertIsNone(patch_bundle_cache.parse_asset_name("invalid_asset_name.mpp"))

    def test_restore_cached_bundle_via_gh(self) -> None:
        # RC-D E4: the old version pre-wrote the finished asset into
        # dest_dir and mocked subprocess.run to rc=0 without recording
        # it, so the test passed even if production never invoked gh
        # (or invoked it with a wrong repo/pattern). The fake gh below
        # simulates a real download: it is the ONLY writer of asset
        # files, it honours --pattern against a remote asset set, and
        # the exact argv/env production passes is asserted.
        remote = {
            patch_bundle_cache.make_asset_name(
                "morphe", "v2.4.0", "patches.mpp"
            ): b"fake mpp content",
        }
        gh = _FakeGhReleaseDownload(remote)
        with tempfile.TemporaryDirectory() as tmp:
            dest_dir = Path(tmp)
            with mock.patch("subprocess.run", gh):
                restored = patch_bundle_cache.restore_cached_bundle(
                    "morphe", dest_dir, repository="owner/repo", token="test-token"
                )

            self.assertEqual(restored, ["patches.mpp"])
            self.assertEqual(
                (dest_dir / "patches.mpp").read_bytes(), b"fake mpp content"
            )
            self.assertEqual(len(gh.calls), 1)
            cmd, kwargs = gh.calls[0]
            self.assertEqual(
                cmd,
                [
                    "gh", "release", "download",
                    patch_bundle_cache.CACHE_TAG,
                    "--repo", "owner/repo",
                    "--pattern", "morphe--*",
                    "--dir", str(dest_dir),
                    "--clobber",
                ],
            )
            self.assertEqual(kwargs["env"]["GH_TOKEN"], "test-token")

    def test_update_cache_prunes_older_tags_and_uploads_new(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools_dir = Path(tmp) / "tools"
            tools_dir.mkdir()
            source_dir = tools_dir / "morphe"
            source_dir.mkdir()
            mpp_file = source_dir / "patches-v2.mpp"
            mpp_file.write_bytes(b"content")

            old_asset = mock.Mock()
            old_asset.name = "morphe--v1.0.0--patches-v1.mpp"
            old_asset.delete_asset = mock.Mock()

            fake_release = mock.Mock()
            fake_release.get_assets.return_value = [old_asset]

            fake_repo = mock.Mock()
            fake_repo.get_releases.return_value = [fake_release]
            fake_release.tag_name = patch_bundle_cache.CACHE_TAG

            fake_gh = mock.Mock()
            fake_gh.get_repo.return_value = fake_repo

            with (
                mock.patch.object(update_patch_bundle_cache, "TOOLS_DIR", tools_dir),
                mock.patch.object(update_patch_bundle_cache, "_get_github", return_value=fake_gh),
                mock.patch.object(update_patch_bundle_cache, "upload_with_retry", return_value=True) as fake_upload,
                mock.patch.object(
                    update_patch_bundle_cache,
                    "configured_sources",
                    return_value=["morphe"],
                ),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "FAILURES_FILE",
                    Path(tmp) / "cache-population-failures.json",
                ),
                mock.patch.dict(
                    "os.environ",
                    {
                        "GITHUB_TOKEN": "test_token",
                        "GITHUB_REPOSITORY": "owner/repo",
                        "SOURCE_TAGS_JSON": json.dumps({"morphe": "v2.0.0"}),
                    },
                    clear=False,
                ),
            ):
                result = update_patch_bundle_cache.main()

            self.assertEqual(result, 0)
            # AO-X-18a: assert the EXACT uploaded set — a duplicate or
            # extra upload must fail this test (assert_any_call let
            # both through).
            self.assertEqual(fake_upload.call_count, 2)
            self.assertIn(
                mock.call(
                    fake_release,
                    mpp_file,
                    patch_bundle_cache.make_asset_name(
                        "morphe", "v2.0.0", "patches-v2.mpp"
                    ),
                ),
                fake_upload.call_args_list,
            )
            uploaded_names = [call.args[2] for call in fake_upload.call_args_list]
            self.assertEqual(
                sorted(uploaded_names),
                sorted(
                    [
                        patch_bundle_cache.make_asset_name(
                            "morphe", "v2.0.0", "cache-manifest.json"
                        ),
                        patch_bundle_cache.make_asset_name(
                            "morphe", "v2.0.0", "patches-v2.mpp"
                        ),
                    ]
                ),
            )
            old_asset.delete_asset.assert_called_once()


class RestoreViaGhRealismTests(unittest.TestCase):
    """RC-D E4: restore cases the pre-seeded test could not catch."""

    def _restore(self, remote, source, dest_dir):
        gh = _FakeGhReleaseDownload(remote)
        with mock.patch("subprocess.run", gh):
            restored = patch_bundle_cache.restore_cached_bundle(
                source, dest_dir, repository="owner/repo", token="t"
            )
        return restored, gh

    def test_multi_asset_restore(self) -> None:
        remote = {
            patch_bundle_cache.make_asset_name("morphe", "v2.4.0", "patches.mpp"): b"mpp",
            patch_bundle_cache.make_asset_name("morphe", "v2.4.0", "patches-list.json"): b"[]",
            patch_bundle_cache.make_asset_name("morphe", "v2.4.0", "morphe-cli.jar"): b"jar",
        }
        with tempfile.TemporaryDirectory() as tmp:
            dest_dir = Path(tmp)
            restored, gh = self._restore(remote, "morphe", dest_dir)
            self.assertEqual(
                sorted(restored),
                ["morphe-cli.jar", "patches-list.json", "patches.mpp"],
            )
            self.assertEqual((dest_dir / "patches.mpp").read_bytes(), b"mpp")
            self.assertEqual((dest_dir / "morphe-cli.jar").read_bytes(), b"jar")
            # Encoded asset names are consumed by the rename, not left behind.
            self.assertEqual(
                [p.name for p in dest_dir.iterdir() if "--" in p.name], []
            )
            self.assertEqual(len(gh.calls), 1)

    def test_prefix_colliding_sources_do_not_cross_restore(self) -> None:
        # "morphe" is a textual prefix of "morphe-extended"; the gh
        # pattern and the post-download glob are both f"{source}--*",
        # so neither source may receive the other's bundle.
        remote = {
            patch_bundle_cache.make_asset_name("morphe", "v1", "a.mpp"): b"a",
            patch_bundle_cache.make_asset_name("morphe-extended", "v1", "b.mpp"): b"b",
        }
        with tempfile.TemporaryDirectory() as tmp:
            dest_dir = Path(tmp)
            restored, _ = self._restore(remote, "morphe", dest_dir)
            self.assertEqual(restored, ["a.mpp"])
            self.assertFalse((dest_dir / "b.mpp").exists())
        with tempfile.TemporaryDirectory() as tmp:
            dest_dir = Path(tmp)
            restored, _ = self._restore(remote, "morphe-extended", dest_dir)
            self.assertEqual(restored, ["b.mpp"])
            self.assertFalse((dest_dir / "a.mpp").exists())

    def test_unrelated_stale_file_is_not_part_of_the_bundle(self) -> None:
        remote = {
            patch_bundle_cache.make_asset_name("morphe", "v2.4.0", "patches.mpp"): b"new",
        }
        with tempfile.TemporaryDirectory() as tmp:
            dest_dir = Path(tmp)
            (dest_dir / "leftover.txt").write_bytes(b"stale")
            restored, _ = self._restore(remote, "morphe", dest_dir)
            self.assertEqual(restored, ["patches.mpp"])
            self.assertNotIn("leftover.txt", restored)

    def test_stale_cache_asset_in_dest_dir_must_not_be_restored(self) -> None:
        # DEFECT (handoff RC-D E4): restore_cached_bundle globs
        # dest_dir for f"{source}--*" AFTER the gh download and renames
        # EVERY match, including asset-named files that were already
        # sitting in dest_dir before gh ran. A stale asset from an
        # earlier run/tag is therefore silently "restored" as part of
        # the current bundle. Correct contract: only files the gh
        # invocation actually downloaded may be restored.
        remote = {
            patch_bundle_cache.make_asset_name("morphe", "v2.4.0", "patches.mpp"): b"new",
        }
        with tempfile.TemporaryDirectory() as tmp:
            dest_dir = Path(tmp)
            stale = dest_dir / patch_bundle_cache.make_asset_name(
                "morphe", "v1.0.0", "stale-old.mpp"
            )
            stale.write_bytes(b"stale bundle from an older tag")
            restored, _ = self._restore(remote, "morphe", dest_dir)
            self.assertEqual(restored, ["patches.mpp"])
            self.assertFalse((dest_dir / "stale-old.mpp").exists())


class ScopeAwareGateTests(unittest.TestCase):
    """Fix H: the completeness gate is scope-aware.

    Production shape (run #14, 2026-12-09): hoo-dles upstream returns
    GitHub API 403 "Repository access blocked", the resolver skips it
    (absent from SOURCE_TAGS_JSON), no hoo-dles bundle exists in the
    cache draft at any tag, and last-tags.json still carries the stale
    tag v1.47.1-dev.2.  A twitch-android-tv probe must pass; a run that
    needs a hoo-dles app must fail closed naming the app and source.

    The patch-config fixture freezes that run-#14 shape (duolingo on
    hoo-dles): duolingo has since moved to hxreborn (fix K, 2026-12-09),
    so these tests use a synthetic config instead of the live one.
    """

    # The run-#14 app -> source mapping these scenarios are built on.
    _PATCH_LIST = [
        {"app_name": "twitch-android-tv", "source": "ajstrick81", "disable": []},
        {"app_name": "duolingo", "source": "hoo-dles", "disable": []},
    ]

    def _write_patch_config(self, tmp: Path) -> Path:
        config = tmp / "my-patch-config.json"
        config.write_text(
            json.dumps({"patch_list": self._PATCH_LIST}), encoding="utf-8"
        )
        return config

    def _run_main(self, tmp: Path, env: dict) -> tuple[int, Path, Path]:
        patch_config = self._write_patch_config(tmp)
        tools_dir = tmp / "tools"
        aj_dir = tools_dir / "ajstrick81"
        aj_dir.mkdir(parents=True)
        (aj_dir / "patches-v1.mpp").write_bytes(b"aj bundle")

        cached = mock.Mock()
        cached.name = patch_bundle_cache.make_asset_name(
            "ajstrick81", "v1.63.1", "patches-v1.mpp"
        )
        cached.delete_asset = mock.Mock()
        fake_release = mock.Mock()
        fake_release.get_assets.return_value = [cached]
        fake_release.tag_name = patch_bundle_cache.CACHE_TAG
        fake_repo = mock.Mock()
        fake_repo.get_releases.return_value = [fake_release]
        fake_gh = mock.Mock()
        fake_gh.get_repo.return_value = fake_repo

        tool_failures = tmp / "tool-download-failures.json"
        tool_failures.write_text(
            json.dumps(
                {
                    "hoo-dles": {
                        "source": "hoo-dles",
                        "reasons": [
                            "hoo-dles/morphe-patches: 403 Forbidden: "
                            "Repository access blocked"
                        ],
                    }
                }
            ),
            encoding="utf-8",
        )
        failures = tmp / "cache-population-failures.json"
        base_env = {
            "GITHUB_TOKEN": "test_token",
            "GITHUB_REPOSITORY": "owner/repo",
            # hoo-dles deliberately absent: the resolver skipped it.
            "SOURCE_TAGS_JSON": json.dumps({"ajstrick81": "v1.63.1"}),
        }
        base_env.update(env)
        with (
            mock.patch.object(update_patch_bundle_cache, "TOOLS_DIR", tools_dir),
            mock.patch.object(update_patch_bundle_cache, "_get_github", return_value=fake_gh),
            mock.patch.object(update_patch_bundle_cache, "upload_with_retry", return_value=True),
            mock.patch.object(
                update_patch_bundle_cache,
                "configured_sources",
                return_value=["ajstrick81", "hoo-dles"],
            ),
            mock.patch.object(
                update_patch_bundle_cache,
                "_read_last_tags",
                return_value={
                    "ajstrick81": "v1.63.1",
                    "hoo-dles": "v1.47.1-dev.2",
                },
            ),
            mock.patch.object(update_patch_bundle_cache, "FAILURES_FILE", failures),
            mock.patch.object(
                update_patch_bundle_cache, "TOOL_FAILURES_FILE", tool_failures
            ),
            mock.patch.object(
                update_patch_bundle_cache,
                "PATCH_CONFIG_FILE",
                patch_config,
            ),
            mock.patch.dict("os.environ", base_env, clear=False),
        ):
            result = update_patch_bundle_cache.main()
        return result, failures, tool_failures

    def test_unrelated_probe_passes_with_known_missing_hoo_dles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, failures, _ = self._run_main(
                Path(tmp), {"UPDATED_APPS": "twitch-android-tv"}
            )
            self.assertEqual(result, 0)
            payload = json.loads(failures.read_text(encoding="utf-8"))
            self.assertEqual(payload["missing_sources"], [])
            self.assertEqual(payload["required_sources"], ["ajstrick81"])
            known = payload["known_missing_sources"]
            self.assertEqual([entry["source"] for entry in known], ["hoo-dles"])
            self.assertEqual(known[0]["tag"], "v1.47.1-dev.2")
            self.assertIn("403", known[0]["reason"])

    def test_run_needing_missing_source_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, failures, _ = self._run_main(
                Path(tmp), {"UPDATED_APPS": "duolingo"}
            )
            self.assertEqual(result, 1)
            payload = json.loads(failures.read_text(encoding="utf-8"))
            self.assertEqual(
                [entry["source"] for entry in payload["missing_sources"]],
                ["hoo-dles"],
            )
            self.assertEqual(
                [entry["source"] for entry in payload["known_missing_sources"]],
                ["hoo-dles"],
            )

    def test_unscoped_run_still_fails_on_missing_source(self) -> None:
        # No scope env (scheduled run / full build): the historical
        # behaviour — every configured source is required.  This is the
        # documented BuildAllApps implication while hoo-dles is blocked.
        with tempfile.TemporaryDirectory() as tmp:
            result, failures, _ = self._run_main(Path(tmp), {})
            self.assertEqual(result, 1)
            payload = json.loads(failures.read_text(encoding="utf-8"))
            self.assertEqual(
                [entry["source"] for entry in payload["missing_sources"]],
                ["hoo-dles"],
            )

    def test_direct_source_request_fails_when_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, _, _ = self._run_main(
                Path(tmp), {"UPDATED_SOURCES": "hoo-dles"}
            )
            self.assertEqual(result, 1)

    def test_scope_resolving_to_nothing_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, _, _ = self._run_main(
                Path(tmp), {"UPDATED_APPS": "no-such-app"}
            )
            self.assertEqual(result, 1)

    def test_determine_required_sources(self) -> None:
        configured = ["ajstrick81", "hoo-dles", "morphe"]
        with tempfile.TemporaryDirectory() as tmp:
            patch_config = self._write_patch_config(Path(tmp))
            with mock.patch.object(
                update_patch_bundle_cache,
                "PATCH_CONFIG_FILE",
                patch_config,
            ):
                required, apps = update_patch_bundle_cache.determine_required_sources(
                    configured, {"UPDATED_APPS": "twitch-android-tv,duolingo"}
                )
                self.assertEqual(required, ["ajstrick81", "hoo-dles"])
                self.assertEqual(
                    apps,
                    {"ajstrick81": ["twitch-android-tv"], "hoo-dles": ["duolingo"]},
                )
                with self.assertRaises(RuntimeError):
                    update_patch_bundle_cache.determine_required_sources(
                        configured, {"UPDATED_APPS": "no-such-app"}
                    )
        required, _ = update_patch_bundle_cache.determine_required_sources(
            configured, {"BUILD_ALL_SOURCES": "true"}
        )
        self.assertEqual(required, configured)
        required, _ = update_patch_bundle_cache.determine_required_sources(
            configured, {}
        )
        self.assertEqual(required, configured)

    def test_classify_known_missing(self) -> None:
        missing = [
            {"source": "dead", "tag": "v1.0.0"},
            {"source": "resolved", "tag": "v2.0.0"},
            {"source": "stale", "tag": "v3.0.0"},
            {"source": "local", "tag": "v4.0.0"},
        ]
        known = update_patch_bundle_cache.classify_known_missing(
            missing,
            {"stale": {"v2.9.0"}},
            {"resolved": "v2.0.0"},
            {"local"},
            {"dead": {"reasons": ["403 Forbidden: Repository access blocked"]}},
        )
        self.assertEqual([entry["source"] for entry in known], ["dead"])
        self.assertIn("403", known[0]["reason"])


if __name__ == "__main__":
    unittest.main()
