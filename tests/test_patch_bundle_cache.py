import fnmatch
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import cache_policy, patch_bundle_cache
from scripts import update_patch_bundle_cache

REPO_ROOT = Path(__file__).resolve().parents[1]


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    """Real bundles are zips; fixtures must pass the structural gate."""
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return raw.getvalue()


def _remote_with_manifest(
    source: str, tag: str, files: dict[str, bytes]
) -> dict[str, bytes]:
    """Remote cache assets for one bundle, including its S-07 manifest.

    W1-09: restore verifies fail-closed against the manifest, so the
    fake remotes in these tests must carry one — a manifest-less remote
    is the unrestorable case now, not the happy path.
    """
    remote = {
        patch_bundle_cache.make_asset_name(source, tag, name): data
        for name, data in files.items()
    }
    manifest = {
        "source": source,
        "tag": tag,
        "files": [
            {
                "file": name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            }
            for name, data in sorted(files.items())
        ],
    }
    remote[
        patch_bundle_cache.make_asset_name(
            source, tag, patch_bundle_cache.MANIFEST_FILENAME
        )
    ] = json.dumps(manifest).encode("utf-8")
    return remote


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
        patterns = [
            cmd[index + 1]
            for index, arg in enumerate(cmd)
            if arg == "--pattern"
        ]
        dest.mkdir(parents=True, exist_ok=True)
        matched = False
        for name, data in self.remote_assets.items():
            if any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns):
                matched = True
                (dest / name).write_bytes(data)
        # Real gh exits nonzero when a pattern matches no asset; the
        # dual-read content-manifest probe relies on that to fall
        # back to legacy names when no manifest exists yet.
        return mock.Mock(
            returncode=0 if matched else 1, stdout="", stderr=""
        )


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
        remote = _remote_with_manifest(
            "morphe", "v2.4.0", {"patches.mpp": b"fake mpp content"}
        )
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
            # Dual-read: legacy download + one content-manifest probe
            # (absent here, so the legacy names above are what restored).
            self.assertEqual(len(gh.calls), 2)
            self.assertIn(
                patch_bundle_cache.CONTENT_MANIFEST_FILENAME, gh.calls[1][0]
            )
            cmd, kwargs = gh.calls[0]
            # W1-09: the download now lands in a staging directory
            # inside dest_dir (verified there, then installed), so
            # --dir is a child of dest_dir rather than dest_dir itself.
            download_dir = cmd[cmd.index("--dir") + 1]
            self.assertEqual(
                cmd,
                [
                    "gh", "release", "download",
                    patch_bundle_cache.CACHE_TAG,
                    "--repo", "owner/repo",
                    "--pattern", "morphe--*",
                    "--dir", download_dir,
                    "--clobber",
                ],
            )
            self.assertEqual(Path(download_dir).parent, dest_dir)
            self.assertEqual(kwargs["env"]["GH_TOKEN"], "test-token")

    def test_update_cache_prunes_older_tags_and_uploads_new(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools_dir = Path(tmp) / "tools"
            tools_dir.mkdir()
            source_dir = tools_dir / "morphe"
            source_dir.mkdir()
            mpp_file = source_dir / "patches-v2.mpp"
            mpp_file.write_bytes(_zip_bytes({"patches.txt": b"content"}))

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
            # Bundle + per-source manifest + content manifest (dedup).
            self.assertEqual(fake_upload.call_count, 3)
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
                        patch_bundle_cache.CONTENT_MANIFEST_FILENAME,
                    ]
                ),
            )
            old_asset.delete_asset.assert_called_once()


class IntraTagPruneTests(unittest.TestCase):
    """Historical files inside a current tag must be pruned, but only
    once the manifest describes exactly the local current set."""

    def _run_update(self, tmp: str, *, verifiable: bool):
        tools_dir = Path(tmp) / "tools"
        source_dir = tools_dir / "morphe"
        source_dir.mkdir(parents=True)
        bundle = _zip_bytes({"patches.txt": b"current bundle"})
        cli = _zip_bytes({"cli.txt": b"current cli"})
        (source_dir / "patches-v2.mpp").write_bytes(bundle)
        (source_dir / "morphe-desktop-2.8.0-all.jar").write_bytes(cli)

        def asset(filename: str, data: bytes | None = None):
            obj = mock.Mock()
            obj.name = patch_bundle_cache.make_asset_name(
                "morphe", "v2.0.0", filename
            )
            obj.size = len(data) if data else 1
            obj.state = "uploaded"
            obj.digest = (
                "sha256:" + hashlib.sha256(data).hexdigest()
                if data is not None and verifiable
                else None
            )
            obj.url = None
            obj.browser_download_url = None
            obj.delete_asset = mock.Mock()
            return obj

        current_bundle = asset("patches-v2.mpp", bundle)
        current_cli = asset("morphe-desktop-2.8.0-all.jar", cli)
        stale_bundle = asset("patches-v1.mpp")
        stale_cli = asset("morphe-desktop-2.6.3-all.jar")
        manifest_asset = asset("cache-manifest.json")
        fake_release = mock.Mock()
        fake_release.tag_name = patch_bundle_cache.CACHE_TAG
        fake_release.get_assets.return_value = [
            current_bundle,
            current_cli,
            stale_bundle,
            stale_cli,
            manifest_asset,
        ]
        fake_repo = mock.Mock()
        fake_repo.get_releases.return_value = [fake_release]
        fake_gh = mock.Mock()
        fake_gh.get_repo.return_value = fake_repo

        uploads: dict[str, bytes] = {}

        def fake_upload(release, path, asset_name):
            uploads[asset_name] = Path(path).read_bytes()
            return True

        with (
            mock.patch.object(update_patch_bundle_cache, "TOOLS_DIR", tools_dir),
            mock.patch.object(
                update_patch_bundle_cache, "_get_github", return_value=fake_gh
            ),
            mock.patch.object(
                update_patch_bundle_cache,
                "upload_with_retry",
                side_effect=fake_upload,
            ),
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
        return result, uploads, stale_bundle, stale_cli, current_bundle

    def test_intra_tag_stale_files_pruned_after_manifest_rewrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, uploads, stale_bundle, stale_cli, current = (
                self._run_update(tmp, verifiable=True)
            )
        self.assertEqual(result, 0)
        stale_bundle.delete_asset.assert_called_once()
        stale_cli.delete_asset.assert_called_once()
        current.delete_asset.assert_not_called()
        manifest_name = patch_bundle_cache.make_asset_name(
            "morphe", "v2.0.0", "cache-manifest.json"
        )
        manifest = json.loads(uploads[manifest_name].decode("utf-8"))
        self.assertEqual(
            sorted(entry["file"] for entry in manifest["files"]),
            ["morphe-desktop-2.8.0-all.jar", "patches-v2.mpp"],
        )
        self.assertEqual(
            manifest["required_files"],
            ["morphe-desktop-2.8.0-all.jar", "patches-v2.mpp"],
        )

    def test_intra_tag_stale_files_kept_when_manifest_cannot_be_rewritten(
        self,
    ) -> None:
        # Local files cannot be comparison-verified (no digest, no
        # download URL), so the manifest must not be rewritten and
        # the stale assets it still lists must not be deleted:
        # restore would fail closed on the set mismatch.
        with tempfile.TemporaryDirectory() as tmp:
            result, uploads, stale_bundle, stale_cli, _current = (
                self._run_update(tmp, verifiable=False)
            )
        self.assertEqual(result, 0)
        stale_bundle.delete_asset.assert_not_called()
        stale_cli.delete_asset.assert_not_called()
        self.assertEqual(uploads, {})

    def test_plan_intra_tag_prune_legacy_duplicate_needs_canonical(self) -> None:
        canonical = patch_bundle_cache.make_asset_name(
            "morphe", "v2.0.0", "patches-v2.mpp"
        )
        legacy = "morphe--v2.0.0--patches-v2.mpp"
        entries = [(canonical, "v2.0.0", object()), (legacy, "v2.0.0", object())]
        self.assertEqual(
            update_patch_bundle_cache.plan_intra_tag_prune(
                "morphe", entries, "v2.0.0", {"patches-v2.mpp"}
            ),
            [legacy],
        )
        # Sole legacy copy of a kept file is never pruned.
        self.assertEqual(
            update_patch_bundle_cache.plan_intra_tag_prune(
                "morphe", [(legacy, "v2.0.0", object())],
                "v2.0.0", {"patches-v2.mpp"},
            ),
            [],
        )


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
        remote = _remote_with_manifest(
            "morphe",
            "v2.4.0",
            {
                "patches.mpp": b"mpp",
                "patches-list.json": b"[]",
                "morphe-cli.jar": b"jar",
            },
        )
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
            # Legacy download + content-manifest probe (absent: fallback).
            self.assertEqual(len(gh.calls), 2)

    def test_prefix_colliding_sources_do_not_cross_restore(self) -> None:
        # "morphe" is a textual prefix of "morphe-extended"; the gh
        # pattern and the post-download glob are both f"{source}--*",
        # so neither source may receive the other's bundle.
        remote = {
            **_remote_with_manifest("morphe", "v1", {"a.mpp": b"a"}),
            **_remote_with_manifest("morphe-extended", "v1", {"b.mpp": b"b"}),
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
        remote = _remote_with_manifest("morphe", "v2.4.0", {"patches.mpp": b"new"})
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
        remote = _remote_with_manifest("morphe", "v2.4.0", {"patches.mpp": b"new"})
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
        # R7-B-03: a bundle without a manifest is uncovered, so the
        # fixture's covered source must carry its manifest asset.
        cached_manifest = mock.Mock()
        cached_manifest.name = patch_bundle_cache.make_asset_name(
            "ajstrick81", "v1.63.1", patch_bundle_cache.MANIFEST_FILENAME
        )
        cached_manifest.delete_asset = mock.Mock()
        fake_release = mock.Mock()
        fake_release.get_assets.return_value = [cached, cached_manifest]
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

    def test_mixed_run_excludes_only_apps_needing_missing_source(self) -> None:
        # Owner decision 2026-12-17: duolingo (hoo-dles, missing) is
        # excluded, twitch-android-tv (ajstrick81, covered) proceeds.
        with tempfile.TemporaryDirectory() as tmp:
            result, failures, _ = self._run_main(
                Path(tmp), {"UPDATED_APPS": "duolingo,twitch-android-tv"}
            )
            self.assertEqual(result, 0)
            payload = json.loads(failures.read_text(encoding="utf-8"))
            self.assertEqual(payload["excluded_apps"], ["duolingo"])
            self.assertEqual(
                [entry["source"] for entry in payload["missing_sources"]],
                ["hoo-dles"],
            )

    def test_unscoped_run_excludes_only_affected_apps(self) -> None:
        # No scope env (full build): every configured source is
        # required, but only duolingo needs the missing one.
        with tempfile.TemporaryDirectory() as tmp:
            result, failures, _ = self._run_main(Path(tmp), {})
            self.assertEqual(result, 0)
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


class R7B2ManifestlessDeadlockTests(unittest.TestCase):
    """R7-B-03: manifest-less legacy bundle — gate, legacy backfill, restore.

    The deadlock: restore refuses a manifest-less bundle fail-closed,
    the gate used to count bundle-file presence as coverage, and the
    normal backfill can only write manifests for files uploaded or
    comparison-verified this run — so a dead-upstream source whose
    bytes never appear locally could never get a manifest.
    """

    _PATCH_LIST = [
        {"app_name": "some-app", "source": "legacy-src", "disable": []},
    ]

    def _run_main(self, tmp: Path, download_map: dict[str, bytes] | None):
        """Drive main() with a manifest-less cached bundle, no local bytes.

        ``download_map`` maps cached asset names to the bytes the legacy
        backfill's download returns (None = download fails).  Returns
        ``(result, failures_path, uploads)`` where ``uploads`` maps
        uploaded asset names to the bytes passed to upload_with_retry.
        """
        patch_config = tmp / "my-patch-config.json"
        patch_config.write_text(
            json.dumps({"patch_list": self._PATCH_LIST}), encoding="utf-8"
        )
        tools_dir = tmp / "tools"
        tools_dir.mkdir(parents=True)

        bundle_asset = mock.Mock()
        bundle_asset.name = patch_bundle_cache.make_asset_name(
            "legacy-src", "v9.9.9", "patches.mpp"
        )
        bundle_asset.url = "https://api.github.com/repos/owner/repo/releases/assets/1"
        bundle_asset.delete_asset = mock.Mock()
        cli_asset = mock.Mock()
        cli_asset.name = patch_bundle_cache.make_asset_name(
            "legacy-src", "v9.9.9", "legacy-cli.jar"
        )
        cli_asset.url = "https://api.github.com/repos/owner/repo/releases/assets/2"
        cli_asset.delete_asset = mock.Mock()
        assets = [bundle_asset, cli_asset]

        fake_release = mock.Mock()
        fake_release.get_assets.return_value = assets
        fake_release.tag_name = patch_bundle_cache.CACHE_TAG
        fake_repo = mock.Mock()
        fake_repo.get_releases.return_value = [fake_release]
        fake_gh = mock.Mock()
        fake_gh.get_repo.return_value = fake_repo

        uploads: dict[str, bytes] = {}

        def fake_upload(release, path, name):
            uploads[name] = Path(path).read_bytes()
            return True

        failures = tmp / "cache-population-failures.json"
        download_calls: list[str] = []

        def fake_download(asset, token):
            download_calls.append(asset.name)
            if download_map is None:
                return None
            return download_map.get(asset.name)

        with (
            mock.patch.object(update_patch_bundle_cache, "TOOLS_DIR", tools_dir),
            mock.patch.object(update_patch_bundle_cache, "_get_github", return_value=fake_gh),
            mock.patch.object(
                update_patch_bundle_cache, "upload_with_retry", side_effect=fake_upload
            ),
            mock.patch.object(
                update_patch_bundle_cache,
                "configured_sources",
                return_value=["legacy-src"],
            ),
            mock.patch.object(
                update_patch_bundle_cache, "_read_last_tags", return_value={}
            ),
            mock.patch.object(update_patch_bundle_cache, "FAILURES_FILE", failures),
            mock.patch.object(
                update_patch_bundle_cache,
                "TOOL_FAILURES_FILE",
                tmp / "tool-download-failures.json",
            ),
            mock.patch.object(
                update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
            ),
            mock.patch.object(
                update_patch_bundle_cache,
                "_download_asset_bytes",
                side_effect=fake_download,
            ),
            mock.patch.dict(
                "os.environ",
                {
                    "GITHUB_TOKEN": "test_token",
                    "GITHUB_REPOSITORY": "owner/repo",
                    "SOURCE_TAGS_JSON": json.dumps({"legacy-src": "v9.9.9"}),
                    "UPDATED_APPS": "some-app",
                },
                clear=False,
            ),
        ):
            result = update_patch_bundle_cache.main()
        return result, failures, uploads, assets, download_calls

    def test_find_uncovered_sources_names_manifest_less_tag(self) -> None:
        covered = {"legacy-src": {"v9.9.9"}}
        tags = {"legacy-src": "v9.9.9"}
        # Bundle files but no manifest: uncovered, named as such.
        missing = update_patch_bundle_cache.find_uncovered_sources(
            ["legacy-src"], covered, tags, {}
        )
        self.assertEqual(
            missing,
            [{"source": "legacy-src", "tag": "v9.9.9", "reason": "no-manifest"}],
        )
        # With the manifest present the same tag is covered.
        missing = update_patch_bundle_cache.find_uncovered_sources(
            ["legacy-src"], covered, tags, {"legacy-src": {"v9.9.9"}}
        )
        self.assertEqual(missing, [])
        # No bundle at all is a different reason, not a manifest one.
        missing = update_patch_bundle_cache.find_uncovered_sources(
            ["legacy-src"], {}, tags, {}
        )
        self.assertEqual(missing[0]["reason"], "no-bundle")

    def test_gate_reports_manifest_less_tag_uncovered_by_name(self) -> None:
        # The legacy backfill cannot download the cached bytes, so the
        # tag stays manifest-less and the gate must fail naming it.
        with tempfile.TemporaryDirectory() as tmp:
            result, failures, uploads, assets, _ = self._run_main(Path(tmp), None)
            self.assertEqual(result, 1)
            payload = json.loads(failures.read_text(encoding="utf-8"))
            self.assertEqual(
                payload["missing_sources"],
                [{"source": "legacy-src", "tag": "v9.9.9", "reason": "no-manifest"}],
            )
            self.assertEqual(uploads, {})
            for asset in assets:
                asset.delete_asset.assert_not_called()

    def test_legacy_backfill_heals_manifest_less_tag_as_first_run_trust(self) -> None:
        bundle_name = patch_bundle_cache.make_asset_name(
            "legacy-src", "v9.9.9", "patches.mpp"
        )
        cli_name = patch_bundle_cache.make_asset_name(
            "legacy-src", "v9.9.9", "legacy-cli.jar"
        )
        bundle_bytes = b"legacy bundle bytes, only copy in the draft"
        cli_bytes = b"legacy cli bytes"
        with tempfile.TemporaryDirectory() as tmp:
            result, failures, uploads, _assets, _ = self._run_main(
                Path(tmp),
                {bundle_name: bundle_bytes, cli_name: cli_bytes},
            )
            self.assertEqual(result, 0)
            self.assertFalse(failures.exists())
            manifest_name = patch_bundle_cache.make_asset_name(
                "legacy-src", "v9.9.9", patch_bundle_cache.MANIFEST_FILENAME
            )
            self.assertEqual(sorted(uploads), [manifest_name])
            manifest = json.loads(uploads[manifest_name].decode("utf-8"))
            self.assertEqual(manifest["source"], "legacy-src")
            self.assertEqual(manifest["tag"], "v9.9.9")
            # The manifest is explicitly marked first-run trust: the
            # draft bytes are the only copy, verified against nothing.
            self.assertIs(manifest.get("first_run_trust"), True)
            # …and its hashes assert exactly the downloaded cached bytes.
            self.assertEqual(
                {
                    entry["file"]: entry["sha256"]
                    for entry in manifest["files"]
                },
                {
                    "legacy-cli.jar": hashlib.sha256(cli_bytes).hexdigest(),
                    "patches.mpp": hashlib.sha256(bundle_bytes).hexdigest(),
                },
            )
            self.assertEqual(
                {
                    entry["file"]: entry["size"]
                    for entry in manifest["files"]
                },
                {"legacy-cli.jar": len(cli_bytes), "patches.mpp": len(bundle_bytes)},
            )

    def test_legacy_backfill_skips_tag_when_a_download_fails(self) -> None:
        # A partial download must never produce a manifest describing a
        # subset — restore would refuse it as incomplete, and the gate
        # must still report the tag uncovered.
        bundle_name = patch_bundle_cache.make_asset_name(
            "legacy-src", "v9.9.9", "patches.mpp"
        )
        with tempfile.TemporaryDirectory() as tmp:
            result, failures, uploads, _, _ = self._run_main(
                Path(tmp), {bundle_name: b"only the bundle downloads"}
            )
            self.assertEqual(result, 1)
            self.assertEqual(uploads, {})
            payload = json.loads(failures.read_text(encoding="utf-8"))
            self.assertEqual(
                [entry["reason"] for entry in payload["missing_sources"]],
                ["no-manifest"],
            )

    def test_normal_path_manifest_is_not_first_run_trust(self) -> None:
        # M6 is not weakened: a manifest for files uploaded this run
        # (local bytes exist) carries no first-run-trust marking, and
        # the legacy downloader is never invoked for it.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools_dir = root / "tools"
            source_dir = tools_dir / "legacy-src"
            source_dir.mkdir(parents=True)
            (source_dir / "patches.mpp").write_bytes(
                _zip_bytes({"patches.txt": b"fresh local bytes"})
            )
            patch_config = root / "my-patch-config.json"
            patch_config.write_text(
                json.dumps({"patch_list": self._PATCH_LIST}), encoding="utf-8"
            )
            fake_release = mock.Mock()
            fake_release.get_assets.return_value = []
            fake_release.tag_name = patch_bundle_cache.CACHE_TAG
            fake_repo = mock.Mock()
            fake_repo.get_releases.return_value = [fake_release]
            fake_gh = mock.Mock()
            fake_gh.get_repo.return_value = fake_repo
            uploads: dict[str, bytes] = {}

            def fake_upload(release, path, name):
                uploads[name] = Path(path).read_bytes()
                return True

            failures = root / "cache-population-failures.json"
            with (
                mock.patch.object(update_patch_bundle_cache, "TOOLS_DIR", tools_dir),
                mock.patch.object(update_patch_bundle_cache, "_get_github", return_value=fake_gh),
                mock.patch.object(
                    update_patch_bundle_cache, "upload_with_retry", side_effect=fake_upload
                ),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "configured_sources",
                    return_value=["legacy-src"],
                ),
                mock.patch.object(
                    update_patch_bundle_cache, "_read_last_tags", return_value={}
                ),
                mock.patch.object(update_patch_bundle_cache, "FAILURES_FILE", failures),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "TOOL_FAILURES_FILE",
                    root / "tool-download-failures.json",
                ),
                mock.patch.object(
                    update_patch_bundle_cache, "PATCH_CONFIG_FILE", patch_config
                ),
                mock.patch.object(
                    update_patch_bundle_cache, "_download_asset_bytes"
                ) as fake_download,
                mock.patch.dict(
                    "os.environ",
                    {
                        "GITHUB_TOKEN": "test_token",
                        "GITHUB_REPOSITORY": "owner/repo",
                        "SOURCE_TAGS_JSON": json.dumps({"legacy-src": "v9.9.9"}),
                        "UPDATED_APPS": "some-app",
                    },
                    clear=False,
                ),
            ):
                result = update_patch_bundle_cache.main()
            self.assertEqual(result, 0)
            fake_download.assert_not_called()
            manifest_name = patch_bundle_cache.make_asset_name(
                "legacy-src", "v9.9.9", patch_bundle_cache.MANIFEST_FILENAME
            )
            manifest = json.loads(uploads[manifest_name].decode("utf-8"))
            self.assertNotIn("first_run_trust", manifest)
            self.assertEqual(
                manifest["files"][0]["sha256"],
                hashlib.sha256(
                    _zip_bytes({"patches.txt": b"fresh local bytes"})
                ).hexdigest(),
            )

    def test_restore_still_refuses_manifest_less_bundle(self) -> None:
        # Leg (a) is untouched: a manifest-less bundle is never
        # installed, even though the gate now heals it elsewhere.
        remote = {
            patch_bundle_cache.make_asset_name(
                "legacy-src", "v9.9.9", "patches.mpp"
            ): b"legacy bundle bytes",
        }
        gh = _FakeGhReleaseDownload(remote)
        with tempfile.TemporaryDirectory() as tmp:
            dest_dir = Path(tmp)
            with mock.patch("subprocess.run", gh):
                restored = patch_bundle_cache.restore_cached_bundle(
                    "legacy-src", dest_dir, repository="owner/repo", token="t"
                )
            self.assertEqual(restored, [])
            self.assertFalse((dest_dir / "patches.mpp").exists())


class ContentManifestDedupTests(unittest.TestCase):
    """Dual-read content dedup (2026-12-26): logical -> digest ->
    canonical asset, legacy name fallback, refcount prune guard."""

    def _remote(self, *, legacy_jar=True, canonical=None, entry_sha=None,
                content_raw=None):
        jar = _zip_bytes({"cli.txt": b"shared cli jar"})
        patches = _zip_bytes({"patches.txt": b"beta patches"})
        remote = _remote_with_manifest(
            "beta", "v1", {"patches.mpp": patches, "cli.jar": jar}
        )
        beta_jar = patch_bundle_cache.make_asset_name("beta", "v1", "cli.jar")
        alpha_jar = patch_bundle_cache.make_asset_name("alpha", "v1", "cli.jar")
        if not legacy_jar:
            del remote[beta_jar]
        remote[alpha_jar] = jar if canonical is None else canonical
        if content_raw is None:
            manifest = patch_bundle_cache.build_content_manifest([
                {
                    "logical": beta_jar,
                    "sha256": entry_sha or hashlib.sha256(jar).hexdigest(),
                    "size": len(jar),
                    "candidates": [alpha_jar],
                },
                {
                    "logical": patch_bundle_cache.make_asset_name(
                        "beta", "v1", "patches.mpp"
                    ),
                    "sha256": hashlib.sha256(patches).hexdigest(),
                    "size": len(patches),
                    "candidates": [
                        patch_bundle_cache.make_asset_name(
                            "beta", "v1", "patches.mpp"
                        )
                    ],
                },
            ])
            content_raw = json.dumps(manifest).encode("utf-8")
        remote[patch_bundle_cache.CONTENT_MANIFEST_FILENAME] = content_raw
        return remote, jar, alpha_jar

    def _restore(self, remote):
        gh = _FakeGhReleaseDownload(remote)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        dest_dir = Path(tmp.name)
        with mock.patch("subprocess.run", gh):
            restored = patch_bundle_cache.restore_cached_bundle(
                "beta", dest_dir, repository="owner/repo", token="test-token"
            )
        return restored, dest_dir, gh

    def test_restore_via_content_manifest_without_legacy_copy(self):
        remote, jar, alpha_jar = self._remote(legacy_jar=False)
        restored, dest_dir, gh = self._restore(remote)
        self.assertEqual(sorted(restored), ["cli.jar", "patches.mpp"])
        self.assertEqual((dest_dir / "cli.jar").read_bytes(), jar)
        patterns = [
            arg for cmd, _ in gh.calls for arg in cmd
        ]
        self.assertIn(alpha_jar, patterns)

    def test_corrupt_content_manifest_falls_back_to_legacy(self):
        remote, jar, _ = self._remote(content_raw=b"not json")
        restored, dest_dir, _gh = self._restore(remote)
        self.assertEqual(sorted(restored), ["cli.jar", "patches.mpp"])
        self.assertEqual((dest_dir / "cli.jar").read_bytes(), jar)

    def test_digest_mismatch_falls_back_to_legacy_no_wrong_bundle(self):
        remote, jar, alpha_jar = self._remote(entry_sha="0" * 64)
        restored, dest_dir, gh = self._restore(remote)
        self.assertEqual(sorted(restored), ["cli.jar", "patches.mpp"])
        self.assertEqual((dest_dir / "cli.jar").read_bytes(), jar)
        patterns = [arg for cmd, _ in gh.calls for arg in cmd]
        self.assertNotIn(alpha_jar, patterns)

    def test_wrong_canonical_bytes_fall_back_to_legacy(self):
        jar = _zip_bytes({"cli.txt": b"shared cli jar"})
        wrong = b"x" * len(jar)
        remote, _jar, _ = self._remote(canonical=wrong)
        restored, dest_dir, _gh = self._restore(remote)
        self.assertEqual(sorted(restored), ["cli.jar", "patches.mpp"])
        self.assertEqual((dest_dir / "cli.jar").read_bytes(), jar)

    def test_wrong_canonical_without_legacy_installs_nothing(self):
        jar = _zip_bytes({"cli.txt": b"shared cli jar"})
        remote, _jar, _ = self._remote(
            legacy_jar=False, canonical=b"x" * len(jar)
        )
        restored, dest_dir, _gh = self._restore(remote)
        self.assertEqual(restored, [])
        self.assertFalse((dest_dir / "cli.jar").exists())

    def test_parse_content_manifest_rejects_invalid_entry(self):
        remote, _jar, _ = self._remote()
        raw = remote[patch_bundle_cache.CONTENT_MANIFEST_FILENAME]
        entries = patch_bundle_cache.parse_content_manifest(raw)
        self.assertIsNotNone(entries)
        stats = patch_bundle_cache.content_manifest_stats(entries)
        self.assertEqual(stats["entries"], 2)
        bad = json.loads(raw)
        bad["entries"][next(iter(bad["entries"]))]["sha256"] = "nope"
        self.assertIsNone(
            patch_bundle_cache.parse_content_manifest(
                json.dumps(bad).encode("utf-8")
            )
        )

    def test_refcount_protection_blocks_all_prune_plans(self):
        remote, _jar, alpha_jar = self._remote()
        entries = patch_bundle_cache.parse_content_manifest(
            remote[patch_bundle_cache.CONTENT_MANIFEST_FILENAME]
        )
        protected = cache_policy.protected_content_assets(entries)
        self.assertEqual(protected, {alpha_jar})
        self.assertEqual(
            cache_policy.content_refcounts(entries)[alpha_jar], 1
        )
        asset = mock.Mock()
        asset.created_at = None
        asset.updated_at = None
        assets = {
            alpha_jar: asset,
            patch_bundle_cache.CONTENT_MANIFEST_FILENAME: asset,
            "stale--v0--old.mpp": asset,
        }
        doomed = update_patch_bundle_cache.plan_asset_cap_prune(
            assets, {"alpha": "v2"}, cap=1, protected=protected
        )
        self.assertNotIn(alpha_jar, doomed)
        self.assertNotIn(
            patch_bundle_cache.CONTENT_MANIFEST_FILENAME, doomed
        )
        intra = update_patch_bundle_cache.plan_intra_tag_prune(
            "alpha",
            [(alpha_jar, "v1", object())],
            "v1",
            set(),
            protected,
        )
        self.assertEqual(intra, [])

    def test_writer_skips_duplicate_upload_and_records_logical_key(self):
        jar = _zip_bytes({"cli.txt": b"shared cli jar"})
        alpha_patches = _zip_bytes({"patches.txt": b"alpha"})
        beta_patches = _zip_bytes({"patches.txt": b"beta"})
        with tempfile.TemporaryDirectory() as tmp:
            tools_dir = Path(tmp) / "tools"
            for source, patches in (
                ("alpha", alpha_patches),
                ("beta", beta_patches),
            ):
                source_dir = tools_dir / source
                source_dir.mkdir(parents=True)
                (source_dir / "patches.mpp").write_bytes(patches)
                (source_dir / "cli.jar").write_bytes(jar)

            def asset(source, filename, data):
                obj = mock.Mock()
                obj.name = patch_bundle_cache.make_asset_name(
                    source, "v1", filename
                )
                obj.size = len(data) if data else 1
                obj.state = "uploaded"
                obj.digest = (
                    "sha256:" + hashlib.sha256(data).hexdigest()
                    if data is not None
                    else None
                )
                obj.url = None
                obj.browser_download_url = None
                obj.delete_asset = mock.Mock()
                return obj

            existing = [
                asset("alpha", "patches.mpp", alpha_patches),
                asset("alpha", "cli.jar", jar),
                asset("alpha", "cache-manifest.json", None),
            ]
            fake_release = mock.Mock()
            fake_release.tag_name = patch_bundle_cache.CACHE_TAG
            fake_release.get_assets.return_value = existing
            fake_repo = mock.Mock()
            fake_repo.get_releases.return_value = [fake_release]
            fake_gh = mock.Mock()
            fake_gh.get_repo.return_value = fake_repo
            uploads = {}

            def fake_upload(release, path, asset_name):
                uploads[asset_name] = Path(path).read_bytes()
                return True

            with (
                mock.patch.object(
                    update_patch_bundle_cache, "TOOLS_DIR", tools_dir
                ),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "_get_github",
                    return_value=fake_gh,
                ),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "upload_with_retry",
                    side_effect=fake_upload,
                ),
                mock.patch.object(
                    update_patch_bundle_cache,
                    "configured_sources",
                    return_value=["alpha", "beta"],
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
                        "SOURCE_TAGS_JSON": json.dumps(
                            {"alpha": "v1", "beta": "v1"}
                        ),
                    },
                    clear=False,
                ),
            ):
                result = update_patch_bundle_cache.main()

            self.assertEqual(result, 0)
            beta_jar = patch_bundle_cache.make_asset_name(
                "beta", "v1", "cli.jar"
            )
            alpha_jar = patch_bundle_cache.make_asset_name(
                "alpha", "v1", "cli.jar"
            )
            # The duplicate jar bytes are not uploaded again; beta's
            # patches, beta's manifest, and the content manifest are.
            self.assertNotIn(beta_jar, uploads)
            self.assertIn(
                patch_bundle_cache.CONTENT_MANIFEST_FILENAME, uploads
            )
            entries = patch_bundle_cache.parse_content_manifest(
                uploads[patch_bundle_cache.CONTENT_MANIFEST_FILENAME]
            )
            self.assertEqual(entries[beta_jar]["asset"], alpha_jar)
            self.assertEqual(
                entries[beta_jar]["sha256"],
                hashlib.sha256(jar).hexdigest(),
            )
            for obj in existing:
                obj.delete_asset.assert_not_called()


if __name__ == "__main__":
    unittest.main()
