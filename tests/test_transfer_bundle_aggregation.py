"""LEG-02: per-target transfer-asset aggregation.

The per-run draft is the transfer hub and GitHub caps a release at
1,000 assets; at 12 assets per target a 90-target run projected
1,087 and the guard refused to start.  Small per-leg payloads now
travel in tar bundles (4 assets per target: leg-meta bundle, base
APK, build-status bundle, patched APK; the pre-leg-meta 6-asset
shape -- download-meta, base APK, base-meta, vt-report,
build-status, patched APK -- remains collectable for drafts
created before the merge).  These tests pin the bundle round-trip
and integrity checks, collect's transparent unpacking behind the
existing interface (including selective and details collects
staying selective), legacy/mixed-draft compatibility, and the
guard math.
"""

from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import draft_release, generate_release_tag

APP = "myapp"
SOURCE = "mysrc"
TAG = "2026-test"
REPO = "owner/repo"


def _write(root: Path, name: str, data: bytes) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _bundle_bytes(root, bundle, entries):
    """Create a real bundle from (kind, filename, bytes) entries."""
    paths = [
        (kind, _write(root / bundle / kind, filename, data))
        for kind, filename, data in entries
    ]
    destination = root / f"{bundle}.out"
    draft_release.create_transfer_bundle(bundle, paths, destination)
    return destination.read_bytes()


def _legacy_six_asset_draft_contents(root: Path) -> dict[str, bytes]:
    """Pre-leg-meta shape: exactly 6 assets (compatibility only)."""
    return {
        draft_release.bundle_asset_name(
            APP, SOURCE, draft_release.BUNDLE_DOWNLOAD_META
        ): _bundle_bytes(root, draft_release.BUNDLE_DOWNLOAD_META, [
            (draft_release.KIND_DOWNLOAD_STATUS,
             f"{APP}-{SOURCE}-download.txt", b"status=success\n"),
            (draft_release.KIND_PROVIDER_OUTCOMES,
             f"{APP}-{SOURCE}.json", b'{"provider": "x"}\n'),
        ]),
        draft_release.transfer_asset_name(
            draft_release.KIND_BASE_INPUT, APP, SOURCE,
            f"{APP}-arm64-v8a-{SOURCE}-v1.apk",
        ): b"base-apk-bytes",
        draft_release.bundle_asset_name(
            APP, SOURCE, draft_release.BUNDLE_BASE_META
        ): _bundle_bytes(root, draft_release.BUNDLE_BASE_META, [
            (draft_release.KIND_BASE_INPUT, "manifest.json",
             b'{"app": "myapp"}\n'),
            (draft_release.KIND_BASE_INPUT, "origin.json",
             b'{"origin": "test"}\n'),
            (draft_release.KIND_APK_SOURCES, "apk-sources.json",
             json.dumps([{
                 "app_name": APP, "patch_source": SOURCE,
                 "filename": f"{APP}-arm64-v8a-{SOURCE}-v1.apk",
             }]).encode()),
        ]),
        draft_release.bundle_asset_name(
            APP, SOURCE, draft_release.BUNDLE_VT_REPORT
        ): _bundle_bytes(root, draft_release.BUNDLE_VT_REPORT, [
            (draft_release.KIND_VT_REPORT,
             "virustotal_base_results.json", b'{"results": []}\n'),
            (draft_release.KIND_VT_REPORT,
             "virustotal_base_results.md", b"# vt\n"),
        ]),
        draft_release.bundle_asset_name(
            APP, SOURCE, draft_release.BUNDLE_BUILD_STATUS
        ): _bundle_bytes(root, draft_release.BUNDLE_BUILD_STATUS, [
            (draft_release.KIND_BUILD_STATUS, f"{APP}-{SOURCE}-build.txt",
             f"status=success\napk={APP}-patched.apk\n".encode()),
            (draft_release.KIND_BUILD_STATUS, f"{APP}-{SOURCE}.json",
             json.dumps({
                 "app_name": APP, "source": SOURCE,
                 "output_apks": [f"{APP}-patched.apk"],
             }).encode()),
        ]),
        f"{APP}-patched.apk": b"patched-apk-bytes",
    }


def _full_draft_contents(root: Path) -> dict[str, bytes]:
    """One target's complete current draft: exactly 4 assets.

    leg-meta bundle + base APK + build-status bundle + patched
    APK (PDCA P-68: the primary fixture is the current shape;
    the 6-asset shape above is legacy compatibility only).
    """
    return {
        draft_release.bundle_asset_name(
            APP, SOURCE, draft_release.BUNDLE_LEG_META
        ): _bundle_bytes(root, draft_release.BUNDLE_LEG_META, [
            (draft_release.KIND_DOWNLOAD_STATUS,
             f"{APP}-{SOURCE}-download.txt",
             f"app={APP}\nsource={SOURCE}\nstatus=success\n".encode()),
            (draft_release.KIND_PROVIDER_OUTCOMES,
             f"{APP}-{SOURCE}.json", b'{"provider": "x"}\n'),
            (draft_release.KIND_BASE_INPUT, "manifest.json",
             b'{"app": "myapp"}\n'),
            (draft_release.KIND_BASE_INPUT, "origin.json",
             b'{"origin": "test"}\n'),
            (draft_release.KIND_APK_SOURCES, "apk-sources.json",
             json.dumps([{
                 "app_name": APP, "patch_source": SOURCE,
                 "filename": f"{APP}-arm64-v8a-{SOURCE}-v1.apk",
             }]).encode()),
            (draft_release.KIND_VT_REPORT,
             "virustotal_base_results.json", b'{"results": []}\n'),
            (draft_release.KIND_VT_REPORT,
             "virustotal_base_results.md", b"# vt\n"),
        ]),
        draft_release.transfer_asset_name(
            draft_release.KIND_BASE_INPUT, APP, SOURCE,
            f"{APP}-arm64-v8a-{SOURCE}-v1.apk",
        ): b"base-apk-bytes",
        draft_release.bundle_asset_name(
            APP, SOURCE, draft_release.BUNDLE_BUILD_STATUS
        ): _bundle_bytes(root, draft_release.BUNDLE_BUILD_STATUS, [
            (draft_release.KIND_BUILD_STATUS, f"{APP}-{SOURCE}-build.txt",
             f"status=success\napk={APP}-patched.apk\n".encode()),
            (draft_release.KIND_BUILD_STATUS, f"{APP}-{SOURCE}.json",
             json.dumps({
                 "app_name": APP, "source": SOURCE,
                 "status": "success",
                 "output_apks": [f"{APP}-patched.apk"],
             }).encode()),
        ]),
        f"{APP}-patched.apk": b"patched-apk-bytes",
    }


def _collect(root: Path, contents: dict[str, bytes], **kwargs):
    downloaded: list[str] = []

    def fake_download(_tag, _repo, name, destination):
        downloaded.append(name)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(contents[name])

    with mock.patch.object(
        draft_release, "list_asset_names", return_value=list(contents)
    ), mock.patch.object(
        draft_release, "release_info",
        return_value={"isDraft": True, "assets": []},
    ), mock.patch.object(
        draft_release, "download_asset", side_effect=fake_download
    ):
        collected = draft_release.collect_assets(TAG, REPO, root, **kwargs)
    return collected, downloaded


class BundleRoundTripTests(unittest.TestCase):
    def test_create_read_round_trip_all_bundles(self) -> None:
        cases = {
            draft_release.BUNDLE_DOWNLOAD_META: [
                (draft_release.KIND_DOWNLOAD_STATUS, "a-download.txt", b"ok"),
            ],
            draft_release.BUNDLE_BASE_META: [
                (draft_release.KIND_BASE_INPUT, "manifest.json", b"{}"),
                (draft_release.KIND_BASE_INPUT, "origin.json", b"{}"),
                (draft_release.KIND_APK_SOURCES, "apk-sources.json", b"[]"),
            ],
            draft_release.BUNDLE_VT_REPORT: [
                (draft_release.KIND_VT_REPORT, "r.json", b"{}"),
                (draft_release.KIND_VT_REPORT, "r.md", b"# r"),
            ],
            draft_release.BUNDLE_BUILD_STATUS: [
                (draft_release.KIND_BUILD_STATUS, "a-build.txt", b"ok"),
                (draft_release.KIND_BUILD_STATUS, "a.json", b"{}"),
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for bundle, entries in cases.items():
                with self.subTest(bundle=bundle):
                    data = _bundle_bytes(root, bundle, entries)
                    path = _write(root, f"read-{bundle}", data)
                    self.assertEqual(
                        draft_release.read_transfer_bundle(path, bundle),
                        entries,
                    )

    def test_corrupt_payload_digest_fails_loud(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = bytearray(_bundle_bytes(
                root, draft_release.BUNDLE_BUILD_STATUS,
                [(draft_release.KIND_BUILD_STATUS, "a-build.txt",
                  b"status=success")],
            ))
            index = data.index(b"status=success")
            data[index] = ord("X")
            path = _write(root, "tampered.tar", bytes(data))
            with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                draft_release.read_transfer_bundle(
                    path, draft_release.BUNDLE_BUILD_STATUS
                )

    def test_missing_manifest_and_garbage_fail_loud(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            garbage = _write(root, "garbage.tar", b"not a tar at all")
            with self.assertRaisesRegex(RuntimeError, "corrupt"):
                draft_release.read_transfer_bundle(
                    garbage, draft_release.BUNDLE_BUILD_STATUS
                )
            empty = _write(root, "empty.tar", b"")
            with self.assertRaisesRegex(RuntimeError, "no bytes"):
                draft_release.read_transfer_bundle(
                    empty, draft_release.BUNDLE_BUILD_STATUS
                )
            no_manifest = root / "no-manifest.tar"
            with tarfile.open(no_manifest, "w") as archive:
                payload = b"x"
                info = tarfile.TarInfo("payload/build-status/a.txt")
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            with self.assertRaisesRegex(RuntimeError, "manifest missing"):
                draft_release.read_transfer_bundle(
                    no_manifest, draft_release.BUNDLE_BUILD_STATUS
                )

    def test_shape_violations_fail_loud(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "required apk-sources"):
                _bundle_bytes(root, draft_release.BUNDLE_BASE_META, [
                    (draft_release.KIND_BASE_INPUT, "manifest.json", b"{}"),
                ])
            with self.assertRaisesRegex(RuntimeError, "may not carry"):
                _bundle_bytes(root, draft_release.BUNDLE_VT_REPORT, [
                    (draft_release.KIND_BUILD_STATUS, "a.txt", b"x"),
                ])
            with self.assertRaisesRegex(RuntimeError, "duplicate"):
                _bundle_bytes(root, draft_release.BUNDLE_VT_REPORT, [
                    (draft_release.KIND_VT_REPORT, "r.json", b"{}"),
                    (draft_release.KIND_VT_REPORT, "r.json", b"{}"),
                ])
            with self.assertRaisesRegex(
                RuntimeError, "Unknown transfer bundle"
            ):
                _bundle_bytes(root, "mystery.tar", [
                    (draft_release.KIND_VT_REPORT, "r.json", b"{}"),
                ])
            with self.assertRaisesRegex(RuntimeError, "does not exist"):
                draft_release.create_transfer_bundle(
                    draft_release.BUNDLE_BUILD_STATUS,
                    [(draft_release.KIND_BUILD_STATUS, root / "absent.txt")],
                    root / "out.tar",
                )

    def test_upload_transfer_bundle_is_one_asset(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            status = _write(root, f"{APP}-{SOURCE}-build.txt", b"ok")
            seen: dict[str, object] = {}

            def fake_upload(_tag, _repo, items):
                path, asset_name = items[0]
                seen["asset_name"] = asset_name
                seen["entries"] = draft_release.read_transfer_bundle(
                    path, draft_release.BUNDLE_BUILD_STATUS
                )
                return [asset_name]

            with mock.patch.object(
                draft_release, "upload_assets", side_effect=fake_upload
            ):
                name = draft_release.upload_transfer_bundle(
                    TAG, REPO, APP, SOURCE,
                    draft_release.BUNDLE_BUILD_STATUS,
                    [(draft_release.KIND_BUILD_STATUS, status)],
                )
            self.assertEqual(
                name,
                f"ci-transfer-bundle--{APP}--{SOURCE}--build-status.tar",
            )
            self.assertEqual(seen["asset_name"], name)
            self.assertEqual(
                seen["entries"],
                [(draft_release.KIND_BUILD_STATUS,
                  f"{APP}-{SOURCE}-build.txt", b"ok")],
            )

    def test_cli_upload_bundle_expands_globs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _write(root, "download-status/a-download.txt", b"ok")
            env = {"RELEASE_TAG": TAG, "GITHUB_REPOSITORY": REPO}
            with mock.patch.dict("os.environ", env), mock.patch.object(
                draft_release, "upload_transfer_bundle",
                return_value="asset",
            ) as upload:
                code = draft_release.main([
                    "upload-bundle", "--bundle", "download-meta.tar",
                    "--app", APP, "--source", SOURCE,
                    "--entry-glob",
                    f"download-status={root}/download-status/*.txt",
                    "--optional-entry-glob",
                    f"provider-outcomes={root}/provider-outcomes/*.json",
                ])
                self.assertEqual(code, 0)
                self.assertEqual(len(upload.call_args.args[5]), 1)
                # Excluded suffixes (the unbundled base APK) stay
                # out of the bundle; everything else in the
                # directory is carried, never silently dropped.
                _write(root, "base-apk-input/manifest.json", b"{}")
                _write(root, "base-apk-input/app.apks", b"apk")
                _write(root, "base-apk-input/notes.txt", b"n")
                code = draft_release.main([
                    "upload-bundle", "--bundle", "base-meta.tar",
                    "--app", APP, "--source", SOURCE,
                    "--entry-glob", f"base-input={root}/base-apk-input/*",
                    "--exclude-glob", "*.apk",
                    "--exclude-glob", "*.apks",
                ])
                self.assertEqual(code, 0)
                names = sorted(
                    path.name for _kind, path in upload.call_args.args[5]
                )
                self.assertEqual(names, ["manifest.json", "notes.txt"])
                code = draft_release.main([
                    "upload-bundle", "--bundle", "download-meta.tar",
                    "--app", APP, "--source", SOURCE,
                    "--entry-glob",
                    f"download-status={root}/absent/*.txt",
                ])
                self.assertEqual(code, 1)

    def test_plain_assets_ride_bundle_upload_under_plain_name(self) -> None:
        # Resume-from-draft fix: the patched APK keeps its final
        # release name (no ci-transfer- prefix) while the
        # build-status bundle lands in the same upload batch.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            status = _write(root, "build-status/app-build.txt", b"ok")
            apk = _write(root, "app-v1.apk", b"apk")
            seen: dict[str, object] = {}

            def fake_upload(_tag, _repo, items):
                seen["names"] = [name for _path, name in items]
                return seen["names"]

            with mock.patch.object(
                draft_release, "upload_assets", side_effect=fake_upload
            ):
                draft_release.upload_transfer_bundle(
                    TAG, REPO, APP, SOURCE,
                    draft_release.BUNDLE_BUILD_STATUS,
                    [(draft_release.KIND_BUILD_STATUS, status)],
                    plain_assets=[apk],
                )
            self.assertEqual(
                seen["names"],
                [
                    f"ci-transfer-bundle--{APP}--{SOURCE}"
                    "--build-status.tar",
                    "app-v1.apk",
                ],
            )
            # A plain asset masquerading as a transfer asset would
            # be deleted at publish; refuse it.
            bad = _write(root, "ci-transfer-bundle--x--y--z.apk", b"apk")
            with mock.patch.object(
                draft_release, "upload_assets", side_effect=fake_upload
            ), self.assertRaisesRegex(RuntimeError, "plain asset"):
                draft_release.upload_transfer_bundle(
                    TAG, REPO, APP, SOURCE,
                    draft_release.BUNDLE_BUILD_STATUS,
                    [(draft_release.KIND_BUILD_STATUS, status)],
                    plain_assets=[bad],
                )

    def test_cli_plain_asset_glob_required(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _write(root, "build-status/app-build.txt", b"ok")
            env = {"RELEASE_TAG": TAG, "GITHUB_REPOSITORY": REPO}
            with mock.patch.dict("os.environ", env), mock.patch.object(
                draft_release, "upload_transfer_bundle",
                return_value="asset",
            ) as upload:
                code = draft_release.main([
                    "upload-bundle", "--bundle", "build-status.tar",
                    "--app", APP, "--source", SOURCE,
                    "--entry-glob",
                    f"build-status={root}/build-status/*",
                    "--plain-asset-glob", f"{root}/*.apk",
                    "--plain-asset-glob-required",
                ])
                self.assertEqual(code, 1)
                upload.assert_not_called()
                _write(root, "app-v1.apk", b"apk")
                code = draft_release.main([
                    "upload-bundle", "--bundle", "build-status.tar",
                    "--app", APP, "--source", SOURCE,
                    "--entry-glob",
                    f"build-status={root}/build-status/*",
                    "--plain-asset-glob", f"{root}/*.apk",
                    "--plain-asset-glob-required",
                ])
                self.assertEqual(code, 0)
                self.assertEqual(
                    [p.name for p in upload.call_args.kwargs["plain_assets"]],
                    ["app-v1.apk"],
                )


class BundleCollectTests(unittest.TestCase):
    def test_full_collect_restores_layout_from_four_assets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = _full_draft_contents(root / "src")
            self.assertEqual(len(contents), 4)
            collected, downloaded = _collect(root / "out", contents)
            out = root / "out"
            self.assertEqual(sorted(downloaded), sorted(contents))
            self.assertTrue(
                (out / "all-apks" / f"apk-{APP}-{SOURCE}"
                 / f"{APP}-patched.apk").is_file()
            )
            self.assertTrue(
                (out / "all-apks" / f"apk-{APP}-{SOURCE}"
                 / "apk-sources.json").is_file()
            )
            self.assertFalse((out / "all-apks" / "unattributed").exists())
            self.assertTrue(
                (out / "build-results" / f"{APP}-{SOURCE}-build.txt").is_file()
            )
            self.assertTrue(
                (out / "build-results" / f"{APP}-{SOURCE}.json").is_file()
            )
            self.assertTrue(
                (out / "download-results"
                 / f"{APP}-{SOURCE}-download.txt").is_file()
            )
            self.assertTrue(
                (out / "failure-results"
                 / f"{APP}-{SOURCE}-download.txt").is_file()
            )
            self.assertTrue(
                (out / "provider-outcomes" / f"{APP}-{SOURCE}.json").is_file()
            )
            self.assertTrue(
                (out / "vt-chunks" / f"{APP}-{SOURCE}"
                 / "virustotal_base_results.json").is_file()
            )
            base_dir = (
                out / "base-input-artifacts" / f"base-input-{APP}-{SOURCE}"
            )
            self.assertTrue((base_dir / "manifest.json").is_file())
            self.assertTrue((base_dir / "origin.json").is_file())
            self.assertTrue(
                (base_dir / f"{APP}-arm64-v8a-{SOURCE}-v1.apk").is_file()
            )
            self.assertTrue(
                (out / "base-manifest-artifacts"
                 / f"base-input-{APP}-{SOURCE}" / "manifest.json").is_file()
            )
            self.assertTrue(
                (out / "base-apk-inputs" / f"base-input-{APP}-{SOURCE}"
                 / "manifest.json").is_file()
            )
            self.assertEqual(len(collected["apks"]), 1)
            self.assertEqual(len(collected["build-results"]), 2)
            self.assertEqual(len(collected["base-manifests"]), 1)

    def test_legacy_six_asset_draft_still_collects(self) -> None:
        # Drafts created before the leg-meta merge carry the
        # 6-asset shape; resume must still collect them.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = _legacy_six_asset_draft_contents(root / "src")
            self.assertEqual(len(contents), 6)
            collected, downloaded = _collect(root / "out", contents)
            self.assertEqual(sorted(downloaded), sorted(contents))
            self.assertEqual(len(collected["apks"]), 1)
            self.assertTrue(
                (root / "out" / "build-results"
                 / f"{APP}-{SOURCE}.json").is_file()
            )

    def test_selective_collects_stay_selective(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = _full_draft_contents(root / "src")
            leg_meta = draft_release.bundle_asset_name(
                APP, SOURCE, draft_release.BUNDLE_LEG_META
            )
            build_bundle = draft_release.bundle_asset_name(
                APP, SOURCE, draft_release.BUNDLE_BUILD_STATUS
            )
            _c, downloaded = _collect(
                root / "manifests", contents, only={"base-manifests"}
            )
            self.assertEqual(downloaded, [leg_meta])
            self.assertTrue(
                (root / "manifests" / "base-apk-inputs"
                 / f"base-input-{APP}-{SOURCE}" / "manifest.json").is_file()
            )
            _c, downloaded = _collect(
                root / "provider", contents, only={"provider-outcomes"}
            )
            self.assertEqual(downloaded, [leg_meta])
            _c, downloaded = _collect(
                root / "build", contents, only={"build-results"}
            )
            self.assertEqual(downloaded, [build_bundle])
            _c, downloaded = _collect(
                root / "pair", contents,
                only={"base-inputs", "download-results"},
                pair=(APP, SOURCE),
            )
            self.assertEqual(
                sorted(downloaded),
                sorted([
                    leg_meta,
                    draft_release.transfer_asset_name(
                        draft_release.KIND_BASE_INPUT, APP, SOURCE,
                        f"{APP}-arm64-v8a-{SOURCE}-v1.apk",
                    ),
                ]),
            )

    def test_details_layout_never_downloads_base_apk(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = _full_draft_contents(root / "src")
            _c, downloaded = _collect(
                root / "out", contents, layout="details"
            )
            base_apk = draft_release.transfer_asset_name(
                draft_release.KIND_BASE_INPUT, APP, SOURCE,
                f"{APP}-arm64-v8a-{SOURCE}-v1.apk",
            )
            self.assertNotIn(base_apk, downloaded)
            out = root / "out"
            self.assertTrue(
                (out / "details-input" / "base"
                 / f"base-input-{APP}-{SOURCE}" / "origin.json").is_file()
            )
            self.assertTrue(
                (out / "details-input" / "build"
                 / f"{APP}-{SOURCE}.json").is_file()
            )
            self.assertTrue(
                (out / "details-input" / "download"
                 / f"{APP}-{SOURCE}-download.txt").is_file()
            )

    def test_corrupt_or_unknown_bundle_quarantined(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = _full_draft_contents(root / "src")
            build_bundle = draft_release.bundle_asset_name(
                APP, SOURCE, draft_release.BUNDLE_BUILD_STATUS
            )
            contents[build_bundle] = b"corrupt"
            collected, _downloaded = _collect(
                root / "out", contents, only={"build-results"}
            )
            self.assertEqual(collected["build-results"], [])
            unknown = draft_release.bundle_asset_name(
                APP, SOURCE, "mystery.tar"
            )
            collected, _downloaded = _collect(
                root / "out2", {unknown: b"x"},
                only={"build-results"},
            )
            self.assertEqual(collected["build-results"], [])

    def test_mixed_legacy_and_bundle_draft(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = _full_draft_contents(root / "src")
            legacy = draft_release.transfer_asset_name(
                draft_release.KIND_DOWNLOAD_STATUS, APP, SOURCE,
                f"{APP}-{SOURCE}-download.txt",
            )
            identical = (
                f"app={APP}\nsource={SOURCE}\nstatus=success\n".encode()
            )
            contents[legacy] = identical
            _collect(root / "out", contents, only={"download-results"})
            self.assertEqual(
                (root / "out" / "download-results"
                 / f"{APP}-{SOURCE}-download.txt").read_bytes(),
                identical,
            )
            contents[legacy] = b"status=failure\n"
            # Conflicting copies quarantine the entry instead of
            # aborting the whole collect.
            _collect(root / "out2", contents, only={"download-results"})

    def test_finalization_strips_bundles(self) -> None:
        names = [
            draft_release.bundle_asset_name(
                APP, SOURCE, draft_release.BUNDLE_BUILD_STATUS
            ),
            draft_release.transfer_asset_name(
                draft_release.KIND_BASE_INPUT, APP, SOURCE, "base.apk"
            ),
            f"{APP}-patched.apk",
            "SHA256SUMS.txt",
        ]
        with mock.patch.object(
            draft_release, "list_asset_names", return_value=names
        ), mock.patch.object(
            draft_release, "delete_assets",
            side_effect=lambda _t, _r, doomed: doomed,
        ) as delete:
            removed = draft_release.remove_transfer_assets(TAG, REPO)
        self.assertEqual(sorted(removed), sorted(names[:2]))
        self.assertEqual(sorted(delete.call_args.args[2]), sorted(names[:2]))


class AggregationGuardTests(unittest.TestCase):
    def test_projection_at_ninety_targets_fits(self) -> None:
        # Exact coefficients are pinned once in
        # test_r2a_remediation (PDCA P-68); derive here.
        self.assertEqual(
            generate_release_tag.projected_asset_count([{}] * 90),
            90 * generate_release_tag.ASSETS_PER_TARGET_ESTIMATE
            + generate_release_tag.RUN_LEVEL_ASSET_ESTIMATE,
        )
        self.assertLess(
            generate_release_tag.projected_asset_count([{}] * 90),
            generate_release_tag.GITHUB_ASSET_LIMIT,
        )

    def test_workflow_producers_match_the_four_asset_design(self) -> None:
        workflow = Path(".github/workflows/build.yml").read_text(
            encoding="utf-8"
        )
        # One leg-meta bundle per download leg, with the base APK
        # riding the same upload invocation as an unbundled asset.
        self.assertEqual(workflow.count("--bundle leg-meta.tar"), 1)
        for bundle in ("download-meta.tar", "base-meta.tar", "vt-report.tar"):
            self.assertNotIn(f"--bundle {bundle}", workflow, bundle)
        self.assertIn("--asset-glob 'base-input=base-apk-input/*.apk'", workflow)
        for kind in (
            "download-status", "provider-outcomes", "base-manifest",
            "apk-sources", "vt-report", "build-status",
        ):
            self.assertNotIn(f"upload --kind {kind}", workflow, kind)
        # Hybrid handoff: build-status travels as a 1-day artifact
        # for same-run consumers AND, on successful legs, as a
        # draft bundle uploaded with the plain-name patched APK --
        # resume-from-draft has no artifacts and needs the draft
        # copy to attribute the APK (4 draft assets per target).
        self.assertEqual(workflow.count("--bundle build-status.tar"), 1)
        self.assertIn(
            "--entry-glob 'build-status=build-status/*'", workflow
        )
        self.assertIn("--plain-asset-glob '*.apk'", workflow)
        self.assertIn("leg-status-", workflow)


if __name__ == "__main__":
    unittest.main()
