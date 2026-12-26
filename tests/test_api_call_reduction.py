"""API-call reduction (2026-12-11): counter, caches, batching, budget.

The installation quota ran dry mid-run and legs died at draft
resolution/upload.  These tests pin the reduced call pattern with
a fake gh layer and the MORPHE_API_COUNT_FILE counter, including
a 92-leg fixture comparing the old per-step upload pattern with
the aggregated one.
"""

import contextlib
import io
import json
import math
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_dispatch_quota, dispatch_build, draft_release

TAG = "2026.12.11.9999"
REPO = "owner/repo"
ROOT = Path(__file__).resolve().parents[1]


def _clear_caches() -> None:
    draft_release._RELEASE_ID_CACHE.clear()
    draft_release._RELEASE_INFO_CACHE.clear()
    draft_release._ASSET_TABLE_CACHE.clear()
    draft_release._DRAFT_PROOF.clear()
    draft_release._KNOWN_DRAFT_RELEASES.clear()
    draft_release._asset_id_cache.clear()


class FakeGh:
    """In-memory gh: one draft release with a mutable asset set."""

    def __init__(self, assets: dict[str, bytes] | None = None) -> None:
        self.assets: dict[str, bytes] = dict(assets or {})
        self.calls: list[list[str]] = []
        self.next_id = 1000
        self.ids: dict[str, int] = {}
        for name in self.assets:
            self.ids[name] = self.next_id
            self.next_id += 1

    def _result(self, stdout: str = "", returncode: int = 0, stderr: str = ""):
        return subprocess.CompletedProcess(
            args=[], returncode=returncode, stdout=stdout, stderr=stderr
        )

    def run(self, command, check=True, timeout=300):
        self.calls.append(list(command))
        draft_release._count_api_call(command)
        args = command
        if args[1:3] == ["release", "upload"]:
            files = args[4:args.index("--repo")]
            for raw in files:
                path = Path(raw)
                self.assets[path.name] = path.read_bytes()
                if path.name not in self.ids:
                    self.ids[path.name] = self.next_id
                    self.next_id += 1
            return self._result()
        if args[1:3] == ["release", "delete-asset"]:
            self.assets.pop(args[4], None)
            return self._result()
        if args[1] == "api" and "-X" in args and "DELETE" in args:
            asset_id = int(args[-1].rsplit("/", 1)[1])
            for name, known in list(self.ids.items()):
                if known == asset_id:
                    self.assets.pop(name, None)
            return self._result()
        if args[1:3] == ["release", "create"]:
            return self._result()
        raise AssertionError(f"unexpected gh call: {command}")

    def run_readonly(self, command, timeout=300):
        self.calls.append(list(command))
        draft_release._count_api_call(command)
        args = command
        joined = " ".join(args)
        if args[1:3] == ["release", "view"]:
            # Drafts 404 by tag, as on GitHub.
            return self._result(returncode=1, stderr="release not found")
        if "/releases/tags/" in joined:
            return self._result(returncode=1, stderr="Not Found")
        if "/releases?per_page=100" in joined:
            return self._result(
                json.dumps({"id": 42, "tag_name": TAG, "draft": True}) + "\n"
            )
        if joined.endswith(f"repos/{REPO}/releases/42"):
            payload = {
                "draft": True,
                "tag_name": TAG,
                "body": f"{draft_release.DRAFT_OWNER_MARKER} 1",
                "assets": [
                    {"name": name, "size": len(data),
                     "created_at": "", "state": "uploaded"}
                    for name, data in sorted(self.assets.items())
                ],
            }
            return self._result(json.dumps(payload))
        if "/assets?per_page=100" in joined:
            lines = []
            for name in sorted(self.assets):
                lines.append(
                    f"{self.ids[name]}\t{name}\tsha256:{'a' * 64}"
                    f"\tuploaded\t{len(self.assets[name])}"
                )
            return self._result("\n".join(lines) + ("\n" if lines else ""))
        raise AssertionError(f"unexpected gh call: {command}")

    def patch(self):
        return mock.patch.multiple(
            draft_release,
            run=self.run,
            run_readonly=self.run_readonly,
        )


class ApiReductionTests(unittest.TestCase):
    def setUp(self) -> None:
        _clear_caches()
        self.addCleanup(_clear_caches)

    def test_counter_records_site_and_op(self) -> None:
        gh = FakeGh()
        with tempfile.TemporaryDirectory() as directory:
            count_file = Path(directory) / "count.jsonl"
            target = Path(directory) / "a.txt"
            target.write_text("a")
            with mock.patch.dict(
                os.environ, {"MORPHE_API_COUNT_FILE": str(count_file)}
            ), gh.patch():
                draft_release.upload_assets(TAG, REPO, [(target, None)])
            records = [
                json.loads(line)
                for line in count_file.read_text().splitlines()
            ]
        ops = [r["op"] for r in records]
        self.assertIn("release upload", ops)
        upload = next(r for r in records if r["op"] == "release upload")
        self.assertEqual(upload["files"], 1)
        self.assertTrue(all(r["site"] for r in records))

    def test_release_info_cached_and_fresh_bypasses(self) -> None:
        gh = FakeGh({"a.apk": b"x"})
        with gh.patch():
            draft_release.release_info(TAG, REPO)
            calls = len(gh.calls)
            draft_release.release_info(TAG, REPO)
            self.assertEqual(len(gh.calls), calls)  # cache hit
            draft_release.release_info(TAG, REPO, fresh=True)
            self.assertGreater(len(gh.calls), calls)

    def test_second_upload_skips_release_info(self) -> None:
        gh = FakeGh()
        with tempfile.TemporaryDirectory() as directory:
            a = Path(directory) / "a.txt"
            b = Path(directory) / "b.txt"
            a.write_text("a")
            b.write_text("b")
            with gh.patch():
                draft_release.upload_asset(TAG, REPO, a)
                calls = len(gh.calls)
                draft_release.upload_asset(TAG, REPO, b)
                # Draft proof retained: only the upload itself.
                self.assertEqual(len(gh.calls), calls + 1)

    def test_batch_upload_one_invocation_with_renames(self) -> None:
        gh = FakeGh()
        with tempfile.TemporaryDirectory() as directory:
            a = Path(directory) / "a.txt"
            b = Path(directory) / "b.txt"
            a.write_text("a")
            b.write_text("b")
            with gh.patch():
                names = draft_release.upload_assets(
                    TAG, REPO, [(a, "renamed-a.txt"), (b, None)]
                )
        uploads = [c for c in gh.calls if c[1:3] == ["release", "upload"]]
        self.assertEqual(len(uploads), 1)
        self.assertEqual(names, ["renamed-a.txt", "b.txt"])
        self.assertEqual(sorted(gh.assets), ["b.txt", "renamed-a.txt"])

    def test_leg_meta_bundle_round_trip_and_shape(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entries = []
            for kind, name in (
                (draft_release.KIND_DOWNLOAD_STATUS, "app-src.txt"),
                (draft_release.KIND_BASE_INPUT, "manifest.json"),
                (draft_release.KIND_BASE_INPUT, "origin.json"),
                (draft_release.KIND_APK_SOURCES, "apk-sources.json"),
                (draft_release.KIND_VT_REPORT, "vt.json"),
            ):
                path = root / name
                path.write_text(name)
                entries.append((kind, path))
            bundle = root / draft_release.BUNDLE_LEG_META
            draft_release.create_transfer_bundle(
                draft_release.BUNDLE_LEG_META, entries, bundle
            )
            read = draft_release.read_transfer_bundle(
                bundle, draft_release.BUNDLE_LEG_META
            )
            self.assertEqual(len(read), 5)
            # Partial base payload fails loudly.
            partial = [e for e in entries if e[1].name != "manifest.json"]
            with self.assertRaises(RuntimeError):
                draft_release.create_transfer_bundle(
                    draft_release.BUNDLE_LEG_META, partial,
                    root / "partial.tar",
                )

    def test_delete_assets_one_listing_rest_deletes(self) -> None:
        gh = FakeGh({f"asset-{i}.txt": b"x" for i in range(5)})
        with gh.patch():
            removed = draft_release.delete_assets(
                TAG, REPO, [f"asset-{i}.txt" for i in range(5)],
                min_interval=0, chunk_pause=0,
            )
        self.assertEqual(len(removed), 5)
        self.assertEqual(gh.assets, {})
        listings = [c for c in gh.calls if "/assets?per_page=100" in " ".join(c)]
        deletes = [c for c in gh.calls if "DELETE" in c]
        self.assertEqual(len(listings), 1)
        self.assertEqual(len(deletes), 5)
        self.assertFalse(
            any(c[1:3] == ["release", "delete-asset"] for c in gh.calls)
        )

    def test_list_asset_records_one_paginated_walk(self) -> None:
        gh = FakeGh({"a.apk": b"x", "b.apk": b"y"})
        with gh.patch():
            records = draft_release.list_asset_records(TAG, REPO)
        self.assertEqual([name for name, _ in records], ["a.apk", "b.apk"])
        listings = [c for c in gh.calls if "/assets?per_page=100" in " ".join(c)]
        self.assertEqual(len(listings), 1)

    def test_budget_estimate_and_defer(self) -> None:
        estimate = check_dispatch_quota.estimate_run_calls(92)
        # PDCA P-15: the model now includes the previously
        # uncounted surfaces (cache listing/hits, patch-bundle
        # restore, upstream checks) and the 4-assets-per-leg
        # draft shape; reaudit2 added the cache-update jobs and
        # tripwire polls: 2,856 modeled calls for 92 legs.  The
        # old ~1,400 figure excluded the cache listing alone.
        self.assertGreater(estimate, 2700)
        # +28 sources on 2026-12-26 raised the modeled fixed
        # surfaces; estimate_run_calls(92) is now 3,004.
        self.assertLess(estimate, 3100)
        self.assertEqual(
            check_dispatch_quota.main(
                ["--legs", "92", "--remaining", "5000", "--limit", "5000"]
            ),
            0,
        )
        self.assertEqual(
            check_dispatch_quota.main(
                ["--legs", "92", "--remaining", "100", "--limit", "5000"]
            ),
            3,
        )
        # Small runs keep the old 500 floor.
        self.assertEqual(
            check_dispatch_quota.required_headroom(1, 5000), 500
        )
        # The --legs default is the full run; a stale default
        # silently under-budgets a manual full dispatch
        # (2026-12-26: default stayed 95 after the full run
        # grew to 141).
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(
                check_dispatch_quota.main(
                    ["--remaining", "5000", "--limit", "5000"]
                ),
                0,
            )
        self.assertIn(
            f"{dispatch_build.FULL_RUN_LEGS} leg(s)", out.getvalue()
        )

    def test_workflow_download_leg_single_upload_and_archive_gate(self) -> None:
        workflow = (ROOT / ".github/workflows/build.yml").read_text()
        self.assertEqual(workflow.count("--bundle leg-meta.tar"), 1)
        self.assertNotIn("--bundle download-meta.tar", workflow)
        self.assertNotIn("--bundle base-meta.tar", workflow)
        self.assertNotIn("--bundle vt-report.tar", workflow)
        self.assertEqual(
            workflow.count("job.status != 'success'"), 2
        )
        operations = (ROOT / ".github/workflows/operations.yml").read_text()
        self.assertIn("check_dispatch_quota.py", operations)

    def test_operations_dispatch_leg_estimate_parses_comma_apps(self) -> None:
        # Regression (2026-12-12 scheduled run 48859874933): the leg
        # estimate json.loads-ed the comma-joined UPDATED_APPS
        # ("claude,tasker") and crashed before dispatching any build.
        operations = (ROOT / ".github/workflows/operations.yml").read_text()
        legs_lines = [
            line.strip()
            for line in operations.splitlines()
            if line.strip().startswith("legs=$(python3 -c")
        ]
        self.assertEqual(len(legs_lines), 1)
        # Full-run budget must track the real matrix size; deriving
        # it from FULL_RUN_LEGS makes a stale workflow constant fail
        # here instead of silently under-budgeting (2026-12-26:
        # Gboard legs took the full run 92 -> 95).
        full = str(dispatch_build.FULL_RUN_LEGS)
        build = (ROOT / ".github/workflows/build.yml").read_text()
        self.assertIn(f"print({full} if", build)
        cases = [
            # (UPDATED_APPS, UPDATED_SOURCES, expected legs)
            ("claude,tasker", "", "2"),
            ("claude", "", "1"),
            ("claude, tasker,", "", "2"),
            ("", "", full),
            # A source update expands to an unknown leg count here,
            # so it is budgeted as a full run even with APK updates.
            ("claude,tasker", "ajstrick81,rimixyz", full),
            ("", "ajstrick81", full),
        ]
        for apps, sources, expected in cases:
            with self.subTest(apps=apps, sources=sources):
                result = subprocess.run(
                    ["bash", "-c", legs_lines[0] + '; printf %s "$legs"'],
                    env={
                        **os.environ,
                        "UPDATED_APPS": apps,
                        "UPDATED_SOURCES": sources,
                    },
                    check=True, text=True, capture_output=True,
                )
                self.assertEqual(result.stdout, expected)


class NinetyTwoLegFixtureTests(unittest.TestCase):
    """92-leg call counts: old pattern vs aggregated pattern.

    Each leg is simulated as fresh processes (caches cleared per
    upload step, as separate workflow steps were).  Counts are gh
    invocations; paginated listings are expanded to pages for the
    tail estimate.
    """

    def setUp(self) -> None:
        _clear_caches()
        self.addCleanup(_clear_caches)

    def _leg_files(self, root: Path) -> dict[str, Path]:
        files = {}
        for name in (
            "status.txt", "manifest.json", "origin.json",
            "apk-sources.json", "vt.json", "base.apk",
            "log.tar.gz", "report.tar.gz",
        ):
            path = root / name
            path.write_bytes(b"x" * 16)
            files[name] = path
        return files

    def test_download_leg_before_after(self) -> None:
        legs = 92
        with tempfile.TemporaryDirectory() as directory:
            files = self._leg_files(Path(directory))
            # BEFORE: download-meta, base APK, base-meta, vt-report
            # as separate processes + archive ensure + 2 uploads.
            gh = FakeGh()
            with gh.patch():
                for _ in range(legs):
                    for bundle, entries in (
                        (draft_release.BUNDLE_DOWNLOAD_META,
                         [(draft_release.KIND_DOWNLOAD_STATUS, files["status.txt"])]),
                        (draft_release.BUNDLE_BASE_META,
                         [(draft_release.KIND_BASE_INPUT, files["manifest.json"]),
                          (draft_release.KIND_APK_SOURCES, files["apk-sources.json"])]),
                        (draft_release.BUNDLE_VT_REPORT,
                         [(draft_release.KIND_VT_REPORT, files["vt.json"])]),
                    ):
                        _clear_caches()
                        draft_release.upload_transfer_bundle(
                            TAG, REPO, "app", "src", bundle, entries
                        )
                    _clear_caches()
                    draft_release.upload_asset(
                        TAG, REPO, files["base.apk"],
                        asset_name="ci-transfer-base-input--app--src--base.apk",
                    )
                    _clear_caches()
                    draft_release.ensure_draft(TAG, REPO, title="archive")
                    draft_release.upload_asset(TAG, REPO, files["log.tar.gz"])
                    draft_release.upload_asset(TAG, REPO, files["report.tar.gz"])
            before = len(gh.calls)

            # AFTER: one leg-meta bundle + base APK in one
            # invocation; success legs skip the archive.
            gh = FakeGh()
            with gh.patch():
                for _ in range(legs):
                    _clear_caches()
                    draft_release.upload_transfer_bundle(
                        TAG, REPO, "app", "src",
                        draft_release.BUNDLE_LEG_META,
                        [
                            (draft_release.KIND_DOWNLOAD_STATUS, files["status.txt"]),
                            (draft_release.KIND_BASE_INPUT, files["manifest.json"]),
                            (draft_release.KIND_BASE_INPUT, files["origin.json"]),
                            (draft_release.KIND_APK_SOURCES, files["apk-sources.json"]),
                            (draft_release.KIND_VT_REPORT, files["vt.json"]),
                        ],
                        extra_assets=[
                            (draft_release.KIND_BASE_INPUT, files["base.apk"])
                        ],
                    )
            after = len(gh.calls)
        print(f"download legs x{legs}: before={before} after={after}")
        self.assertLess(after * 3, before)

    def test_collect_publish_tail_counts(self) -> None:
        legs = 92
        # AFTER tail: leg-meta + patched APK per leg on the draft.
        assets = {}
        for i in range(legs):
            assets[f"ci-transfer-bundle--app{i}--src--leg-meta.tar"] = b"x"
            assets[f"app{i}.apk"] = b"x"
        gh = FakeGh(assets)
        with gh.patch():
            names = draft_release.list_asset_names(TAG, REPO)
            records = draft_release.list_asset_records(TAG, REPO)
            transfer = [n for n in names if n.startswith("ci-transfer-")]
            draft_release.delete_assets(
                TAG, REPO, transfer, min_interval=0, chunk_pause=0,
                workers=8,
            )
        listings = [c for c in gh.calls if "/assets?per_page=100" in " ".join(c)]
        deletes = [c for c in gh.calls if "DELETE" in c]
        pages = math.ceil(len(assets) / 100)
        print(
            f"tail: assets={len(assets)} pages/listing={pages} "
            f"listings={len(listings)} deletes={len(deletes)} "
            f"records={len(records)}"
        )
        self.assertEqual(len(deletes), legs)
        # list + records + delete share the cached table: one walk.
        self.assertEqual(len(listings), 1)


if __name__ == "__main__":
    unittest.main()
