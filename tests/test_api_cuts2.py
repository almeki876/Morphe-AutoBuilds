"""API cuts round 2 (2026-12-11): seeded draft id, leg-meta
artifacts, early-stop listing, shared asset-table snapshot,
counter aggregation.

Design target context: fewer API interactions so the installation
quota is never hit.  The base-APK transport question is explicitly
out of scope here; leg-meta keeps its draft copy so
resume-from-draft stays intact, and same-run consumers restore
from the artifact with a draft-collect fallback on any gap.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import api_count_report, collect_leg_artifacts, draft_release
from tests.test_api_call_reduction import TAG, REPO, FakeGh, _clear_caches

ROOT = Path(__file__).resolve().parents[1]
SEED_ENV = {
    "MORPHE_DRAFT_RELEASE_ID": "42",
    "MORPHE_DRAFT_RELEASE_TAG": TAG,
}


class SeededDraftIdTests(unittest.TestCase):
    def setUp(self) -> None:
        _clear_caches()
        self.addCleanup(_clear_caches)

    def test_upload_with_seeded_id_skips_resolution(self) -> None:
        gh = FakeGh()
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "a.txt"
            target.write_text("a")
            with mock.patch.dict(os.environ, SEED_ENV), gh.patch():
                draft_release.upload_asset(TAG, REPO, target)
        joined = [" ".join(call) for call in gh.calls]
        # By-id draft proof + the upload itself.  No by-tag view
        # probe, no releases list.
        self.assertEqual(len(gh.calls), 2)
        self.assertTrue(any("/releases/42" in call for call in joined))
        self.assertFalse(any("release view" in call for call in joined))
        self.assertFalse(any("/releases?per_page" in call for call in joined))

    def test_seed_for_other_tag_is_ignored(self) -> None:
        env = dict(SEED_ENV, MORPHE_DRAFT_RELEASE_TAG="2026.01.01.0000")
        with mock.patch.dict(os.environ, env):
            self.assertIsNone(draft_release._seeded_release_id(TAG, REPO))

    def test_seeded_id_naming_other_release_is_refused(self) -> None:
        gh = FakeGh()
        original = gh.run_readonly

        def wrong_tag(command, timeout=300):
            result = original(command, timeout=timeout)
            if "/releases/42" in " ".join(command):
                payload = json.loads(result.stdout)
                payload["tag_name"] = "2026.01.01.0000"
                return subprocess.CompletedProcess(
                    args=[], returncode=0,
                    stdout=json.dumps(payload), stderr="",
                )
            return result

        with mock.patch.dict(os.environ, SEED_ENV), mock.patch.multiple(
            draft_release, run=gh.run, run_readonly=wrong_tag
        ):
            with self.assertRaises(draft_release.ReleaseInfoError):
                draft_release.release_info(TAG, REPO)


class EarlyStopListingTests(unittest.TestCase):
    def setUp(self) -> None:
        _clear_caches()
        self.addCleanup(_clear_caches)

    def _fake_pages(self, pages: list[list[dict]]):
        calls = []

        def run_readonly(command, timeout=300):
            calls.append(list(command))
            page = int(" ".join(command).rsplit("page=", 1)[1].split()[0])
            records = pages[page - 1] if page <= len(pages) else []
            return subprocess.CompletedProcess(
                args=[], returncode=0,
                stdout="".join(json.dumps(r) + "\n" for r in records),
                stderr="",
            )

        return calls, run_readonly

    def test_found_on_first_page_stops(self) -> None:
        page1 = [
            {"id": i, "tag_name": f"t{i}", "draft": False}
            for i in range(99)
        ] + [{"id": 42, "tag_name": TAG, "draft": True}]
        calls, fake = self._fake_pages([page1, page1])
        with mock.patch.object(draft_release, "run_readonly", fake):
            record = draft_release.find_release_record(TAG, REPO)
        self.assertEqual(record["id"], 42)
        self.assertEqual(len(calls), 1)
        self.assertIn("per_page=100", " ".join(calls[0]))

    def test_absent_walks_until_short_page(self) -> None:
        page1 = [
            {"id": i, "tag_name": f"t{i}", "draft": False}
            for i in range(100)
        ]
        page2 = [{"id": 7, "tag_name": "other", "draft": False}]
        calls, fake = self._fake_pages([page1, page2])
        with mock.patch.object(draft_release, "run_readonly", fake):
            self.assertIsNone(draft_release.find_release_record(TAG, REPO))
        self.assertEqual(len(calls), 2)


class LegMetaArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        _clear_caches()
        self.addCleanup(_clear_caches)

    def _entries(self, root: Path):
        entries = []
        for kind, name in (
            (draft_release.KIND_DOWNLOAD_STATUS, "app-src-download.txt"),
            (draft_release.KIND_PROVIDER_OUTCOMES, "app-src.json"),
            (draft_release.KIND_BASE_INPUT, "manifest.json"),
            (draft_release.KIND_BASE_INPUT, "origin.json"),
            (draft_release.KIND_APK_SOURCES, "apk-sources.json"),
            (draft_release.KIND_VT_REPORT, "vt.json"),
        ):
            path = root / name
            path.write_text(name)
            entries.append((kind, path))
        return entries

    def test_bundle_out_copy_and_restore_layout(self) -> None:
        gh = FakeGh()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle_out = root / "leg-meta.tar"
            with mock.patch.dict(os.environ, SEED_ENV), gh.patch():
                draft_release.upload_transfer_bundle(
                    TAG, REPO, "app", "src",
                    draft_release.BUNDLE_LEG_META,
                    self._entries(root),
                    bundle_out=bundle_out,
                )
            self.assertTrue(bundle_out.is_file())
            # The artifact copy is byte-identical to the draft asset.
            asset = next(
                data for name, data in gh.assets.items()
                if name.endswith("leg-meta.tar")
            )
            self.assertEqual(bundle_out.read_bytes(), asset)

            out = root / "out"
            counts = draft_release.restore_leg_meta_bundle(
                bundle_out, "app", "src", out
            )
            self.assertEqual(
                (out / "download-results/app-src-download.txt").read_text(),
                "app-src-download.txt",
            )
            self.assertTrue(
                (out / "failure-results/app-src-download.txt").is_file()
            )
            self.assertTrue(
                (out / "provider-outcomes/app-src.json").is_file()
            )
            self.assertTrue(
                (out / "base-input-artifacts/base-input-app-src/manifest.json").is_file()
            )
            self.assertTrue(
                (out / "base-manifest-artifacts/base-input-app-src/manifest.json").is_file()
            )
            self.assertTrue(
                (out / "base-apk-inputs/base-input-app-src/manifest.json").is_file()
            )
            self.assertTrue(
                (out / "all-apks/apk-app-src/apk-sources.json").is_file()
            )
            self.assertTrue((out / "vt-chunks/app-src/vt.json").is_file())
            self.assertEqual(counts["download-results"], 1)

    def test_collect_leg_meta_counts_and_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "leg-meta-artifacts"
            good = artifacts / "leg-meta-app-src"
            good.mkdir(parents=True)
            (good / "leg-manifest.txt").write_text("app=app\nsource=src\n")
            draft_release.create_transfer_bundle(
                draft_release.BUNDLE_LEG_META,
                self._entries(root),
                good / "leg-meta.tar",
            )
            bad = artifacts / "leg-meta-broken-src"
            bad.mkdir(parents=True)
            (bad / "leg-manifest.txt").write_text(
                "app=broken\nsource=src\n"
            )
            (bad / "leg-meta.tar").write_bytes(b"not a tar")
            counts = collect_leg_artifacts.collect_leg_meta(
                artifacts, root / "out", only={"download-results"}
            )
            self.assertEqual(counts["legs"], 1)
            self.assertEqual(counts["skipped"], 1)

    def test_collect_skip_leg_meta_bundles_downloads_nothing(self) -> None:
        name = draft_release.bundle_asset_name(
            "app", "src", draft_release.BUNDLE_LEG_META
        )
        gh = FakeGh({name: b"x"})
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict(os.environ, SEED_ENV), gh.patch():
                collected = draft_release.collect_assets(
                    TAG, REPO, Path(directory),
                    only={"download-results"},
                    skip_leg_meta_bundles=True,
                )
        self.assertEqual(collected["download-results"], [])
        joined = [" ".join(call) for call in gh.calls]
        self.assertFalse(any("/releases/assets/" in c for c in joined))


class SharedListingAndCounterTests(unittest.TestCase):
    def setUp(self) -> None:
        _clear_caches()
        self.addCleanup(_clear_caches)

    def test_asset_table_snapshot_reused_across_processes(self) -> None:
        gh = FakeGh({"a.apk": b"x", "b.apk": b"y"})
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "asset-table-snapshot.json"
            env = dict(SEED_ENV, MORPHE_ASSET_TABLE_FILE=str(snapshot))
            with mock.patch.dict(os.environ, env), gh.patch():
                draft_release.list_asset_names(TAG, REPO)
                _clear_caches()  # simulate the next step's process
                names = draft_release.list_asset_names(TAG, REPO)
            self.assertEqual(names, ["a.apk", "b.apk"])
            listings = [
                c for c in gh.calls
                if "/assets?per_page=100" in " ".join(c)
            ]
            self.assertEqual(len(listings), 1)

    def test_counter_pages_and_aggregation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            count_file = Path(directory) / "api-count.jsonl"
            stdout = "\n".join(f"{i}\tasset-{i}" for i in range(250)) + "\n"
            fake_result = subprocess.CompletedProcess(
                args=[], returncode=0, stdout=stdout, stderr=""
            )
            env = {
                "MORPHE_API_COUNT_FILE": str(count_file),
                "MORPHE_API_COUNT_JOB": "create-release",
            }
            with mock.patch.dict(os.environ, env), mock.patch.object(
                draft_release.subprocess, "run", return_value=fake_result
            ):
                draft_release.run(
                    ["gh", "api", "--paginate",
                     f"repos/{REPO}/releases/42/assets?per_page=100",
                     "--jq", ".[]"]
                )
            summary = api_count_report.aggregate([count_file])
            # 250 rows at per_page=100 = 3 true API calls.
            self.assertEqual(summary["total_calls"], 3)
            self.assertEqual(summary["by_job"], {"create-release": 3})

    def test_aggregate_upload_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            count_file = Path(directory) / "api-count.jsonl"
            count_file.write_text(
                json.dumps(
                    {"site": "upload_assets", "op": "release upload",
                     "files": 2, "job": "download-apps"}
                )
                + "\n"
                + json.dumps(
                    {"site": "release_info", "op": "api GET x",
                     "job": "download-apps"}
                )
                + "\n"
            )
            summary = api_count_report.aggregate([count_file])
            self.assertEqual(summary["total_calls"], 3)


class WorkflowWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = (ROOT / ".github/workflows/build.yml").read_text()

    def test_draft_id_output_and_env(self) -> None:
        self.assertIn(
            "draft_release_id: ${{ steps.ensure.outputs.draft_release_id }}",
            self.workflow,
        )
        self.assertIn(
            "MORPHE_DRAFT_RELEASE_ID: "
            "${{ needs.ensure-draft-release.outputs.draft_release_id }}",
            self.workflow,
        )

    def test_leg_meta_artifact_and_fallback(self) -> None:
        self.assertIn("leg-meta-${{ matrix.app_name }}-${{ matrix.source }}",
                      self.workflow)
        self.assertIn("--bundle-out leg-meta.tar", self.workflow)
        self.assertIn("pattern: leg-meta-*", self.workflow)
        self.assertIn("--skip-leg-meta-bundles", self.workflow)
        self.assertIn("falling back to", self.workflow)

    def test_counter_enabled_and_aggregated(self) -> None:
        self.assertIn("MORPHE_API_COUNT_FILE:", self.workflow)
        self.assertIn("api_count_report.py", self.workflow)
        self.assertIn("--snapshot run-start", self.workflow)
        self.assertIn("--snapshot pre-publish", self.workflow)
        self.assertIn("--snapshot run-end", self.workflow)

    def test_resume_collect_unchanged(self) -> None:
        resume = self.workflow.split("resume-draft-release:", 1)[1]
        resume = resume.split("\n  persist-successful-state:", 1)[0]
        self.assertNotIn("--skip-leg-meta-bundles", resume)
        self.assertIn(
            "collect --root . --only "
            "apks,build-results,vt-chunks,base-manifests,download-results",
            resume,
        )


class EnsureDraftIdRetryTests(unittest.TestCase):
    """Run 48782702844: the just-created draft lagged the releases
    list, _release_id raised once, and the whole run died."""

    def test_ensure_retries_id_resolution(self) -> None:
        calls = {"n": 0}

        def flaky(tag, repository):
            calls["n"] += 1
            if calls["n"] < 3:
                raise draft_release.ReleaseInfoError("not listed yet")
            return "478150848"

        env = {
            "RELEASE_TAG": TAG,
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_RUN_ID": "1",
        }
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            env["GITHUB_OUTPUT"] = str(output)
            with mock.patch.dict(os.environ, env), mock.patch.object(
                draft_release, "ensure_draft",
                return_value={"isDraft": True, "tagName": TAG},
            ), mock.patch.object(
                draft_release, "_release_id", side_effect=flaky
            ), mock.patch.object(draft_release.time, "sleep"):
                draft_release.main(["ensure"])
            self.assertEqual(calls["n"], 3)
            self.assertIn(
                "draft_release_id=478150848", output.read_text()
            )


if __name__ == "__main__":
    unittest.main()
