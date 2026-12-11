"""Fault injection for the fundamental release-path rule (2026-12-11).

さき's rule: a missing/failed leg opens an issue and the release
still publishes; only signer/identity/VT-detection gates stay
fail-closed (per leg).  Each test injects one tail failure mode and
proves it excludes/warns instead of refusing the whole release.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_release_assets, create_release, draft_release
from scripts import merge_virustotal_reports, prepare_release_assets


def _report(app: str, source: str, apks: list[str]) -> dict:
    return {
        "app_name": app,
        "source": source,
        "status": "success",
        "output_apks": apks,
    }


class CheckExclusionFaultTests(unittest.TestCase):
    def _run(self, root: Path, *, reports, present, matrix=None):
        (root / "build-results").mkdir(parents=True)
        (root / "release-apks").mkdir(parents=True)
        for name, payload in reports.items():
            path = root / "build-results" / name
            if isinstance(payload, str):
                path.write_text(payload, encoding="utf-8")
            else:
                path.write_text(json.dumps(payload), encoding="utf-8")
        for name in present:
            (root / "release-apks" / name).write_bytes(b"apk")
        output = root / "out.txt"
        output.write_text("", encoding="utf-8")
        env = {
            "GITHUB_OUTPUT": str(output),
            "EXPECTED_MATRIX": json.dumps(matrix or []),
            "RELEASE_TAG": "",
            "GITHUB_REPOSITORY": "",
        }
        cwd = os.getcwd()
        os.chdir(root)
        try:
            with mock.patch.dict(os.environ, env), mock.patch.object(
                check_release_assets.subprocess, "run"
            ):
                code = check_release_assets.main()
        finally:
            os.chdir(cwd)
        return code, output.read_text(encoding="utf-8")

    def test_corrupt_report_excludes_leg_rest_publishes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            code, out = self._run(
                Path(d),
                reports={
                    "good.json": _report("good", "src", ["Good.apk"]),
                    "bad.json": "{not json",
                },
                present=["Good.apk", "Bad.apk"],
                matrix=[
                    {"app_name": "good", "source": "src"},
                    {"app_name": "bad", "source": "src"},
                ],
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", out)
            self.assertIn("bad (src)", out)
            self.assertFalse((Path(d) / "release-apks" / "Bad.apk").exists())

    def test_unreported_pair_excluded_rest_publishes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            code, out = self._run(
                Path(d),
                reports={"good.json": _report("good", "src", ["Good.apk"])},
                present=["Good.apk"],
                matrix=[
                    {"app_name": "good", "source": "src"},
                    {"app_name": "gone", "source": "src"},
                ],
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", out)
            self.assertIn("gone (src)", out)

    def test_no_apks_is_clean_skip_not_failure(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            code, out = self._run(Path(d), reports={}, present=[])
            self.assertEqual(code, 0)
            self.assertIn("skip_release=true", out)

    def test_missing_matrix_still_validates_by_reports(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            code, out = self._run(
                Path(d),
                reports={"good.json": _report("good", "src", ["Good.apk"])},
                present=["Good.apk"],
                matrix=None,
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", out)


class FinalScanFaultTests(unittest.TestCase):
    def test_missing_final_report_withholds_all_not_raise(self) -> None:
        with mock.patch.object(
            create_release.draft_release, "list_asset_names", return_value=[]
        ):
            payload = create_release._load_final_scan(
                "tag", "o/r", scan_enabled=True
            )
        self.assertEqual(payload["results"], [])
        self.assertTrue(payload["failures"])

    def test_corrupt_final_report_withholds_all_not_raise(self) -> None:
        with mock.patch.object(
            create_release.draft_release,
            "list_asset_names",
            return_value=["virustotal_final_results.json"],
        ), mock.patch.object(
            create_release.draft_release,
            "download_asset",
            side_effect=RuntimeError("boom"),
        ):
            payload = create_release._load_final_scan(
                "tag", "o/r", scan_enabled=True
            )
        self.assertEqual(payload["results"], [])

    def test_stale_report_when_disabled_is_ignored(self) -> None:
        with mock.patch.object(
            create_release.draft_release,
            "list_asset_names",
            return_value=["virustotal_final_results.json"],
        ):
            payload = create_release._load_final_scan(
                "tag", "o/r", scan_enabled=False
            )
        self.assertIsNone(payload)

    def test_listing_failure_withholds_all_not_raise(self) -> None:
        with mock.patch.object(
            create_release.draft_release,
            "list_asset_names",
            side_effect=RuntimeError("rate limited"),
        ):
            payload = create_release._load_final_scan(
                "tag", "o/r", scan_enabled=True
            )
        self.assertEqual(payload["results"], [])


class ReconcileFaultTests(unittest.TestCase):
    def test_unapproved_assets_deleted_kept_survives(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            apk = Path(d) / "Good.apk"
            apk.write_bytes(b"good")
            digest = "sha256:" + __import__("hashlib").sha256(b"good").hexdigest()
            deleted: list[str] = []
            with mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                return_value=[
                    ("Good.apk", digest), ("Stray.apk", ""),
                    ("ci-transfer-x", ""), ("junk.txt", ""),
                ],
            ), mock.patch.object(
                create_release.draft_release,
                "delete_assets",
                side_effect=lambda t, r, names: deleted.extend(names),
            ):
                surviving = create_release._reconcile_draft("tag", "o/r", [apk])
            self.assertEqual(surviving, [apk])
            self.assertIn("Stray.apk", deleted)
            self.assertIn("junk.txt", deleted)

    def test_sync_failure_excludes_only_that_apk(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            good = Path(d) / "Good.apk"
            bad = Path(d) / "Bad.apk"
            good.write_bytes(b"good")
            bad.write_bytes(b"bad")
            import hashlib

            digest = "sha256:" + hashlib.sha256(b"good").hexdigest()

            def fake_sync(tag, repo, apks, *, records=None,
                          failures=None):
                kept = []
                for path in apks:
                    if path.name == "Bad.apk":
                        failures.append(
                            (path, RuntimeError("upload stalled"))
                        )
                    else:
                        kept.append(path.name)
                return (kept, [])

            cwd = os.getcwd()
            os.chdir(d)
            try:
                with mock.patch.object(
                    create_release.draft_release,
                    "list_asset_records",
                    return_value=[
                        ("Good.apk", digest), ("Bad.apk", digest),
                    ],
                ), mock.patch.object(
                    create_release, "sync_kept_apks", side_effect=fake_sync
                ), mock.patch.object(
                    create_release, "_upload_best_effort", return_value=True
                ), mock.patch.object(
                    create_release.draft_release, "delete_assets"
                ) as delete:
                    surviving = create_release._reconcile_draft(
                        "tag", "o/r", [good, bad]
                    )
            finally:
                os.chdir(cwd)
            self.assertEqual(surviving, [good])
            # HQ #2: the excluded APK's existing draft asset is
            # removed too, or the unverified bytes would ship.
            delete.assert_called_once_with("tag", "o/r", ["Bad.apk"])


class DraftFaultTests(unittest.TestCase):
    def test_readonly_budget_bounds_retries(self) -> None:
        calls = []

        def fake_run(command, check=False, timeout=300):
            calls.append(timeout)
            return mock.Mock(
                returncode=1, stdout="", stderr="API rate limit exceeded"
            )

        with mock.patch.object(draft_release, "run", side_effect=fake_run), \
            mock.patch.dict(
                os.environ, {"DRAFT_READ_BUDGET_SECONDS": "1"}
            ), mock.patch.object(draft_release.time, "sleep"):
            result = draft_release.run_readonly(["gh", "api", "x"])
        self.assertEqual(result.returncode, 1)
        self.assertLessEqual(len(calls), 2)

    def test_cir_read_budget_waits_out_hourly_reset(self) -> None:
        # Front run 48724096898: CIR collect gave up after the 600s
        # default read budget, before the hourly quota reset, and
        # every leg was excluded.  The CIR job raises the budget.
        workflow = Path(".github/workflows/build.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('DRAFT_READ_BUDGET_SECONDS: "3300"', workflow)
        calls = []

        def fake_run(command, check=False, timeout=300):
            calls.append(timeout)
            if len(calls) < 6:
                return mock.Mock(
                    returncode=1, stdout="",
                    stderr="API rate limit exceeded for installation",
                )
            return mock.Mock(returncode=0, stdout="{}", stderr="")

        with mock.patch.object(draft_release, "run", side_effect=fake_run), \
            mock.patch.dict(
                os.environ, {"DRAFT_READ_BUDGET_SECONDS": "3300"}
            ), mock.patch.object(draft_release.time, "sleep"):
            result = draft_release.run_readonly(["gh", "api", "x"])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(calls), 6)

    def test_delete_already_gone_is_success(self) -> None:
        import subprocess

        error = subprocess.CalledProcessError(
            1, ["gh"], stderr="release asset not found"
        )
        with mock.patch.object(
            draft_release, "run", side_effect=error
        ):
            draft_release.delete_asset("tag", "o/r", "gone.apk")


class MergePrepareFaultTests(unittest.TestCase):
    def test_merge_no_chunks_removes_stale_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "chunks").mkdir()
            out_json = root / "virustotal_base_results.json"
            out_md = root / "virustotal_base_results.md"
            out_json.write_text("stale", encoding="utf-8")
            out_md.write_text("stale", encoding="utf-8")
            code = merge_virustotal_reports.merge_reports(
                root / "chunks", out_json, out_md, "title"
            )
            self.assertEqual(code, 0)
            self.assertFalse(out_json.exists())
            self.assertFalse(out_md.exists())

    def test_prepare_duplicate_apk_quarantines_both(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a").mkdir()
            (root / "b").mkdir()
            (root / "a" / "Same.apk").write_bytes(b"1")
            (root / "b" / "Same.apk").write_bytes(b"2")
            (root / "a" / "Good.apk").write_bytes(b"g")
            collected = prepare_release_assets.collect_apks(
                root, root / "out", None
            )
            names = [p.name for p in collected]
            self.assertIn("Good.apk", names)
            self.assertNotIn("Same.apk", names)
            self.assertFalse((root / "out" / "Same.apk").exists())


class WorkflowGateTests(unittest.TestCase):
    def test_create_release_not_gated_on_scan_success(self) -> None:
        text = Path(".github/workflows/build.yml").read_text(encoding="utf-8")
        self.assertNotIn("needs.scan-final-apks.result == 'success'", text)
        self.assertIn("needs.scan-final-apks.result != 'cancelled'", text)
        self.assertIn("excluded_pairs", text)
        self.assertIn("published", text)


if __name__ == "__main__":
    unittest.main()
