"""Upload-incomplete legs must not block the whole release.

2026-12-11 front run 48649207823: three upload legs were cancelled
by the Archive Job Logs timeout after their status bundle uploaded,
so their reports said status=success while their APKs never reached
the draft.  check_release_assets refused the entire release.

The fix distinguishes upload-incomplete (APK absent from the draft
too: exclude the leg loudly, downgrade its report, publish the
rest) from collect loss (APK on the draft but missing locally:
fail closed), partial legs (fail closed), and unprovable draft
state (fail closed).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import archive_job_logs, check_release_assets, draft_release


def _report(app: str, source: str, outputs: list[str]) -> dict:
    return {
        "app_name": app,
        "source": source,
        "status": "success",
        "output_apks": outputs,
    }


class UploadIncompleteReleaseTests(unittest.TestCase):
    def _run(
        self,
        root: Path,
        *,
        reports: dict[str, dict],
        present_apks: list[str],
        draft_assets: list[str] | None,
    ) -> tuple[int, str, str]:
        (root / "release-apks").mkdir()
        for name in present_apks:
            (root / "release-apks" / name).write_bytes(b"apk")
        (root / "build-results").mkdir()
        for filename, payload in reports.items():
            (root / "build-results" / filename).write_text(
                json.dumps(payload), encoding="utf-8"
            )
        matrix = [
            {"app_name": p["app_name"], "source": p["source"]}
            for p in reports.values()
        ]
        output = root / "github-output.txt"
        summary = root / "summary.md"
        env = {
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(summary),
            "EXPECTED_MATRIX": json.dumps(matrix),
            "RELEASE_TAG": "2026.12.11.0800",
            "GITHUB_REPOSITORY": "almeki876/Morphe-AutoBuilds",
        }
        info = (
            None
            if draft_assets is None
            else {
                "isDraft": True,
                "assets": [{"name": name} for name in draft_assets],
            }
        )
        cwd = os.getcwd()
        os.chdir(root)
        try:
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(
                    check_release_assets, "release_info", return_value=info
                ),
                mock.patch.object(check_release_assets, "subprocess"),
            ):
                code = check_release_assets.main()
        finally:
            os.chdir(cwd)
        return (
            code,
            output.read_text(encoding="utf-8") if output.exists() else "",
            summary.read_text(encoding="utf-8") if summary.exists() else "",
        )

    def test_upload_incomplete_leg_excluded_and_downgraded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code, output, summary = self._run(
                root,
                reports={
                    "good.json": _report("good", "src", ["Good.apk"]),
                    "lost.json": _report("lost", "src", ["Lost.apk"]),
                },
                present_apks=["Good.apk"],
                draft_assets=["Good.apk"],
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", output)
            self.assertIn("upload_incomplete_pairs=lost (src)", output)
            self.assertIn("lost (src)", summary)
            downgraded = json.loads(
                (root / "build-results" / "lost.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(downgraded["status"], "failure")
            self.assertEqual(
                downgraded["error_category"], "upload_incomplete"
            )
            kept = json.loads(
                (root / "build-results" / "good.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(kept["status"], "success")

    def test_apk_on_draft_but_missing_locally_excludes_leg(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, output, _ = self._run(
                Path(directory),
                reports={
                    "good.json": _report("good", "src", ["Good.apk"]),
                    "lost.json": _report("lost", "src", ["Lost.apk"]),
                },
                present_apks=["Good.apk"],
                draft_assets=["Good.apk", "Lost.apk"],
            )
            # Fundamental rule: restore is attempted, failure
            # excludes the leg; the proven rest publishes.
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", output)
            self.assertIn("excluded_pairs=", output)
            self.assertIn("lost (src)", output)

    def test_unprovable_draft_state_excludes_leg(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, output, _ = self._run(
                Path(directory),
                reports={
                    "good.json": _report("good", "src", ["Good.apk"]),
                    "lost.json": _report("lost", "src", ["Lost.apk"]),
                },
                present_apks=["Good.apk"],
                draft_assets=None,
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", output)
            self.assertIn("lost (src)", output)

    def test_partially_uploaded_leg_excluded_and_pruned(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, output, _ = self._run(
                Path(directory),
                reports={
                    "split.json": _report(
                        "split", "src", ["Split-arm64.apk", "Split-x86.apk"]
                    ),
                },
                present_apks=["Split-arm64.apk"],
                draft_assets=["Split-arm64.apk"],
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=true", output)
            self.assertFalse(
                (Path(directory) / "release-apks" / "Split-arm64.apk").exists()
            )

    def test_unexpected_apk_pruned_rest_publishes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, output, _ = self._run(
                Path(directory),
                reports={
                    "good.json": _report("good", "src", ["Good.apk"]),
                },
                present_apks=["Good.apk", "Stray.apk"],
                draft_assets=["Good.apk", "Stray.apk"],
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", output)
            self.assertFalse(
                (Path(directory) / "release-apks" / "Stray.apk").exists()
            )


class ReleaseIdCacheTests(unittest.TestCase):
    """Resolution + info cached per process; fresh=True re-reads."""

    def setUp(self) -> None:
        draft_release._RELEASE_ID_CACHE.clear()
        draft_release._RELEASE_INFO_CACHE.clear()

    def tearDown(self) -> None:
        draft_release._RELEASE_ID_CACHE.clear()
        draft_release._RELEASE_INFO_CACHE.clear()

    def test_second_release_info_skips_list_and_view_probe(self) -> None:
        calls: list[list[str]] = []

        def fake_run_readonly(command, **_kwargs):
            calls.append(command)
            joined = " ".join(command)
            if "release view" in joined:
                return mock.Mock(returncode=1, stdout="", stderr="release not found")
            if "/releases?per_page=100" in joined:
                return mock.Mock(
                    returncode=0,
                    stdout=json.dumps(
                        {"id": 4242, "tag_name": "tag1", "draft": True}
                    ),
                    stderr="",
                )
            return mock.Mock(
                returncode=0,
                stdout=json.dumps(
                    {"draft": True, "tag_name": "tag1", "assets": []}
                ),
                stderr="",
            )

        with mock.patch.object(
            draft_release, "run_readonly", side_effect=fake_run_readonly
        ):
            first = draft_release.release_info("tag1", "o/r")
            calls.clear()
            second = draft_release.release_info("tag1", "o/r")
            cached_calls = len(calls)
            third = draft_release.release_info("tag1", "o/r", fresh=True)
        self.assertTrue(first["isDraft"])
        self.assertTrue(second["isDraft"])
        self.assertTrue(third["isDraft"])
        # Second call: cache hit, zero API calls.  fresh=True:
        # exactly one by-id fetch, no view probe, no releases list.
        self.assertEqual(cached_calls, 0)
        self.assertEqual(len(calls), 1)
        self.assertIn("repos/o/r/releases/4242", " ".join(calls[0]))


class ArchiveChurnTests(unittest.TestCase):
    """Per-leg archive: one ensure, no pruning (once per run instead)."""

    def test_archive_ensures_once_and_never_prunes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build.log").write_text("log\n", encoding="utf-8")
            (root / "build-metadata").mkdir()
            (root / "build-metadata" / "build-report.json").write_text(
                "{}", encoding="utf-8"
            )
            env = {
                "GITHUB_REPOSITORY": "o/r",
                "APP_NAME": "app",
                "SOURCE": "src",
                "GITHUB_RUN_ID": "1",
            }
            cwd = os.getcwd()
            os.chdir(root)
            try:
                with (
                    mock.patch.dict(os.environ, env, clear=True),
                    mock.patch.object(
                        archive_job_logs.draft_release, "ensure_draft"
                    ) as ensure,
                    mock.patch.object(
                        archive_job_logs.draft_release, "upload_assets"
                    ) as upload,
                    mock.patch.object(
                        archive_job_logs.draft_release, "release_info"
                    ) as info,
                    mock.patch.object(
                        archive_job_logs.draft_release, "delete_assets"
                    ) as delete,
                ):
                    archive_job_logs._archive()
            finally:
                os.chdir(cwd)
            self.assertEqual(ensure.call_count, 1)
            # Both bundles in ONE batch invocation.
            self.assertEqual(upload.call_count, 1)
            self.assertEqual(len(upload.call_args.args[2]), 2)
            info.assert_not_called()
            delete.assert_not_called()


class PersistProviderHealthTests(unittest.TestCase):
    def test_health_file_added_with_force(self) -> None:
        # provider-health*.json is gitignored and untracked; plain
        # `git add` exits 1 and killed the fallback persist job.
        source = (
            Path(__file__).resolve().parent.parent
            / "scripts"
            / "persist_provider_health.py"
        ).read_text(encoding="utf-8")
        self.assertIn('_git("add", "-f", "--", str(HEALTH_FILE))', source)


if __name__ == "__main__":
    unittest.main()
