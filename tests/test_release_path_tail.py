"""Release-tail audit regressions (2026-12-11).

The split builds kept dying in the tail: each known-failed leg
(threads download failure, youtube/youtube-music partial patch
gate) must not refuse publication of everything else.  A partial
build's src report carries status="success" with
lifecycle_status="success_partial"; the upload gate withholds its
APK, so every downstream consumer must treat the pair as failed —
otherwise check_release_assets expects the withheld APK in
release-apks and blocks the whole release as "missing".
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    check_release_assets,
    prepare_release_assets,
    record_build_status,
    release_notes,
    virustotal_gate,
)

ROOT = Path(__file__).resolve().parents[1]


def _partial_report(app: str, source: str, apk: str) -> dict:
    return {
        "app_name": app,
        "source": source,
        "status": "success",
        "lifecycle_status": "success_partial",
        "fully_applied": False,
        "output_apks": [apk],
    }


class RecordBuildStatusDowngradeTests(unittest.TestCase):
    def _run_record(self, build_status: str) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "build-metadata").mkdir()
            (root / "build-metadata" / "build-report.json").write_text(
                json.dumps(_partial_report("youtube", "morphe", "yt.apk")),
                encoding="utf-8",
            )
            (root / "build.log").write_text("log\n", encoding="utf-8")
            env = {
                "APP_NAME": "youtube",
                "SOURCE": "morphe",
                "SOURCE_NAME": "Morphe",
                "BUILD_STATUS": build_status,
                "RUN_URL": "https://example.invalid/run",
            }
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with mock.patch.dict(os.environ, env):
                    record_build_status.main()
            finally:
                os.chdir(cwd)
            return json.loads(
                (root / "build-status" / "youtube-morphe.json").read_text(
                    encoding="utf-8"
                )
            )

    def test_partial_gate_downgrades_report_status(self) -> None:
        report = self._run_record("success")
        self.assertEqual(report["status"], "failure")
        self.assertEqual(report["lifecycle_status"], "success_partial")

    def test_failed_build_status_downgrades_report_status(self) -> None:
        report = self._run_record("failure")
        self.assertEqual(report["status"], "failure")


class KnownFailureSetSimulationTests(unittest.TestCase):
    def test_check_release_assets_passes_with_known_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("build-results", "download-results", "release-apks"):
                (root / name).mkdir()
            (root / "build-results" / "good-morphe.json").write_text(
                json.dumps(
                    {
                        "app_name": "good",
                        "source": "morphe",
                        "status": "success",
                        "lifecycle_status": "success_full",
                        "fully_applied": True,
                        "output_apks": ["good.apk"],
                    }
                ),
                encoding="utf-8",
            )
            # Pre-fix recorded partial reports (status still success).
            (root / "build-results" / "youtube-morphe.json").write_text(
                json.dumps(_partial_report("youtube", "morphe", "yt.apk")),
                encoding="utf-8",
            )
            (root / "build-results" / "youtube-music-anddea.json").write_text(
                json.dumps(
                    _partial_report("youtube-music", "anddea", "ytm.apk")
                ),
                encoding="utf-8",
            )
            # Download-failed leg: no build report, failure record.
            (
                root / "download-results" / "threads-durgesh0505-download.txt"
            ).write_text(
                "app=threads\nsource=durgesh0505\nstatus=failure\n",
                encoding="utf-8",
            )
            (root / "release-apks" / "good.apk").write_bytes(b"x")
            matrix = [
                {"app_name": app, "source": source}
                for app, source in [
                    ("good", "morphe"),
                    ("youtube", "morphe"),
                    ("youtube-music", "anddea"),
                    ("threads", "durgesh0505"),
                ]
            ]
            output = root / "github-output.txt"
            env = {
                "EXPECTED_MATRIX": json.dumps(matrix),
                "GITHUB_OUTPUT": str(output),
            }
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with mock.patch.dict(os.environ, env), mock.patch.object(
                    check_release_assets.subprocess, "run"
                ):
                    code = check_release_assets.main()
            finally:
                os.chdir(cwd)
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", output.read_text())

    def test_prepare_and_vt_gate_exclude_partial_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "youtube-morphe.json").write_text(
                json.dumps(_partial_report("youtube", "morphe", "yt.apk")),
                encoding="utf-8",
            )
            self.assertEqual(
                prepare_release_assets.recorded_output_apks(root), set()
            )
            self.assertEqual(
                virustotal_gate.successful_pairs_from_reports(root), []
            )


class ReleaseNotesCredentialTests(unittest.TestCase):
    def test_notes_step_configures_git_credential(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "build.yml").read_text(
            encoding="utf-8"
        )
        step = workflow.split("- name: Generate Release Notes", 1)[1].split(
            "- name: ", 1
        )[0]
        # _commit_release_details pushes the details archive; the
        # checkout persists no credential, so the step must carry
        # its own token + one-shot credential helper.
        self.assertIn("GH_TOKEN:", step)
        self.assertIn("credential.helper", step)

class CommitReleaseDetailsAutostashTests(unittest.TestCase):
    def test_unstaged_tracked_change_survives_details_commit(self) -> None:
        # Run 48690970459: the VT gate rewrites the tracked
        # virustotal_exclusions.json before the notes step, so
        # _commit_release_details' plain `git pull --rebase` refused
        # ("cannot pull with rebase: You have unstaged changes") and
        # the release never published.  The rebase must autostash.
        def git(cwd: Path, *args: str) -> str:
            return subprocess.run(
                ["git", *args], cwd=cwd, check=True,
                capture_output=True, text=True,
            ).stdout

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bare = root / "remote.git"
            git(root, "init", "--bare", "-b", "main", str(bare))
            work = root / "work"
            git(root, "clone", "-q", str(bare), str(work))
            git(work, "config", "user.name", "test")
            git(work, "config", "user.email", "test@example.invalid")
            (work / "virustotal_exclusions.json").write_text(
                '{"release_tag": ""}\n', encoding="utf-8"
            )
            git(work, "add", ".")
            git(work, "commit", "-qm", "seed")
            git(work, "push", "-q", "origin", "HEAD:main")
            # The gate's unstaged rewrite, then the details archive.
            (work / "virustotal_exclusions.json").write_text(
                '{"release_tag": "2026.12.11.1041"}\n', encoding="utf-8"
            )
            details = work / "release-details" / "2026.12.11.1041"
            details.mkdir(parents=True)
            (details / "README.md").write_text("details\n", encoding="utf-8")
            cwd = os.getcwd()
            os.chdir(work)
            try:
                release_notes._commit_release_details(
                    Path("release-details/2026.12.11.1041"),
                    "2026.12.11.1041",
                )
            finally:
                os.chdir(cwd)
            # Details reached the remote; the exclusions rewrite is
            # still only an unstaged workspace change.
            self.assertIn(
                "release-details/2026.12.11.1041/README.md",
                git(bare, "ls-tree", "-r", "--name-only", "main"),
            )
            self.assertEqual(
                git(work, "status", "--porcelain").strip(),
                "M virustotal_exclusions.json",
            )


if __name__ == "__main__":
    unittest.main()
