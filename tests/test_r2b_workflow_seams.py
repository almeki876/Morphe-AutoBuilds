"""Tests for the round-2 audit remediation R2-B (workflow seams).

RC2-01 (High): token-bearing post-build steps in build-apps run
their scripts from a pristine second checkout, never from the build
workspace that untrusted patch code could have tampered with.
RC3-01 (High, round 3): the same applies to Record Build Result --
after the pristine checkout, no step executes workspace code at
all, token-bearing or not (a tampered intermediate step could
otherwise rewrite .pristine before the token steps run).
RC4-01 (High, round 4): pristine scripts alone do not close the
boundary -- patch code can pollute the runner's $GITHUB_PATH /
$GITHUB_ENV for later steps in the same job.  The token-bearing
steps therefore moved to the upload-build-outputs job (fresh
runners); the PristineCheckoutTests below now guard THAT job,
where the same pristine invariants apply unchanged.
RC2-02: the fallback failure issue's log excerpt passes through
src/redaction.py before it is filed.
RC2-04: SETUP.ja.md and CONTRIBUTING(.ja).md install dependencies
with --require-hashes, like every other surface.
E2-01 (High): the download legs archive their job logs with the
same 14-day draft-based retention as the build legs, and the
archive script's filename list covers both jobs' actual log files.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from scripts import archive_job_logs

ROOT = Path(__file__).resolve().parent.parent
BUILD_YML = ROOT / ".github/workflows/build.yml"


def _steps(job: dict) -> list[dict]:
    return job.get("steps", [])


def _step_index(steps: list[dict], name: str) -> int:
    for index, step in enumerate(steps):
        if step.get("name") == name:
            return index
    raise AssertionError(f"step {name!r} not found")


class PristineCheckoutTests(unittest.TestCase):
    """RC2-01/RC3-01 pristine invariants, now in upload-build-outputs.

    RC4-01 moved the token-bearing steps out of build-apps onto
    fresh runners; the pristine second checkout guards them there.
    The anchor step is the artifact download: everything after it
    treats the downloaded files as data and executes scripts only
    from the pristine tree.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = yaml.safe_load(BUILD_YML.read_text(encoding="utf-8"))
        cls.steps = _steps(cls.build["jobs"]["upload-build-outputs"])
        cls.download_index = next(
            i for i, s in enumerate(cls.steps) if s.get("id") == "download-output"
        )

    def test_second_checkout_is_pristine_and_after_download(self) -> None:
        checkouts = [
            s
            for s in self.steps
            if str(s.get("uses", "")).startswith("actions/checkout")
        ]
        self.assertEqual(len(checkouts), 2)
        workspace, pristine = checkouts
        # The original workspace checkout is untouched.
        self.assertNotIn("path", workspace.get("with") or {})
        self.assertEqual((pristine.get("with") or {}).get("path"), ".pristine")
        self.assertIs(
            (pristine.get("with") or {}).get("persist-credentials"), False
        )
        pristine_index = self.steps.index(pristine)
        self.assertGreater(pristine_index, self.download_index)
        # It is gated on the artifact having actually arrived.
        self.assertIn("steps.download-output.outcome", pristine.get("if", ""))

    def test_token_bearing_post_build_steps_run_pristine_scripts(self) -> None:
        for name, script in (
            ("Upload APK to Draft Release", ".pristine/scripts/draft_release.py"),
            ("Archive Job Logs", ".pristine/scripts/archive_job_logs.py"),
        ):
            step = self.steps[_step_index(self.steps, name)]
            self.assertGreater(
                self.steps.index(step), self.download_index, name
            )
            self.assertIn(script, step["run"], name)

    def test_any_token_step_after_download_uses_pristine(self) -> None:
        # Generic lock behind the named steps: no step after the
        # artifact download may hold a token AND execute a script
        # that does not come from the pristine tree.
        for step in self.steps[self.download_index + 1 :]:
            env = step.get("env") or {}
            if not any("TOKEN" in key for key in env):
                continue
            run = str(step.get("run", ""))
            if "scripts/" in run:
                self.assertIn(".pristine/scripts/", run, step.get("name"))

    def test_record_build_result_runs_pristine_script(self) -> None:
        # RC3-01: Record Build Result holds no token, but running the
        # workspace script after the pristine checkout exists would
        # let tampered code rewrite .pristine before the token steps.
        step = self.steps[_step_index(self.steps, "Record Build Result")]
        self.assertIn(
            ".pristine/scripts/record_build_status.py", step["run"]
        )

    def test_no_workspace_code_executes_after_pristine_checkout(self) -> None:
        # RC3-01 invariant lock: after the pristine checkout step, NO
        # step may execute code out of the workspace -- whether or
        # not the step holds a token.  Any `scripts/` path in a run
        # line must be the .pristine copy, and workspace modules must
        # not be executed via `python -m scripts.…` / `-m src…`.
        pristine_index = next(
            i
            for i, s in enumerate(self.steps)
            if str(s.get("uses", "")).startswith("actions/checkout")
            and (s.get("with") or {}).get("path") == ".pristine"
        )
        for step in self.steps[pristine_index + 1 :]:
            run = str(step.get("run", ""))
            if not run:
                continue
            name = step.get("name")
            if "scripts/" in run:
                self.assertIn(".pristine/scripts/", run, name)
                self.assertIsNone(
                    re.search(r"(?<!\.pristine/)scripts/", run),
                    f"{name}: workspace scripts/ path in run: {run}",
                )
            self.assertIsNone(
                re.search(r"-m\s+(?:scripts|src)\.", run),
                f"{name}: workspace module execution in run: {run}",
            )

    def test_build_apps_never_references_pristine(self) -> None:
        # RC4-01: the build job no longer materializes a pristine
        # tree at all -- there is nothing in it a patch could bridge
        # to, because the token steps themselves are gone.
        build_steps = _steps(self.build["jobs"]["build-apps"])
        for step in build_steps:
            self.assertNotIn(".pristine", json.dumps(step), step.get("name"))


class FailureIssueRedactionTests(unittest.TestCase):
    """RC2-02: the fallback issue's log excerpt is redacted."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = yaml.safe_load(BUILD_YML.read_text(encoding="utf-8"))
        cls.job = cls.build["jobs"]["handle-build-failure"]

    def test_job_checks_out_for_the_redactor(self) -> None:
        checkouts = [
            s
            for s in _steps(self.job)
            if str(s.get("uses", "")).startswith("actions/checkout")
        ]
        self.assertEqual(len(checkouts), 1)
        self.assertIs(
            (checkouts[0].get("with") or {}).get("persist-credentials"), False
        )

    def test_log_excerpt_is_piped_through_redaction(self) -> None:
        step = next(
            s for s in _steps(self.job) if s.get("name") == "Open or Update Failure Issue"
        )
        run = step["run"]
        self.assertIn("--log-failed", run)
        self.assertIn("src/redaction.py", run)
        # The redactor sits downstream of the log fetch in the pipe
        # (same line, after --log-failed).
        pipe_line = next(
            line for line in run.splitlines() if "--log-failed" in line
        )
        self.assertLess(
            pipe_line.index("--log-failed"), pipe_line.index("src/redaction.py")
        )
        self.assertIn("| python3 src/redaction.py", pipe_line)

    def test_redaction_filter_masks_token_shaped_input(self) -> None:
        payload = (
            "build failed for app x\n"
            'curl -H "Authorization: token ghp_abcdefghij0123456789abcd" https://example.test\n'
            "leaked aas_et/AbC-123_xYz and ya29.a0AfH6SMBxSecret\n"
            "GPLAY_AAS_TOKEN=another-sekrit-value\n"
            "ordinary line: downloaded 12,345 bytes\n"
        )
        result = subprocess.run(
            [sys.executable, str(ROOT / "src/redaction.py")],
            input=payload,
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        out = result.stdout
        for secret in (
            "ghp_abcdefghij",
            "AbC-123_xYz",
            "a0AfH6SMBxSecret",
            "another-sekrit-value",
        ):
            self.assertNotIn(secret, out)
        self.assertIn("ordinary line: downloaded 12,345 bytes", out)


class RequireHashesDocsTests(unittest.TestCase):
    """RC2-04: every documented install uses --require-hashes."""

    DOCS = ("SETUP.md", "SETUP.ja.md", "CONTRIBUTING.md", "CONTRIBUTING.ja.md")

    def test_all_doc_installs_require_hashes(self) -> None:
        for name in self.DOCS:
            lines = [
                line
                for line in (ROOT / name).read_text(encoding="utf-8").splitlines()
                if "pip install" in line
            ]
            self.assertTrue(lines, f"{name}: no pip install line found")
            for line in lines:
                self.assertIn("--require-hashes", line, f"{name}: {line}")


class DownloadLogArchiveTests(unittest.TestCase):
    """E2-01: download legs archive logs; the list matches reality."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = yaml.safe_load(BUILD_YML.read_text(encoding="utf-8"))
        cls.build_text = BUILD_YML.read_text(encoding="utf-8")

    def test_download_apps_archives_logs_on_failure(self) -> None:
        steps = _steps(self.build["jobs"]["download-apps"])
        archive = [s for s in steps if s.get("name") == "Archive Job Logs"]
        self.assertEqual(len(archive), 1)
        # Success legs skip the archive upload (API reduction);
        # failed/cancelled legs still archive their evidence.
        self.assertEqual(
            archive[0]["if"], "always() && job.status != 'success'"
        )
        self.assertIn("scripts/archive_job_logs.py", archive[0]["run"])
        # This job never executes patch bundles, so the workspace
        # script is the correct source here (no pristine tree).
        self.assertNotIn(".pristine", archive[0]["run"])
        # It is the last step: nothing after it can lose the evidence.
        self.assertIs(steps[-1], archive[0])

    def test_log_file_list_covers_both_jobs_actual_logs(self) -> None:
        produced = set(
            re.findall(r"--output\s+(\S+\.log)", self.build_text)
        ) | set(re.findall(r">\s*(\S+\.log)", self.build_text))
        rescue_source = (ROOT / "scripts/run_provider_rescue.py").read_text(
            encoding="utf-8"
        )
        produced |= set(re.findall(r'Path\("([^"]+\.log)"\)', rescue_source))
        # resolve_download_result.py combines the rounds into this one.
        produced.add("download.log")
        self.assertIn("download-provider-rescue.log", produced)
        for name in sorted(produced):
            self.assertIn(name, archive_job_logs.LOG_FILES)

    def test_collect_includes_provider_rescue_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "download-provider-rescue.log").write_text(
                "x", encoding="utf-8"
            )
            (root / "download-status").mkdir()
            (root / "download-status" / "a-s-download.txt").write_text(
                "x", encoding="utf-8"
            )
            names = {p.name for p in archive_job_logs.collect_log_files(root)}
        self.assertEqual(names, {"download-provider-rescue.log", "a-s-download.txt"})


if __name__ == "__main__":
    unittest.main()
