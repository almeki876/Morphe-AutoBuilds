"""Round-8 Minor remediation tests (R8-B-01, RC8-01).

R8-B-01: persist_run_outcomes dedup must key on (run_id, run_attempt),
so a "Re-run failed jobs" second attempt is recorded instead of being
silently dropped as a duplicate of attempt 1.

RC8-01: the Temurin JDK cache key must carry a monthly qualifier so a
cached JDK cannot go stale indefinitely, and the resolved JDK build
must be recorded in build-report.json (jdk_version).
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from scripts import persist_run_outcomes, summarize_run_outcomes
from src.__main__ import PatchConfig, _write_build_report

REPO_ROOT = Path(__file__).resolve().parent.parent


def _summary() -> dict:
    statuses = [
        {"app": "app0", "source": "src", "source_name": "lbl",
         "phase": "Patch", "status": "success", "version": "1.0"},
    ]
    return summarize_run_outcomes.summarize(statuses)


def _workflow() -> dict:
    text = (REPO_ROOT / ".github" / "workflows" / "build.yml").read_text(
        encoding="utf-8"
    )
    return yaml.safe_load(text)


def _job_steps(workflow: dict, job: str) -> list[dict]:
    return workflow["jobs"][job]["steps"]


class R8B01DedupeTests(unittest.TestCase):
    def test_attempt_is_part_of_dedupe_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            history = Path(directory) / "run-outcomes-history.jsonl"
            first = persist_run_outcomes.build_record(
                _summary(), 123, "https://example.invalid/runs/123", "full",
                run_attempt=1,
            )
            self.assertEqual(first["run_attempt"], 1)
            self.assertEqual(
                persist_run_outcomes.append_record(first, history), "appended"
            )
            # Same step re-run (same attempt) stays a no-op.
            self.assertEqual(
                persist_run_outcomes.append_record(first, history), "duplicate"
            )
            # A second attempt of the same run IS recorded.
            second = persist_run_outcomes.build_record(
                _summary(), 123, "https://example.invalid/runs/123", "full",
                run_attempt=2,
            )
            self.assertEqual(
                persist_run_outcomes.append_record(second, history), "appended"
            )
            stored = [
                json.loads(line)
                for line in history.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(stored), 2)
            self.assertEqual(
                [item["run_attempt"] for item in stored], [1, 2]
            )

    def test_legacy_record_without_attempt_counts_as_attempt_1(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            history = Path(directory) / "run-outcomes-history.jsonl"
            legacy = persist_run_outcomes.build_record(
                _summary(), 77, "https://example.invalid/runs/77", "full"
            )
            del legacy["run_attempt"]
            history.write_text(
                json.dumps(legacy) + "\n", encoding="utf-8"
            )
            attempt_1 = persist_run_outcomes.build_record(
                _summary(), 77, "https://example.invalid/runs/77", "full",
                run_attempt=1,
            )
            self.assertEqual(
                persist_run_outcomes.append_record(attempt_1, history),
                "duplicate",
            )
            attempt_2 = persist_run_outcomes.build_record(
                _summary(), 77, "https://example.invalid/runs/77", "full",
                run_attempt=2,
            )
            self.assertEqual(
                persist_run_outcomes.append_record(attempt_2, history),
                "appended",
            )

    def test_main_run_attempt_flag_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary_path = root / "run-outcomes.json"
            summary_path.write_text(json.dumps(_summary()), encoding="utf-8")
            history = root / "run-outcomes-history.jsonl"
            env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")
            }
            with mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(
                    persist_run_outcomes.main(
                        ["--summary-json", str(summary_path),
                         "--run-id", "9", "--run-attempt", "2",
                         "--history", str(history)]
                    ),
                    0,
                )
            stored = [
                json.loads(line)
                for line in history.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(stored), 1)
            self.assertEqual(stored[0]["run_attempt"], 2)
            # Env fallback: GITHUB_RUN_ATTEMPT without the flag.
            with mock.patch.dict(
                os.environ,
                {**env, "GITHUB_RUN_ID": "10", "GITHUB_RUN_ATTEMPT": "3"},
                clear=True,
            ):
                self.assertEqual(
                    persist_run_outcomes.main(
                        ["--summary-json", str(summary_path),
                         "--history", str(history)]
                    ),
                    0,
                )
            stored = [
                json.loads(line)
                for line in history.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(stored), 2)
            self.assertEqual(stored[1]["run_id"], 10)
            self.assertEqual(stored[1]["run_attempt"], 3)


class RC8JDKCacheTests(unittest.TestCase):
    def test_jdk_cache_key_has_month_qualifier(self) -> None:
        workflow = _workflow()
        restores = []
        saves = []
        months = []
        for job in ("download-apps", "build-apps"):
            for step in _job_steps(workflow, job):
                name = step.get("name") or ""
                if name == "Restore Cached Temurin JDK":
                    restores.append(step["with"]["key"])
                    # A9-01: exact-key only — a restore-keys prefix
                    # fallback would restore last month's JDK at a
                    # month rollover and defeat the rotation (the
                    # Save step re-saves the stale build under the
                    # new key).  See tests/test_r9x_remediation.py
                    # for the rotation-semantics test.
                    self.assertNotIn("restore-keys", step["with"])
                elif name == "Save Cached Temurin JDK":
                    saves.append(step["with"]["key"])
                elif name == "Compute JDK Cache Month":
                    months.append(step["id"])
        self.assertEqual(len(restores), 2)
        self.assertEqual(len(saves), 2)
        self.assertEqual(months, ["jdk-cache-month", "jdk-cache-month"])
        for key in restores + saves:
            # Monthly rotation (RC8-01): the key must name the month
            # output, not just java-version + OS.
            self.assertIn("steps.jdk-cache-month.outputs.month", key)
            self.assertTrue(key.startswith("temurin-jdk-21-"))
        self.assertEqual(set(restores), set(saves))

    def test_setup_java_has_id_and_build_apk_records_jdk_version(self) -> None:
        workflow = _workflow()
        steps = _job_steps(workflow, "build-apps")
        setup = next(
            step for step in steps
            if step.get("name") == "Setup Java"
        )
        self.assertEqual(setup.get("id"), "java")
        build_apk = next(
            step for step in steps
            if step.get("name") == "Build APK"
        )
        self.assertEqual(
            build_apk["env"]["JDK_VERSION"],
            "${{ steps.java.outputs.version }}",
        )

    def test_build_report_records_jdk_version(self) -> None:
        config = PatchConfig(app_name="example", source="source", options=[])
        old_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            os.chdir(directory)
            try:
                with mock.patch.dict(
                    os.environ, {"JDK_VERSION": "21.0.8+9"}, clear=False
                ):
                    _write_build_report(
                        "example", "source", "1.0", "source",
                        ["-e", "Default patch"], [], config, "success",
                        applied_patches=["Default patch"], applying_count=1,
                    )
                report = json.loads(
                    Path("build-metadata/build-report.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(report["jdk_version"], "21.0.8+9")
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("JDK_VERSION", None)
                    _write_build_report(
                        "example", "source", "1.0", "source",
                        ["-e", "Default patch"], [], config, "success",
                        applied_patches=["Default patch"], applying_count=1,
                    )
                report = json.loads(
                    Path("build-metadata/build-report.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertIsNone(report["jdk_version"])
            finally:
                os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
