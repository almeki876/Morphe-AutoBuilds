"""PDCA P-21: backup failures surface instead of warning silently.

Before this fix ``scripts/backup_cache_drafts.py`` turned every
failure into a ``::warning::`` and exited 0, with no issue and no
record of the last successful backup.  These tests pin the new
contract with the fake ``gh`` from ``test_backup_cache_drafts``:

- partial failure keeps the succeeded components, exits 1, and
  opens/updates one deduplicated issue;
- a fully successful backup closes that issue and records the
  last-success time in the state (local file + backup repo);
- stale or unrecorded last success surfaces via ``--check-freshness``;
- configuration errors exit 2; issue-sync failure exits 1.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from scripts import backup_cache_drafts as backup
from tests.test_backup_cache_drafts import BACKUP, HOME, TAG, TAG2, FakeGitHub

T0 = datetime(2026, 12, 15, 0, 37, tzinfo=timezone.utc)


class BackupSurfacingTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGitHub()
        for target, fake in (
            ("run_gh", self.fake.run),
            ("run_gh_to_file", self.fake.run_to_file),
        ):
            patcher = mock.patch.object(backup, target, fake)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.now = T0
        patcher = mock.patch.object(
            backup, "_now", lambda: self.now
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state_file = Path(tmp.name) / "backup-state.json"
        env = {
            "GH_TOKEN": "home-token",
            "BACKUP_REPO_TOKEN": "backup-token",
            "BACKUP_REPO": BACKUP,
        }
        patcher = mock.patch.dict(os.environ, env, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        for key in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY",
                    "BACKUP_STATE_FILE", "GITHUB_RUN_ID"):
            os.environ.pop(key, None)

    def run_backup(self, *extra: str) -> int:
        return backup.main([
            "--repo", HOME, "--skip-code",
            "--state-file", str(self.state_file), *extra,
        ])

    def seed_home(self):
        self.fake.add_asset(HOME, TAG, "a.apk", b"a")
        self.fake.add_asset(HOME, TAG2, "bundle.mpp", b"bundle")

    def read_state(self) -> dict:
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def test_partial_failure_keeps_success_and_opens_issue(self):
        # Only one cache draft exists at home; the other component
        # fails.  The succeeded mirror must stay, the run must
        # exit 1, and one issue must describe both sides.
        self.fake.add_asset(HOME, TAG, "a.apk", b"a")
        result = self.run_backup()
        self.assertEqual(result, 1)
        self.assertIn("a.apk", self.fake.records(BACKUP, TAG))
        self.assertEqual(len(self.fake.issues), 1)
        body = self.fake.issues[0]["body"]
        self.assertIn(f"cache {TAG2}", body)          # failed
        self.assertIn(f"cache {TAG}", body)           # succeeded
        self.assertIn("none recorded", body)          # no full success
        state = self.read_state()
        self.assertEqual(state["last_status"], "partial")
        self.assertIsNone(state["last_success_at"])
        self.assertEqual(
            state["components"][f"cache {TAG}"]["last_success_at"],
            "2026-12-15T00:37:00Z",
        )
        self.assertIsNotNone(
            state["components"][f"cache {TAG2}"]["last_error"]
        )

    def test_repeated_failure_dedups_and_recovery_closes(self):
        self.fake.add_asset(HOME, TAG, "a.apk", b"a")
        self.assertEqual(self.run_backup(), 1)
        self.now = T0 + timedelta(days=1)
        self.assertEqual(self.run_backup(), 1)
        # Same issue, updated with a comment — no duplicate.
        self.assertEqual(len(self.fake.issues), 1)
        self.assertEqual(len(self.fake.issues[0]["comments"]), 1)
        # Fix the missing draft: full success closes the issue and
        # records the last-success time.
        self.fake.add_asset(HOME, TAG2, "bundle.mpp", b"bundle")
        self.now = T0 + timedelta(days=2)
        self.assertEqual(self.run_backup(), 0)
        self.assertEqual(self.fake.issues[0]["state"], "closed")
        self.assertIn("Recovered", self.fake.issues[0]["comments"][-1])
        state = self.read_state()
        self.assertEqual(state["last_status"], "success")
        self.assertEqual(state["last_success_at"],
                         "2026-12-17T00:37:00Z")
        self.assertEqual(state["failed_components"], [])

    def test_stale_previous_success_is_named_in_issue(self):
        self.seed_home()
        self.state_file.write_text(json.dumps({
            "version": 1,
            "last_success_at": "2026-12-01T00:37:00Z",
            "components": {},
        }), encoding="utf-8")
        self.fake.broken_repos.add(BACKUP)
        self.assertEqual(self.run_backup(), 1)
        body = self.fake.issues[0]["body"]
        self.assertIn("2026-12-01T00:37:00Z", body)
        self.assertIn("14.0 day(s) ago", body)
        # The stale success time is preserved, not overwritten.
        self.assertEqual(self.read_state()["last_success_at"],
                         "2026-12-01T00:37:00Z")

    def test_stale_gap_is_noted_when_backup_recovers(self):
        self.seed_home()
        self.state_file.write_text(json.dumps({
            "version": 1,
            "last_success_at": "2026-12-01T00:37:00Z",
            "components": {},
        }), encoding="utf-8")
        self.fake.issues.append({
            "number": 7, "title": backup.ISSUE_TITLE, "body": "old",
            "state": "open", "comments": [],
        })
        self.assertEqual(self.run_backup(), 0)
        self.assertEqual(self.fake.issues[0]["state"], "closed")
        self.assertIn("14.0 day(s)",
                      self.fake.issues[0]["comments"][-1])
        self.assertEqual(self.read_state()["last_success_at"],
                         "2026-12-15T00:37:00Z")

    def test_remote_state_persists_last_success(self):
        # No local state file: the backup repo's own state draft is
        # the record the freshness check reads back.
        self.seed_home()
        result = backup.main(["--repo", HOME, "--skip-code"])
        self.assertEqual(result, 0)
        self.assertIn(backup.STATE_ASSET,
                      self.fake.records(BACKUP, backup.STATE_TAG))
        self.now = T0 + timedelta(days=2)
        self.assertEqual(
            backup.main(["--repo", HOME, "--check-freshness"]), 0
        )
        self.assertEqual(self.fake.issues, [])
        self.now = T0 + timedelta(days=10)
        self.assertEqual(
            backup.main(["--repo", HOME, "--check-freshness"]), 1
        )
        self.assertEqual(len(self.fake.issues), 1)
        self.assertIn("backup freshness",
                      self.fake.issues[0]["body"])

    def test_freshness_check_states(self):
        def check() -> int:
            return backup.main([
                "--repo", HOME, "--check-freshness",
                "--state-file", str(self.state_file),
            ])

        # Unrecorded: surfaces.
        self.assertEqual(check(), 1)
        self.assertEqual(len(self.fake.issues), 1)
        # Fresh: quiet, and the open issue is left for the next
        # real backup to close (freshness alone is not recovery).
        self.state_file.write_text(json.dumps({
            "version": 1,
            "last_success_at": "2026-12-14T00:37:00Z",
            "components": {},
        }), encoding="utf-8")
        self.assertEqual(check(), 0)
        self.assertEqual(self.fake.issues[0]["state"], "open")
        # Stale again: same issue, one more comment.
        self.state_file.write_text(json.dumps({
            "version": 1,
            "last_success_at": "2026-12-01T00:37:00Z",
            "components": {},
        }), encoding="utf-8")
        self.assertEqual(check(), 1)
        self.assertEqual(len(self.fake.issues), 1)
        self.assertEqual(len(self.fake.issues[0]["comments"]), 1)

    def test_nothing_requested_is_a_config_error(self):
        result = backup.main([
            "--repo", HOME, "--skip-caches", "--skip-code",
        ])
        self.assertEqual(result, 2)
        self.assertEqual(len(self.fake.issues), 1)

    def test_no_issue_flag_keeps_exit_code(self):
        self.fake.add_asset(HOME, TAG, "a.apk", b"a")
        self.assertEqual(self.run_backup("--no-issue"), 1)
        self.assertEqual(self.fake.issues, [])

    def test_issue_sync_failure_surfaces(self):
        # Backup itself succeeds, but the issue state cannot be
        # read/closed: that must not pass silently either.
        self.seed_home()
        real_run = self.fake.run

        def run(command, *, token=None, timeout=300):
            if command[:2] == ["gh", "issue"]:
                return subprocess.CompletedProcess(
                    command, 1, "", "HTTP 403: Forbidden"
                )
            return real_run(command, token=token, timeout=timeout)

        with mock.patch.object(backup, "run_gh", run):
            self.assertEqual(self.run_backup(), 1)
        # The backup data still landed.
        self.assertIn("a.apk", self.fake.records(BACKUP, TAG))

    def test_github_outputs_report_status(self):
        self.seed_home()
        output = self.state_file.parent / "github-output.txt"
        with mock.patch.dict(os.environ,
                             {"GITHUB_OUTPUT": str(output)}):
            self.assertEqual(self.run_backup(), 0)
        text = output.read_text(encoding="utf-8")
        self.assertIn("backup_status=success", text)
        self.assertIn(
            "backup_last_success_at=2026-12-15T00:37:00Z", text
        )
        self.assertIn("backup_stale=false", text)

    def test_secrets_are_scrubbed_from_errors(self):
        self.assertEqual(
            backup._scrub("token backup-token leaked", "backup-token"),
            "token *** leaked",
        )


if __name__ == "__main__":
    unittest.main()
