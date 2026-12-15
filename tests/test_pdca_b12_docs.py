"""PDCA batch 12: docs consistency, expiry ledger, Dependabot automerge,
and the type-unsupported verdict rule (P-58/P-62/P-64/P-65/P-83/P-94).
"""

from __future__ import annotations

import unittest
from datetime import date
from pathlib import Path

from scripts.check_docs_consistency import check
from scripts.check_maintenance_ledger import LEDGER, due_items
from scripts.virustotal_report import derive_verdict

ROOT = Path(__file__).resolve().parent.parent


def _engines(category: str, count: int, start: int = 0) -> dict:
    return {
        f"engine-{start + i}": {"category": category, "result": None}
        for i in range(count)
    }


class DocsConsistencyTests(unittest.TestCase):
    def test_setup_docs_match_code(self) -> None:
        self.assertEqual(check(ROOT), [])

    def test_daily_schedule_and_no_month_boundary_cron_wording(self) -> None:
        # P-83: the every-two-days cron (and its month-boundary wobble)
        # is replaced by a daily 23:00 JST check/build; repository
        # checks run after midnight JST.
        for name in ("SETUP.md", "SETUP.ja.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("23:00", text, name)
        self.assertNotIn(
            "2日に1回", (ROOT / "SETUP.ja.md").read_text(encoding="utf-8")
        )


class MaintenanceLedgerTests(unittest.TestCase):
    def test_nothing_due_at_ledger_creation(self) -> None:
        self.assertEqual(due_items(date(2026, 12, 15)), [])

    def test_unknown_expiry_credentials_become_due(self) -> None:
        due = {item["name"] for item in due_items(date(2027, 6, 1))}
        self.assertIn("PAT", due)
        self.assertIn("VIRUSTOTAL_API_KEY", due)
        self.assertIn("Python 3.11", due)

    def test_keystore_certificate_expiry_recorded(self) -> None:
        cert = next(item for item in LEDGER if "keystore" in item.name)
        # Verified with keytool on 2026-12-15 (alias "public").
        self.assertEqual(cert.expires, date(3021, 4, 18))
        self.assertNotIn(
            cert.name, {item["name"] for item in due_items(date(2027, 6, 1))}
        )

    def test_overdue_flag(self) -> None:
        due = due_items(date(2027, 7, 1))
        self.assertTrue(due)
        self.assertTrue(all(item["overdue"] for item in due))

    def test_ledger_contains_no_secret_values(self) -> None:
        for item in LEDGER:
            self.assertNotIn("ghp_", item.renew_at)
            self.assertNotIn("github_pat_", item.renew_at)


class DependabotAutomergeWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = (
            ROOT / ".github/workflows/dependabot-automerge.yml"
        ).read_text(encoding="utf-8")
        cls.dependabot = (ROOT / ".github/dependabot.yml").read_text(
            encoding="utf-8"
        )

    def test_automerge_only_after_validation_success(self) -> None:
        self.assertIn('workflows: ["Repository Validation"]', self.workflow)
        self.assertIn("workflow_run.conclusion == 'success'", self.workflow)
        self.assertIn('dependabot[bot]', self.workflow)
        self.assertIn("gh pr merge", self.workflow)

    def test_automerge_job_never_checks_out_pr_code(self) -> None:
        automerge = self.workflow.split("  reminders:")[0]
        self.assertNotIn("actions/checkout", automerge)

    def test_weekly_reminder_schedule_after_midnight_jst(self) -> None:
        # Monday 00:30 JST = Sunday 15:30 UTC.
        self.assertIn("cron: '30 15 * * 0'", self.workflow)
        self.assertIn("check_maintenance_ledger.py", self.workflow)
        self.assertIn("7 days", self.workflow)

    def test_dependabot_runs_after_midnight_jst(self) -> None:
        self.assertIn('time: "00:30"', self.dependabot)
        self.assertIn('time: "00:45"', self.dependabot)
        self.assertIn("timezone: Asia/Tokyo", self.dependabot)


class TypeUnsupportedVerdictTests(unittest.TestCase):
    """P-58 owner decision 2026-12-15: type-unsupported engines count
    toward neither side of the verdict."""

    def test_many_unsupported_with_enough_completions_is_clean(self) -> None:
        engines = {**_engines("undetected", 10), **_engines("type-unsupported", 60, 100)}
        self.assertEqual(
            derive_verdict(
                malicious=0,
                suspicious=0,
                harmless=0,
                undetected=10,
                engines=engines,
            ),
            "clean",
        )

    def test_detection_still_withholds_despite_unsupported(self) -> None:
        engines = {
            **_engines("undetected", 10),
            **_engines("type-unsupported", 60, 100),
            "engine-x": {"category": "malicious", "result": "Trojan.X"},
        }
        self.assertEqual(
            derive_verdict(
                malicious=1,
                suspicious=0,
                harmless=0,
                undetected=10,
                engines=engines,
            ),
            "unsafe",
        )

    def test_thin_evidence_floor_still_applies(self) -> None:
        engines = {**_engines("undetected", 9), **_engines("type-unsupported", 60, 100)}
        self.assertEqual(
            derive_verdict(
                malicious=0,
                suspicious=0,
                harmless=0,
                undetected=9,
                engines=engines,
            ),
            "unknown",
        )

    def test_failure_majority_still_unknown(self) -> None:
        engines = {
            **_engines("undetected", 10),
            **_engines("failure", 11, 100),
            **_engines("type-unsupported", 60, 200),
        }
        self.assertEqual(
            derive_verdict(
                malicious=0,
                suspicious=0,
                harmless=0,
                undetected=10,
                engines=engines,
                failure=11,
            ),
            "unknown",
        )


if __name__ == "__main__":
    unittest.main()
