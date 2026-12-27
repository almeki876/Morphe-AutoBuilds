"""VT recheck drafts: dedupe once-ever, record only, never auto-send."""

from __future__ import annotations

import json
import subprocess
import unittest

from scripts import vt_recheck_requests as recheck
from scripts.virustotal_gate import compute_exclusions

SHA = "f" * 64


def exclusion(engine="huorong", sha=SHA):
    return {
        "app_name": "swift-backup",
        "source": "okish",
        "detections": [
            {
                "sha256": sha,
                "engine": engine,
                "category": "malicious",
                "detection": "TrojanSpy/Android.Banker.ag",
                "permalink": f"https://www.virustotal.com/gui/file/{sha}",
            }
        ],
    }


class FakeRunner:
    def __init__(self, existing=(), list_rc=0):
        self.existing = list(existing)
        self.list_rc = list_rc
        self.created = []

    def __call__(self, argv, **kwargs):
        if argv[:3] == ["gh", "issue", "list"]:
            return subprocess.CompletedProcess(
                argv, self.list_rc,
                stdout=json.dumps([{"title": t} for t in self.existing]),
                stderr="",
            )
        if argv[:3] == ["gh", "issue", "create"]:
            self.created.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="url", stderr="")
        raise AssertionError(argv)


class RecheckRequestTests(unittest.TestCase):
    def test_one_request_per_hash_engine_pair(self):
        requests = recheck.requests_from_exclusions(
            [exclusion(), exclusion(), exclusion(engine="Other")],
            "2026.12.28.0000",
        )
        self.assertEqual([r.engine for r in requests], ["huorong", "Other"])

    def test_invalid_hash_and_non_detection_skipped(self):
        bad = exclusion(sha="not-a-hash")
        clean = exclusion()
        clean["detections"][0]["category"] = "undetected"
        self.assertEqual(
            recheck.requests_from_exclusions([bad, clean], "tag"), []
        )

    def test_draft_never_asserts_false_positive(self):
        request = recheck.requests_from_exclusions([exclusion()], "tag")[0]
        draft = recheck.draft_email(request)
        self.assertIn("do not know whether this detection is correct", draft)
        self.assertNotIn("false positive", draft.casefold())
        self.assertIn(SHA, draft)

    def test_send_blocked_without_approval_contact_or_route(self):
        known = recheck.requests_from_exclusions([exclusion()], "tag")[0]
        self.assertEqual(
            len(recheck.send_blockers(
                known, approved=False, smtp_configured=False)), 2)
        self.assertEqual(
            recheck.send_blockers(
                known, approved=True, smtp_configured=True), [])
        unknown = recheck.requests_from_exclusions(
            [exclusion(engine="NoSuchEngine")], "tag")[0]
        blockers = recheck.send_blockers(
            unknown, approved=True, smtp_configured=True)
        self.assertEqual(len(blockers), 1)
        self.assertIn("no verified recheck contact", blockers[0])

    def test_record_creates_once_and_skips_existing(self):
        runner = FakeRunner()
        created = recheck.record_requests(
            [exclusion(), exclusion()], "tag", runner=runner)
        self.assertEqual(created, 1)
        self.assertEqual(len(runner.created), 1)
        title = runner.created[0][runner.created[0].index("--title") + 1]
        body = runner.created[0][runner.created[0].index("--body") + 1]
        self.assertIn("No email has been sent", body)
        self.assertIn("seclab@huorong.cn", body)
        again = FakeRunner(existing=[title])
        self.assertEqual(
            recheck.record_requests([exclusion()], "tag", runner=again), 0)
        self.assertEqual(again.created, [])

    def test_failed_listing_aborts_without_creating(self):
        runner = FakeRunner(list_rc=1)
        with self.assertRaises(recheck.RecheckRecordError):
            recheck.record_requests([exclusion()], "tag", runner=runner)
        self.assertEqual(runner.created, [])

    def test_dry_run_records_nothing(self):
        runner = FakeRunner()
        self.assertEqual(
            recheck.record_requests(
                [exclusion()], "tag", runner=runner, dry_run=True), 1)
        self.assertEqual(runner.created, [])

    def test_gate_records_engine_detections(self):
        payload = {"results": [{
            "file": "swift-backup-okish-arm64-v8a.apk",
            "sha256": SHA,
            "verdict": "unsafe",
            "malicious": 1,
            "suspicious": 0,
            "permalink": f"https://www.virustotal.com/gui/file/{SHA}",
            "engines": {
                "huorong": {
                    "category": "malicious",
                    "result": "TrojanSpy/Android.Banker.ag",
                },
                "CleanEngine": {"category": "undetected", "result": None},
            },
        }], "failures": []}
        exclusions = compute_exclusions(
            payload, [("swift-backup", "okish")])
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].detections, [{
            "sha256": SHA,
            "engine": "huorong",
            "category": "malicious",
            "detection": "TrojanSpy/Android.Banker.ag",
            "permalink": f"https://www.virustotal.com/gui/file/{SHA}",
        }])


if __name__ == "__main__":
    unittest.main()
