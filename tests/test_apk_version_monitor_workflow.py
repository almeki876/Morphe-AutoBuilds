from __future__ import annotations

import unittest
from pathlib import Path

import yaml


class ApkVersionMonitorWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = Path(".github/workflows/operations.yml").read_text(
            encoding="utf-8"
        )

    def test_patch_pinning_is_resolved_before_latest_apk_monitoring(self) -> None:
        self.assertLess(
            self.workflow.index("- name: Detect Version-Pinned Apps"),
            self.workflow.index("- name: Check APK Versions"),
        )
        self.assertIn(
            "VERSION_PINNED_APPS: ${{ steps.pinned.outputs.version_pinned_apps }}",
            self.workflow,
        )

    def test_scheduled_operations_run_daily(self) -> None:
        # Owner decision 2026-12-15: update check daily at 23:00 JST
        # (14:00 UTC); repository housekeeping daily in the 00:00
        # hour JST (15:37 UTC). No day-of-month step, so no
        # month-boundary skip.
        self.assertIn("cron: '0 14 * * *'", self.workflow)
        self.assertIn("cron: '37 15 * * *'", self.workflow)
        self.assertEqual(self.workflow.count("    - cron:"), 3)
        self.assertNotIn("cron: '17 3 */2", self.workflow)

    def test_cron_string_serves_trigger_and_job_gate_roles(self) -> None:
        # A5: the cron string must appear in BOTH distinct roles —
        # the schedule trigger and the job-level `if:` gates.  Changing
        # only the trigger (leaving the gates) would make every
        # scheduled job self-skip while a substring/count test stayed
        # green.  Assert on the parsed structure, per role.
        doc = yaml.safe_load(self.workflow)
        on_block = doc.get("on", doc.get(True, {}))  # YAML 1.1: `on` -> True
        schedule = on_block["schedule"]
        self.assertEqual(
            [entry["cron"] for entry in schedule],
            ["0 14 * * *", "37 15 * * *", "17 16 * * 0"],
        )
        # The 23:00 JST check and the 00:37 JST housekeeping jobs
        # each carry their own cron in their `if:`.
        expected = {
            "check-slot-guard": "0 14 * * *",
            "housekeeping-slot-guard": "37 15 * * *",
            "check-upstream": "0 14 * * *",
            "cached-bundle-tags": "0 14 * * *",
            "update-tool-manifest": "37 15 * * *",
            "verify-download-links": "37 15 * * *",
            "backup-repository": "37 15 * * *",
            "provider-health": "17 16 * * 0",
        }
        # cached-bundle-tags also serves the weekly provider-health
        # slot, so it carries that cron in addition to its own.
        for job_name, cron in expected.items():
            job_if = doc["jobs"][job_name]["if"]
            self.assertIn(f"github.event.schedule == '{cron}'", job_if, job_name)
            self.assertIn("github.event_name == 'schedule'", job_if, job_name)
        # No other job is schedule-gated on a different cron.
        for job_name, job in doc["jobs"].items():
            job_if = str(job.get("if") or "")
            if "github.event.schedule" in job_if:
                self.assertIn(job_name, expected)
                self.assertIn(f"'{expected[job_name]}'", job_if, job_name)

    def test_version_monitor_receives_google_play_credentials(self) -> None:
        check_section = self.workflow.split("      - name: Check APK Versions\n", 1)[1].split(
            "      - name:", 1
        )[0]
        self.assertIn("GPLAYDL_API_KEY: ${{ secrets.GPLAYDL_API_KEY }}", check_section)
        self.assertIn("GPLAY_EMAIL: ${{ secrets.GPLAY_EMAIL }}", check_section)
        self.assertIn("GPLAY_AAS_TOKEN: ${{ secrets.GPLAY_AAS_TOKEN }}", check_section)
        self.assertIn("GPLAYDL_PREFERRED_PROFILE: ${{ vars.GPLAYDL_PREFERRED_PROFILE }}", check_section)

    def test_japan_egress_for_version_discovery_is_optional(self) -> None:
        self.assertIn("- name: Connect Version Discovery to Tailscale", self.workflow)
        self.assertIn("id: version-tailscale", self.workflow)
        self.assertIn("- name: Verify Japan Egress", self.workflow)

        connect = self.workflow.split(
            "      - name: Connect Version Discovery to Tailscale\n", 1
        )[1].split("      - name:", 1)[0]
        verify = self.workflow.split(
            "      - name: Verify Japan Egress\n", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn("continue-on-error: true", connect)
        self.assertIn("continue-on-error: true", verify)

    def test_full_requirements_are_installed_for_gplaydl_metadata(self) -> None:
        self.assertIn(
            "pip install --require-hashes -r requirements.txt --quiet",
            self.workflow,
        )

    def test_dispatch_command_ends_without_shell_line_continuation(self) -> None:
        trigger = self.workflow.split(
            "      - name: Start Build for Detected Updates\n", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn('-f apk_updated_apps="${APK_UPDATED_APPS:-[]}"', trigger)
        # scheduled_origin is the final dispatch argument and must
        # not carry a trailing line continuation.
        self.assertIn('-f scheduled_origin="$SCHEDULED_ORIGIN"\n', trigger)
        self.assertNotIn('-f scheduled_origin="$SCHEDULED_ORIGIN" \\\n', trigger)


if __name__ == "__main__":
    unittest.main()
