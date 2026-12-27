"""PDCA batch-11 regressions: notes, closure proof, run records.

P-26 excluded/failed legs named in notes; P-52 publish result kept
beside run outcome and incident-filing failure surfaced; P-53
explicit fallback notes; P-57 VT closure needs publish proof and a
strict, tag-matched exclusions file; P-71 Partial marker acceptance;
P-90 push retry; P-91 empty catalog guard; batch-7 handoffs
(compare_recorded_version delegation, apkcombo deterministic sort).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import close_resolved_build_issues as cleanup  # noqa: E402
from scripts import persist_run_outcomes as persist  # noqa: E402
from scripts import release_notes  # noqa: E402
from scripts import save_successful_state as state  # noqa: E402
from scripts import summarize_run_outcomes as summ  # noqa: E402
from scripts import virustotal_gate  # noqa: E402
from src import apkcombo  # noqa: E402
from src.versioning import VersionCandidate  # noqa: E402


def _success_report(**overrides):
    report = {
        "app_name": "appx",
        "source": "srcx",
        "source_name": "srcx",
        "status": "success",
        "version": "2.0.0",
        "failed_patches": [],
        "required_failures": [],
        "required_patches_satisfied": True,
    }
    report.update(overrides)
    return report


class NotesExclusionTests(unittest.TestCase):
    def _render(self, td: Path, exclusions, env=None):
        excl = td / "excl.json"
        excl.write_text(
            json.dumps(
                {"release_tag": "2026.12.15.0000", "exclusions": exclusions}
            )
        )
        with (
            mock.patch.object(
                virustotal_gate, "DEFAULT_EXCLUSIONS_PATH", excl
            ),
            mock.patch.dict(
                os.environ,
                {"RELEASE_TAG": "2026.12.15.0000", **(env or {})},
            ),
        ):
            os.environ.pop("EXPECTED_MATRIX", None)
            return release_notes.render(
                td / "vt.json", td / "base", td / "tags.json", td / "build"
            )

    def test_report_only_excluded_pair_is_named(self) -> None:
        # P-26/H-10: pair outside matrix∩artifact still in table.
        with tempfile.TemporaryDirectory() as tmp:
            text = self._render(
                Path(tmp),
                [
                    {
                        "app_name": "ghostapp",
                        "source": "morphe",
                        "verdict": "unknown",
                    }
                ],
            )
        self.assertIn("Excluded by VirusTotal scan", text)
        self.assertIn("Ghostapp", text)

    def test_malformed_exclusion_record_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                self._render(Path(tmp), [{"app_name": "a"}, "junk"])

    def test_reconcile_and_failed_legs_named(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            (td / "build").mkdir()
            (td / "build" / "fail.json").write_text(
                json.dumps(
                    {
                        "app_name": "failapp",
                        "source": "morphe",
                        "status": "failure",
                    }
                )
            )
            reconcile = td / "reconcile.json"
            reconcile.write_text(
                json.dumps(
                    {
                        "release_tag": "2026.12.15.0000",
                        "exclusions": [
                            {
                                "app_name": "recapp",
                                "source": "morphe",
                                "reason": "digest mismatch",
                            }
                        ],
                    }
                )
            )
            text = self._render(
                td, [], {"RECONCILE_EXCLUSIONS_PATH": str(reconcile)}
            )
        self.assertIn("Excluded during release reconciliation", text)
        self.assertIn("Recapp", text)
        self.assertIn("digest mismatch", text)
        self.assertIn("Not included in this release", text)
        self.assertIn("Failapp", text)

    def test_fallback_notes_are_explicit_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "release_notes.md"
            release_notes.write_fallback_notes(output, "boom")
            release_notes.write_fallback_notes(output, "boom")
            text = output.read_text()
        self.assertEqual(text.count("Release notes unavailable"), 1)
        self.assertIn("boom", text)


class ClosureProofTests(unittest.TestCase):
    ISSUE = {
        "number": 55,
        "title": "[VirusTotal Exclusion] appx (srcx) - excluded",
        "body": "This issue was created automatically.",
        "author": {"login": "someone-else"},
    }

    def test_vt_close_requires_publish_proof(self) -> None:
        self.assertFalse(
            cleanup._issue_resolved(
                self.ISSUE, _success_report(), exclusions=[], published=False
            )
        )
        self.assertTrue(
            cleanup._issue_resolved(
                self.ISSUE, _success_report(), exclusions=[], published=True
            )
        )

    def test_stale_or_malformed_exclusions_prove_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            stale = td / "virustotal_exclusions.json"
            stale.write_text(
                json.dumps(
                    {
                        "release_tag": "OLD",
                        "exclusions": [{"app_name": "a", "source": "s"}],
                    }
                )
            )
            loaded, _ = cleanup._load_exclusions(
                td, stale, expected_tag="2026.12.15.0000"
            )
            self.assertIsNone(loaded)

            malformed = td / "bad.json"
            malformed.write_text(
                json.dumps(
                    {
                        "release_tag": "2026.12.15.0000",
                        "exclusions": [{"app_name": "a"}, "junk"],
                    }
                )
            )
            loaded, _ = cleanup._load_exclusions(
                td, malformed, expected_tag="2026.12.15.0000"
            )
            self.assertIsNone(loaded)

            good = td / "good.json"
            good.write_text(
                json.dumps(
                    {
                        "release_tag": "2026.12.15.0000",
                        "exclusions": [{"app_name": "a", "source": "s"}],
                    }
                )
            )
            loaded, tag = cleanup._load_exclusions(
                td, good, expected_tag="2026.12.15.0000"
            )
            self.assertEqual(tag, "2026.12.15.0000")
            self.assertEqual(len(loaded), 1)

    def test_partial_marker_accepted_from_non_bot(self) -> None:
        # P-71: English auto marker is the acceptance signal.
        issue = {
            "number": 9,
            "title": "[Partial Patch Failure] appx (srcx) - some patches failed",
            "body": "- **App:** appx (com.example)\n\n"
            "This issue was created automatically.\n",
            "author": {"login": "someone-else"},
        }

        def fake_run(args, **_kwargs):
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps([issue])
            )

        with mock.patch.object(cleanup.subprocess, "run", fake_run):
            accepted = cleanup._open_auto_issues()
        self.assertEqual([item["number"] for item in accepted], [9])


class RunRecordTests(unittest.TestCase):
    def _mass_summary(self):
        return summ.summarize(
            [
                {
                    "status": "failure",
                    "app": f"a{i}",
                    "source": "s",
                    "phase": "Build",
                    "category": "X",
                }
                for i in range(12)
            ]
        )

    def test_wording_never_asserts_unfiled_incident(self) -> None:
        summary = self._mass_summary()
        self.assertNotIn(
            "was opened or updated", summ.render_markdown(summary)
        )
        self.assertIn(
            "filing the incident issue FAILED",
            summ.render_markdown(summary, incident_status="failed"),
        )
        self.assertIn(
            "was opened or updated",
            summ.render_markdown(summary, incident_status="filed"),
        )

    def test_collect_failure_is_mass_failure(self) -> None:
        summary = summ.summarize([], [("a", "s"), ("b", "s")])
        self.assertTrue(summary["collect_failed"])
        self.assertTrue(summary["mass_failure"])
        self.assertIn(
            "Outcome collection failed", summ.render_markdown(summary)
        )

    def test_incident_filing_failure_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            for i in range(12):
                (td / f"s{i}.txt").write_text(
                    f"app=a{i}\nsource=s\nstatus=failure\n"
                    "phase=Build\ncategory=X\n"
                )
            with mock.patch.object(
                summ,
                "_publish_incident",
                side_effect=OSError("gh unavailable"),
            ):
                rc = summ.main(
                    [
                        "--directory",
                        str(td),
                        "--report-incident",
                        "--output-json",
                        str(td / "out.json"),
                    ]
                )
            payload = json.loads((td / "out.json").read_text())
        self.assertEqual(rc, 1)
        self.assertEqual(payload["incident_status"], "failed")

    def test_record_keeps_publish_result(self) -> None:
        summary = self._mass_summary()
        summary["release"] = {"tag": "2026.12.15.0000", "published": True}
        summary["incident_status"] = "filed"
        record = persist.build_record(summary, 123, "url", "default")
        self.assertEqual(
            record["release"],
            {"tag": "2026.12.15.0000", "published": True},
        )
        self.assertEqual(record["incident_status"], "filed")
        self.assertIn("collect_failed", record["summary"])

    def test_persist_missing_summary_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = persist.main(
                ["--summary-json", str(Path(tmp) / "missing.json")]
            )
        self.assertEqual(rc, 1)

    def test_push_with_rebase_retries(self) -> None:
        calls = []

        def fake_run(args):
            calls.append(list(args))
            # First push rejected, rebase ok, second push ok.
            rc = 1 if args[:2] == ["git", "push"] and len(calls) == 1 else 0
            return subprocess.CompletedProcess(args, rc)

        self.assertTrue(
            persist.push_with_rebase(fake_run, sleep=lambda _: None)
        )
        self.assertEqual(
            [call[1] for call in calls], ["push", "pull", "push"]
        )



class MassIncidentAutoCloseTests(unittest.TestCase):
    """2026-12-28: filing was automatic, closing was manual (#1755).

    The incident closes only after a comparable-scale full run
    stays below the threshold; targeted/probe runs never close it.
    """

    def _run_main(self, count, *, status="success", verify="full",
                  open_issues=(), close_fails=False, matrix=True):
        commands = []

        def fake_run(cmd, **_kwargs):
            commands.append(list(cmd))
            if cmd[:3] == ["gh", "issue", "list"]:
                return subprocess.CompletedProcess(
                    cmd, 0,
                    stdout=json.dumps(
                        [{"number": n, "title": t} for n, t in open_issues]
                    ),
                    stderr="",
                )
            if cmd[:3] == ["gh", "issue", "close"] and close_fails:
                raise subprocess.CalledProcessError(
                    1, cmd, stderr="close refused"
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            for i in range(count):
                (td / f"s{i}.txt").write_text(
                    f"app=a{i}\nsource=s\nstatus={status}\n"
                    "phase=Build\ncategory=X\n"
                )
            argv = [
                "--directory", str(td),
                "--report-incident",
                "--verify-mode", verify,
                "--run-url", "https://example.invalid/runs/1",
                "--release-tag", "2026.12.28.0000",
                "--release-published", "true",
                "--output-json", str(td / "out.json"),
            ]
            if matrix:
                argv += ["--matrix", json.dumps(
                    [{"app_name": f"a{i}", "source": "s"}
                     for i in range(count)]
                )]
            env = {"GITHUB_OUTPUT": "", "GITHUB_STEP_SUMMARY": ""}
            with (
                mock.patch.dict(os.environ, env),
                mock.patch(
                    "scripts.summarize_run_outcomes.subprocess.run",
                    side_effect=fake_run,
                ),
            ):
                rc = summ.main(argv)
            payload = json.loads((td / "out.json").read_text())
        return rc, payload, commands

    def test_mass_failure_files_incident(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            for i in range(12):
                (td / f"s{i}.txt").write_text(
                    f"app=a{i}\nsource=s\nstatus=failure\n"
                    "phase=Build\ncategory=X\n"
                )
            with (
                mock.patch.dict(
                    os.environ,
                    {"GITHUB_OUTPUT": "", "GITHUB_STEP_SUMMARY": ""},
                ),
                mock.patch.object(summ, "_publish_incident") as publish,
            ):
                rc = summ.main([
                    "--directory", str(td), "--report-incident",
                    "--verify-mode", "full",
                    "--output-json", str(td / "out.json"),
                ])
            payload = json.loads((td / "out.json").read_text())
        self.assertEqual(rc, 0)
        publish.assert_called_once()
        self.assertEqual(payload["incident_status"], "filed")

    def test_comparable_full_run_closes_incident_with_evidence(self) -> None:
        rc, payload, commands = self._run_main(
            60,
            open_issues=[
                (1755, summ.INCIDENT_TITLE),
                (9999, summ.INCIDENT_TITLE + " (human follow-up)"),
            ],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["incident_status"], "closed")
        closes = [c for c in commands if c[:3] == ["gh", "issue", "close"]]
        self.assertEqual(len(closes), 1)
        self.assertEqual(closes[0][3], "1755")
        self.assertIn("completed", closes[0])
        comment = closes[0][closes[0].index("--comment") + 1]
        for evidence in (
            "https://example.invalid/runs/1",
            "Attempted: 60", "success 60", "failure 0",
            "expected_legs 60", "2026.12.28.0000", "published: true",
        ):
            self.assertIn(evidence, comment)

    def test_targeted_build_never_closes_incident(self) -> None:
        rc, payload, commands = self._run_main(
            4, open_issues=[(1755, summ.INCIDENT_TITLE)]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["incident_status"], "close_not_eligible")
        self.assertEqual(commands, [])

    def test_no_open_incident_is_noop(self) -> None:
        rc, payload, commands = self._run_main(60, open_issues=[])
        self.assertEqual(rc, 0)
        self.assertEqual(payload["incident_status"], "no_open_incident")
        self.assertFalse(
            [c for c in commands if c[:3] == ["gh", "issue", "close"]]
        )

    def test_close_failure_exits_nonzero(self) -> None:
        rc, payload, _commands = self._run_main(
            60,
            open_issues=[(1755, summ.INCIDENT_TITLE)],
            close_fails=True,
        )
        self.assertEqual(rc, 1)
        self.assertEqual(payload["incident_status"], "close_failed")

    def test_probe_unknown_matrix_and_collect_failure_never_close(self) -> None:
        base = {
            "mass_failure": False, "collect_failed": False,
            "attempted": 112, "expected_legs": 112,
        }
        self.assertTrue(summ._close_eligible(base, "full")[0])
        self.assertFalse(summ._close_eligible(base, "download-probe")[0])
        self.assertFalse(summ._close_eligible(base, "")[0])
        self.assertFalse(
            summ._close_eligible({**base, "expected_legs": None}, "full")[0]
        )
        self.assertFalse(
            summ._close_eligible({**base, "collect_failed": True}, "full")[0]
        )
        self.assertFalse(
            summ._close_eligible({**base, "mass_failure": True}, "full")[0]
        )
        self.assertFalse(
            summ._close_eligible({**base, "attempted": 49}, "full")[0]
        )

    def test_record_keeps_expected_legs(self) -> None:
        summary = summ.summarize(
            [{"status": "success", "app": "a", "source": "s"}],
            [("a", "s"), ("b", "s")],
        )
        record = persist.build_record(summary, 1, "url", "full")
        self.assertEqual(record["summary"]["expected_legs"], 2)
        unknown = persist.build_record(
            summ.summarize([]), 2, "url", "full"
        )
        self.assertIsNone(unknown["summary"]["expected_legs"])

    def test_mass_incident_close_wiring_pinned(self) -> None:
        # Per-app auto-close must not swallow the systemic incident.
        self.assertFalse(
            summ.INCIDENT_TITLE.startswith(cleanup.AUTO_PREFIXES)
        )
        workflow = (
            ROOT / ".github" / "workflows" / "build.yml"
        ).read_text(encoding="utf-8")
        step = workflow.split(
            "Summarize Run Outcomes and Report Mass Failures", 1
        )[1].split("Download API Count Artifacts", 1)[0]
        self.assertIn("VERIFY_MODE:", step)
        self.assertIn("--report-incident", step)


class CatalogGuardTests(unittest.TestCase):
    def test_empty_releases_never_overwrite_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "catalog.md"
            output.write_text("existing catalog\n")
            with mock.patch.object(
                state, "_release_history", return_value=[]
            ):
                with self.assertRaises(RuntimeError):
                    state._refresh_direct_download_catalog(output)
            self.assertEqual(output.read_text(), "existing catalog\n")

    def test_all_draft_releases_never_overwrite_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "catalog.md"
            with mock.patch.object(
                state,
                "_release_history",
                return_value=[{"draft": True, "tag_name": "x"}],
            ):
                with self.assertRaises(RuntimeError):
                    state._refresh_direct_download_catalog(output)
            self.assertFalse(output.exists())


class Batch7HandoffTests(unittest.TestCase):
    def test_apkcombo_sort_is_deterministic(self) -> None:
        older = VersionCandidate(name="1.0", code="100")
        newer = VersionCandidate(name="1.0", code="200")
        for ordering in ([older, newer], [newer, older]):
            ranked = apkcombo._sort_version_candidates(list(ordering))
            self.assertEqual(ranked[0].code, "200")

if __name__ == "__main__":
    unittest.main()
