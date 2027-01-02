"""VT ledger / signer handoff loss (2027-01-01) regression tests.

The create-release fold landed (+46 VT requests, 10 signer
first-observations) and both commit paths then silently lost it:
the ledger commit rebased without --autostash over unstaged signer
changes, and the persist state publisher's reset --hard wiped the
unpacked copies before any commit step saw them.  These tests pin
every leg of the fix, including deliberately-broken shapes that
must fail.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_workflow(name: str) -> dict:
    return yaml.safe_load(
        (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
    )


def steps_by_name(job: dict, name: str) -> list[dict]:
    return [s for s in job["steps"] if s.get("name") == name]


class ScanDeltaAccumulationTests(unittest.TestCase):
    def test_delta_accumulates_across_flushes(self) -> None:
        from scripts import scan_virustotal

        with tempfile.TemporaryDirectory() as directory:
            delta = Path(directory) / "vt-usage-delta.json"
            env = {"VT_USAGE_DELTA_PATH": str(delta)}
            with mock.patch.dict(os.environ, env):
                os.environ.pop("VT_API_USAGE_PATH", None)
                scan_virustotal.record_scan_vt_usage(5)
                scan_virustotal.record_scan_vt_usage(7)
                scan_virustotal.record_scan_vt_usage(0)
            payload = json.loads(delta.read_text(encoding="utf-8"))
        self.assertEqual(payload["version"], 2)
        self.assertEqual(len(payload["entries"]), 1)
        self.assertEqual(payload["entries"][0]["requests"], 12)
        self.assertEqual(payload["entries"][0]["source"], "scan")

    def test_delta_accumulates_onto_legacy_shape(self) -> None:
        from scripts import scan_virustotal

        with tempfile.TemporaryDirectory() as directory:
            delta = Path(directory) / "vt-usage-delta.json"
            delta.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "day": "2026-12-15",
                        "requests": 3,
                        "source": "scan",
                    }
                ),
                encoding="utf-8",
            )
            scan_virustotal._write_vt_usage_delta(delta, 4)
            payload = json.loads(delta.read_text(encoding="utf-8"))
        by_day = {e["day"]: e["requests"] for e in payload["entries"]}
        self.assertEqual(by_day["2026-12-15"], 3)
        self.assertEqual(sum(by_day.values()), 7)


class AggregateVerificationTests(unittest.TestCase):
    def _write_delta(self, root: Path, payload: dict) -> Path:
        delta_dir = root / "vt-usage" / "leg"
        delta_dir.mkdir(parents=True)
        (delta_dir / "vt-usage-delta.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        return root / "vt-usage"

    def test_entries_shape_folds(self) -> None:
        from scripts import aggregate_vt_usage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = self._write_delta(
                root,
                {
                    "version": 2,
                    "entries": [
                        {
                            "day": "2027-01-01",
                            "requests": 5,
                            "source": "scan",
                        },
                        {
                            "day": "2027-01-01",
                            "requests": 7,
                            "source": "scan",
                        },
                    ],
                },
            )
            ledger = root / "virustotal-api-usage.json"
            total = aggregate_vt_usage.aggregate(delta_dir, ledger, fold_tag='test')
            payload = json.loads(ledger.read_text(encoding="utf-8"))
        self.assertEqual(total, 12)
        self.assertEqual(payload["days"]["2027-01-01"]["total"], 12)

    def test_delta_not_landing_raises(self) -> None:
        # Deliberately broken: the recorder silently does nothing.
        # Delta present + ledger unchanged must fail, not warn.
        from scripts import aggregate_vt_usage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = self._write_delta(
                root,
                {
                    "version": 1,
                    "day": "2027-01-01",
                    "requests": 46,
                    "source": "scan",
                },
            )
            ledger = root / "virustotal-api-usage.json"
            with mock.patch.object(
                aggregate_vt_usage,
                "record_vt_api_usage",
                return_value={"total": 0, "over_threshold": False},
            ):
                with self.assertRaises(RuntimeError):
                    aggregate_vt_usage.aggregate(delta_dir, ledger, fold_tag='test')

    def test_recorder_failure_raises(self) -> None:
        from scripts import aggregate_vt_usage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = self._write_delta(
                root,
                {
                    "version": 1,
                    "day": "2027-01-01",
                    "requests": 1,
                    "source": "scan",
                },
            )
            ledger = root / "virustotal-api-usage.json"
            with mock.patch.object(
                aggregate_vt_usage,
                "record_vt_api_usage",
                side_effect=ValueError("corrupt ledger"),
            ):
                with self.assertRaises(RuntimeError):
                    aggregate_vt_usage.aggregate(delta_dir, ledger, fold_tag='test')


class SnapshotPersistInputsTests(unittest.TestCase):
    def test_snapshot_copies_ledger_and_signer_itself(self) -> None:
        from scripts import create_release

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "virustotal-api-usage.json").write_text(
                '{"version": 1, "days": {}}', encoding="utf-8"
            )
            (root / "signer-observations.json").write_text(
                '{"apps": {}}', encoding="utf-8"
            )
            snapshot = root / "persist-inputs"
            cwd = os.getcwd()
            try:
                os.chdir(root)
                with mock.patch.dict(
                    os.environ, {"GITHUB_ACTIONS": "true"}
                ), mock.patch.object(
                    create_release, "PERSIST_INPUTS_DIR", snapshot
                ), mock.patch.object(
                    create_release,
                    "REPORT_ROOT",
                    root / "build-results",
                ), mock.patch.object(
                    create_release,
                    "BASE_INPUTS_DIR",
                    root / "base-apk-inputs",
                ), mock.patch.object(
                    create_release,
                    "EXCLUSIONS_PATH",
                    root / "virustotal_exclusions.json",
                ):
                    create_release.snapshot_persist_inputs()
            finally:
                os.chdir(cwd)
            self.assertTrue(
                (snapshot / "virustotal-api-usage.json").is_file()
            )
            self.assertTrue(
                (snapshot / "signer-observations.json").is_file()
            )


class SaveStateHandoffTests(unittest.TestCase):
    def test_apply_merges_delta_onto_concurrent_main(self) -> None:
        from scripts import save_successful_state as save

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = root / "virustotal-api-usage.json"
            signer = root / "signer-observations.json"
            # Fresh main already advanced concurrently (+10 scan,
            # one signer observation by another run).
            ledger.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "days": {
                            "2027-01-01": {
                                "by_source": {"scan": 10},
                                "total": 10,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            signer.write_text(
                json.dumps(
                    {
                        "apps": {
                            "app": {
                                "providers": {
                                    "unknown": {
                                        "first_seen": "2027-01-01",
                                        "last_seen": "2027-01-01",
                                        "observations": 1,
                                        "signer_sha256": ["aa"],
                                    }
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            handoff = {
                "ledger_delta": {("2027-01-01", "scan"): 46},
                "signer": (
                    {"apps": {}},
                    {
                        "apps": {
                            "app": {
                                "providers": {
                                    "unknown": {
                                        "first_seen": "2027-01-01",
                                        "last_seen": "2027-01-01",
                                        "observations": 2,
                                        "signer_sha256": ["bb"],
                                    }
                                }
                            }
                        }
                    },
                ),
            }
            with mock.patch.object(
                save, "VT_USAGE_LEDGER_FILE", ledger
            ), mock.patch.object(save, "SIGNER_REGISTRY_FILE", signer):
                changed = save._apply_committed_state_handoff(handoff)
            ledger_payload = json.loads(ledger.read_text(encoding="utf-8"))
            signer_payload = json.loads(signer.read_text(encoding="utf-8"))
        self.assertTrue(changed)
        day = ledger_payload["days"]["2027-01-01"]
        self.assertEqual(day["by_source"]["scan"], 56)
        self.assertEqual(day["total"], 56)
        record = signer_payload["apps"]["app"]["providers"]["unknown"]
        self.assertEqual(record["observations"], 3)
        self.assertEqual(record["signer_sha256"], ["aa", "bb"])

    def test_capture_computes_delta_against_head(self) -> None:
        from scripts import save_successful_state as save

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = root / "virustotal-api-usage.json"
            signer = root / "signer-observations.json"
            ledger.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "days": {
                            "2027-01-01": {
                                "by_source": {"scan": 52},
                                "total": 52,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            signer.write_text('{"apps": {}}', encoding="utf-8")
            head = {
                ledger.name: {
                    "version": 1,
                    "days": {
                        "2027-01-01": {
                            "by_source": {"scan": 6},
                            "total": 6,
                        }
                    },
                },
                signer.name: {"apps": {}},
            }
            with mock.patch.object(
                save, "VT_USAGE_LEDGER_FILE", ledger
            ), mock.patch.object(
                save, "SIGNER_REGISTRY_FILE", signer
            ), mock.patch.object(
                save,
                "_head_json_object",
                side_effect=lambda path, ref='HEAD': head[path.name],
            ):
                handoff = save._capture_committed_state_handoff()
        self.assertEqual(
            handoff["ledger_delta"], {("2027-01-01", "scan"): 46}
        )


class HandoffGuardTests(unittest.TestCase):
    def _tree(self, root: Path, snapshot_total: int, current_total: int):
        snapshot = root / "persist-inputs"
        snapshot.mkdir()
        for path, total in (
            (snapshot / "virustotal-api-usage.json", snapshot_total),
            (root / "virustotal-api-usage.json", current_total),
        ):
            path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "days": {
                            "2027-01-01": {
                                "by_source": {"scan": total},
                                "total": total,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
        return snapshot

    def test_guard_detects_lost_delta(self) -> None:
        # Deliberately broken shape: snapshot folded +46, working
        # tree reverted to the base.  The guard must report it.
        from scripts import check_state_handoff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = self._tree(root, 52, 6)
            losses = check_state_handoff.check_handoff(
                snapshot,
                root / "virustotal-api-usage.json",
                root / "signer-observations.json",
            )
        self.assertEqual(len(losses), 1)
        self.assertIn("snapshot has 52", losses[0])

    def test_guard_passes_when_landed(self) -> None:
        from scripts import check_state_handoff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = self._tree(root, 52, 52)
            losses = check_state_handoff.check_handoff(
                snapshot,
                root / "virustotal-api-usage.json",
                root / "signer-observations.json",
            )
        self.assertEqual(losses, [])


class WorkflowWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = load_workflow("build.yml")

    def test_ledger_commit_steps_both_files_autostash_error(self) -> None:
        found = []
        for job_name in ("create-release", "resume-draft-release"):
            job = self.doc["jobs"][job_name]
            steps = steps_by_name(job, "Commit VirusTotal Usage Ledger")
            self.assertEqual(len(steps), 1, job_name)
            run = steps[0]["run"]
            found.append(run)
            self.assertIn("virustotal-api-usage.json", run)
            self.assertIn("signer-observations.json", run)
            self.assertIn("git pull --rebase --autostash", run)
            self.assertIn("::error::", run)
            self.assertIn("exit 1", run)
            # The old silent-loss shape must be gone.
            self.assertNotIn("git pull --rebase origin main &&", run)
            self.assertNotIn("accounting for this resume is lost", run)

    def test_aggregate_steps_fail_loudly(self) -> None:
        for job_name in ("create-release", "resume-draft-release"):
            job = self.doc["jobs"][job_name]
            steps = steps_by_name(job, "Aggregate VirusTotal Scan Usage")
            self.assertEqual(len(steps), 1, job_name)
            self.assertNotEqual(
                steps[0].get("continue-on-error"), True, job_name
            )

    def test_resume_collects_vt_usage(self) -> None:
        job = self.doc["jobs"]["resume-draft-release"]
        text = "\n".join(
            str(step.get("run") or "") for step in job["steps"]
        )
        self.assertIn("vt-usage,signer-observations", text)

    def test_persist_guard_runs_before_commit(self) -> None:
        job = self.doc["jobs"]["persist-successful-state"]
        names = [step.get("name") for step in job["steps"]]
        self.assertIn("Verify Committed-State Handoff Landed", names)
        self.assertLess(
            names.index("Verify Committed-State Handoff Landed"),
            names.index("Commit State When Changed"),
        )
        guard = steps_by_name(
            job, "Verify Committed-State Handoff Landed"
        )[0]
        self.assertIn("check_state_handoff.py", guard["run"])
        self.assertNotEqual(guard.get("continue-on-error"), True)



class JudicialRemediationTests(unittest.TestCase):
    def test_apply_noop_when_fresh_already_contains_snapshot(self) -> None:
        # Judicial reproduction: create-release commit landed
        # (fresh = 52, observations 10); re-applying the captured
        # delta must stay 52 / 10, not double to 98 / 20.  The
        # fixture tag is a permitted one: the historical
        # 2027.01.01.1443 is resume-forbidden since the
        # 2027-01-02 recovery and the handoff guard refuses it
        # (tests/test_resume_forbidden_tags.py).
        from scripts import save_successful_state as save

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = root / "virustotal-api-usage.json"
            signer = root / "signer-observations.json"
            history_record = {
                "tag": "2027.01.02.1200", "file": "leg/vt.json",
                "day": "2027-01-01", "source": "scan", "count": 46,
            }
            ledger.write_text(json.dumps({
                "version": 1,
                "days": {"2027-01-01": {
                    "by_source": {"scan": 52}, "total": 52}},
                "fold_history": [history_record],
            }), encoding="utf-8")
            record = {
                "first_seen": "2027-01-01",
                "last_seen": "2027-01-01",
                "observations": 10,
                "signer_sha256": ["aa"],
            }
            signer.write_text(json.dumps({
                "apps": {"app": {"providers": {"unknown": record}}},
                "changes": [],
                "version": 1,
            }), encoding="utf-8")
            handoff = {
                "ledger_delta": {("2027-01-01", "scan"): 46},
                "ledger_snapshot": {("2027-01-01", "scan"): 52},
                "ledger_fold_tag": "2027.01.02.1200",
                "ledger_history": {
                    json.dumps(history_record, sort_keys=True)},
                "signer": (
                    {"apps": {}, "changes": []},
                    {
                        "apps": {"app": {"providers": {
                            "unknown": dict(record)}}},
                        "changes": [],
                    },
                ),
                "signer_fold_tag": "2027.01.02.1200",
            }
            with mock.patch.object(
                save, "VT_USAGE_LEDGER_FILE", ledger
            ), mock.patch.object(save, "SIGNER_REGISTRY_FILE", signer):
                save._apply_committed_state_handoff(handoff)
            day = json.loads(ledger.read_text())["days"]["2027-01-01"]
            obs = json.loads(signer.read_text())["apps"]["app"][
                "providers"]["unknown"]["observations"]
        self.assertEqual(day["total"], 52)
        self.assertEqual(obs, 10)

    def test_signer_changes_merge_and_guard(self) -> None:
        from scripts import check_state_handoff, save_successful_state as save

        change = {
            "app": "app", "provider": "unknown",
            "recorded_signer_sha256": ["aa"],
            "observed_signer_sha256": ["bb"],
            "date": "2027-01-01",
        }
        fresh = {"apps": {}, "changes": [], "version": 1}
        changed = save._merge_signer_registry(
            {"apps": {}, "changes": []},
            {"apps": {}, "changes": [change]},
            fresh,
        )
        self.assertTrue(changed)
        self.assertEqual(fresh["changes"], [change])
        # Guard detects a missing change record.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "persist-inputs"
            snapshot.mkdir()
            (snapshot / "signer-observations.json").write_text(
                json.dumps({"apps": {}, "changes": [change]}),
                encoding="utf-8",
            )
            (root / "signer-observations.json").write_text(
                json.dumps({"apps": {}, "changes": []}),
                encoding="utf-8",
            )
            losses = check_state_handoff.check_handoff(
                snapshot,
                root / "virustotal-api-usage.json",
                root / "signer-observations.json",
            )
        self.assertEqual(len(losses), 1)
        self.assertIn("SIGNER_CHANGE", losses[0])

    def test_guard_detects_older_day_loss_within_retention(self) -> None:
        from scripts import check_state_handoff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "persist-inputs"
            snapshot.mkdir()
            (snapshot / "virustotal-api-usage.json").write_text(
                json.dumps({"version": 1, "days": {
                    "2026-12-31": {"by_source": {"scan": 40}, "total": 40},
                    "2027-01-01": {"by_source": {"recovery": 2}, "total": 2},
                }}), encoding="utf-8")
            (root / "virustotal-api-usage.json").write_text(
                json.dumps({"version": 1, "days": {
                    "2027-01-01": {"by_source": {"recovery": 2}, "total": 2},
                }}), encoding="utf-8")
            losses = check_state_handoff.check_handoff(
                snapshot,
                root / "virustotal-api-usage.json",
                root / "signer-observations.json",
            )
        self.assertEqual(len(losses), 1)
        self.assertIn("2026-12-31", losses[0])

    # Fold-tag fixtures use 2027.01.02.1200, not the historical
    # 2027.01.01.1443: that tag is resume-forbidden since the
    # 2027-01-02 synthetic-delta recovery and aggregate now
    # refuses it (see tests/test_resume_forbidden_tags.py).
    def test_aggregate_fold_tag_idempotent(self) -> None:
        from scripts import aggregate_vt_usage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "vt-usage" / "leg"
            delta_dir.mkdir(parents=True)
            (delta_dir / "vt-usage-delta.json").write_text(json.dumps({
                "version": 1, "day": "2027-01-01",
                "requests": 46, "source": "scan",
            }), encoding="utf-8")
            ledger = root / "virustotal-api-usage.json"
            first = aggregate_vt_usage.aggregate(
                root / "vt-usage", ledger, fold_tag="2027.01.02.1200")
            second = aggregate_vt_usage.aggregate(
                root / "vt-usage", ledger, fold_tag="2027.01.02.1200")
            payload = json.loads(ledger.read_text())
        self.assertEqual((first, second), (46, 0))
        self.assertEqual(payload["days"]["2027-01-01"]["total"], 46)
        self.assertEqual(payload["last_fold_tag"], "2027.01.02.1200")

    def test_signer_fold_tag_idempotent(self) -> None:
        from scripts import aggregate_signer_observations as agg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "signer-observations" / "app-src"
            delta_dir.mkdir(parents=True)
            (delta_dir / "signer-observations-delta.json").write_text(
                json.dumps([{
                    "app": "app", "provider": "unknown",
                    "signer_sha256": ["aa"], "date": "2027-01-01",
                }]), encoding="utf-8")
            registry = root / "signer-observations.json"
            registry.write_text(
                json.dumps({"apps": {}, "changes": [], "version": 1}),
                encoding="utf-8")
            first = agg.aggregate(
                root / "signer-observations", registry,
                fold_tag="2027.01.02.1200")
            second = agg.aggregate(
                root / "signer-observations", registry,
                fold_tag="2027.01.02.1200")
            payload = json.loads(registry.read_text())
        self.assertEqual((first, second), (1, 0))
        obs = payload["apps"]["app"]["providers"]["unknown"][
            "observations"]
        self.assertEqual(obs, 1)

    def test_malformed_delta_raises(self) -> None:
        from scripts import aggregate_vt_usage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "vt-usage"
            delta_dir.mkdir()
            (delta_dir / "bad.json").write_text("{broken", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                aggregate_vt_usage.aggregate(
                    delta_dir, root / "virustotal-api-usage.json")

    def test_signer_replacement_deleted_and_bool(self) -> None:
        from scripts import save_successful_state as save

        base_record = {
            "first_seen": "2026-12-01", "last_seen": "2026-12-01",
            "observations": 5, "signer_sha256": ["aa"],
        }
        snap_record = {
            "first_seen": "2027-01-01", "last_seen": "2027-01-01",
            "observations": 1, "signer_sha256": ["bb"],
        }
        # Replacement: snapshot wins wholesale, old signer not back.
        fresh = {"apps": {"app": {"providers": {
            "unknown": dict(base_record)}}}, "changes": []}
        save._merge_signer_registry(
            {"apps": {"app": {"providers": {"unknown": base_record}}}},
            {"apps": {"app": {"providers": {"unknown": snap_record}}}},
            fresh,
        )
        record = fresh["apps"]["app"]["providers"]["unknown"]
        self.assertEqual(record["signer_sha256"], ["bb"])
        self.assertEqual(record["observations"], 1)
        # Deleted on main + unchanged snapshot: no resurrection.
        fresh2 = {"apps": {}, "changes": []}
        changed = save._merge_signer_registry(
            {"apps": {"app": {"providers": {"unknown": base_record}}}},
            {"apps": {"app": {"providers": {"unknown": base_record}}}},
            fresh2,
        )
        self.assertFalse(changed)
        self.assertEqual(fresh2["apps"], {})
        # Bool observations are not counts.
        bool_record = dict(base_record, observations=True)
        fresh3 = {"apps": {"app": {"providers": {
            "unknown": dict(base_record)}}}, "changes": []}
        save._merge_signer_registry(
            {"apps": {"app": {"providers": {"unknown": base_record}}}},
            {"apps": {"app": {"providers": {"unknown": bool_record}}}},
            fresh3,
        )
        self.assertEqual(
            fresh3["apps"]["app"]["providers"]["unknown"]
            ["observations"], 5)

    def test_ledger_commit_steps_have_no_continue_on_error(self) -> None:
        doc = load_workflow("build.yml")
        for job_name in ("create-release", "resume-draft-release"):
            steps = steps_by_name(
                doc["jobs"][job_name], "Commit VirusTotal Usage Ledger")
            self.assertEqual(len(steps), 1, job_name)
            self.assertNotEqual(
                steps[0].get("continue-on-error"), True, job_name)
            self.assertEqual(steps[0].get("if"), "always()", job_name)



class JudicialThirdRoundTests(unittest.TestCase):
    def test_partial_fold_atomic_vt(self) -> None:
        from scripts import aggregate_vt_usage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "vt-usage"
            (delta_dir / "a").mkdir(parents=True)
            (delta_dir / "a" / "vt-usage-delta.json").write_text(
                json.dumps({"version": 1, "day": "2027-01-01",
                            "requests": 46, "source": "scan"}),
                encoding="utf-8")
            (delta_dir / "b").mkdir()
            (delta_dir / "b" / "vt-usage-delta.json").write_text(
                json.dumps({"version": 1, "day": "not-a-day",
                            "requests": 1, "source": "scan"}),
                encoding="utf-8")
            ledger = root / "virustotal-api-usage.json"
            with self.assertRaises(RuntimeError):
                aggregate_vt_usage.aggregate(
                    delta_dir, ledger, fold_tag="T1")
            self.assertFalse(ledger.exists())
            # Fix the bad delta; fold once, re-run stays 47.
            (delta_dir / "b" / "vt-usage-delta.json").write_text(
                json.dumps({"version": 1, "day": "2027-01-01",
                            "requests": 1, "source": "scan"}),
                encoding="utf-8")
            aggregate_vt_usage.aggregate(delta_dir, ledger, fold_tag="T1")
            aggregate_vt_usage.aggregate(delta_dir, ledger, fold_tag="T1")
            total = json.loads(ledger.read_text())["days"][
                "2027-01-01"]["total"]
        self.assertEqual(total, 47)

    def test_partial_fold_atomic_signer(self) -> None:
        from scripts import aggregate_signer_observations as agg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "signer-observations"
            (delta_dir / "a").mkdir(parents=True)
            (delta_dir / "a" / "d.json").write_text(json.dumps([{
                "app": "app", "provider": "unknown",
                "signer_sha256": ["aa"], "date": "2027-01-01",
            }]), encoding="utf-8")
            (delta_dir / "b").mkdir()
            (delta_dir / "b" / "d.json").write_text(
                "{broken", encoding="utf-8")
            registry = root / "signer-observations.json"
            registry.write_text(
                json.dumps({"apps": {}, "changes": [], "version": 1}),
                encoding="utf-8")
            with self.assertRaises(ValueError):
                agg.aggregate(delta_dir, registry, fold_tag="T1")
            payload = json.loads(registry.read_text())
            self.assertEqual(payload["apps"], {})
            (delta_dir / "b" / "d.json").write_text(
                "[]", encoding="utf-8")
            agg.aggregate(delta_dir, registry, fold_tag="T1")
            agg.aggregate(delta_dir, registry, fold_tag="T1")
            obs = json.loads(registry.read_text())["apps"]["app"][
                "providers"]["unknown"]["observations"]
        self.assertEqual(obs, 1)

    def test_concurrent_count_does_not_read_as_landed(self) -> None:
        # snapshot 52 (tag T1), fresh main 56 from another run
        # (history OTHER): delta 46 must still apply -> 102.
        from scripts import save_successful_state as save

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = root / "virustotal-api-usage.json"
            signer = root / "signer-observations.json"
            ledger.write_text(json.dumps({
                "version": 1,
                "days": {"2027-01-01": {
                    "by_source": {"scan": 56}, "total": 56}},
                "fold_history": [{
                    "tag": "OTHER", "file": "x/vt.json",
                    "day": "2027-01-01", "source": "scan",
                    "count": 50}],
            }), encoding="utf-8")
            signer.write_text(json.dumps({
                "apps": {}, "changes": [], "version": 1}),
                encoding="utf-8")
            record = {
                "tag": "T1", "file": "leg/vt.json",
                "day": "2027-01-01", "source": "scan", "count": 46,
            }
            handoff = {
                "ledger_delta": {("2027-01-01", "scan"): 46},
                "ledger_snapshot": {("2027-01-01", "scan"): 52},
                "ledger_fold_tag": "T1",
                "ledger_history": {json.dumps(record, sort_keys=True)},
                "signer": None,
                "signer_fold_tag": "",
                "signer_history": set(),
            }
            with mock.patch.object(
                save, "VT_USAGE_LEDGER_FILE", ledger
            ), mock.patch.object(save, "SIGNER_REGISTRY_FILE", signer):
                save._apply_committed_state_handoff(handoff)
            total = json.loads(ledger.read_text())["days"][
                "2027-01-01"]["total"]
        self.assertEqual(total, 102)

    def test_same_tag_new_delta_folds_increment_only(self) -> None:
        from scripts import aggregate_vt_usage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "vt-usage"
            (delta_dir / "a").mkdir(parents=True)
            (delta_dir / "a" / "vt.json").write_text(json.dumps({
                "version": 1, "day": "2027-01-01",
                "requests": 46, "source": "scan"}), encoding="utf-8")
            ledger = root / "virustotal-api-usage.json"
            aggregate_vt_usage.aggregate(delta_dir, ledger, fold_tag="T1")
            (delta_dir / "b").mkdir()
            (delta_dir / "b" / "vt.json").write_text(json.dumps({
                "version": 1, "day": "2027-01-01",
                "requests": 10, "source": "scan"}), encoding="utf-8")
            folded = aggregate_vt_usage.aggregate(
                delta_dir, ledger, fold_tag="T1")
            total = json.loads(ledger.read_text())["days"][
                "2027-01-01"]["total"]
        self.assertEqual((folded, total), (10, 56))

    def test_signer_zero_fold_then_new_event_lands(self) -> None:
        from scripts import aggregate_signer_observations as agg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "signer-observations"
            delta_dir.mkdir()
            registry = root / "signer-observations.json"
            registry.write_text(
                json.dumps({"apps": {}, "changes": [], "version": 1}),
                encoding="utf-8")
            first = agg.aggregate(delta_dir, registry, fold_tag="T1")
            (delta_dir / "d.json").write_text(json.dumps([{
                "app": "app", "provider": "unknown",
                "signer_sha256": ["aa"], "date": "2027-01-01",
            }]), encoding="utf-8")
            second = agg.aggregate(delta_dir, registry, fold_tag="T1")
            obs = json.loads(registry.read_text())["apps"]["app"][
                "providers"]["unknown"]["observations"]
        self.assertEqual((first, second, obs), (0, 1, 1))

    def test_retention_pruned_delta_does_not_raise(self) -> None:
        from scripts import aggregate_vt_usage, check_state_handoff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "vt-usage"
            delta_dir.mkdir()
            (delta_dir / "vt.json").write_text(json.dumps({
                "version": 2, "entries": [
                    {"day": "2026-11-01", "requests": 5,
                     "source": "scan"},
                    {"day": "2027-01-01", "requests": 7,
                     "source": "scan"},
                ]}), encoding="utf-8")
            ledger = root / "virustotal-api-usage.json"
            folded = aggregate_vt_usage.aggregate(
                delta_dir, ledger, fold_tag="T1")
            days = json.loads(ledger.read_text())["days"]
            # Guard: snapshot old day pruned in current is not loss.
            snapshot = root / "persist-inputs"
            snapshot.mkdir()
            (snapshot / "virustotal-api-usage.json").write_text(
                json.dumps({"version": 1, "days": {
                    "2026-11-01": {"by_source": {"scan": 5},
                                   "total": 5},
                    "2027-01-01": {"by_source": {"scan": 7},
                                   "total": 7},
                }}), encoding="utf-8")
            losses = check_state_handoff.check_handoff(
                snapshot, ledger, root / "signer-observations.json")
        self.assertEqual(folded, 12)
        self.assertNotIn("2026-11-01", days)
        self.assertEqual(losses, [])

    def test_scan_corrupt_delta_fails_closed(self) -> None:
        from scripts import scan_virustotal

        with tempfile.TemporaryDirectory() as tmp:
            delta = Path(tmp) / "vt-usage-delta.json"
            delta.write_text("{broken", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                scan_virustotal._write_vt_usage_delta(delta, 3)
            quarantine = Path(tmp) / "vt-usage-delta.corrupt.json"
            self.assertTrue(quarantine.is_file())

    def test_guard_snapshot_missing_state_files(self) -> None:
        from scripts import check_state_handoff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "persist-inputs"
            (snapshot / "build-results").mkdir(parents=True)
            losses = check_state_handoff.check_handoff(
                snapshot,
                root / "virustotal-api-usage.json",
                root / "signer-observations.json",
            )
        self.assertEqual(len(losses), 2)



class JudicialFourthRoundTests(unittest.TestCase):
    def test_empty_fold_tag_raises(self) -> None:
        from scripts import aggregate_vt_usage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "vt-usage"
            delta_dir.mkdir()
            (delta_dir / "vt.json").write_text(json.dumps({
                "version": 1, "day": "2027-01-01",
                "requests": 46, "source": "scan"}), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                aggregate_vt_usage.aggregate(
                    delta_dir, root / "virustotal-api-usage.json",
                    fold_tag="")

    def test_guard_history_catches_concurrent_loss(self) -> None:
        # snapshot 52 (base6+46, tag T1), current 56 from another
        # run only: count判定 passes, history判定 must fail.
        from scripts import check_state_handoff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "persist-inputs"
            snapshot.mkdir()
            record = {
                "tag": "T1", "file": "leg/vt.json",
                "day": "2027-01-01", "source": "scan", "count": 46,
            }
            (snapshot / "virustotal-api-usage.json").write_text(
                json.dumps({
                    "version": 1, "last_fold_tag": "T1",
                    "fold_history": [record],
                    "days": {"2027-01-01": {
                        "by_source": {"scan": 52}, "total": 52}},
                }), encoding="utf-8")
            (root / "virustotal-api-usage.json").write_text(
                json.dumps({
                    "version": 1, "last_fold_tag": "OTHER",
                    "fold_history": [{
                        "tag": "OTHER", "file": "x/vt.json",
                        "day": "2027-01-01", "source": "scan",
                        "count": 50}],
                    "days": {"2027-01-01": {
                        "by_source": {"scan": 56}, "total": 56}},
                }), encoding="utf-8")
            losses = check_state_handoff.check_handoff(
                snapshot,
                root / "virustotal-api-usage.json",
                root / "signer-observations.json",
            )
        self.assertEqual(len(losses), 1)
        self.assertIn("fold_history", losses[0])

    def test_history_merge_chronological_cap_keeps_current(self) -> None:
        from scripts import save_successful_state as save

        fresh = {"fold_history": [
            {"tag": f"old-{i}", "file": "f", "day": "2026-01-01",
             "source": "scan", "count": 9999}
            for i in range(500)
        ]}
        record = {
            "tag": "T1", "file": "leg/vt.json", "day": "2027-01-01",
            "source": "scan", "count": 1,
        }
        merged = save._merge_history_chronological(
            fresh, {json.dumps(record, sort_keys=True)}, 500)
        self.assertEqual(len(merged), 500)
        self.assertEqual(merged[-1], record)

    def test_signer_same_day_different_run_counts(self) -> None:
        from scripts import aggregate_signer_observations as agg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "signer-observations"
            delta_dir.mkdir()
            (delta_dir / "d.json").write_text(json.dumps([{
                "app": "app", "provider": "unknown",
                "signer_sha256": ["aa"], "date": "2027-01-01",
            }]), encoding="utf-8")
            registry = root / "signer-observations.json"
            registry.write_text(
                json.dumps({"apps": {}, "changes": [], "version": 1}),
                encoding="utf-8")
            agg.aggregate(delta_dir, registry, fold_tag="T1")
            agg.aggregate(delta_dir, registry, fold_tag="T1")
            agg.aggregate(delta_dir, registry, fold_tag="T2")
            obs = json.loads(registry.read_text())["apps"]["app"][
                "providers"]["unknown"]["observations"]
        self.assertEqual(obs, 2)



class JudicialFifthRoundTests(unittest.TestCase):
    def test_signer_history_roundtrip_apply_refold_noop(self) -> None:
        from scripts import (
            aggregate_signer_observations as agg,
            save_successful_state as save,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "signer-observations"
            delta_dir.mkdir()
            (delta_dir / "d.json").write_text(json.dumps([{
                "app": "app", "provider": "unknown",
                "signer_sha256": ["aa"], "date": "2027-01-01",
            }]), encoding="utf-8")
            snapshot_registry = root / "snapshot-registry.json"
            snapshot_registry.write_text(
                json.dumps({"apps": {}, "changes": [], "version": 1}),
                encoding="utf-8")
            agg.aggregate(delta_dir, snapshot_registry, fold_tag="T1")
            snapshot = json.loads(snapshot_registry.read_text())
            # Persist apply onto a fresh main registry.
            signer = root / "signer-observations.json"
            signer.write_text(
                json.dumps({"apps": {}, "changes": [], "version": 1}),
                encoding="utf-8")
            ledger = root / "virustotal-api-usage.json"
            handoff = {
                "ledger_delta": {},
                "ledger_snapshot": {},
                "ledger_fold_tag": "",
                "ledger_history": set(),
                "signer": (
                    {"apps": {}, "changes": [], "version": 1},
                    snapshot,
                ),
                "signer_fold_tag": "T1",
                "signer_history": save._history_keys(snapshot),
            }
            with mock.patch.object(
                save, "VT_USAGE_LEDGER_FILE", ledger
            ), mock.patch.object(save, "SIGNER_REGISTRY_FILE", signer):
                save._apply_committed_state_handoff(handoff)
            applied = json.loads(signer.read_text())
            # History round-trips verbatim (no quoted-string化け).
            self.assertEqual(
                applied["fold_history"], snapshot["fold_history"])
            self.assertTrue(
                save._history_keys(snapshot)
                <= save._history_keys(applied))
            # Same-tag re-fold after apply is a no-op.
            refolded = agg.aggregate(delta_dir, signer, fold_tag="T1")
            obs = json.loads(signer.read_text())["apps"]["app"][
                "providers"]["unknown"]["observations"]
        self.assertEqual((refolded, obs), (0, 1))

    def test_guard_signer_history_concurrent_loss(self) -> None:
        from scripts import check_state_handoff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "persist-inputs"
            snapshot.mkdir()
            (snapshot / "signer-observations.json").write_text(
                json.dumps({
                    "apps": {"app": {"providers": {"unknown": {
                        "observations": 2,
                        "signer_sha256": ["aa"]}}}},
                    "changes": [], "version": 1,
                    "last_fold_tag": "T1",
                    "fold_history": [{"tag": "T1", "fp": "fp-T1"}],
                }), encoding="utf-8")
            (root / "signer-observations.json").write_text(
                json.dumps({
                    "apps": {"app": {"providers": {"unknown": {
                        "observations": 3,
                        "signer_sha256": ["aa"]}}}},
                    "changes": [], "version": 1,
                    "last_fold_tag": "OTHER",
                    "fold_history": [{"tag": "OTHER", "fp": "fp-OTHER"}],
                }), encoding="utf-8")
            losses = check_state_handoff.check_handoff(
                snapshot,
                root / "virustotal-api-usage.json",
                root / "signer-observations.json",
                release_tag="T1",
            )
        self.assertEqual(len(losses), 1)
        self.assertIn("signer fold_history", losses[0])

    def test_guard_old_tag_pruned_history_no_false_loss(self) -> None:
        from scripts import check_state_handoff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "persist-inputs"
            snapshot.mkdir()
            (snapshot / "virustotal-api-usage.json").write_text(
                json.dumps({
                    "version": 1, "last_fold_tag": "OLD",
                    "fold_history": [{
                        "tag": "OLD", "file": "f",
                        "day": "2027-01-01", "source": "scan",
                        "count": 46}],
                    "days": {"2027-01-01": {
                        "by_source": {"scan": 52}, "total": 52}},
                }), encoding="utf-8")
            (root / "virustotal-api-usage.json").write_text(
                json.dumps({
                    "version": 1, "last_fold_tag": "T1",
                    "fold_history": [],
                    "days": {"2027-01-01": {
                        "by_source": {"scan": 52}, "total": 52}},
                }), encoding="utf-8")
            losses = check_state_handoff.check_handoff(
                snapshot,
                root / "virustotal-api-usage.json",
                root / "signer-observations.json",
                release_tag="T1",
            )
        self.assertEqual(losses, [])

    def test_quarantine_marker_collect_wiring(self) -> None:
        workflow = (
            ROOT / ".github" / "workflows" / "build.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "--optional-entry-glob "
            "'vt-usage=vt-usage-delta.corrupt.json'",
            workflow,
        )



class JudicialSixthRoundTests(unittest.TestCase):
    def test_guard_signer_cap_prune_no_false_loss(self) -> None:
        from scripts import check_state_handoff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "persist-inputs"
            snapshot.mkdir()
            snap_history = [f"old-fp-{i}" for i in range(1999)] + [
                {"tag": "T1", "fp": "fp-T1"}]
            current_history = [f"old-fp-{i}" for i in range(10, 1999)] + [
                {"tag": "T1", "fp": "fp-T1"},
                {"tag": "OTHER", "fp": "fp-OTHER"},
            ]
            (snapshot / "signer-observations.json").write_text(
                json.dumps({
                    "apps": {}, "changes": [], "version": 1,
                    "last_fold_tag": "T1",
                    "fold_history": snap_history,
                }), encoding="utf-8")
            (root / "signer-observations.json").write_text(
                json.dumps({
                    "apps": {}, "changes": [], "version": 1,
                    "last_fold_tag": "OTHER",
                    "fold_history": current_history,
                }), encoding="utf-8")
            losses = check_state_handoff.check_handoff(
                snapshot,
                root / "virustotal-api-usage.json",
                root / "signer-observations.json",
                release_tag="T1",
            )
        self.assertEqual(losses, [])

    def test_recovery_direct_history_and_guard(self) -> None:
        from scripts import check_state_handoff, recover_virustotal_results

        class Client:
            request_count = 5

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = root / "virustotal-api-usage.json"
            with mock.patch.dict(
                os.environ, {"RELEASE_TAG": "T1"}
            ):
                recover_virustotal_results._record_usage(
                    Client(), ledger)
            payload = json.loads(ledger.read_text())
            self.assertEqual(payload["last_fold_tag"], "T1")
            record = payload["fold_history"][-1]
            self.assertEqual(record["file"], "recovery-direct")
            self.assertEqual(record["count"], 5)
            day = record["day"]
            snapshot = root / "persist-inputs"
            snapshot.mkdir()
            (snapshot / "virustotal-api-usage.json").write_text(
                json.dumps(payload), encoding="utf-8")
            # Landed: guard passes.
            losses = check_state_handoff.check_handoff(
                snapshot, ledger,
                root / "signer-observations.json",
                release_tag="T1",
            )
            self.assertEqual(losses, [])
            # Lost + concurrent larger count: guard must fail.
            (root / "virustotal-api-usage.json").write_text(
                json.dumps({
                    "version": 1, "last_fold_tag": "OTHER",
                    "fold_history": [{
                        "tag": "OTHER", "file": "recovery-direct",
                        "day": day, "source": "recovery",
                        "count": 9}],
                    "days": {day: {
                        "by_source": {"recovery": 9},
                        "total": 9}},
                }), encoding="utf-8")
            losses = check_state_handoff.check_handoff(
                snapshot, ledger,
                root / "signer-observations.json",
                release_tag="T1",
            )
        self.assertEqual(len(losses), 1)
        self.assertIn("fold_history", losses[0])


if __name__ == "__main__":
    unittest.main()
