"""Resume-forbidden recovered-tag guard (2027-01-02).

The 17 tags whose VT / signer folds were lost by the ledger
commit paths were recovered as synthetic tag-level deltas
(commit 0ee75c2).  Resuming or re-folding any of them would
double-count, because the original per-leg deltas carry
different fold-history idempotence keys than the synthetic
recovery records.  These tests pin the machine guard on every
fold path, including deliberately-broken shapes that must fail
(or, for the broken-list negative, must be caught by the exact
list assertion).
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent

EXPECTED_FORBIDDEN = [
    "2026.12.26.1614",
    "2026.12.26.1847",
    "2026.12.26.2035",
    "2026.12.26.2313",
    "2026.12.27.1042",
    "2026.12.27.1901",
    "2026.12.27.2316",
    "2026.12.28.0247",
    "2026.12.28.2045",
    "2026.12.28.2315",
    "2026.12.29.0841",
    "2026.12.29.0918",
    "2026.12.29.2316",
    "2026.12.30.2319",
    "2026.12.31.2317",
    "2027.01.01.1102",
    "2027.01.01.1443",
]

ALLOWED_TAG = "2027.01.02.1200"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ForbiddenListTests(unittest.TestCase):
    def test_list_is_exactly_the_17_recovered_tags(self) -> None:
        from scripts import resume_forbidden_tags as guard

        # Exact equality: trimming or renaming one tag re-opens
        # the double-count for that tag and must fail here.
        self.assertEqual(
            sorted(guard.RESUME_FORBIDDEN_TAGS), EXPECTED_FORBIDDEN
        )

    def test_is_resume_forbidden(self) -> None:
        from scripts import resume_forbidden_tags as guard

        for tag in EXPECTED_FORBIDDEN:
            self.assertTrue(guard.is_resume_forbidden(tag), tag)
            self.assertTrue(guard.is_resume_forbidden(f" {tag} "))
        self.assertFalse(guard.is_resume_forbidden(ALLOWED_TAG))
        self.assertFalse(guard.is_resume_forbidden(""))
        self.assertFalse(guard.is_resume_forbidden(None))

    def test_broken_list_would_let_tag_through(self) -> None:
        # Negative control: with the list emptied (the deliberate
        # breakage), the same call passes -- proving the guard,
        # not some incidental failure, is what stops the fold,
        # and that the exact-list test above is load-bearing.
        from scripts import resume_forbidden_tags as guard

        with mock.patch.object(
            guard, "RESUME_FORBIDDEN_TAGS", frozenset()
        ):
            guard.assert_tag_may_fold(
                "2027.01.01.1443", "negative-control"
            )
        with self.assertRaises(guard.ResumeForbiddenTagError):
            guard.assert_tag_may_fold(
                "2027.01.01.1443", "negative-control"
            )


class CliGuardTests(unittest.TestCase):
    def test_cli_forbidden_tag_fails(self) -> None:
        from scripts import resume_forbidden_tags as guard

        for tag in EXPECTED_FORBIDDEN:
            self.assertEqual(guard.main([tag]), 1, tag)

    def test_cli_allowed_tag_passes(self) -> None:
        from scripts import resume_forbidden_tags as guard

        self.assertEqual(guard.main([ALLOWED_TAG]), 0)

    def test_cli_env_tag_and_empty_fail_closed(self) -> None:
        from scripts import resume_forbidden_tags as guard

        with mock.patch.dict(
            os.environ,
            {"RESUME_DRAFT_TAG": "2027.01.01.1102"},
            clear=False,
        ):
            os.environ.pop("RELEASE_TAG", None)
            self.assertEqual(guard.main([]), 1)
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(guard.main([]), 1)


class AggregateGuardTests(unittest.TestCase):
    def _vt_delta(self, root: Path) -> Path:
        delta_dir = root / "vt-usage" / "leg"
        delta_dir.mkdir(parents=True)
        (delta_dir / "vt-usage-delta.json").write_text(
            json.dumps({
                "version": 1, "day": "2027-01-01",
                "requests": 46, "source": "scan",
            }),
            encoding="utf-8",
        )
        return root / "vt-usage"

    def test_vt_aggregate_refuses_every_forbidden_tag(self) -> None:
        from scripts import aggregate_vt_usage, resume_forbidden_tags

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = self._vt_delta(root)
            ledger = root / "virustotal-api-usage.json"
            for tag in EXPECTED_FORBIDDEN:
                with self.assertRaises(
                    resume_forbidden_tags.ResumeForbiddenTagError,
                    msg=tag,
                ):
                    aggregate_vt_usage.aggregate(
                        delta_dir, ledger, fold_tag=tag
                    )
                # Nothing folded, nothing written.
                self.assertFalse(ledger.exists(), tag)

    def test_vt_aggregate_allowed_tag_still_folds(self) -> None:
        from scripts import aggregate_vt_usage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = self._vt_delta(root)
            ledger = root / "virustotal-api-usage.json"
            total = aggregate_vt_usage.aggregate(
                delta_dir, ledger, fold_tag=ALLOWED_TAG
            )
            self.assertEqual(total, 46)
            payload = json.loads(ledger.read_text())
            self.assertEqual(
                payload["days"]["2027-01-01"]["total"], 46
            )

    def test_vt_aggregate_env_release_tag_refused(self) -> None:
        from scripts import aggregate_vt_usage, resume_forbidden_tags

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = self._vt_delta(root)
            ledger = root / "virustotal-api-usage.json"
            with mock.patch.dict(
                os.environ, {"RELEASE_TAG": "2026.12.31.2317"}
            ):
                with self.assertRaises(
                    resume_forbidden_tags.ResumeForbiddenTagError
                ):
                    aggregate_vt_usage.aggregate(delta_dir, ledger)
            self.assertFalse(ledger.exists())

    def _signer_delta(self, root: Path) -> Path:
        delta_dir = root / "signer-observations" / "app-src"
        delta_dir.mkdir(parents=True)
        (delta_dir / "signer-observations-delta.json").write_text(
            json.dumps([{
                "app": "app", "provider": "unknown",
                "signer_sha256": ["aa"], "date": "2027-01-01",
            }]),
            encoding="utf-8",
        )
        return root / "signer-observations"

    def test_signer_aggregate_refuses_forbidden_tag(self) -> None:
        from scripts import (
            aggregate_signer_observations as agg,
            resume_forbidden_tags,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = self._signer_delta(root)
            registry = root / "signer-observations.json"
            registry.write_text(
                json.dumps({"apps": {}, "changes": [], "version": 1}),
                encoding="utf-8",
            )
            before = _sha(registry)
            for tag in EXPECTED_FORBIDDEN:
                with self.assertRaises(
                    resume_forbidden_tags.ResumeForbiddenTagError,
                    msg=tag,
                ):
                    agg.aggregate(delta_dir, registry, fold_tag=tag)
                self.assertEqual(_sha(registry), before, tag)

    def test_signer_aggregate_allowed_tag_still_folds(self) -> None:
        from scripts import aggregate_signer_observations as agg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = self._signer_delta(root)
            registry = root / "signer-observations.json"
            registry.write_text(
                json.dumps({"apps": {}, "changes": [], "version": 1}),
                encoding="utf-8",
            )
            folded = agg.aggregate(
                delta_dir, registry, fold_tag=ALLOWED_TAG
            )
            self.assertEqual(folded, 1)


class RecoveryDirectGuardTests(unittest.TestCase):
    def test_recovery_record_skipped_for_forbidden_tag(self) -> None:
        from scripts import recover_virustotal_results

        class Client:
            request_count = 5

        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "virustotal-api-usage.json"
            with mock.patch.dict(
                os.environ, {"RELEASE_TAG": "2027.01.01.1443"}
            ):
                recover_virustotal_results._record_usage(
                    Client(), ledger
                )
            # Warned and skipped: no ledger written at all.
            self.assertFalse(ledger.exists())

    def test_recovery_record_allowed_tag_records(self) -> None:
        from scripts import recover_virustotal_results

        class Client:
            request_count = 5

        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "virustotal-api-usage.json"
            with mock.patch.dict(
                os.environ, {"RELEASE_TAG": ALLOWED_TAG}
            ):
                recover_virustotal_results._record_usage(
                    Client(), ledger
                )
            payload = json.loads(ledger.read_text())
            self.assertEqual(payload["last_fold_tag"], ALLOWED_TAG)


class PersistHandoffGuardTests(unittest.TestCase):
    def test_persist_handoff_refuses_forbidden_fold_history(
        self,
    ) -> None:
        from scripts import (
            resume_forbidden_tags,
            save_successful_state as save,
        )

        record = json.dumps(
            {
                "tag": "2027.01.01.1443",
                "file": "leg/vt-usage-delta.json",
                "day": "2027-01-01",
                "source": "scan",
                "count": 46,
            },
            sort_keys=True,
        )
        handoff = {
            "ledger_delta": {("2027-01-01", "scan"): 46},
            "ledger_snapshot": {("2027-01-01", "scan"): 46},
            "ledger_fold_tag": "2027.01.01.1443",
            "ledger_history": {record},
            "signer": None,
            "signer_fold_tag": "",
            "signer_history": set(),
        }
        with self.assertRaises(
            resume_forbidden_tags.ResumeForbiddenTagError
        ):
            save._apply_committed_state_handoff(handoff)

    def test_persist_handoff_allowed_history_passes_guard(
        self,
    ) -> None:
        from scripts import save_successful_state as save

        record = json.dumps(
            {"tag": ALLOWED_TAG, "fp": "abc"}, sort_keys=True
        )
        handoff = {
            "ledger_delta": {},
            "ledger_snapshot": {},
            "ledger_fold_tag": ALLOWED_TAG,
            "ledger_history": set(),
            "signer": None,
            "signer_fold_tag": ALLOWED_TAG,
            "signer_history": {record},
        }
        # No delta and no signer pair: guard passes, no change.
        self.assertFalse(
            save._apply_committed_state_handoff(handoff)
        )


    def test_persist_handoff_delta_without_history_refused(
        self,
    ) -> None:
        # Backstop hole closed after judicial 97/100: a delta
        # with no fold-history record must still be refused
        # when its fold tag is resume-forbidden.
        from scripts import (
            resume_forbidden_tags,
            save_successful_state as save,
        )

        handoff = {
            "ledger_delta": {("2027-01-01", "scan"): 46},
            "ledger_snapshot": {("2027-01-01", "scan"): 46},
            "ledger_fold_tag": "2027.01.01.1443",
            "ledger_history": set(),
            "signer": None,
            "signer_fold_tag": "",
            "signer_history": set(),
        }
        with self.assertRaises(
            resume_forbidden_tags.ResumeForbiddenTagError
        ):
            save._apply_committed_state_handoff(handoff)

    def test_persist_handoff_residual_tag_noop_not_refused(
        self,
    ) -> None:
        # No delta / no signer difference: a residual
        # last_fold_tag must not false-positive (capture takes
        # history as HEAD difference, so recovered history
        # never re-enters as new).
        from scripts import save_successful_state as save

        handoff = {
            "ledger_delta": {},
            "ledger_snapshot": {},
            "ledger_fold_tag": "2027.01.01.1443",
            "ledger_history": set(),
            "signer": ({"apps": {}}, {"apps": {}}),
            "signer_fold_tag": "2027.01.01.1443",
            "signer_history": set(),
        }
        # Mock the registry to a temp file whose last_fold_tag
        # is newer than the residual forbidden tag: the no-op
        # must neither stamp the residual tag backwards nor
        # touch the real registry (judicial 2027-01-02: the
        # unmocked test polluted the real ledger).
        with tempfile.TemporaryDirectory() as tmp:
            registry = Path(tmp) / "signer-observations.json"
            registry.write_text(
                json.dumps({
                    "apps": {},
                    "changes": [],
                    "version": 1,
                    "last_fold_tag": "2027.01.03.1200",
                }),
                encoding="utf-8",
            )
            before = _sha(registry)
            with mock.patch.object(
                save, "SIGNER_REGISTRY_FILE", registry
            ):
                changed = save._apply_committed_state_handoff(
                    handoff
                )
            self.assertFalse(changed)
            self.assertEqual(_sha(registry), before)


class WorkflowWiringTests(unittest.TestCase):
    def test_resume_job_guard_step_runs_before_collect(self) -> None:
        workflow = yaml.safe_load(
            (ROOT / ".github" / "workflows" / "build.yml").read_text(
                encoding="utf-8"
            )
        )
        job = workflow["jobs"]["resume-draft-release"]
        names = [step.get("name") for step in job["steps"]]
        guard_index = names.index(
            "Guard Against Resuming Recovered Tags"
        )
        collect_index = next(
            i for i, name in enumerate(names)
            if name and name.startswith("Collect APKs")
        )
        self.assertLess(guard_index, collect_index)
        guard_step = job["steps"][guard_index]
        self.assertIn(
            "scripts/resume_forbidden_tags.py", guard_step["run"]
        )
        self.assertIn(
            "resume_draft_tag",
            guard_step["env"]["RESUME_DRAFT_TAG"],
        )
        # The guard must not be neutered by continue-on-error.
        self.assertNotIn("continue-on-error", guard_step)
        # Nor bypassable via resume_force: no step condition.
        self.assertNotIn("if", guard_step)


if __name__ == "__main__":
    unittest.main()
