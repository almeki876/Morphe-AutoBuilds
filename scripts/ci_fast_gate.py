#!/usr/bin/env python3
"""Fast test gate that runs inside the build run before publishing.

PDCA P-18: Repository Validation was not a gate for production
builds -- build.yml / operations.yml only ran
``validate_repository.py``, so a commit with red unit tests could be
dispatched, built and published.  Waiting for the target commit's
Validation run would cost GitHub API calls and up to ~8 minutes;
running the full suite in every build run costs ~7 minutes of
runner time.  This gate instead runs, in the same run and with no
API calls, the fast subset covering the publish-critical seams
(release gate, draft collect contract, VirusTotal gate, versionCode
floor, state persistence, patch-result gating, upstream check,
backup).  Measured locally 2026-12-15: 122 tests in 10.4s
(wall ~27s including backlog scan and interpreter start), against 409s for the
full suite in CI.

PDCA P-29: the tail-proof gate and the integration backlog are
wired here as well.  For a full build (``--full-build``) the
tail-proof decision is computed from the committed
``run-outcomes-history.jsonl`` plus the last commit time touching
the tail path (draft collect / create-release / asset check); a
full run is refused until a short targeted run has succeeded after
that change, and after two same-shape failures in a row.  The
integration backlog is reported (warning only) on every gate run.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import integration_backlog, tail_proof_gate  # noqa: E402

# Publish-critical seams.  Keep this list short enough to stay
# under ~1 minute; the full suite remains Repository Validation's
# job.
FAST_GATE_MODULES = (
    "tests.test_resume_draft_e2e",
    "tests.test_patch_result_gating",
    "tests.test_run_build_gates",
    "tests.test_virustotal_gate",
    "tests.test_draft_release_contract",
    "tests.test_version_code_floor",
    "tests.test_partial_state_persistence",
    "tests.test_successful_state_cli",
    "tests.test_check_upstream_sources",
    "tests.test_pdca_reaudit2_fix_d",
    "tests.test_backup_cache_drafts",
)

TAIL_PATHS = (
    "scripts/draft_release.py",
    "scripts/create_release.py",
    "scripts/check_release_assets.py",
)
HISTORY_FILE = ROOT / "run-outcomes-history.jsonl"
# A recorded run with at most this many attempted legs counts as a
# short targeted/tail proof run; anything larger is a full run.
PROOF_MAX_ATTEMPTED = 10


def history_runs(history_path: Path = HISTORY_FILE) -> list[dict]:
    """Map committed run-outcomes records to tail-proof gate runs.

    Records with no attempted legs carry no tail evidence and are
    skipped.  ``mass_failure`` is the only failure shape the
    history records, so it is the same-shape key.
    """
    runs: list[dict] = []
    try:
        lines = history_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return runs
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        summary = record.get("summary") or {}
        attempted = int(summary.get("attempted") or 0)
        if attempted <= 0:
            continue
        failed = int(summary.get("failure") or 0) > 0 or bool(
            summary.get("mass_failure")
        )
        runs.append(
            {
                "id": record.get("run_id"),
                "kind": (
                    "targeted"
                    if attempted <= PROOF_MAX_ATTEMPTED
                    else "full"
                ),
                "conclusion": "failure" if failed else "success",
                "finished_at": record.get("created_at"),
                "failure_shape": (
                    "mass-failure" if summary.get("mass_failure") else ""
                ),
            }
        )
    return runs


def last_tail_change_at(root: Path = ROOT) -> str | None:
    """Commit time of the newest tail-path change, or None."""
    result = subprocess.run(
        ["git", "-C", str(root), "log", "-1", "--format=%cI", "--",
         *TAIL_PATHS],
        check=False, capture_output=True, text=True, timeout=60,
    )
    stamp = (result.stdout or "").strip()
    return stamp or None


def tail_proof_verdict(
    history_path: Path = HISTORY_FILE,
    root: Path = ROOT,
) -> dict:
    payload = {
        "last_tail_change_at": last_tail_change_at(root),
        "runs": history_runs(history_path),
    }
    return tail_proof_gate.decide(payload)


def run_modules(modules=FAST_GATE_MODULES, stream=None) -> tuple[int, list]:
    """Run each module separately so per-module time is visible.

    Returns (exit_code, [(module, tests, seconds, ok), ...]).
    """
    loader = unittest.TestLoader()
    timings = []
    failures = 0
    for name in modules:
        suite = loader.loadTestsFromName(name)
        started = time.monotonic()
        result = unittest.TextTestRunner(
            stream=stream or sys.stderr, verbosity=1
        ).run(suite)
        elapsed = time.monotonic() - started
        ok = result.wasSuccessful()
        failures += 0 if ok else 1
        timings.append((name, result.testsRun, elapsed, ok))
        print(
            f"fast-gate {name}: {result.testsRun} tests "
            f"in {elapsed:.1f}s {'OK' if ok else 'FAILED'}"
        )
    total_tests = sum(item[1] for item in timings)
    total_time = sum(item[2] for item in timings)
    slowest = max(timings, key=lambda item: item[2]) if timings else None
    print(
        f"fast-gate total: {total_tests} tests in {total_time:.1f}s"
        + (
            f"; slowest {slowest[0]} {slowest[2]:.1f}s"
            if slowest
            else ""
        )
    )
    return (1 if failures else 0), timings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--full-build", action="store_true",
        help="also enforce the tail-proof gate for a full build",
    )
    parser.add_argument(
        "--list", action="store_true",
        help="print the fast-gate module list and exit",
    )
    args = parser.parse_args(argv)
    if args.list:
        print("\n".join(FAST_GATE_MODULES))
        return 0

    # Integration backlog visibility (P-29): warning only; in CI
    # there is a single clean worktree, locally it surfaces stale
    # unintegrated batches before a build is dispatched.
    try:
        report = integration_backlog.scan_worktrees(
            integration_backlog.discover_worktrees() or [str(ROOT)]
        )
        print(integration_backlog.render(report))
    except Exception as error:  # visibility must not block builds
        print(f"::warning::integration backlog check failed: {error}")

    if args.full_build:
        verdict = tail_proof_verdict()
        print(f"tail-proof gate: {json.dumps(verdict, sort_keys=True)}")
        if not verdict["allowed"]:
            print(
                "::error::full build refused by the tail-proof gate: "
                f"{verdict['detail']}. Run a short targeted build "
                "first (efficiency audit #2).",
                file=sys.stderr,
            )
            return 2

    code, _timings = run_modules()
    if code:
        print(
            "::error::fast test gate failed; refusing to build or "
            "publish from this commit (PDCA P-18).",
            file=sys.stderr,
        )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
