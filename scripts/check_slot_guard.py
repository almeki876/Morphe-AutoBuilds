#!/usr/bin/env python3
"""Duplicate guard for the 23:00 JST check slot.

Two triggers claim the same daily slot:

- the external cron (cron-job.org), dispatching operations.yml
  with ``task=check-upstream`` and ``slot=external-2300-jst`` at
  23:00 JST, and
- the GitHub schedule (``0 14 * * *`` UTC), kept as backup.
  GitHub often starts it hours late, so without this guard the
  heavy check (pin tracking, APK version check, build dispatch)
  would run twice for one slot.

The guard job runs before both heavy jobs and decides from run
history evidence, not timing guesses.  A run claims a slot
occurrence (the most recent 14:00 UTC, tolerating a trigger up
to 30 minutes early); claimants are the schedule run for that
cron and the external-cron dispatch, identified by the markers
operations.yml puts in its run name (see
scripts/scheduled_run_watch.py).  Manual check-upstream
dispatches (``slot=manual``) never claim the slot and are never
blocked by this guard.

Decision for the current run, looking only at EARLIER claimants
of the same occurrence (later claimants make their own decision
when they reach the guard; guard jobs are serialized by their
concurrency group):

- an earlier claimant succeeded *and actually ran the check*:
  skip the heavy chain (``proceed=false``); the slot is done.  A
  guard-skipped claimant also concludes ``success`` (its heavy jobs
  were skipped), so run conclusion alone must never count as slot
  success -- otherwise claimant A waiting on X, timing out and
  skipping would block claimant C after X fails, and the slot
  would never run (2026-12-25 reinspection B2).  ``fetch_runs``
  therefore annotates success claimants with their Check Upstream
  Updates job conclusion, and only that job succeeding counts.
- an earlier claimant is still in progress: wait for it
  (polling the run list), then re-decide.  This is what makes
  the backup a real backup: if the external run fails, the
  delayed schedule proceeds instead of having skipped blindly.
  Waiting is bounded (``--max-wait-seconds``); on timeout the
  guard skips with a warning and the earlier run's outcome is
  still reported by the scheduled-run watch.
- earlier claimants only failed / were cancelled, are merely
  queued (their guard has not claimed anything yet), or there
  are none: proceed.

A guard that cannot read the run list after retries exits
non-zero: the run fails visibly and the watch alerts, instead
of silently skipping or duplicating the slot.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import scheduled_run_watch as watch  # noqa: E402

SLOT_UTC_HOUR = 14
EARLY_TOLERANCE = timedelta(minutes=30)
ACTIVE_STATUSES = frozenset({"in_progress"})
DEFAULT_POLL_SECONDS = 60
# The chain waited on is update-tool-manifest (30 min timeout) in
# parallel with cached-bundle-tags, then check-upstream (45 min):
# 75+ minutes worst case, so the old 70-minute bound could time out
# on a healthy claimant.  100 minutes covers it with margin; the
# guard job timeout in operations.yml is sized to match.
DEFAULT_MAX_WAIT_SECONDS = 100 * 60


def slot_occurrence(created: datetime) -> datetime:
    """The 14:00 UTC slot occurrence a claimant run belongs to.

    A trigger up to EARLY_TOLERANCE early still claims that
    day's slot; a run created hours late (the delayed GitHub
    schedule, or an external retry after midnight JST) claims
    the most recent slot, not the next one.
    """
    shifted = created.astimezone(timezone.utc) + EARLY_TOLERANCE
    candidate = shifted.replace(
        hour=SLOT_UTC_HOUR, minute=0, second=0, microsecond=0
    )
    if candidate > shifted:
        candidate -= timedelta(days=1)
    return candidate


def _run_id(run: dict) -> int | None:
    value = run.get("databaseId", run.get("id"))
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _created(run: dict) -> datetime | None:
    return watch._parse_time(run.get("createdAt") or run.get("created_at"))


def decide(runs: list[dict], self_id: int,
           self_created: datetime) -> dict:
    """Pure proceed / skip / wait decision for one claimant run."""
    occurrence = slot_occurrence(self_created)
    earlier = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        run_id = _run_id(run)
        created = _created(run)
        if run_id is None or created is None or run_id == self_id:
            continue
        if not watch.is_check_slot_claimant(run):
            continue
        if slot_occurrence(created) != occurrence:
            continue
        if created < self_created or (
            created == self_created and run_id < self_id
        ):
            earlier.append((created, run_id, run))
    earlier.sort(key=lambda item: (item[0], item[1]))

    base = {
        "slot_occurrence": occurrence.isoformat(),
        "claimant_id": None,
    }
    for _created_at, run_id, run in earlier:
        if str(run.get("conclusion") or "") != "success":
            continue
        # ``check_upstream_conclusion`` is set by fetch_runs for
        # every success claimant; absent only in pure-decide unit
        # fixtures, where the run conclusion is taken at face value.
        check = run.get("check_upstream_conclusion")
        if check is not None and str(check) != "success":
            continue
        return {
            **base,
            "proceed": False,
            "action": "skip-duplicate",
            "claimant_id": run_id,
            "reason": (
                f"run {run_id} already completed the "
                f"{occurrence.date().isoformat()} 23:00 JST slot"
            ),
        }
    for _created_at, run_id, run in earlier:
        if str(run.get("status") or "") in ACTIVE_STATUSES:
            return {
                **base,
                "proceed": False,
                "action": "wait",
                "claimant_id": run_id,
                "reason": (
                    f"run {run_id} is still running the "
                    f"{occurrence.date().isoformat()} 23:00 JST slot"
                ),
            }
    if earlier:
        reason = (
            "earlier claimant(s) "
            + ", ".join(str(run_id) for _c, run_id, _r in earlier)
            + " did not succeed; this run is the backup"
        )
    else:
        reason = "no earlier claimant for this slot"
    return {**base, "proceed": True, "action": "proceed",
            "reason": reason}


def run_guard(fetch, self_id: int, sleep=time.sleep,
              poll_seconds: int = DEFAULT_POLL_SECONDS,
              max_wait_seconds: int = DEFAULT_MAX_WAIT_SECONDS,
              now=None) -> dict:
    """Fetch runs and decide, waiting out an active claimant.

    ``fetch`` returns the operations run list (gh-shaped dicts);
    ``sleep`` and ``now`` are injectable for tests.
    """
    waited = 0
    while True:
        runs = fetch()
        self_created = None
        for run in runs:
            if isinstance(run, dict) and _run_id(run) == self_id:
                self_created = _created(run)
                break
        if self_created is None:
            # The run list can lag the run's own creation; fall
            # back to now, which maps to the same occurrence for
            # any on-time or delayed trigger.
            self_created = now() if now else datetime.now(timezone.utc)
        decision = decide(runs, self_id, self_created)
        if decision["action"] != "wait":
            decision["waited_seconds"] = waited
            return decision
        if waited >= max_wait_seconds:
            return {
                **decision,
                "action": "skip-wait-timeout",
                "waited_seconds": waited,
                "reason": (
                    decision["reason"]
                    + f"; still active after {waited}s, skipping "
                    "instead of duplicating the slot (its outcome "
                    "is reported by the scheduled-run watch)"
                ),
            }
        step = min(poll_seconds, max_wait_seconds - waited)
        sleep(step)
        waited += step


def fetch_runs(repo: str, sleep=time.sleep) -> list[dict]:
    """One gh run list call, retried; raises after 3 failures."""
    argv = [
        "gh", "run", "list",
        "--workflow", watch.OPERATIONS_WORKFLOW_FILE,
        "--limit", "100",
        "--json",
        "databaseId,createdAt,status,conclusion,displayTitle,event",
    ]
    if repo:
        argv += ["--repo", repo]
    last_error = None
    for attempt in range(3):
        try:
            result = subprocess.run(
                argv, check=True, capture_output=True, text=True,
                timeout=120,
            )
            runs = json.loads(result.stdout or "[]")
            runs = runs if isinstance(runs, list) else []
            _annotate_check_conclusions(runs, repo, sleep=sleep)
            return runs
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
                json.JSONDecodeError, RuntimeError) as error:
            last_error = error
            if attempt < 2:
                sleep(10)
    raise RuntimeError(
        f"could not list operations runs after 3 attempts: {last_error}"
    )


def _annotate_check_conclusions(runs: list[dict], repo: str,
                                sleep=time.sleep) -> None:
    """Record each success claimant's check-upstream job conclusion.

    Only success claimants need the extra call (usually one).  A
    failure to read the jobs raises, so the guard fails visibly
    instead of guessing whether the slot already ran.
    """
    for run in runs:
        if not isinstance(run, dict):
            continue
        if str(run.get("conclusion") or "") != "success":
            continue
        if not watch.is_check_slot_claimant(run):
            continue
        run_id = _run_id(run)
        if run_id is None:
            continue
        argv = ["gh", "run", "view", str(run_id), "--json", "jobs"]
        if repo:
            argv += ["--repo", repo]
        result = subprocess.run(
            argv, check=True, capture_output=True, text=True,
            timeout=120,
        )
        payload = json.loads(result.stdout or "{}")
        jobs = payload.get("jobs") if isinstance(payload, dict) else None
        conclusion = ""
        for job in jobs or []:
            if isinstance(job, dict) and job.get("name") == (
                    "Check Upstream Updates"):
                conclusion = str(job.get("conclusion") or "")
                break
        run["check_upstream_conclusion"] = conclusion


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-id", type=int, required=True)
    parser.add_argument(
        "--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument(
        "--poll-seconds", type=int, default=DEFAULT_POLL_SECONDS)
    parser.add_argument(
        "--max-wait-seconds", type=int,
        default=DEFAULT_MAX_WAIT_SECONDS)
    args = parser.parse_args(argv)

    try:
        decision = run_guard(
            lambda: fetch_runs(args.repo),
            self_id=args.self_id,
            poll_seconds=args.poll_seconds,
            max_wait_seconds=args.max_wait_seconds,
        )
    except RuntimeError as error:
        print(f"::error::check-slot-guard: {error}", file=sys.stderr)
        return 1

    proceed = "true" if decision["proceed"] else "false"
    print(
        "check-slot-guard: "
        f"proceed={proceed} action={decision['action']} "
        f"slot={decision['slot_occurrence']} "
        f"claimant={decision['claimant_id']} "
        f"waited={decision['waited_seconds']}s "
        f"reason={decision['reason']}"
    )
    if not decision["proceed"]:
        print(
            "::warning::Skipping the heavy check chain: "
            + decision["reason"]
        )
    output_path = os.environ.get("GITHUB_OUTPUT", "")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as handle:
            handle.write(f"proceed={proceed}\n")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(
                "## Check Slot Guard\n\n"
                f"- Proceed: {proceed}\n"
                f"- Action: {decision['action']}\n"
                f"- Slot occurrence (UTC): "
                f"{decision['slot_occurrence']}\n"
                f"- Reason: {decision['reason']}\n"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
