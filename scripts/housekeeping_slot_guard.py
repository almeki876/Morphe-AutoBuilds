#!/usr/bin/env python3
"""Duplicate guard for the 00:37 JST housekeeping slot.

Mirrors scripts/check_slot_guard.py (the 23:00 JST check slot).
Two triggers claim the same daily housekeeping slot:

- the external cron (Cloudflare Worker), dispatching
  operations.yml with ``task=housekeeping`` and
  ``slot=external-0037-jst`` at 00:37 JST (15:37 UTC), and
- the GitHub schedule (``37 15 * * *`` UTC), kept as backup.
  GitHub often starts it hours late, so without this guard the
  housekeeping jobs (pinned-tool tracking, download-link
  verification, and the ~26-minute cache/code backup) would run
  twice for one slot.

The guard job runs before the three housekeeping jobs and decides
from run-history evidence, not timing guesses.  A run claims a
slot occurrence (the most recent 15:37 UTC, tolerating a trigger
up to 30 minutes early); claimants are the schedule run for that
cron and the external-cron dispatch, identified by the markers
operations.yml puts in its run name (see
scripts/scheduled_run_watch.py).  Manual dispatches
(``slot=manual``, including a manual ``task=housekeeping``) never
claim the slot and are never blocked by this guard.

Decision for the current run, looking only at EARLIER claimants
of the same occurrence (later claimants make their own decision
when they reach the guard; guard jobs are serialized by their
concurrency group), per housekeeping job:

- a job that already succeeded in an earlier claimant is skipped
  (``proceed_<job>=false``).  Job conclusions, not the run
  conclusion, decide: a guard-skipped claimant also concludes
  ``success`` with every heavy job skipped, and a claimant whose
  backup succeeded but whose link verification failed concludes
  ``failure`` -- in neither case may the backup run again.
  ``fetch_runs`` therefore annotates completed claimants with
  their housekeeping job conclusions.
- an earlier claimant is still in progress: wait for it
  (polling the run list), then re-decide.  This is what makes
  the backup a real backup: if the external run fails, the
  delayed schedule proceeds (for the jobs that did not succeed)
  instead of having skipped blindly.  Waiting is bounded
  (``--max-wait-seconds``); on timeout the guard skips every
  job with a warning and the earlier run's outcome is still
  reported by the scheduled-run watch.
- earlier claimants only failed / were cancelled without the
  job succeeding, are merely queued (their guard has not
  claimed anything yet), or there are none: the job proceeds.

A guard that cannot read the run list after retries exits
non-zero: the run fails visibly and the watch alerts, instead
of silently skipping or duplicating the slot (in particular,
never duplicating the backup).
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

SLOT_UTC_HOUR = 15
SLOT_UTC_MINUTE = 37
EARLY_TOLERANCE = timedelta(minutes=30)
ACTIVE_STATUSES = frozenset({"in_progress"})
DEFAULT_POLL_SECONDS = 60
# The chain waited on is the three housekeeping jobs in parallel:
# update-tool-manifest (30 min timeout), verify-download-links
# (20 min) and backup-repository (240 min ceiling for a full
# resync; steady state ~26 min).  260 minutes covers even the
# backup ceiling with margin; the guard job timeout in
# operations.yml is sized to match.
DEFAULT_MAX_WAIT_SECONDS = 260 * 60

# Guard output key -> job display name in operations.yml.  The
# display names are how `gh run view --json jobs` identifies the
# jobs of an earlier claimant; keep in sync with operations.yml.
HOUSEKEEPING_JOBS = {
    "tool_manifest": "Auto-Track Pinned Tool Versions",
    "verify_download_links": "Verify and Repair Download Links",
    "backup": "Back Up Caches and Code",
}


def slot_occurrence(created: datetime) -> datetime:
    """The 15:37 UTC slot occurrence a claimant run belongs to.

    A trigger up to EARLY_TOLERANCE early still claims that
    day's slot; a run created hours late (the delayed GitHub
    schedule) claims the most recent slot, not the next one.
    """
    shifted = created.astimezone(timezone.utc) + EARLY_TOLERANCE
    candidate = shifted.replace(
        hour=SLOT_UTC_HOUR, minute=SLOT_UTC_MINUTE,
        second=0, microsecond=0,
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


def _succeeded_jobs(run: dict) -> set[str]:
    """Housekeeping job keys that succeeded in one claimant.

    ``housekeeping_job_conclusions`` is set by fetch_runs for
    every completed claimant; absent only in pure-decide unit
    fixtures, where a successful run is taken to mean every
    housekeeping job succeeded and any other conclusion none.
    """
    conclusions = run.get("housekeeping_job_conclusions")
    if isinstance(conclusions, dict):
        return {
            key for key in HOUSEKEEPING_JOBS
            if str(conclusions.get(key) or "") == "success"
        }
    if str(run.get("conclusion") or "") == "success":
        return set(HOUSEKEEPING_JOBS)
    return set()


def decide(runs: list[dict], self_id: int,
           self_created: datetime) -> dict:
    """Pure per-job proceed / skip / wait decision for one claimant."""
    occurrence = slot_occurrence(self_created)
    earlier = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        run_id = _run_id(run)
        created = _created(run)
        if run_id is None or created is None or run_id == self_id:
            continue
        if not watch.is_housekeeping_slot_claimant(run):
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
        if str(run.get("status") or "") in ACTIVE_STATUSES:
            return {
                **base,
                "proceed": False,
                **{f"proceed_{key}": False
                   for key in HOUSEKEEPING_JOBS},
                "action": "wait",
                "claimant_id": run_id,
                "reason": (
                    f"run {run_id} is still running the "
                    f"{occurrence.date().isoformat()} 00:37 JST "
                    "housekeeping slot"
                ),
            }
    done: set[str] = set()
    done_by: dict[str, int] = {}
    for _created_at, run_id, run in earlier:
        for key in _succeeded_jobs(run):
            if key not in done:
                done.add(key)
                done_by[key] = run_id
    proceed = {
        key: key not in done for key in HOUSEKEEPING_JOBS
    }
    if earlier and not any(proceed.values()):
        return {
            **base,
            "proceed": False,
            **{f"proceed_{key}": False for key in HOUSEKEEPING_JOBS},
            "action": "skip-duplicate",
            "claimant_id": earlier[0][1],
            "reason": (
                "earlier claimant(s) "
                + ", ".join(str(run_id) for _c, run_id, _r in earlier)
                + f" already completed every housekeeping job of "
                f"the {occurrence.date().isoformat()} 00:37 JST slot"
            ),
        }
    if done:
        skipped = ", ".join(
            f"{key} (run {done_by[key]})" for key in HOUSEKEEPING_JOBS
            if key in done
        )
        reason = (
            f"already done for this slot: {skipped}; "
            "running only the housekeeping jobs that did not "
            "succeed yet (no duplicate backup)"
        )
        action = "proceed-partial"
    elif earlier:
        reason = (
            "earlier claimant(s) "
            + ", ".join(str(run_id) for _c, run_id, _r in earlier)
            + " did not succeed; this run is the backup"
        )
        action = "proceed"
    else:
        reason = "no earlier claimant for this slot"
        action = "proceed"
    return {
        **base,
        "proceed": any(proceed.values()),
        **{f"proceed_{key}": value for key, value in proceed.items()},
        "action": action,
        "reason": reason,
    }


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
            _annotate_job_conclusions(runs, repo)
            return runs
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
                json.JSONDecodeError, RuntimeError) as error:
            last_error = error
            if attempt < 2:
                sleep(10)
    raise RuntimeError(
        f"could not list operations runs after 3 attempts: {last_error}"
    )


def _annotate_job_conclusions(runs: list[dict], repo: str) -> None:
    """Record each completed claimant's housekeeping job conclusions.

    Only completed claimants of a recent occurrence can affect
    the decision (usually one or two); older claimants in the
    100-run list are left unannotated and decide() only ever
    looks at the current occurrence.  A failure to read the
    jobs raises, so the guard fails visibly instead of guessing
    whether the slot (in particular the backup) already ran.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(hours=72)
    for run in runs:
        if not isinstance(run, dict):
            continue
        if str(run.get("status") or "") != "completed":
            continue
        if not watch.is_housekeeping_slot_claimant(run):
            continue
        created = _created(run)
        if created is None or created < cutoff:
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
        by_name = {
            str(job.get("name") or ""): str(job.get("conclusion") or "")
            for job in jobs or [] if isinstance(job, dict)
        }
        run["housekeeping_job_conclusions"] = {
            key: by_name.get(name, "")
            for key, name in HOUSEKEEPING_JOBS.items()
        }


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
        print(f"::error::housekeeping-slot-guard: {error}",
              file=sys.stderr)
        return 1

    outputs = {
        "proceed": decision["proceed"],
        **{f"proceed_{key}": decision[f"proceed_{key}"]
           for key in HOUSEKEEPING_JOBS},
    }
    rendered = " ".join(
        f"{name}={'true' if value else 'false'}"
        for name, value in outputs.items()
    )
    print(
        "housekeeping-slot-guard: "
        f"{rendered} action={decision['action']} "
        f"slot={decision['slot_occurrence']} "
        f"claimant={decision['claimant_id']} "
        f"waited={decision['waited_seconds']}s "
        f"reason={decision['reason']}"
    )
    if not decision["proceed"]:
        print(
            "::warning::Skipping the housekeeping jobs: "
            + decision["reason"]
        )
    output_path = os.environ.get("GITHUB_OUTPUT", "")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as handle:
            for name, value in outputs.items():
                handle.write(
                    f"{name}={'true' if value else 'false'}\n")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(
                "## Housekeeping Slot Guard\n\n"
                f"- Proceed: {rendered}\n"
                f"- Action: {decision['action']}\n"
                f"- Slot occurrence (UTC): "
                f"{decision['slot_occurrence']}\n"
                f"- Reason: {decision['reason']}\n"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
