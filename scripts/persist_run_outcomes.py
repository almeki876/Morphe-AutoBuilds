"""Persist one run's outcome record to the durable outcome history.

Implements E7-O3: ``summarize_run_outcomes.py`` aggregates a run's
per-app outcomes, but until now that summary lived only in the run's
step summary — nothing was committed or otherwise persisted, so
"which apps fail most, and is it getting worse?" could not be
answered from repo data.  This script reads the JSON summary
``summarize_run_outcomes.py --output-json`` writes and appends ONE
JSON object per line to repo-root ``run-outcomes-history.jsonl``:

    {"run_id": int, "run_url": str, "created_at": ISO UTC,
     "verify_mode": str,
     "summary": {attempted, success, failure, cancelled,
                 expected_legs, mass_failure},
     "legs": [{"app", "source", "source_name", "phase", "status",
               "category"|null, "version"|null}]}

Dedup: a (run id, run attempt) pair already present in the file
is never appended twice (a re-run of the reporter step is a
no-op).  The attempt is part of the key (R8-B-01): a plain run-id
key silently dropped the second attempt of a "Re-run failed jobs"
run, so the attempt that actually produced the published release
never entered the history.  Growth is capped: only the newest
``MAX_HISTORY_LINES`` (200) lines are kept; older lines are
pruned on append.

The workflow step runs with ``continue-on-error`` so a persist
failure never fails the reporter job, but this script exits
non-zero when the record cannot be written (PDCA P-52): a
silently missing history record is exactly the gap the history
exists to prevent, and the step must show red.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# 200 runs at the 2-day cadence ≈ 400 days of history; older lines
# are pruned on append so the file cannot grow without bound.
MAX_HISTORY_LINES = 200
DEFAULT_HISTORY_PATH = Path("run-outcomes-history.jsonl")


def _legs_from_summary(summary: dict) -> list[dict]:
    """Per-leg records, preferring summarize()'s compact "legs" list.

    Summaries written before E7-O3 carry no "legs" key; for those,
    rebuild legs from the failure records alone (successes of such
    an old run are unrecoverable — the counts in "summary" still
    stand).
    """
    legs = summary.get("legs")
    if isinstance(legs, list):
        normalized: list[dict] = []
        for leg in legs:
            if not isinstance(leg, dict):
                continue
            normalized.append(
                {
                    "app": str(leg.get("app") or "unknown"),
                    "source": str(leg.get("source") or "unknown"),
                    "source_name": str(
                        leg.get("source_name") or leg.get("source") or "unknown"
                    ),
                    "phase": leg.get("phase"),
                    "status": str(leg.get("status") or "unknown"),
                    "category": leg.get("category"),
                    "version": leg.get("version"),
                }
            )
        return normalized
    failures = summary.get("failures")
    if not isinstance(failures, list):
        return []
    return [
        {
            "app": str(item.get("app") or "unknown"),
            "source": str(item.get("source") or "unknown"),
            "source_name": str(item.get("source") or "unknown"),
            "phase": item.get("phase"),
            "status": "failure",
            "category": item.get("category"),
            "version": None,
        }
        for item in failures
        if isinstance(item, dict)
    ]


def build_record(
    summary: dict,
    run_id: int,
    run_url: str,
    verify_mode: str,
    run_attempt: int = 1,
) -> dict:
    """One history record from a summarize() JSON payload."""
    release = summary.get("release")
    if not isinstance(release, dict):
        release = {}
    return {
        "run_id": run_id,
        "run_attempt": int(run_attempt),
        "run_url": run_url,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "verify_mode": verify_mode,
        # PDCA P-52: keep the publish result beside the run outcome
        # so history never conflates the two (a cancelled run was
        # recorded as a plain success; a failed run had published).
        "release": {
            "tag": release.get("tag") or None,
            "published": release.get("published"),
        },
        "incident_status": summary.get("incident_status"),
        "summary": {
            "attempted": int(summary.get("attempted") or 0),
            "success": int(summary.get("success") or 0),
            "failure": int(summary.get("failure") or 0),
            "cancelled": int(summary.get("cancelled") or 0),
            "unrecorded_legs": int(summary.get("unrecorded_legs") or 0),
            # Expected matrix size (2026-12-28): summarize() has
            # always computed it, but the record dropped it, so the
            # history could not show a run's scale — the very fact
            # the mass-failure incident auto-close guard judges.
            # None (matrix unavailable) is preserved, never 0.
            "expected_legs": (
                int(summary["expected_legs"])
                if isinstance(summary.get("expected_legs"), int)
                else None
            ),
            "collect_failed": bool(summary.get("collect_failed")),
            "mass_failure": bool(summary.get("mass_failure")),
        },
        "legs": _legs_from_summary(summary),
    }


def _read_history(path: Path) -> list[dict]:
    """Existing history lines as parsed JSON objects (skipping junk)."""
    records: list[dict] = []
    if not path.is_file():
        return records
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            print(f"::warning::run-outcomes-history: dropping corrupt line ({error}): {line[:80]!r}", file=sys.stderr); continue
        if isinstance(value, dict):
            records.append(value)
    return records


def _attempt_of(record: dict) -> int:
    """The run attempt a history record belongs to (legacy: 1).

    Records written before R8-B-01 carry no ``run_attempt`` key;
    they are the first (only) attempt of their run.
    """
    try:
        return int(record.get("run_attempt") or 1)
    except (TypeError, ValueError):
        return 1


def append_record(record: dict, path: Path) -> str:
    """Append ``record`` unless its (run id, attempt) is present.

    Returns "appended", "duplicate", or "pruned" (appended and the
    200-line cap dropped older lines).  The file is rewritten
    atomically-ish (single write) so a concurrent reader never sees
    a torn last line; cross-run serialization comes from the
    workflow's main-branch-push concurrency group.
    """
    records = _read_history(path)
    # HQ-M-28: corrupt lines are surfaced, not silently dropped (count in _read_history warning).
    if any(
        r.get("run_id") == record["run_id"]
        and _attempt_of(r) == _attempt_of(record)
        for r in records
    ):
        return "duplicate"
    records.append(record)
    pruned = len(records) > MAX_HISTORY_LINES
    records = records[-MAX_HISTORY_LINES:]
    path.parent.mkdir(parents=True, exist_ok=True)
    # HQ-M-28: atomic append (temp+replace) instead of direct overwrite.
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from src.atomic_write import write_text_atomic
    write_text_atomic(path, "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in records))
    return "pruned" if pruned else "appended"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--summary-json",
        type=Path,
        required=True,
        help="JSON summary written by summarize_run_outcomes.py "
        "--output-json.",
    )
    parser.add_argument(
        "--run-id",
        type=int,
        default=None,
        help="Defaults to the GITHUB_RUN_ID environment variable.",
    )
    parser.add_argument(
        "--run-attempt",
        type=int,
        default=None,
        help="Defaults to the GITHUB_RUN_ATTEMPT environment variable, "
        "or 1.  Part of the dedup key (R8-B-01): a re-run attempt is "
        "a distinct history record.",
    )
    parser.add_argument(
        "--run-url",
        default=None,
        help="Defaults to the RUN_URL environment variable.",
    )
    parser.add_argument(
        "--verify-mode",
        default=None,
        help="Workflow verify_mode input; defaults to the "
        "VERIFY_MODE environment variable, or 'default'.",
    )
    parser.add_argument(
        "--history",
        type=Path,
        default=DEFAULT_HISTORY_PATH,
        help="History file to append to "
        "(default: repo-root run-outcomes-history.jsonl).",
    )
    args = parser.parse_args(argv)
    try:
        summary = json.loads(args.summary_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(
            "::error::Outcome history not persisted: could not read "
            f"summary JSON {args.summary_json}: {error}"
        )
        return 1
    if not isinstance(summary, dict):
        print(
            "::error::Outcome history not persisted: summary JSON "
            f"{args.summary_json} is not an object."
        )
        return 1
    run_id = args.run_id
    if run_id is None:
        try:
            run_id = int(os.environ.get("GITHUB_RUN_ID", "") or "0")
        except ValueError:
            run_id = 0
    if not run_id:
        print(
            "::error::Outcome history not persisted: no run id "
            "(--run-id or GITHUB_RUN_ID)."
        )
        return 1
    run_attempt = args.run_attempt
    if run_attempt is None:
        try:
            run_attempt = int(os.environ.get("GITHUB_RUN_ATTEMPT", "") or "1")
        except ValueError:
            run_attempt = 1
    if run_attempt < 1:
        run_attempt = 1
    run_url = args.run_url or os.environ.get("RUN_URL", "")
    verify_mode = (
        (args.verify_mode or os.environ.get("VERIFY_MODE") or "").strip()
        or "default"
    )
    record = build_record(summary, run_id, run_url, verify_mode, run_attempt)
    outcome = append_record(record, args.history)
    if outcome == "duplicate":
        print(
            f"Run {run_id} attempt {run_attempt} is already in "
            f"{args.history}; not appended."
        )
    else:
        print(
            f"Persisted run {run_id} attempt {run_attempt} outcomes to "
            f"{args.history} ({outcome})."
        )
    return 0


def push_with_rebase(run, *, attempts: int = 3, sleep=None) -> bool:
    """Push HEAD to main, rebasing and retrying on rejection.

    PDCA P-52/P-90: state commits used a bare ``git push`` (or one
    pull+push), so a concurrent manual/catalog push permanently
    lost the record.  ``run`` is a subprocess.run-compatible
    callable returning an object with ``returncode``.
    """
    import time

    pause = sleep or time.sleep
    for attempt in range(attempts):
        if run(["git", "push", "origin", "HEAD:main"]).returncode == 0:
            return True
        if attempt == attempts - 1:
            break
        if run(
            ["git", "pull", "--rebase", "--autostash", "origin", "main"]
        ).returncode != 0:
            return False
        pause(min(8, 2**attempt))
    return False


if __name__ == "__main__":
    sys.exit(main())
