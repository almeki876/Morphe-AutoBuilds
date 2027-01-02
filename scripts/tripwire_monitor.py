#!/usr/bin/env python3
"""Tripwire: cancel a build run whose download legs fail en masse.

HQ-C-02 / INC-E-02.  Both matrices in build.yml run with
``fail-fast: false``, auto-cancel is deliberately disabled (see the
concurrency note at the top of build.yml), and the only mass-failure
detector (report-run-summary / summarize_run_outcomes.py) runs after
every job has finished -- in the 2026-12-10 incident the run started
at 10:48 and a human noticed at 12:57 (2h09m), by which time every
remaining leg was already committed to burning its full budget.

This monitor is the circuit breaker that was missing.  It polls the
run's job list and, when at least ``TRIP_THRESHOLD`` of any
``TRIP_WINDOW`` consecutive completed download legs share ONE failure
signature, it files one loud alert issue and cancels the run.

HQ-E2 (standing rule, 2026-12-10 15:28): "once it gets that far,
cancel -- and leave the logs."  Cancelling alone destroys the
evidence: teardown discards the failed legs' logs.  So on a trip the
order is archive FIRST, then alert, then cancel:

1. ``archive_completed_job_logs`` downloads the log of every
   COMPLETED job of the run (via the gh jobs-logs endpoint, through
   the same injectable ``run_gh``) into ``tripwire-logs/`` with an
   ``index.json`` carrying the run id, the tripped signature and the
   threshold evidence.  Jobs still running have no complete log to
   fetch -- the jobs-logs endpoint only serves finished jobs -- so
   they are recorded in the index as not archived instead of being
   fetched partially.  A failed fetch is recorded in the index and
   never blocks the cancel.
2. The alert issue mentions the archive location.
3. Only then is the run cancelled.  The monitor also drops a
   ``TRIPPED`` marker file into the archive dir and writes
   ``tripped=true`` / ``archive_dir=...`` to ``$GITHUB_OUTPUT`` so
   the workflow's follow-up steps (upload-artifact, draft-release
   upload) can find and preserve the archive after this job dies.

HQ-TW2 / E-F-03: the cancel is exception-guaranteed.  The whole trip
sequence runs in try/finally style: an archive or alert failure can
never prevent the cancel attempt, the cancel itself is retried
(``CANCEL_ATTEMPTS`` attempts with backoff), and if it ultimately
fails the monitor exits ``EXIT_TRIPPED_CANCEL_FAILED`` (4), marks
the marker / ``$GITHUB_OUTPUT`` with ``cancel_failed=true`` and
updates the alert issue with that fact.  A silent un-cancelled
mass-failure run is the worst outcome this monitor exists to avoid.

Failure signature (HQ-TW2 / E-F-04, redesigned against REAL API
data): real ``gh run view --json jobs`` / ``gh api .../jobs``
payloads carry NO ``download_error_code`` field -- the old detector's
primary source never existed in the data it polled (verified on the
real 2026-12-10 run 48451339435 payload, kept as
``tests/fixtures/gh_run_48451339435_jobs.json``).  The signature of a
failed leg is now the triple (leg identity from the job name, the
leg's FIRST FAILED STEP name, and -- only when genuinely available
-- an error code extracted from the job's log text
``download_error_code=<CODE>`` or from a merged
``download-leg-outcome.json`` artifact record nested under
``outcome``).  Legs are grouped by (error code if present, else the
failed step name): on the real 2026-12-10 data all 45 failed
download legs share the first failed step ``Resolve Download
Result``, which the redesigned detector identifies as the dominant
signature.  Job records are normalised across both payload shapes
(``databaseId``/``startedAt`` from ``gh run view`` and
``id``/``started_at`` from the REST jobs endpoint).

Cancelled legs are not failures and are excluded from the window
entirely (mirroring summarize_run_outcomes.py: cancelled is its own
outcome, never a failure).  Skipped legs are excluded the same way.

HQ-TW2 / E-F-05: the threshold is evaluated on the first window AND
on every rolling window of the last ``TRIP_WINDOW`` completed legs,
so a mass failure that only starts at leg 40 still trips.  The
monitor polls while the run is ``in_progress`` and stops when the
run completes; the absolute cap is 6 hours (was 75 minutes, which
missed late-onset failures), still env-configurable.

Exit codes: 0 = run finished / download phase finished with no trip,
or the monitor gave up (see below); 2 = tripped (alert filed, cancel
requested); 4 = tripped but the cancel ultimately FAILED (E-F-03).

Gave up (PDCA reaudit2): when the 6 h cap expires or polling fails
for a full tolerance window, the monitor has no verdict -- it must
not turn an otherwise successful build into a failed run (a
92-leg download phase can legitimately outlast the cap), so
``main`` exits 0.  It is never silent: a ``::warning::`` annotation
carrying the reason, ``gave_up=true`` in ``$GITHUB_OUTPUT`` (the
workflow follow-up step repeats the warning into the step
summary), and the reason in the job log.  ``monitor`` itself still
returns ``EXIT_GAVE_UP`` (3) so callers/tests can distinguish
"gave up" from "clean"; only the process exit code is mapped.

Poll cadence and the overall cap are env-configurable
(``TRIPWIRE_POLL_SECONDS`` / ``TRIPWIRE_MAX_SECONDS``) with defaults
of 120s and 21600s (6 hours).  Stdlib only: the workflow job runs
this script with no project dependencies installed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

TRIP_WINDOW = 8
TRIP_THRESHOLD = 6
DEFAULT_POLL_SECONDS = 120.0
DEFAULT_MAX_SECONDS = 21600.0  # 6 hours (E-F-05 absolute cap)
MAX_CONSECUTIVE_POLL_ERRORS = 5
# Overnight 2026-12-10 (run 48554285434): the monitor gave up after
# 5 poll failures spanning ~8 minutes while the installation API
# rate limit was exhausted (Repository Validation log, same window:
# "API rate limit exceeded for installation").  A rate-limit window
# lasts up to an hour, so 5 quick failures prove nothing about gh
# being permanently broken -- they only prove the API is busy.
# Giving up then leaves the run unmonitored for exactly the mass
# failure this job exists to catch.  Poll errors therefore only
# give up after they span MAX_POLL_ERROR_SECONDS, and the sleep
# between failed polls backs off (see monitor) so the monitor stops
# adding pressure to a rate-limited API.
MAX_POLL_ERROR_SECONDS = 3600.0
POLL_ERROR_BACKOFF_CAP = 4  # sleep multiplier cap: 120s -> 480s
CANCEL_ATTEMPTS = 3
DEFAULT_CANCEL_BACKOFF_SECONDS = 5.0

EXIT_CLEAN = 0
EXIT_TRIPPED = 2
EXIT_GAVE_UP = 3
EXIT_TRIPPED_CANCEL_FAILED = 4

DEFAULT_ARCHIVE_DIR = "tripwire-logs"
ARCHIVE_INDEX_NAME = "index.json"
TRIPPED_MARKER_NAME = "TRIPPED"

ALERT_TITLE = "Tripwire: mass download failure detected"
_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_CODE_IN_NAME_RE = re.compile(r"download_error_code=([A-Z][A-Z0-9_]*)")
_DOWNLOAD_JOB_PREFIX = "Download "
_SELF_JOB_MARKER = "tripwire"


def run_gh(argv: list[str]) -> str:
    """Run the gh CLI and return stdout (the one injectable gh call).

    On failure the gh stderr is carried in the raised error: the
    2026-12-10 overnight tripwire death logged only "returned
    non-zero exit status 1" five times, discarding the one line
    (rate limit / auth / not found) that named the root cause.
    """
    try:
        result = subprocess.run(
            ["gh", *argv], check=True, capture_output=True, text=True,
            timeout=120,
        )
    except subprocess.CalledProcessError as error:
        detail = " ".join((error.stderr or "").split())[-500:]
        raise RuntimeError(
            f"gh {' '.join(argv)} failed ({error.returncode}): {detail}"
        ) from error
    return result.stdout or ""


def fetch_run(run_id: str, gh_call=run_gh, repo: str = "") -> dict:
    """Poll the run via ``gh run view --json jobs,status,conclusion``.

    ``--repo`` is passed explicitly when known (every other gh call
    in this module already does): without it gh must resolve the
    repository from the checkout's git remote, one more thing that
    can fail in a credentials-stripped checkout.
    """
    argv = ["run", "view", run_id, "--json", "jobs,status,conclusion"]
    if repo:
        argv += ["--repo", repo]
    stdout = gh_call(argv)
    payload = json.loads(stdout or "{}")
    return payload if isinstance(payload, dict) else {}


def fetch_jobs(run_id: str, gh_call=run_gh, repo: str = "") -> list[dict]:
    jobs = fetch_run(run_id, gh_call, repo).get("jobs")
    return jobs if isinstance(jobs, list) else []


def _job_id(job: dict):
    """Job id across payload shapes: databaseId (gh) or id (REST)."""
    if job.get("databaseId") is not None:
        return job.get("databaseId")
    return job.get("id")


def _started_at(job: dict) -> str:
    return str(job.get("startedAt") or job.get("started_at") or "")


def _is_download_leg(job: dict) -> bool:
    return str(job.get("name") or "").startswith(_DOWNLOAD_JOB_PREFIX)


def _is_self(job: dict) -> bool:
    return _SELF_JOB_MARKER in str(job.get("name") or "").casefold()


def leg_signature_detail(job: dict, log_text: str | None = None) -> dict | None:
    """Failure signature triple of one completed download leg, or None.

    E-F-04: built ONLY from data real API payloads actually carry --
    (leg identity from the job name, first failed STEP name) -- plus
    an error code when genuinely available: from the job's log text
    (``download_error_code=<CODE>``, the line download_apks.py logs)
    or from a merged download-leg-outcome.json artifact record under
    ``outcome``.  The grouping ``signature`` is the error code when
    present, else the first failed step name.  There is deliberately
    NO read of a top-level ``download_error_code`` job field: real
    payloads do not have one.
    """
    if job.get("status") != "completed" or job.get("conclusion") != "failure":
        return None
    failed_step = None
    steps = job.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if (
                isinstance(step, dict)
                and step.get("status") == "completed"
                and step.get("conclusion") == "failure"
            ):
                failed_step = str(step.get("name") or "") or None
                break
    error_code = None
    outcome = job.get("outcome")
    if isinstance(outcome, dict):
        code = outcome.get("download_error_code")
        if isinstance(code, str) and _CODE_RE.match(code):
            error_code = code
    if error_code is None:
        for text in (log_text, job.get("_log_text")):
            if isinstance(text, str):
                match = _CODE_IN_NAME_RE.search(text)
                if match:
                    error_code = match.group(1)
                    break
    if error_code is None and failed_step:
        match = _CODE_IN_NAME_RE.search(failed_step)
        if match:
            error_code = match.group(1)
    return {
        "leg": str(job.get("name") or ""),
        "step": failed_step or "UNKNOWN_FAILURE",
        "error_code": error_code,
        "signature": error_code or failed_step or "UNKNOWN_FAILURE",
    }


def leg_signature(job: dict, log_text: str | None = None) -> str | None:
    detail = leg_signature_detail(job, log_text)
    return detail["signature"] if detail else None


def completed_download_legs(jobs: list[dict]) -> list[dict]:
    """Completed download legs in start order, cancellations excluded."""
    legs = [
        job
        for job in jobs
        if _is_download_leg(job)
        and job.get("status") == "completed"
        and job.get("conclusion") not in ("cancelled", "skipped")
    ]
    return sorted(
        legs,
        key=lambda job: (
            _started_at(job),
            int(_job_id(job) or 0),
        ),
    )


def evaluate(jobs: list[dict]) -> dict | None:
    """Trip verdict for one jobs snapshot, or None when not tripped.

    E-F-05: the first window AND every rolling window of the last
    ``TRIP_WINDOW`` completed legs are evaluated, so a mass failure
    beginning at leg 40+ trips exactly like one at leg 1.
    """
    legs = completed_download_legs(jobs)
    if len(legs) < TRIP_WINDOW:
        return None
    for offset in range(0, len(legs) - TRIP_WINDOW + 1):
        window = legs[offset : offset + TRIP_WINDOW]
        details = [
            detail
            for detail in (leg_signature_detail(leg) for leg in window)
            if detail is not None
        ]
        signatures = Counter(d["signature"] for d in details)
        if not signatures:
            continue
        signature, count = signatures.most_common(1)[0]
        if count < TRIP_THRESHOLD:
            continue
        return {
            "signature": signature,
            "count": count,
            "window": len(window),
            "window_offset": offset,
            "threshold": TRIP_THRESHOLD,
            "legs": [str(leg.get("name") or "") for leg in window],
            "details": [d for d in details if d["signature"] == signature],
        }
    return None


SELF_TEST_SIGNATURE = "Resolve Download Result"


def synthetic_mass_failure_jobs() -> list[dict]:
    """A synthetic mass-failure payload in the real jobs-API shape.

    ``TRIP_THRESHOLD`` download legs fail at the same first failed
    step and the rest of the window succeeds -- exactly the shape
    the detector must trip on, built only from fields real payloads
    carry (name/status/conclusion/steps/startedAt/id).
    """
    jobs = []
    for index in range(TRIP_WINDOW):
        failed = index < TRIP_THRESHOLD
        jobs.append(
            {
                "id": 9000 + index,
                "name": f"Download self-test-app-{index}",
                "status": "completed",
                "conclusion": "failure" if failed else "success",
                "startedAt": f"2026-01-01T00:00:{index:02d}Z",
                "steps": [
                    {
                        "name": SELF_TEST_SIGNATURE,
                        "status": "completed",
                        "conclusion": "failure" if failed else "success",
                    }
                ],
            }
        )
    return jobs


def self_test() -> dict:
    """Firing proof (efficiency audit #2): the tripwire is not
    "standing" until it has demonstrably fired.  Feeds the synthetic
    mass-failure payload through the real ``evaluate`` detector and
    asserts the trip decision and signature.  Raises AssertionError
    when the detector does not trip as specified."""
    verdict = evaluate(synthetic_mass_failure_jobs())
    assert verdict is not None, "tripwire self-test: detector did not trip"
    assert verdict["signature"] == SELF_TEST_SIGNATURE, verdict
    assert verdict["count"] == TRIP_THRESHOLD, verdict
    assert verdict["window"] == TRIP_WINDOW, verdict
    return verdict


def download_phase_complete(jobs: list[dict]) -> bool:
    legs = [job for job in jobs if _is_download_leg(job)]
    return bool(legs) and all(job.get("status") == "completed" for job in legs)


def small_build_cannot_trip(jobs: list[dict]) -> bool:
    """True when the download matrix is final and too small to trip.

    Efficiency audit 2027-01-02: evaluate() needs TRIP_WINDOW (8)
    completed legs, so a build with fewer download legs can never
    trip, yet the monitor occupied a runner for the whole download
    phase (39.0 min across 5 small builds in 48 h).  The matrix is
    final once Prepare Build Matrix completed and at least one
    download leg exists (legs are created from that matrix); before
    that, a small leg count proves nothing and monitoring continues.
    """
    legs = [job for job in jobs if _is_download_leg(job)]
    if not legs or len(legs) >= TRIP_WINDOW:
        return False
    return any(
        str(job.get("name") or "") == "Prepare Build Matrix"
        and job.get("status") == "completed"
        for job in jobs
    )


def run_complete(jobs: list[dict]) -> bool:
    others = [job for job in jobs if not _is_self(job)]
    return bool(others) and all(
        job.get("status") == "completed" for job in others
    )


def _safe_log_filename(name: str, taken: set[str], job_id) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.") or "job"
    filename = f"{base}.log"
    if filename in taken:
        filename = f"{base}-{job_id}.log"
    taken.add(filename)
    return filename


def archive_completed_job_logs(
    jobs: list[dict],
    verdict: dict,
    run_id: str,
    repo: str,
    gh_call=run_gh,
    archive_dir=DEFAULT_ARCHIVE_DIR,
) -> dict:
    """Archive logs of every completed job into ``archive_dir``.

    Returns a summary dict and writes ``index.json`` (run id, tripped
    signature, threshold evidence, per-job outcome) plus one
    ``<job-name>.log`` per archived job.  NEVER raises: archiving is
    evidence preservation, and a failure here must not delay or block
    the cancel that follows.  Jobs that are not completed yet have no
    servable log (the jobs-logs endpoint only serves finished jobs),
    so they are listed in the index as ``not_completed`` rather than
    archived partially.
    """
    root = Path(archive_dir)
    summary = {
        "archive_dir": str(root),
        "index_file": str(root / ARCHIVE_INDEX_NAME),
        "archived": 0,
        "failed": 0,
        "not_completed": 0,
        "error": None,
    }
    entries: list[dict] = []
    try:
        root.mkdir(parents=True, exist_ok=True)
        taken: set[str] = set()
        for job in jobs:
            if _is_self(job):
                continue
            name = str(job.get("name") or "")
            job_id = _job_id(job)
            entry = {"job": name, "job_id": job_id}
            if job.get("status") != "completed":
                entry["status"] = "not_completed"
                summary["not_completed"] += 1
                entries.append(entry)
                continue
            if job_id is None:
                entry["status"] = "failed"
                entry["error"] = "job record has no databaseId"
                summary["failed"] += 1
                entries.append(entry)
                continue
            filename = _safe_log_filename(name, taken, job_id)
            try:
                text = gh_call(
                    ["api", f"repos/{repo}/actions/jobs/{job_id}/logs"]
                )
                target = root / filename
                target.write_text(text or "", encoding="utf-8")
                entry["status"] = "archived"
                entry["file"] = filename
                entry["bytes"] = target.stat().st_size
                summary["archived"] += 1
            except Exception as error:  # one bad log must not stop the rest
                entry["status"] = "failed"
                entry["error"] = str(error)
                summary["failed"] += 1
            entries.append(entry)
        index = {
            "run_id": str(run_id),
            "repo": repo,
            "tripped_signature": verdict.get("signature"),
            "threshold_evidence": {
                "signature": verdict.get("signature"),
                "count": verdict.get("count"),
                "window": verdict.get("window"),
                "threshold": verdict.get("threshold"),
                "legs": verdict.get("legs"),
            },
            "jobs": entries,
            "archived": summary["archived"],
            "failed": summary["failed"],
            "not_completed": summary["not_completed"],
        }
        (root / ARCHIVE_INDEX_NAME).write_text(
            json.dumps(index, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        (root / TRIPPED_MARKER_NAME).write_text(
            f"run_id={run_id}\nsignature={verdict.get('signature')}\n",
            encoding="utf-8",
        )
    except Exception as error:  # last-resort guard: cancel must proceed
        summary["error"] = str(error)
        try:
            root.mkdir(parents=True, exist_ok=True)
            (root / ARCHIVE_INDEX_NAME).write_text(
                json.dumps(
                    {
                        "run_id": str(run_id),
                        "repo": repo,
                        "tripped_signature": verdict.get("signature"),
                        "archive_error": str(error),
                        "jobs": entries,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            (root / TRIPPED_MARKER_NAME).write_text(
                f"run_id={run_id}\nsignature={verdict.get('signature')}\n",
                encoding="utf-8",
            )
        except Exception as write_error:
            # Not silent: this fallback write is the last record of an
            # already-failed archive; losing it too must leave a trace.
            print(
                f"tripwire: could not write fallback archive index/marker "
                f"in {root}: {write_error}",
                file=sys.stderr,
            )
    return summary


def signal_trip(archive_dir, github_output, run_id: str, *, cancel_failed: bool = False) -> None:
    """Expose the trip to workflow steps via ``$GITHUB_OUTPUT``.

    Best-effort: the TRIPPED marker file inside the archive dir is
    the fallback signal (the upload step also matches on it via
    hashFiles), so a failure here never blocks the cancel.
    """
    if not github_output:
        return
    try:
        with open(github_output, "a", encoding="utf-8") as handle:
            handle.write("tripped=true\n")
            handle.write(f"archive_dir={archive_dir}\n")
            handle.write(f"run_id={run_id}\n")
            if cancel_failed:
                handle.write("cancel_failed=true\n")
    except OSError as error:
        # Not silent: if the signal cannot be written, the workflow
        # follow-up steps will not preserve the archive -- say so in
        # this job's own log instead of discarding the failure.
        print(
            f"tripwire: could not write GITHUB_OUTPUT signal "
            f"({github_output}): {error}",
            file=sys.stderr,
        )


def signal_gave_up(github_output) -> None:
    """Expose a gave-up verdict via ``$GITHUB_OUTPUT``.

    The workflow follow-up step keys on ``gave_up=true`` to repeat
    the warning into the step summary; without it a gave-up
    monitor would be visible only mid-log.  Best-effort, but a
    failed write is itself logged, never silent.
    """
    if not github_output:
        return
    try:
        with open(github_output, "a", encoding="utf-8") as handle:
            handle.write("gave_up=true\n")
    except OSError as error:
        print(
            f"tripwire: could not write GITHUB_OUTPUT gave-up signal "
            f"({github_output}): {error}",
            file=sys.stderr,
        )


def mark_cancel_failed(archive_dir, run_id: str, signature) -> None:
    """Loud on-disk marker that the cancel ultimately failed (E-F-03)."""
    if not archive_dir:
        return
    try:
        root = Path(archive_dir)
        root.mkdir(parents=True, exist_ok=True)
        (root / "CANCEL_FAILED").write_text(
            f"run_id={run_id}\nsignature={signature}\n"
            "cancel_failed=true\n",
            encoding="utf-8",
        )
        marker = root / TRIPPED_MARKER_NAME
        existing = marker.read_text(encoding="utf-8") if marker.exists() else ""
        if "cancel_failed=true" not in existing:
            marker.write_text(existing + "cancel_failed=true\n", encoding="utf-8")
    except OSError as error:
        # Not silent: a lost cancel-failed marker hides the worst
        # outcome this monitor exists to report.
        print(
            f"tripwire: could not write cancel-failed marker in "
            f"{archive_dir}: {error}",
            file=sys.stderr,
        )


def _post_alert(body: str, repo: str, gh_call) -> None:
    """Create or comment on the single deduped tripwire alert issue."""
    listed = gh_call(
        [
            "issue", "list", "--repo", repo, "--state", "open",
            "--search", f"{ALERT_TITLE} in:title",
            "--json", "number,title",
        ]
    )
    existing = None
    for item in json.loads(listed or "[]"):
        if isinstance(item, dict) and item.get("title") == ALERT_TITLE:
            existing = str(item["number"])
            break
    if existing:
        gh_call(
            ["issue", "comment", existing, "--repo", repo, "--body", body]
        )
    else:
        gh_call(
            [
                "issue", "create", "--repo", repo,
                "--title", ALERT_TITLE, "--body", body,
            ]
        )


def file_alert(
    verdict: dict,
    run_id: str,
    repo: str,
    gh_call=run_gh,
    archive: dict | None = None,
) -> None:
    """Create or comment on the single deduped tripwire alert issue."""
    offset = int(verdict.get("window_offset") or 0)
    where = (
        f"the first {verdict['window']}"
        if offset == 0
        else f"{verdict['window']} consecutive (legs {offset + 1}-"
        f"{offset + verdict['window']}, rolling window)"
    )
    body = (
        f"TRIPWIRE TRIPPED: {verdict['count']} of {where} "
        f"completed download legs of run {run_id} "
        f"failed with the same signature `{verdict['signature']}`. "
        "The run is being cancelled automatically (HQ-C-02 / INC-E-02).\n\n"
        "Legs in the window:\n"
        + "\n".join(f"- {name}" for name in verdict["legs"])
    )
    if archive is not None:
        body += (
            "\n\nLogs archived BEFORE cancellation (standing rule "
            "2026-12-10: cancel and leave the logs): "
            f"{archive['archived']} completed-job log(s) archived, "
            f"{archive['failed']} fetch failure(s), "
            f"{archive['not_completed']} job(s) still running and "
            "recorded as not archived in the index. "
            f"Archive: `{archive['archive_dir']}/` "
            f"(index: `{archive['index_file']}`), uploaded as the "
            f"workflow artifact `tripwire-logs-{run_id}` "
            "(retention 14 days) and, when this run's dated draft "
            "release exists, attached to it as well."
        )
        if archive.get("error"):
            body += f"\nArchive error: {archive['error']}"
    _post_alert(body, repo, gh_call)


def note_cancel_failed(
    verdict: dict, run_id: str, repo: str, gh_call=run_gh, attempts: int = CANCEL_ATTEMPTS
) -> None:
    """Update the alert issue: the cancel FAILED (E-F-03)."""
    _post_alert(
        "TRIPWIRE CANCEL FAILED: the tripwire tripped for run "
        f"{run_id} (signature `{verdict['signature']}`) but cancelling "
        f"the run FAILED after {attempts} attempt(s). The run is "
        "STILL RUNNING and burning budget -- cancel it manually "
        "immediately. (HQ-TW2 / E-F-03)",
        repo,
        gh_call,
    )


def cancel_run(run_id: str, repo: str, gh_call=run_gh) -> None:
    gh_call(
        [
            "api", "-X", "POST",
            f"repos/{repo}/actions/runs/{run_id}/cancel",
        ]
    )


def cancel_run_with_retry(
    run_id: str,
    repo: str,
    gh_call=run_gh,
    *,
    attempts: int = CANCEL_ATTEMPTS,
    backoff_seconds: float = DEFAULT_CANCEL_BACKOFF_SECONDS,
    sleep_fn=time.sleep,
    log=print,
) -> bool:
    """Cancel with retries; True only when a cancel POST succeeded."""
    for attempt in range(1, attempts + 1):
        try:
            cancel_run(run_id, repo, gh_call)
            return True
        except Exception as error:
            log(
                f"tripwire: cancel attempt {attempt}/{attempts} "
                f"failed: {error}"
            )
            if attempt < attempts:
                sleep_fn(backoff_seconds * attempt)
    return False


def monitor(
    run_id: str,
    repo: str,
    *,
    gh_call=run_gh,
    poll_seconds: float = DEFAULT_POLL_SECONDS,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    sleep_fn=time.sleep,
    clock_fn=time.monotonic,
    log=print,
    archive_dir=None,
    github_output=None,
    cancel_attempts: int = CANCEL_ATTEMPTS,
    cancel_backoff_seconds: float = DEFAULT_CANCEL_BACKOFF_SECONDS,
) -> int:
    """Poll while the run is in_progress until it trips or completes.

    Stops when the run completes (E-F-05); the absolute cap is
    ``max_seconds`` (default 6 hours).
    """
    started = clock_fn()
    small_leg_count_seen: int | None = None
    consecutive_errors = 0
    error_since: float | None = None
    last_poll_error: str | None = None
    while True:
        try:
            payload = fetch_run(run_id, gh_call, repo)
            jobs = payload.get("jobs")
            jobs = jobs if isinstance(jobs, list) else []
            run_status = payload.get("status")
            consecutive_errors = 0
            error_since = None
            last_poll_error = None
        except Exception as error:  # gh missing / API down / bad JSON
            small_leg_count_seen = None  # error breaks consecutiveness
            consecutive_errors += 1
            if error_since is None:
                error_since = clock_fn()
            last_poll_error = f"{type(error).__name__}: {error}"
            log(f"tripwire: poll failed ({consecutive_errors}): {error}")
            if (
                consecutive_errors >= MAX_CONSECUTIVE_POLL_ERRORS
                and clock_fn() - error_since >= MAX_POLL_ERROR_SECONDS
            ):
                # The verdict line itself carries the root cause as
                # a workflow-visible warning: a gave-up monitor
                # whose log shows no reason is the silent death this
                # monitor was itself guilty of in the 2026-12-10
                # incident.  Warning, not error (PDCA reaudit2):
                # gave-up must not fail the watched run.
                loud = (
                    "TRIPWIRE GAVE UP: job status could not be polled "
                    f"after {consecutive_errors} consecutive errors "
                    f"spanning {clock_fn() - error_since:.0f}s; "
                    f"last error: {last_poll_error}; the run continues "
                    "UNMONITORED from here"
                )
                log(f"::warning::{loud}")
                log(loud)
                signal_gave_up(github_output)
                return EXIT_GAVE_UP
            jobs = None
            run_status = None
        if jobs is not None:
            verdict = evaluate(jobs)
            if verdict is not None:
                marker = (
                    "TRIPWIRE TRIPPED: "
                    f"{verdict['count']}/{verdict['window']} completed "
                    f"download legs share signature "
                    f"{verdict['signature']} in run {run_id}; "
                    "cancelling the run."
                )
                log(f"::error::{marker}")
                log(marker)
                # Order on trip (HQ-E2 standing rule): archive the
                # logs FIRST, then alert, then cancel.  The cancel
                # terminates this very job and tears the run down, so
                # anything not archived/filed before it may never
                # happen at all.
                # E-F-03: the cancel is exception-guaranteed -- the
                # archive/alert steps run inside try, the cancel runs
                # in finally, so NO failure above can prevent the
                # cancel attempt; the cancel itself is retried.
                archive = None
                cancelled = False
                try:
                    if archive_dir is not None:
                        try:
                            archive = archive_completed_job_logs(
                                jobs, verdict, run_id, repo, gh_call,
                                archive_dir=archive_dir,
                            )
                            log(
                                "tripwire: archived "
                                f"{archive['archived']} job log(s) to "
                                f"{archive['archive_dir']}/ "
                                f"({archive['failed']} failed, "
                                f"{archive['not_completed']} not completed)."
                            )
                        except Exception as error:
                            log(f"tripwire: archive failed: {error}")
                        signal_trip(archive_dir, github_output, run_id)
                    try:
                        file_alert(
                            verdict, run_id, repo, gh_call, archive=archive
                        )
                    except Exception as error:
                        log(f"tripwire: alert failed: {error}")
                finally:
                    cancelled = cancel_run_with_retry(
                        run_id,
                        repo,
                        gh_call,
                        attempts=cancel_attempts,
                        backoff_seconds=cancel_backoff_seconds,
                        sleep_fn=sleep_fn,
                        log=log,
                    )
                if not cancelled:
                    loud = (
                        "TRIPWIRE CANCEL FAILED: run "
                        f"{run_id} tripped (signature "
                        f"{verdict['signature']}) but the cancel "
                        f"FAILED after {cancel_attempts} attempt(s); "
                        "the run is still running."
                    )
                    log(f"::error::{loud}")
                    log(loud)
                    mark_cancel_failed(
                        archive_dir, run_id, verdict["signature"]
                    )
                    signal_trip(
                        archive_dir, github_output, run_id,
                        cancel_failed=True,
                    )
                    try:
                        note_cancel_failed(
                            verdict, run_id, repo, gh_call,
                            attempts=cancel_attempts,
                        )
                    except Exception as error:
                        log(f"tripwire: cancel-failed note failed: {error}")
                    return EXIT_TRIPPED_CANCEL_FAILED
                return EXIT_TRIPPED
            if small_build_cannot_trip(jobs):
                legs = [j for j in jobs if _is_download_leg(j)]
                # Judicial D3: one snapshot could be a partially
                # visible large matrix.  Require the same small leg
                # count on two CONSECUTIVE polls (reset on any
                # non-small or error poll) before exiting; a small
                # build pays at most one extra poll.  No continue:
                # the timeout check below must stay reachable.
                if small_leg_count_seen == len(legs):
                    log(
                        "tripwire: download matrix has "
                        f"{len(legs)} leg(s), below the {TRIP_WINDOW}-leg "
                        "trip window; it can never trip, exiting early "
                        "(efficiency audit 2027-01-02)."
                    )
                    return EXIT_CLEAN
                small_leg_count_seen = len(legs)
                log(
                    "tripwire: small download matrix "
                    f"({len(legs)} leg(s)) seen once; confirming "
                    "on the next poll before early exit."
                )
            else:
                small_leg_count_seen = None
            if (
                run_status == "completed"
                or download_phase_complete(jobs)
                or run_complete(jobs)
            ):
                log("tripwire: run finished with no tripwire trip.")
                return EXIT_CLEAN
        if clock_fn() - started >= max_seconds:
            # PDCA reaudit2: a download phase longer than the cap
            # is not a build failure.  Warn loudly (annotation +
            # gave_up output + summary step), exit clean via main.
            loud = (
                "TRIPWIRE GAVE UP: time budget exhausted without a "
                "verdict; the run continues UNMONITORED from here"
            )
            log(f"::warning::{loud}")
            log(loud)
            signal_gave_up(github_output)
            return EXIT_GAVE_UP
        if consecutive_errors:
            # Back off while the API is failing (rate limit): polling
            # at full cadence only deepens the limit that is already
            # blocking the monitor.
            multiplier = min(
                2 ** (consecutive_errors - 1), POLL_ERROR_BACKOFF_CAP
            )
            sleep_fn(poll_seconds * multiplier)
        else:
            sleep_fn(poll_seconds)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="firing proof: run the synthetic mass-failure payload "
        "through the real detector; exit 0 only if it trips",
    )
    parser.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument(
        "--poll-seconds",
        type=float,
        default=float(os.environ.get("TRIPWIRE_POLL_SECONDS", DEFAULT_POLL_SECONDS)),
    )
    parser.add_argument(
        "--max-seconds",
        type=float,
        default=float(os.environ.get("TRIPWIRE_MAX_SECONDS", DEFAULT_MAX_SECONDS)),
    )
    parser.add_argument(
        "--archive-dir",
        default=os.environ.get("TRIPWIRE_ARCHIVE_DIR", DEFAULT_ARCHIVE_DIR),
        help="where to archive completed-job logs on a trip",
    )
    args = parser.parse_args(argv)
    if args.self_test:
        try:
            verdict = self_test()
        except AssertionError as error:
            print(f"tripwire self-test FAILED: {error}", file=sys.stderr)
            return 1
        print(
            "tripwire self-test proof: tripped "
            f"signature={verdict['signature']!r} "
            f"count={verdict['count']}/{verdict['window']} "
            f"threshold={verdict['threshold']}"
        )
        return 0
    if not args.run_id or "/" not in args.repo:
        # A wiring error, not a gave-up verdict: fail loudly so the
        # misconfiguration is fixed instead of silently unmonitored.
        print(
            "::error::tripwire: --run-id and --repo (owner/name) "
            "are required",
            file=sys.stderr,
        )
        return 1
    code = monitor(
        args.run_id,
        args.repo,
        log=lambda message: print(message, flush=True),
        poll_seconds=max(1.0, args.poll_seconds),
        max_seconds=max(1.0, args.max_seconds),
        archive_dir=args.archive_dir,
        github_output=os.environ.get("GITHUB_OUTPUT") or None,
    )
    if code == EXIT_GAVE_UP:
        # PDCA reaudit2: gave-up is a warning, never a failed
        # build.  The monitor already emitted the ::warning::
        # annotation with the reason and wrote gave_up=true to
        # $GITHUB_OUTPUT for the summary step.
        print(
            "::warning::Tripwire monitor gave up without a verdict; "
            "the build result is unaffected, but the rest of the "
            "download phase ran unmonitored."
        )
        return EXIT_CLEAN
    return code


if __name__ == "__main__":
    raise SystemExit(main())
