#!/usr/bin/env python3
"""Watch scheduled runs: failure, cancellation, and absence (P-14).

Two entry points, both driven by
``.github/workflows/scheduled-run-watch.yml``:

1. Event-driven (``workflow_run`` completed): alert when a
   scheduled-origin run concludes ``failure`` / ``timed_out`` /
   ``startup_failure`` / ``cancelled``, and auto-close that
   workflow's open watch issues when a scheduled-origin run
   succeeds.  Repository Operations has two daily schedule slots
   (23:00 JST update check, 00:37 JST housekeeping) in one
   workflow, so its alerts are tagged with the slot and a success
   only closes issues of its own slot: the housekeeping slot
   succeeding must never mask a failed update-check slot (P-14).
   The slot is read from the ``[schedule=<cron>]`` marker
   operations.yml puts in its run name, falling back to the run's
   creation-time window for runs that predate the marker; a run
   whose slot cannot be determined is tagged ``unknown`` and its
   success closes only ``unknown``-tagged issues.
   "Scheduled-origin" means the run itself was triggered by
   ``schedule``, it is the external-cron dispatch of the 23:00
   JST slot (``slot=external-2300-jst`` input) or of the 00:37
   JST housekeeping slot (``slot=external-0037-jst`` input), each
   echoed as a ``[slot=...]`` marker in the operations run name,
   or it is a
   build dispatched by such an operations run.  A manual
   check-upstream dispatch (``slot=manual``, the default) is
   never scheduled-origin.  A dispatched build carries no
   schedule event of its own, so origin is established by, in
   order:

   a. Marker: the build run name (``display_title``) contains
      ``[scheduled-origin=<operations run id>]``.  This needs a
      ``scheduled_origin`` input on build.yml echoed in its
      run-name, passed by operations.yml only for schedule events
      (handoff; see the batch report).  Until that lands, (b)
      covers the gap.
   b. Correlation fallback: the build was dispatched by a workflow
      (actor ``github-actions[bot]``, so a manual dispatch by a
      person never alerts) and its creation time falls inside a
      scheduled Repository Operations run's window (plus a small
      grace after that run ends).  One ``gh run list`` call, only
      for bot-dispatched builds that ended badly or succeeded.

   Manual dispatches, pushes, and other triggers never alert and
   never close issues here; their operator is already watching.

2. Daily liveness check (``--check-missing``, one cron run per
   day at 16:30 UTC): for EACH operations slot, require a
   scheduled run of that slot for its most recent expected
   occurrence (judged once the occurrence is ``SLOT_GRACE`` old,
   so ordinary cron delay does not false-alert; a run delayed
   past the grace files the missing issue and its later success
   closes it again).  For the 23:00 JST slot, the external-cron
   dispatch counts as that slot running, so a delayed or absent
   GitHub schedule does not false-alert when the external
   trigger already ran it; a manual dispatch never counts.
   For the 00:37 JST slot, the external-cron dispatch likewise
   counts as that slot running.  A slot with no such run gets its own
   "no scheduled run" issue, closed when that slot runs again.
   This catches a schedule that never fired -- including just
   one of the two slots -- which no ``workflow_run`` event can
   report.  Presence of the other slot never satisfies a slot.

Dedupe: at most one open issue per run id, and at most one open
"no scheduled run" issue per slot.  Legacy untagged watch issues
(from before slot tagging) are never auto-closed by a single
slot's success; a legacy missing-run issue closes only once
every slot is present again.  All ``gh`` calls go through the
injectable ``gh_call`` so tests never spawn a real ``gh``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

ALERT_CONCLUSIONS = frozenset(
    {"failure", "timed_out", "startup_failure", "cancelled"}
)
TITLE_PREFIX = "[scheduled-run-watch]"
MISSING_MARKER = "no scheduled run detected"
BUILD_WORKFLOW_NAME = "Build and Release APKs"
OPERATIONS_WORKFLOW_FILE = "operations.yml"
OPERATIONS_WORKFLOW_NAME = "Repository Operations"
BOT_ACTOR = "github-actions[bot]"
# A dispatched build is created while its operations run is still
# going; allow a little slack for API/clock skew after it ends.
CORRELATION_GRACE = timedelta(minutes=10)
_MARKER_RE = re.compile(r"\[scheduled-origin=([^\]\s]+)\]")
_SCHEDULE_MARKER_RE = re.compile(r"\[schedule=([^\]]+)\]")
# The external cron (Cloudflare Worker) dispatches operations.yml
# with inputs.slot=external-2300-jst for the 23:00 JST check slot
# and inputs.slot=external-0037-jst for the 00:37 JST housekeeping
# slot; operations.yml echoes it in the run name.  Keep in sync
# with the slot input there and with scripts/check_slot_guard.py /
# scripts/housekeeping_slot_guard.py.
EXTERNAL_SLOT = "external-2300-jst"
EXTERNAL_HOUSEKEEPING_SLOT = "external-0037-jst"
_SLOT_MARKER_RE = re.compile(r"\[slot=([^\]]+)\]")
_SLOT_TAG_RE = re.compile(r"\[slot ([^\]]+)\]")

# The two daily Repository Operations slots (operations.yml).
# ``hour``/``minute`` are the UTC cron time; ``label`` is the JST
# wall-clock name used in issue titles.  Keep in sync with the
# crons and job conditions in operations.yml.
OPERATIONS_SLOTS = (
    {
        "id": "check",
        "label": "23:00 JST",
        "cron": "0 14 * * *",
        "hour": 14,
        "minute": 0,
    },
    {
        "id": "housekeeping",
        "label": "00:37 JST",
        "cron": "37 15 * * *",
        "hour": 15,
        "minute": 37,
    },
)
UNKNOWN_SLOT_LABEL = "unknown"
# A slot occurrence is judged missing only once it is this old.
# The liveness cron runs 16:30 UTC, 53 minutes after the 15:37
# UTC slot, so a 50-minute grace judges both of today's slots
# while tolerating ordinary cron delay.
SLOT_GRACE = timedelta(minutes=50)
# A run counts for an occurrence if it started in this window
# around the expected time (early clock skew to a long delay).
SLOT_WINDOW_BEFORE = timedelta(minutes=30)
SLOT_WINDOW_AFTER = timedelta(hours=12)


def run_gh(argv: list[str]) -> str:
    """Run the gh CLI and return stdout (the one injectable gh call)."""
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


def _run_record(event: dict) -> dict:
    """The workflow_run record, accepting the full event or a flat run."""
    if not isinstance(event, dict):
        return {}
    record = event.get("workflow_run")
    return record if isinstance(record, dict) else event


def _actor_login(run: dict) -> str:
    for key in ("actor", "triggering_actor"):
        actor = run.get(key)
        if isinstance(actor, dict) and actor.get("login"):
            return str(actor["login"])
    return ""


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _slot_marker(run: dict) -> str:
    title = str(
        run.get("display_title") or run.get("displayTitle")
        or run.get("name") or ""
    )
    match = _SLOT_MARKER_RE.search(title)
    return match.group(1).strip() if match else ""


def is_external_slot_run(run: dict) -> bool:
    """True for the external-cron dispatch of the 23:00 JST slot."""
    if str(run.get("event") or "") not in ("", "workflow_dispatch"):
        return False
    return _slot_marker(run) == EXTERNAL_SLOT


def is_external_housekeeping_run(run: dict) -> bool:
    """True for the external-cron dispatch of the 00:37 JST slot."""
    if str(run.get("event") or "") not in ("", "workflow_dispatch"):
        return False
    return _slot_marker(run) == EXTERNAL_HOUSEKEEPING_SLOT


def scheduled_origin(run: dict) -> str:
    """Origin label if the payload alone proves scheduled origin."""
    if str(run.get("event") or "") == "schedule":
        return "schedule"
    if is_external_slot_run(run) or is_external_housekeeping_run(run):
        return "external cron slot dispatch"
    if str(run.get("event") or "") == "workflow_dispatch":
        match = _MARKER_RE.search(
            str(run.get("display_title") or run.get("name") or "")
        )
        if match:
            return f"scheduled dispatch (operations run {match.group(1)})"
    return ""


def is_check_slot_claimant(run: dict) -> bool:
    """True if a run claims the 23:00 JST check slot.

    Claimants are the GitHub schedule for that slot and the
    external-cron dispatch.  Manual check-upstream dispatches
    and the housekeeping slot never claim it.  Runs recorded
    before the slot marker existed (no event field in the
    listing) fall back to the schedule marker / time window.
    """
    if is_external_slot_run(run):
        return True
    event = str(run.get("event") or "")
    if event not in ("", "schedule"):
        return False
    slot = operations_slot(run)
    return slot is not None and slot["id"] == "check"


def is_housekeeping_slot_claimant(run: dict) -> bool:
    """True if a run claims the 00:37 JST housekeeping slot.

    Claimants are the GitHub schedule for that slot and the
    external-cron dispatch.  Manual dispatches (including a
    manual ``task=housekeeping`` with ``slot=manual``) and the
    23:00 JST check slot never claim it.
    """
    if is_external_housekeeping_run(run):
        return True
    event = str(run.get("event") or "")
    if event not in ("", "schedule"):
        return False
    slot = operations_slot(run)
    return slot is not None and slot["id"] == "housekeeping"


def operations_slot(run: dict) -> dict | None:
    """Which daily operations slot a run belongs to, or None.

    Primary evidence is the ``[schedule=<cron>]`` marker in the
    run name (operations.yml run-name), which is exact even when
    GitHub delays the cron start.  Runs predating the marker fall
    back to the creation-time window: the slots are 97 minutes
    apart, so the boundary is their midpoint (14:48 UTC); a
    pre-marker run delayed past the midpoint can be misread, which
    is why the marker exists.  Anything outside both windows is
    unknown rather than guessed.
    """
    if is_external_slot_run(run):
        return OPERATIONS_SLOTS[0]
    if is_external_housekeeping_run(run):
        return OPERATIONS_SLOTS[1]
    title = str(
        run.get("display_title") or run.get("displayTitle")
        or run.get("name") or ""
    )
    match = _SCHEDULE_MARKER_RE.search(title)
    if match:
        cron = " ".join(match.group(1).split())
        for slot in OPERATIONS_SLOTS:
            if cron == slot["cron"]:
                return slot
        return None
    if str(run.get("event") or "") not in ("", "schedule"):
        # A manual dispatch inside a slot's time window is not
        # that slot running.
        return None
    created = _parse_time(run.get("created_at") or run.get("createdAt"))
    if created is None:
        return None
    minutes = created.hour * 60 + created.minute
    if 13 * 60 + 30 <= minutes < 14 * 60 + 49:
        return OPERATIONS_SLOTS[0]
    if 14 * 60 + 49 <= minutes < 19 * 60:
        return OPERATIONS_SLOTS[1]
    return None


def _slot_label(run: dict) -> str:
    slot = operations_slot(run)
    return slot["label"] if slot else UNKNOWN_SLOT_LABEL


def _workflow_base_name(run: dict) -> str:
    """Workflow name without run-name markers.

    The real workflow_run payload's ``name`` is the run name
    ("Repository Operations [schedule=0 14 * * *] [slot=]"), not
    the workflow name, so comparing it verbatim against
    OPERATIONS_WORKFLOW_NAME never matched: slot tags were never
    applied and the external/schedule claimants of one slot were
    treated as different workflows (issues #1705/#1706).
    """
    name = str(run.get("name") or "unknown workflow")
    return name.split(" [", 1)[0].strip() or name


def _issue_slot_label(title: str) -> str:
    """Slot label an open watch issue belongs to, or "".

    Current titles carry "[slot <label>]"; titles filed before the
    name normalization above embed the run-name markers instead
    ("[slot=external-2300-jst]" / "[schedule=<cron>]"), which map
    to the same slot.  A plain untagged legacy title stays "".
    """
    tag = _SLOT_TAG_RE.search(title)
    if tag:
        return tag.group(1)
    slot = operations_slot({"display_title": title, "event": ""})
    return slot["label"] if slot else ""


def decide(event: dict, origin: str = "") -> dict:
    """Pure alert/close decision for one workflow_run event payload.

    ``origin`` overrides payload detection (the correlation
    fallback passes its verdict in).  A bot-dispatched build whose
    origin the payload cannot prove gets ``needs_origin_check``
    instead of a final verdict.
    """
    run = _run_record(event)
    run_id = run.get("id")
    name = _workflow_base_name(run)
    conclusion = str(run.get("conclusion") or "")
    trigger = str(run.get("event") or "")
    origin = origin or scheduled_origin(run)
    # Only Repository Operations has slots; other workflows keep
    # the untagged title shape.
    slot_label = (
        _slot_label(run)
        if name == OPERATIONS_WORKFLOW_NAME
        and (trigger == "schedule" or is_external_slot_run(run)
             or is_external_housekeeping_run(run))
        else ""
    )
    decision = {
        "alert": False,
        "close": False,
        "needs_origin_check": False,
        "reason": "",
        "run_id": run_id,
        "workflow": name,
        "conclusion": conclusion,
        "trigger": trigger,
        "origin": origin,
        "slot": slot_label,
        "title": "",
        "body": "",
    }
    if not origin:
        if (
            trigger == "workflow_dispatch"
            and name == BUILD_WORKFLOW_NAME
            and _actor_login(run) == BOT_ACTOR
            and (conclusion in ALERT_CONCLUSIONS or conclusion == "success")
        ):
            decision["needs_origin_check"] = True
            decision["reason"] = "bot-dispatched build; origin unproven"
        else:
            decision["reason"] = (
                f"trigger is {trigger or 'unknown'}, not scheduled-origin"
            )
        return decision
    if conclusion == "success":
        decision["close"] = True
        decision["reason"] = "scheduled-origin run succeeded"
        return decision
    if conclusion not in ALERT_CONCLUSIONS:
        decision["reason"] = f"conclusion is {conclusion or 'unknown'}"
        return decision
    if run_id is None:
        decision["reason"] = "run id missing; cannot dedupe an alert"
        return decision
    url = str(run.get("html_url") or "")
    decision["alert"] = True
    decision["reason"] = "scheduled-origin run did not succeed"
    # The run id in the title is the dedupe key (see ensure_alert);
    # the slot tag scopes the auto-close to the same slot.
    slot_tag = f" [slot {slot_label}]" if slot_label else ""
    decision["title"] = (
        f"{TITLE_PREFIX} {name}{slot_tag} run {run_id} "
        f"concluded {conclusion}"
    )
    body_lines = [
        f"The scheduled-origin run of **{name}** concluded "
        f"**{conclusion}**.",
        "",
        f"- Run: {url or run_id}",
        f"- Run id: {run_id}",
        f"- Origin: {origin}",
    ]
    if slot_label:
        body_lines.append(f"- Schedule slot: {slot_label}")
    body_lines += [
        "",
        "Filed automatically by the scheduled-run watch. This "
        "issue closes automatically after the next successful "
        "scheduled-origin run of the same workflow"
        + (" and the same schedule slot." if slot_label else "."),
        "",
    ]
    decision["body"] = "\n".join(body_lines)
    return decision


def _with_repo(argv: list[str], repo: str) -> list[str]:
    return [*argv, "--repo", repo] if repo else argv


def _open_watch_issues(gh_call, repo: str) -> list[dict]:
    argv = _with_repo(
        [
            "issue", "list", "--state", "open",
            "--search", "scheduled-run-watch",
            "--json", "number,title", "--limit", "50",
        ],
        repo,
    )
    existing = json.loads(gh_call(argv) or "[]")
    if not isinstance(existing, list):
        return []
    return [
        issue for issue in existing
        if isinstance(issue, dict)
        and str(issue.get("title") or "").startswith(TITLE_PREFIX)
    ]


def _close_issues(gh_call, repo: str, issues: list[dict],
                  comment: str) -> list[int]:
    closed = []
    for issue in issues:
        number = issue.get("number")
        if number is None:
            continue
        gh_call(_with_repo(
            ["issue", "close", str(number), "--comment", comment], repo
        ))
        closed.append(number)
    return closed


def _correlate_scheduled_dispatch(event: dict, gh_call,
                                  repo: str) -> str:
    """Origin label if a scheduled operations run dispatched this build.

    The build must have been created while a scheduled operations
    run was in flight (the dispatch step runs inside it), allowing
    CORRELATION_GRACE after that run ended.
    """
    run = _run_record(event)
    created = _parse_time(run.get("created_at"))
    if created is None:
        return ""
    argv = _with_repo(
        [
            "run", "list",
            "--workflow", OPERATIONS_WORKFLOW_FILE,
            "--limit", "50",
            "--json",
            "databaseId,createdAt,updatedAt,displayTitle,event",
        ],
        repo,
    )
    runs = json.loads(gh_call(argv) or "[]")
    for ops in runs if isinstance(runs, list) else []:
        if not isinstance(ops, dict):
            continue
        # Only a 23:00 JST check-slot claimant (GitHub schedule
        # or external-cron dispatch) dispatches scheduled builds;
        # a build created during housekeeping or a manual
        # operations dispatch was not dispatched by the slot.
        # An undetermined pre-marker run stays eligible
        # (fail-visible).
        if not is_check_slot_claimant(ops):
            slot = operations_slot(ops)
            event = str(ops.get("event") or "")
            if slot is not None or event not in ("", "schedule"):
                continue
        start = _parse_time(ops.get("createdAt"))
        end = _parse_time(ops.get("updatedAt"))
        if start is None or end is None:
            continue
        if start <= created <= end + CORRELATION_GRACE:
            return (
                "scheduled dispatch (correlated with operations "
                f"run {ops.get('databaseId')})"
            )
    return ""


def ensure_alert(event: dict, gh_call=run_gh, repo: str = "") -> dict:
    """Apply decide(); file at most one issue, or auto-close on success."""
    decision = decide(event)
    if decision["needs_origin_check"]:
        origin = _correlate_scheduled_dispatch(event, gh_call, repo)
        if not origin:
            return {
                **decision,
                "action": "skipped",
                "reason": "no scheduled operations run dispatched it",
            }
        decision = decide(event, origin=origin)
    if decision["close"]:
        prefix = f"{TITLE_PREFIX} {decision['workflow']} "
        stale = []
        for issue in _open_watch_issues(gh_call, repo):
            title = str(issue.get("title") or "")
            if not title.startswith(prefix):
                continue
            if re.search(rf"\brun {decision['run_id']}\b", title):
                continue
            if decision["slot"]:
                # P-14: a slot's success closes only that slot's
                # issues.  The other slot's failure/absence issue
                # and legacy untagged issues stay open.
                if _issue_slot_label(title) != decision["slot"]:
                    continue
            stale.append(issue)
        slot_note = (
            f" (slot {decision['slot']})" if decision["slot"] else ""
        )
        closed = _close_issues(
            gh_call, repo, stale,
            "Closed automatically: a scheduled-origin run of "
            f"{decision['workflow']}{slot_note} succeeded "
            f"(run {decision['run_id']}).",
        )
        return {**decision, "action": "closed", "closed_issues": closed}
    if not decision["alert"]:
        return {**decision, "action": "skipped"}
    run_id = str(decision["run_id"])
    for issue in _open_watch_issues(gh_call, repo):
        if re.search(rf"\brun {run_id}\b",
                     str(issue.get("title") or "")):
            return {
                **decision,
                "action": "duplicate",
                "issue_number": issue.get("number"),
            }
    create_argv = _with_repo(
        [
            "issue", "create",
            "--title", decision["title"],
            "--body", decision["body"],
        ],
        repo,
    )
    created = gh_call(create_argv).strip()
    return {**decision, "action": "created", "issue_url": created}


def _expected_occurrence(slot: dict, now: datetime) -> datetime:
    """Most recent occurrence of ``slot`` old enough to judge."""
    candidate = now.replace(
        hour=slot["hour"], minute=slot["minute"],
        second=0, microsecond=0,
    )
    if candidate + SLOT_GRACE > now:
        candidate -= timedelta(days=1)
    return candidate


def check_missing(now: datetime, gh_call=run_gh, repo: str = "",
                  max_age_hours: float = 12.0) -> dict:
    """Daily liveness, per slot: alert if a slot did not run.

    Each operations slot is judged against its own most recent
    expected occurrence; the other slot's run never satisfies it
    (P-14).  Files at most one open missing-run issue per slot
    and closes a slot's issue once that slot runs again.
    ``max_age_hours`` is accepted for CLI compatibility and no
    longer used: the per-slot expectation replaced the age test.
    """
    argv = _with_repo(
        [
            "run", "list",
            "--workflow", OPERATIONS_WORKFLOW_FILE,
            "--limit", "50",
            "--json",
            "databaseId,createdAt,status,conclusion,displayTitle,event",
        ],
        repo,
    )
    runs = json.loads(gh_call(argv) or "[]")
    parsed_runs = []
    latest = None
    latest_id = None
    for ops in runs if isinstance(runs, list) else []:
        if not isinstance(ops, dict):
            continue
        created = _parse_time(ops.get("createdAt"))
        if created is None:
            continue
        parsed_runs.append((created, operations_slot(ops), ops))
        if latest is None or created > latest:
            latest = created
            latest_id = ops.get("databaseId")

    slot_state = {}
    for slot in OPERATIONS_SLOTS:
        expected = _expected_occurrence(slot, now)
        present_run = None
        for created, run_slot, ops in parsed_runs:
            if run_slot is None or run_slot["id"] != slot["id"]:
                continue
            # The external-cron dispatch counts for its slot;
            # a manual dispatch never does.
            if slot["id"] == "check":
                if not is_check_slot_claimant(ops):
                    continue
            elif not is_housekeeping_slot_claimant(ops):
                continue
            if (
                expected - SLOT_WINDOW_BEFORE
                <= created
                < expected + SLOT_WINDOW_AFTER
            ):
                present_run = ops
                break
        slot_state[slot["id"]] = {
            "label": slot["label"],
            "expected_at": expected.isoformat(),
            "present": present_run is not None,
            "run_id": (
                present_run.get("databaseId") if present_run else None
            ),
        }
    missing = [
        slot for slot in OPERATIONS_SLOTS
        if not slot_state[slot["id"]]["present"]
    ]

    open_issues = _open_watch_issues(gh_call, repo)
    missing_issues = [
        issue for issue in open_issues
        if MISSING_MARKER in str(issue.get("title") or "")
    ]
    to_close = []
    for issue in missing_issues:
        tag = _SLOT_TAG_RE.search(str(issue.get("title") or ""))
        if tag:
            slot = next(
                (s for s in OPERATIONS_SLOTS if s["label"] == tag.group(1)),
                None,
            )
            if slot is not None and slot_state[slot["id"]]["present"]:
                to_close.append(issue)
        elif not missing:
            # Legacy untagged missing issue: closes only once
            # every slot is present again.
            to_close.append(issue)
    closed = _close_issues(
        gh_call, repo, to_close,
        "Closed automatically: the scheduled "
        f"{OPERATIONS_WORKFLOW_NAME} slot ran again.",
    )

    created_urls = []
    duplicate_slots = []
    for slot in missing:
        already = any(
            (
                _SLOT_TAG_RE.search(str(issue.get("title") or ""))
                and _SLOT_TAG_RE.search(
                    str(issue.get("title") or "")
                ).group(1) == slot["label"]
            )
            for issue in missing_issues
        )
        if already:
            duplicate_slots.append(slot["label"])
            continue
        expected = _expected_occurrence(slot, now)
        title = (
            f"{TITLE_PREFIX} {OPERATIONS_WORKFLOW_NAME} "
            f"[slot {slot['label']}] {MISSING_MARKER} "
            f"{expected.date().isoformat()}"
        )
        body = "\n".join(
            [
                f"No scheduled run of **{OPERATIONS_WORKFLOW_NAME}** "
                f"for the **{slot['label']}** slot "
                f"(cron `{slot['cron']}` UTC) started for its "
                f"{expected.isoformat()} occurrence.",
                "",
                "- The other daily slot running does not cover "
                "this slot; each slot is checked separately.",
                "- For both daily slots, an external-cron "
                "dispatch counts as the slot running; neither "
                "trigger produced a run for this occurrence.",
                "",
                "The schedule for this slot may not be firing. "
                "This issue closes automatically once this slot "
                "runs again.",
                "",
            ]
        )
        created_urls.append(gh_call(_with_repo(
            ["issue", "create", "--title", title, "--body", body],
            repo,
        )).strip())

    if created_urls:
        action = "created"
    elif closed:
        action = "closed"
    elif duplicate_slots:
        action = "duplicate"
    else:
        action = "ok"
    return {
        "action": action,
        "latest_run_id": latest_id,
        "latest_created_at": latest.isoformat() if latest else "",
        "max_age_hours": max_age_hours,
        "slots": slot_state,
        "missing_slots": [slot["label"] for slot in missing],
        "duplicate_slots": duplicate_slots,
        "closed_issues": closed,
        "created_issues": created_urls,
        "issue_url": created_urls[0] if created_urls else "",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--event-file",
        default=os.environ.get("GITHUB_EVENT_PATH", ""),
        help="workflow_run event JSON (default: $GITHUB_EVENT_PATH)",
    )
    parser.add_argument(
        "--repo", default=os.environ.get("GITHUB_REPOSITORY", "")
    )
    parser.add_argument(
        "--check-missing", action="store_true",
        help="daily liveness check instead of a workflow_run event",
    )
    parser.add_argument("--max-age-hours", type=float, default=12.0)
    args = parser.parse_args(argv)
    if args.check_missing:
        result = check_missing(
            datetime.now(timezone.utc), repo=args.repo,
            max_age_hours=args.max_age_hours,
        )
        print(
            "scheduled-run-watch: "
            f"action={result['action']} "
            f"missing_slots={','.join(result['missing_slots']) or 'none'} "
            f"latest_run_id={result['latest_run_id']} "
            f"latest_created_at={result['latest_created_at'] or 'none'}"
        )
        return 0
    if not args.event_file:
        print(
            "scheduled-run-watch: --event-file or $GITHUB_EVENT_PATH "
            "is required",
            file=sys.stderr,
        )
        return 1
    with open(args.event_file, encoding="utf-8") as handle:
        event = json.load(handle)
    result = ensure_alert(event, repo=args.repo)
    print(
        "scheduled-run-watch: "
        f"action={result['action']} workflow={result['workflow']!r} "
        f"run_id={result['run_id']} conclusion={result['conclusion']} "
        f"reason={result['reason']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
