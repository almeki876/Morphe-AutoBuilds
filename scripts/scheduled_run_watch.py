#!/usr/bin/env python3
"""Alert on failed scheduled runs, event-driven (efficiency audit #2).

Order: a scheduled-run failure must be detected within 15 minutes.
Polling on a cron would add load and still lag; instead
``.github/workflows/scheduled-run-watch.yml`` triggers on
``workflow_run`` (types: completed) for the scheduled workflows, so
this script runs minutes after a scheduled run finishes -- no new
cron, no polling loop.

Decision rule (pure, unit-tested): alert only when the completed
run's triggering event is ``schedule`` and its conclusion is one of
``failure`` / ``timed_out`` / ``startup_failure``.  Manual, push and
dispatch runs never alert here (their operator is already watching),
and cancelled/skipped/success conclusions never alert.

Dedupe: before creating an issue, open issues are searched for the
run id and an existing issue whose title carries that run id wins --
a re-delivered ``workflow_run`` event cannot file a second alert for
the same run.  All ``gh`` calls go through the injectable
``gh_call`` so tests never spawn a real ``gh``.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

ALERT_CONCLUSIONS = frozenset({"failure", "timed_out", "startup_failure"})
TITLE_PREFIX = "[scheduled-run-watch]"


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


def decide(event: dict) -> dict:
    """Pure alert decision for one workflow_run event payload."""
    run = _run_record(event)
    run_id = run.get("id")
    name = str(run.get("name") or "unknown workflow")
    conclusion = str(run.get("conclusion") or "")
    trigger = str(run.get("event") or "")
    decision = {
        "alert": False,
        "reason": "",
        "run_id": run_id,
        "workflow": name,
        "conclusion": conclusion,
        "trigger": trigger,
        "title": "",
        "body": "",
    }
    if trigger != "schedule":
        decision["reason"] = f"trigger is {trigger or 'unknown'}, not schedule"
        return decision
    if conclusion not in ALERT_CONCLUSIONS:
        decision["reason"] = f"conclusion is {conclusion or 'unknown'}"
        return decision
    if run_id is None:
        decision["reason"] = "run id missing; cannot dedupe an alert"
        return decision
    url = str(run.get("html_url") or "")
    decision["alert"] = True
    decision["reason"] = "scheduled run did not succeed"
    # The run id in the title is the dedupe key (see ensure_alert).
    decision["title"] = (
        f"{TITLE_PREFIX} {name} run {run_id} concluded {conclusion}"
    )
    decision["body"] = "\n".join(
        [
            f"The scheduled run of **{name}** concluded "
            f"**{conclusion}**.",
            "",
            f"- Run: {url or run_id}",
            f"- Run id: {run_id}",
            f"- Trigger: schedule",
            "",
            "Filed automatically by the scheduled-run watch "
            "(workflow_run, event-driven; efficiency audit #2). "
            "Close this issue once the failure is understood; a "
            "later scheduled failure files a fresh issue.",
            "",
        ]
    )
    return decision


def ensure_alert(event: dict, gh_call=run_gh, repo: str = "") -> dict:
    """Apply decide(); create at most one open issue per run id."""
    decision = decide(event)
    if not decision["alert"]:
        return {**decision, "action": "skipped"}
    run_id = str(decision["run_id"])
    search_argv = [
        "issue", "list", "--state", "open", "--search", run_id,
        "--json", "number,title", "--limit", "50",
    ]
    if repo:
        search_argv += ["--repo", repo]
    existing = json.loads(gh_call(search_argv) or "[]")
    for issue in existing if isinstance(existing, list) else []:
        if isinstance(issue, dict) and run_id in str(issue.get("title") or ""):
            return {
                **decision,
                "action": "duplicate",
                "issue_number": issue.get("number"),
            }
    create_argv = [
        "issue", "create",
        "--title", decision["title"],
        "--body", decision["body"],
    ]
    if repo:
        create_argv += ["--repo", repo]
    created = gh_call(create_argv).strip()
    return {**decision, "action": "created", "issue_url": created}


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
    args = parser.parse_args(argv)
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
