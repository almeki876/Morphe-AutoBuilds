"""Aggregate one build run's per-app outcomes; detect mass failures.

Implements the minimum of W2-64 / W2-72 (C9-01/C9-10) plus the
cancelled-phase visibility of W2-71, on top of the structured error
codes of W2-65.

Until now a run had no outcome summary at all, and nothing
distinguished "one app failed" from "sixty-four apps failed": on
2026-12-09 a whole failure class was found only because a human was
watching the run live.  This script reads the same collected status
payloads the per-app reporter consumes and produces:

- a run-level summary (counts by outcome, phase, and error code)
  printed to stdout and appended to ``$GITHUB_STEP_SUMMARY``;
- ``mass_failure=true/false`` (plus counts) on ``$GITHUB_OUTPUT``;
- with ``--report-incident``, ONE incident issue — created or
  updated, deduped on its exact title — carrying the structured
  classification when the incident threshold is crossed; and, when
  a later comparable-scale run no longer crosses it, that same
  issue closed with the run's evidence (see ``_close_eligible``).
  Filing was automatic but closing was manual until 2026-12-28
  (#1755 was closed by hand with evidence): an incident that never
  auto-closes claims a mass failure forever.

Cancelled phases are counted as their own outcome: they are not
failures, but they must not vanish either.

Legs cancelled before their first status upload leave no status
record at all (E4-03): the summary reconciles the expected matrix
legs against the recorded ones and reports the difference as
unrecorded legs, which feed the mass-cancellation threshold —
otherwise a heavily cancelled run could undercount itself below
every incident threshold.

Failures that share one root error category are additionally
grouped into cascade causes (W2-39): one entry naming the root
category and every affected app, instead of one line per app for
what was a single failure class.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

try:  # invoked as `python3 -m scripts.summarize_run_outcomes`
    from scripts.report_build_failure import _read_status
except ImportError:  # invoked as `python3 scripts/summarize_run_outcomes.py`
    from report_build_failure import _read_status  # type: ignore[no-redef]

INCIDENT_TITLE = "Mass failure detected in automated APK builds"

# Incident thresholds: an absolute floor catches a broken failure
# class even in a small run; the ratio catches systemic breakage in
# a full run; mass cancellation is its own incident (e.g. an
# account-level interruption).
MASS_FAILURE_MIN_COUNT = 10
MASS_FAILURE_MIN_RATIO = 0.30
MASS_FAILURE_RATIO_MIN_ATTEMPTED = 10
MASS_CANCELLED_MIN_COUNT = 10

# Auto-close guard (2026-12-28): only a run of comparable scale to
# the runs that can cross the incident threshold may close the
# incident.  A targeted build (history: 1-12 attempted legs) proves
# nothing about a systemic failure class, so it must never close
# the issue; nightly/full runs record 69-112 attempted legs.  The
# floor is 5x the incident count floor and over a third of the
# ~140-leg catalog.  Both the attempted count AND the expected
# matrix size must clear it, and the matrix must be known at all:
# without it the run's scale cannot be stated as evidence.
INCIDENT_CLOSE_MIN_ATTEMPTED = 50
INCIDENT_CLOSE_MIN_EXPECTED_LEGS = 50

# Cascade causes (W2-39): when several failures share one root error
# category they are one event, not N independent app failures — the
# 2026-12-09 incident was a single Japanese-gate failure class
# wearing sixty-four app names.  A category at or above this count
# is reported as ONE cascade cause entry (root category + affected
# apps); only the remaining failures keep per-app lines.
CASCADE_MIN_COUNT = 3


def cascade_causes(failures: list[dict]) -> list[dict]:
    """Group failure records into cascade causes by root category."""
    grouped: dict[str, list[dict]] = {}
    for failure in failures:
        grouped.setdefault(failure.get("category") or "UNKNOWN", []).append(failure)
    causes = []
    for category, items in grouped.items():
        if len(items) < CASCADE_MIN_COUNT:
            continue
        causes.append(
            {
                "category": category,
                "count": len(items),
                "apps": sorted({item.get("app", "unknown") for item in items}),
                "sources": sorted({item.get("source", "unknown") for item in items}),
                "phases": sorted({item.get("phase", "unknown") for item in items}),
            }
        )
    return sorted(causes, key=lambda cause: (-cause["count"], cause["category"]))


def summarize(
    statuses: list[dict], expected_legs: list[tuple[str, str]] | None = None
) -> dict:
    """Aggregate status dicts (as parsed by ``_read_status``).

    ``expected_legs`` (E4-03) is the run's matrix as (app, source)
    pairs.  A leg with no status record was cancelled before its
    first upload (or its upload was lost): it is reported as an
    unrecorded leg and counts toward the mass-cancellation
    threshold alongside recorded cancellations.
    """
    outcomes = Counter(status.get("status", "unknown") for status in statuses)
    failures = [s for s in statuses if s.get("status") == "failure"]
    cancelled = [s for s in statuses if s.get("status") == "cancelled"]
    by_category = Counter(
        (s.get("category") or "UNKNOWN") for s in failures
    )
    by_phase = Counter(s.get("phase", "unknown") for s in failures)
    attempted = len(statuses)
    unrecorded: list[dict] = []
    if expected_legs is not None:
        recorded_legs = {
            (s.get("app", ""), s.get("source", "")) for s in statuses
        }
        unrecorded = [
            {"app": app, "source": source}
            for app, source in sorted(set(expected_legs))
            if (app, source) not in recorded_legs
        ]
    # PDCA P-52: a collect failure that records nothing for a
    # non-empty matrix is itself an incident, even when the matrix
    # is smaller than the mass-cancellation threshold — otherwise
    # the summary is an attempted=0 green.
    collect_failed = bool(expected_legs) and attempted == 0
    mass_failure = (
        collect_failed
        or len(failures) >= MASS_FAILURE_MIN_COUNT
        or (
            attempted >= MASS_FAILURE_RATIO_MIN_ATTEMPTED
            and attempted > 0
            and len(failures) / attempted >= MASS_FAILURE_MIN_RATIO
        )
        or len(cancelled) + len(unrecorded) >= MASS_CANCELLED_MIN_COUNT
    )
    failure_records = [
        {
            "app": s.get("app", "unknown"),
            "source": s.get("source", "unknown"),
            "phase": s.get("phase", "unknown"),
            "category": s.get("category") or "UNKNOWN",
        }
        for s in sorted(
            failures,
            key=lambda s: (s.get("app", ""), s.get("source", ""), s.get("phase", "")),
        )
    ]
    # E7-O3: compact per-leg record for the persisted outcome
    # history.  Every recorded status becomes one leg; legs the
    # matrix expected but that uploaded no status are included as
    # "unrecorded" so the history accounts for every expected leg.
    # This is JSON-only data: render_markdown() below is unchanged.
    legs = [
        {
            "app": s.get("app", "unknown"),
            "source": s.get("source", "unknown"),
            "source_name": s.get("source_name") or s.get("source", "unknown"),
            "phase": s.get("phase") or None,
            "status": s.get("status", "unknown"),
            "category": s.get("category") or None,
            "version": s.get("version") or None,
        }
        for s in statuses
    ]
    for item in unrecorded:
        legs.append(
            {
                "app": item["app"],
                "source": item["source"],
                "source_name": item["source"],
                "phase": None,
                "status": "unrecorded",
                "category": None,
                "version": None,
            }
        )
    legs.sort(
        key=lambda leg: (
            leg["app"],
            leg["source"],
            leg["phase"] or "",
            leg["status"],
        )
    )
    return {
        "attempted": attempted,
        "expected_legs": len(set(expected_legs)) if expected_legs is not None else None,
        "unrecorded_legs": len(unrecorded),
        "unrecorded": unrecorded,
        "success": outcomes.get("success", 0),
        "failure": len(failures),
        "cancelled": len(cancelled),
        "other": attempted - outcomes.get("success", 0) - len(failures) - len(cancelled),
        "by_category": dict(sorted(by_category.items())),
        "by_phase": dict(sorted(by_phase.items())),
        "failures": failure_records,
        "legs": legs,
        "cascade_causes": cascade_causes(failure_records),
        "collect_failed": collect_failed,
        "mass_failure": mass_failure,
    }


def render_markdown(
    summary: dict, run_url: str = "", incident_status: str = ""
) -> str:
    lines = [
        "## Run Outcome Summary",
        "",
        f"- **Attempted phases:** {summary['attempted']}",
        f"- **Succeeded:** {summary['success']}",
        f"- **Failed:** {summary['failure']}",
        f"- **Cancelled:** {summary['cancelled']}",
    ]
    if summary["other"]:
        lines.append(f"- **Other/unknown:** {summary['other']}")
    if summary.get("expected_legs") is not None:
        lines.append(f"- **Expected legs:** {summary['expected_legs']}")
    else:
        # E7-O5: when prepare-matrix did not succeed there is no
        # matrix to reconcile against — say so instead of silently
        # reporting zero unrecorded legs.
        lines.append(
            "- **Expected matrix unavailable (prepare-matrix did not "
            "succeed); unrecorded legs cannot be reconciled.**"
        )
    if summary.get("unrecorded_legs"):
        lines.append(
            f"- **Unrecorded legs (no status uploaded):** "
            f"{summary['unrecorded_legs']}"
        )
    if run_url:
        lines.append(f"- **Workflow run:** {run_url}")
    # PDCA P-52: record the publish result next to the run outcome
    # so the two are never conflated (a failed/cancelled run can
    # still have published, and a successful run may have
    # published nothing new).
    release = summary.get("release")
    if isinstance(release, dict) and release.get("tag"):
        published = release.get("published")
        state = (
            "published"
            if published is True
            else "not published"
            if published is False
            else "publish state unknown"
        )
        lines.append(f"- **Release:** `{release['tag']}` ({state})")
    if summary.get("collect_failed"):
        lines.append(
            "- **Outcome collection failed:** the matrix expected "
            "legs but no status records were collected."
        )
    if summary.get("unrecorded"):
        lines += ["", "### Unrecorded legs", ""]
        lines += [
            f"- `{item['app']}` / `{item['source']}`"
            for item in summary["unrecorded"]
        ]
    if summary["by_category"]:
        lines += ["", "### Failures by error code", ""]
        lines += [
            f"- `{code}`: {count}"
            for code, count in summary["by_category"].items()
        ]
    if summary["by_phase"]:
        lines += ["", "### Failures by phase", ""]
        lines += [
            f"- {phase}: {count}" for phase, count in summary["by_phase"].items()
        ]
    if summary.get("cascade_causes"):
        lines += ["", "### Cascade causes", ""]
        for cause in summary["cascade_causes"]:
            lines.append(
                f"- `{cause['category']}` — {cause['count']} failure(s) "
                f"across {len(cause['apps'])} app(s): "
                + ", ".join(f"`{app}`" for app in cause["apps"])
            )
    cascaded = {
        cause["category"] for cause in summary.get("cascade_causes", [])
    }
    remaining = [
        item for item in summary["failures"] if item["category"] not in cascaded
    ]
    if remaining:
        lines += ["", "### Failed phases", ""]
        lines += [
            f"- `{item['app']}` / `{item['source']}` — {item['phase']} — `{item['category']}`"
            for item in remaining
        ]
    if summary["mass_failure"]:
        # PDCA P-52: never assert the incident issue exists before
        # filing has actually succeeded.
        if incident_status == "filed":
            detail = "an incident issue was opened or updated with this classification."
        elif incident_status == "failed":
            detail = (
                "filing the incident issue FAILED; this summary is "
                "the only record of the classification."
            )
        elif incident_status == "not_requested":
            detail = "incident filing was not requested for this run."
        else:
            detail = "an incident issue filing was requested."
        lines += ["", f"**Mass failure threshold crossed** — {detail}"]
    elif incident_status == "closed":
        lines += [
            "",
            "**Mass failure incident closed** — this comparable-scale "
            "run stayed below the incident threshold; the evidence "
            "was recorded on the incident issue.",
        ]
    elif incident_status == "close_failed":
        lines += [
            "",
            "**Mass failure incident close FAILED** — this run stayed "
            "below the incident threshold but the incident issue "
            "could not be closed; it remains open.",
        ]
    return "\n".join(lines) + "\n"


def _incident_assignee() -> str:
    """Who must be notified about an incident (E-04 push channel).

    An issue nobody is assigned to is a pull-only signal: it fires no
    notification.  Assigning the repository owner makes GitHub notify
    them (web + email per their settings).  Resolution order: the
    explicit INCIDENT_ASSIGNEE env (build.yml passes
    ``github.repository_owner``), the owner part of GITHUB_REPOSITORY,
    and finally the operating repo's owner account.
    """
    explicit = os.environ.get("INCIDENT_ASSIGNEE", "").strip().lstrip("@")
    if explicit:
        return explicit
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repository:
        return repository.split("/", 1)[0]
    return "almeki876"


def _publish_incident(body: str) -> None:
    """Create or comment on the single open incident issue.

    Mirrors the filing pattern of report_build_failure._publish:
    dedup on the exact title, best-effort "bug" label creation, and
    an unlabeled retry so a labeling problem never loses the report.

    E-04: the issue is also ASSIGNED to the repo owner (see
    :func:`_incident_assignee`) so the mass-failure signal reaches a
    human as a push notification instead of waiting to be pulled.
    The body carries an @mention as a second notification path.
    Assignment is best-effort throughout: if the workflow token
    cannot assign (or the create-with-assignee call fails), the
    incident is still filed -- the report is never lost over a
    notification nicety.
    """
    assignee = _incident_assignee()
    body_path = Path("mass-failure-incident.md")
    body_path.write_text(
        body + f"\n\ncc @{assignee} — incident owner (see assignee).\n",
        encoding="utf-8",
    )
    listed = subprocess.run(
        [
            "gh", "issue", "list", "--state", "open",
            "--search", f"{INCIDENT_TITLE} in:title",
            "--json", "number,title",
        ],
        check=True, capture_output=True, text=True,
    )
    issues = json.loads(listed.stdout or "[]")
    existing = next(
        (str(item["number"]) for item in issues
         if isinstance(item, dict) and item.get("title") == INCIDENT_TITLE),
        None,
    )
    if existing:
        subprocess.run(
            ["gh", "issue", "comment", existing, "--body-file", str(body_path)],
            check=True,
        )
        # Best-effort: incidents filed before E-04 have no assignee.
        assigned = subprocess.run(
            ["gh", "issue", "edit", existing, "--add-assignee", assignee],
            check=False, capture_output=True, text=True,
        )
        if assigned.returncode != 0:
            print(
                f"::warning::Could not assign incident issue "
                f"#{existing} to {assignee}; the @mention in the "
                "comment still notifies them.",
                file=sys.stderr,
            )
        print(f"Updated incident issue #{existing}: {INCIDENT_TITLE}")
        return
    subprocess.run(
        [
            "gh", "label", "create", "bug", "--color", "d73a4a",
            "--description", "Automated failure reports", "--force",
        ],
        check=False, capture_output=True, text=True,
    )
    # Fallback chain: label+assignee -> assignee -> plain.  Each step
    # drops one optional feature; the incident itself is filed by the
    # last step or the error propagates like before E-04.
    attempts = [
        ["--label", "bug", "--assignee", assignee],
        ["--assignee", assignee],
        [],
    ]
    for index, extra in enumerate(attempts):
        try:
            subprocess.run(
                [
                    "gh", "issue", "create", "--title", INCIDENT_TITLE,
                    "--body-file", str(body_path), *extra,
                ],
                check=True, capture_output=True, text=True,
            )
            break
        except subprocess.CalledProcessError as error:
            if index == len(attempts) - 1:
                raise
            details = (error.stderr or error.stdout or str(error)).strip()
            print(
                "Warning: incident issue creation failed with "
                f"options {extra} ({details}); retrying with fewer options.",
                file=sys.stderr,
            )
    print(f"Created incident issue: {INCIDENT_TITLE}")


def _close_eligible(summary: dict, verify_mode: str) -> tuple[bool, str]:
    """Whether this run may auto-close the mass-failure incident.

    Every condition is a guard against closing on thin evidence:
    the threshold must actually be clear (``mass_failure`` false),
    outcome collection must not have failed, the run must be a
    full verify run (a download-probe proves only downloads), and
    the scale must be comparable to a run that could cross the
    threshold — attempted and expected legs both at or above the
    floors, with the expected matrix known.  Returns
    ``(eligible, reason)``; the reason is recorded either way.
    """
    if summary.get("mass_failure"):
        return False, "mass_failure is true; the incident stays open"
    if summary.get("collect_failed"):
        return False, "outcome collection failed (collect_failed)"
    if verify_mode != "full":
        return False, (
            f"verify_mode is {verify_mode or 'unknown'!r}, not 'full'"
        )
    expected = summary.get("expected_legs")
    if expected is None:
        return False, "expected matrix unavailable; run scale unproven"
    if expected < INCIDENT_CLOSE_MIN_EXPECTED_LEGS:
        return False, (
            f"expected_legs {expected} below close floor "
            f"{INCIDENT_CLOSE_MIN_EXPECTED_LEGS} (targeted build)"
        )
    attempted = int(summary.get("attempted") or 0)
    if attempted < INCIDENT_CLOSE_MIN_ATTEMPTED:
        return False, (
            f"attempted {attempted} below close floor "
            f"{INCIDENT_CLOSE_MIN_ATTEMPTED} (targeted build)"
        )
    return True, (
        f"mass_failure=false at comparable scale "
        f"(attempted {attempted}, expected_legs {expected}, "
        f"verify_mode=full, collect_failed=false)"
    )


def _close_evidence(summary: dict, run_url: str) -> str:
    """Evidence comment recorded on the incident issue at close."""
    release = summary.get("release") or {}
    tag = release.get("tag") or "not recorded"
    published = release.get("published")
    published_text = (
        "true" if published is True
        else "false" if published is False
        else "unknown"
    )
    return (
        "A later comparable-scale build run stayed below the "
        "mass-failure threshold, so the threshold-crossed state "
        "tracked here has resolved. Closing as completed. "
        "Individual leg failures, if any, remain tracked by their "
        "own per-app issues; this close claims only that the "
        "mass-failure threshold is no longer crossed.\n\n"
        "Evidence:\n"
        f"- Rule: mass-failure-incident-auto-close "
        f"(attempted >= {INCIDENT_CLOSE_MIN_ATTEMPTED}, "
        f"expected_legs >= {INCIDENT_CLOSE_MIN_EXPECTED_LEGS}, "
        "verify_mode=full, collect_failed=false, "
        "mass_failure=false)\n"
        f"- Run: {run_url or 'not recorded'}\n"
        f"- Attempted: {summary.get('attempted')} "
        f"(success {summary.get('success')}, "
        f"failure {summary.get('failure')}, "
        f"cancelled {summary.get('cancelled')}, "
        f"unrecorded_legs {summary.get('unrecorded_legs')}, "
        f"expected_legs {summary.get('expected_legs')})\n"
        f"- Release: `{tag}` (published: {published_text})\n"
        "- This issue was closed automatically."
    )


def _close_incident(summary: dict, run_url: str) -> str:
    """Close every open exact-title incident issue with evidence.

    Returns ``"closed"`` or ``"no_open_incident"`` (a no-op: the
    normal state when no incident is open).  A listing or close
    failure raises, so the caller exits non-zero instead of
    reporting a close that did not happen.  Only the exact title
    matches — a similarly titled human issue is never touched.
    """
    listed = subprocess.run(
        [
            "gh", "issue", "list", "--state", "open",
            "--search", f"{INCIDENT_TITLE} in:title",
            "--json", "number,title",
        ],
        check=True, capture_output=True, text=True,
    )
    issues = json.loads(listed.stdout or "[]")
    numbers = [
        str(item["number"])
        for item in issues
        if isinstance(item, dict) and item.get("title") == INCIDENT_TITLE
    ]
    if not numbers:
        print(f"No open incident issue to close: {INCIDENT_TITLE}")
        return "no_open_incident"
    evidence = _close_evidence(summary, run_url)
    errors = []
    for number in numbers:
        try:
            subprocess.run(
                [
                    "gh", "issue", "close", number,
                    "--reason", "completed",
                    "--comment", evidence,
                ],
                check=True, capture_output=True, text=True,
            )
        except (subprocess.CalledProcessError, OSError) as error:
            details = ""
            if isinstance(error, subprocess.CalledProcessError):
                details = (error.stderr or error.stdout or "").strip()
            errors.append(f"#{number}: {details or error}")
            continue
        print(f"Closed incident issue #{number}: {INCIDENT_TITLE}")
    if errors:
        raise RuntimeError(
            "failed to close incident issue(s): " + "; ".join(errors)
        )
    return "closed"


def _expected_legs(matrix_json: str) -> list[tuple[str, str]] | None:
    """Parse the prepare-matrix output into (app, source) legs.

    Returns None when no matrix was supplied — reconciliation is
    then skipped entirely rather than treating every leg as
    unrecorded.
    """
    if not matrix_json or not matrix_json.strip():
        return None
    try:
        entries = json.loads(matrix_json)
    except json.JSONDecodeError as error:
        print(
            "::warning::Could not parse the prepare-matrix output "
            f"({error}); leg reconciliation is skipped this run.",
            file=sys.stderr,
        )
        return None
    if not isinstance(entries, list):
        return None
    legs = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        app = str(entry.get("app_name") or "")
        source = str(entry.get("source") or "")
        if app and source:
            legs.append((app, source))
    return legs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("failure-results"))
    parser.add_argument("--run-url", default=None,
                        help="Defaults to the RUN_URL environment variable.")
    parser.add_argument("--matrix", default=None,
                        help="prepare-matrix JSON (defaults to the "
                             "MATRIX environment variable) used to "
                             "reconcile expected legs (E4-03).")
    parser.add_argument("--output-json", type=Path, default=None,
                        help="Also write the summary as JSON to this path.")
    parser.add_argument("--report-incident", action="store_true",
                        help="File/update the incident issue when the "
                             "mass-failure threshold is crossed; "
                             "close it with evidence when a later "
                             "comparable-scale run stays below it.")
    parser.add_argument("--verify-mode", default=None,
                        help="Workflow verify_mode input (defaults to "
                             "VERIFY_MODE). Only 'full' runs may "
                             "auto-close the incident issue.")
    parser.add_argument("--release-tag", default=None,
                        help="Tag this run attempted to publish "
                             "(defaults to RELEASE_TAG).")
    parser.add_argument("--release-published", default=None,
                        help="true/false publish result from "
                             "create-release (defaults to "
                             "RELEASE_PUBLISHED).")
    args = parser.parse_args(argv)

    statuses = [
        _read_status(path)
        for path in sorted(args.directory.rglob("*.txt"))
    ] if args.directory.is_dir() else []
    summary = summarize(
        statuses, _expected_legs(args.matrix or os.environ.get("MATRIX", ""))
    )
    release_tag = (
        args.release_tag or os.environ.get("RELEASE_TAG", "")
    ).strip()
    published_raw = (
        args.release_published
        if args.release_published is not None
        else os.environ.get("RELEASE_PUBLISHED", "")
    ).strip().lower()
    summary["release"] = {
        "tag": release_tag or None,
        "published": (
            True
            if published_raw in ("true", "1", "yes")
            else False
            if published_raw in ("false", "0", "no")
            else None
        ),
    }
    run_url = args.run_url or os.environ.get("RUN_URL", "")

    verify_mode = (
        args.verify_mode or os.environ.get("VERIFY_MODE", "")
    ).strip()
    summary["verify_mode"] = verify_mode or None
    incident_status = ""
    incident_failed = False
    if summary["mass_failure"]:
        if not args.report_incident:
            incident_status = "not_requested"
        else:
            body = (
                "# Mass failure detected\n\n"
                "The automated build run crossed the mass-failure "
                "threshold. Structured classification:\n\n"
                + render_markdown(summary, run_url, "requested")
            )
            try:
                _publish_incident(body)
                incident_status = "filed"
            except (subprocess.CalledProcessError, OSError) as error:
                incident_status = "failed"
                incident_failed = True
                details = ""
                if isinstance(error, subprocess.CalledProcessError):
                    details = (error.stderr or error.stdout or "").strip()
                details = details or str(error)
                print(
                    "::error::Could not publish the mass-failure "
                    f"incident issue: {details}",
                    file=sys.stderr,
                )
    elif args.report_incident:
        # Auto-close side (2026-12-28): filing without closing left
        # #1755 open until a human closed it with evidence.  The
        # scale/verify guards keep a targeted build from closing
        # an incident it cannot disprove.
        eligible, reason = _close_eligible(summary, verify_mode)
        summary["incident_close"] = {
            "eligible": eligible,
            "reason": reason,
        }
        if not eligible:
            incident_status = "close_not_eligible"
            print(f"Incident auto-close not eligible: {reason}")
        else:
            try:
                incident_status = _close_incident(summary, run_url)
            except (
                subprocess.CalledProcessError,
                OSError,
                RuntimeError,
                ValueError,
            ) as error:
                incident_status = "close_failed"
                incident_failed = True
                details = ""
                if isinstance(error, subprocess.CalledProcessError):
                    details = (error.stderr or error.stdout or "").strip()
                details = details or str(error)
                print(
                    "::error::Could not close the mass-failure "
                    f"incident issue: {details}",
                    file=sys.stderr,
                )
    summary["incident_status"] = incident_status or None
    markdown = render_markdown(summary, run_url, incident_status)
    print(markdown)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with Path(step_summary).open("a", encoding="utf-8") as handle:
            handle.write(markdown)
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with Path(github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"mass_failure={str(summary['mass_failure']).lower()}\n")
            handle.write(f"failures={summary['failure']}\n")
            handle.write(f"cancelled={summary['cancelled']}\n")
            handle.write(f"attempted={summary['attempted']}\n")
            handle.write(f"unrecorded_legs={summary['unrecorded_legs']}\n")
    if args.output_json:
        args.output_json.write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    # PDCA P-52: a failed incident filing (or close) is a failed
    # step, not a warning under a green summary.
    return 1 if incident_failed else 0


if __name__ == "__main__":
    sys.exit(main())
