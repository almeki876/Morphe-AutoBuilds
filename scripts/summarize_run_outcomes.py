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
  classification when the incident threshold is crossed.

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
                             "mass-failure threshold is crossed.")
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
    # PDCA P-52: a failed incident filing is a failed step, not a
    # warning under a green summary.
    return 1 if incident_failed else 0


if __name__ == "__main__":
    sys.exit(main())
