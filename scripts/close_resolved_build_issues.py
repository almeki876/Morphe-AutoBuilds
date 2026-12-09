"""Close stale auto-generated build issues after a successful workflow run."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts.report_build_failure import _feature_failures

AUTO_PREFIXES = (
    "[Build Failure]",
    "[Feature Failure]",
    "[Partial Patch Failure]",
    "[Source Unavailable]",
)
GITHUB_ACTIONS_BOT_LOGINS = {"app/github-actions", "github-actions", "github-actions[bot]"}
FEATURE_NAME_RE = re.compile(r"^- \*\*Failed patch feature:\*\* `(.+?)`$", re.MULTILINE)
# Title format created by scripts/report_tool_download_failures.py. The
# trailing source name is the only reliable identifier for these per-source
# issues, so matching stays title-based (no body fallback).
SOURCE_UNAVAILABLE_TITLE_RE = re.compile(
    r"^\[Source Unavailable\] Build tools failed to download for ([A-Za-z0-9_-]+)\s*$"
)
SOURCE_ALIASES = {
    # Universal patches moved to a dedicated upstream bundle. A successful
    # migrated build should resolve tracking issues opened under the old source.
    "rushiranpise-universal": {"rushiranpise"},
}


def _load_reports(root: Path) -> list[dict]:
    reports: list[dict] = []
    for path in sorted(root.rglob("*.json")):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(value, dict) and value.get("app_name") and value.get("source"):
            reports.append(value)
    return reports


def _build_succeeded(report: dict) -> bool:
    """Return True when this app/source completed without build-level failures."""
    return (
        report.get("status") == "success"
        and not (report.get("failed_patches") or [])
        and not (report.get("required_failures") or [])
        and report.get("required_patches_satisfied", True) is not False
    )


def _open_auto_issues() -> list[dict]:
    try:
        result = subprocess.run(
            [
                "gh", "issue", "list",
                "--state", "open",
                "--limit", "5000",
                "--json", "number,title,body,author",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        value = json.loads(result.stdout or "[]")
    except (subprocess.CalledProcessError, OSError, ValueError) as error:
        # Degrade like the reporter: no list, no closures, but no crash.
        print(f"Warning: could not list open issues; closing nothing: {error}")
        return []
    if not isinstance(value, list):
        return []
    return [
        issue for issue in value
        if isinstance(issue, dict)
        and str(issue.get("title") or "").startswith(AUTO_PREFIXES)
        and (
            str((issue.get("author") or {}).get("login") or "")
            in GITHUB_ACTIONS_BOT_LOGINS
            # The author filter exists to keep human-written issues out.
            # An issue carrying the machine-generated body fields is a CI
            # report regardless of which token posted it (PAT, app token),
            # so accept it when title and body both match the CI format.
            or _has_machine_body(str(issue.get("body") or ""))
        )
    ]


def _has_machine_body(body: str) -> bool:
    return "- **App:** `" in body and "- **Patch source:** `" in body


def _matches_body(issue: dict, report: dict) -> bool:
    """Match on the structured body fields the reporter writes.

    This is the primary key: titles embed a free-form failure summary
    whose wording shifts between runs, while the body always carries
    ``- **App:**`` / ``- **Patch source:**`` fields.
    """
    body = str(issue.get("body") or "")
    if not _has_machine_body(body):
        return False
    app = str(report.get("app_name") or "")
    source = str(report.get("source") or "")
    source_name = str(report.get("source_name") or report.get("patch_source") or source)
    source_names = {source, source_name, *SOURCE_ALIASES.get(source, set())}
    if f"- **App:** `{app}`" not in body:
        return False
    return any(f"- **Patch source:** `{name}`" in body for name in source_names)


def _matches(issue: dict, report: dict) -> bool:
    title = str(issue.get("title") or "")
    body = str(issue.get("body") or "")
    app = str(report.get("app_name") or "")
    source = str(report.get("source") or "")
    source_name = str(report.get("source_name") or report.get("patch_source") or source)
    source_names = {source, source_name, *SOURCE_ALIASES.get(source, set())}

    # Structured body fields are the primary key for the prefixes whose
    # bodies carry them; title prefixes remain as the fallback.
    if title.startswith(("[Build Failure]", "[Feature Failure]")) and _matches_body(
        issue, report
    ):
        return True
    if title.startswith("[Build Failure]"):
        return any(
            title.startswith(f"[Build Failure] {app} - {name} -")
            for name in source_names
        )
    if title.startswith("[Feature Failure]"):
        return any(
            title.startswith(f"[Feature Failure] {app} - {name} -")
            for name in source_names
        )
    if title.startswith("[Partial Patch Failure]"):
        return any(
            title.startswith(f"[Partial Patch Failure] {app} ({name}) -")
            for name in source_names
        )
    if title.startswith("[Source Unavailable]"):
        match = SOURCE_UNAVAILABLE_TITLE_RE.match(title)
        return bool(match) and match.group(1) in source_names

    # Defensive fallback for older auto-generated title formats.
    return (
        f"`{app}`" in body
        and (
            any(f"`{name}`" in body for name in source_names)
            or f"{app} (" in body
        )
    )


def _feature_issue_name(issue: dict) -> str:
    """Return the exact tracked feature name for a Feature Failure issue."""
    body = str(issue.get("body") or "")
    match = FEATURE_NAME_RE.search(body)
    if match:
        return match.group(1).strip()

    title = str(issue.get("title") or "")
    if title.startswith("[Feature Failure]") and " - " in title:
        return title.rsplit(" - ", 1)[-1].strip()
    return ""


def _issue_resolved(issue: dict, report: dict) -> bool:
    """Return whether this specific tracking issue is resolved by the new report.

    Feature issues are evaluated individually. A successful app/source can keep
    a real unsupported/failed feature open while stale [runtime-skipped*]
    report-only issues for other features are closed.
    """
    if not _build_succeeded(report):
        return False

    title = str(issue.get("title") or "")
    actionable = {
        str(failure.get("name") or "").strip()
        for failure in _feature_failures(report)
        if isinstance(failure, dict) and str(failure.get("name") or "").strip()
    }

    if title.startswith("[Build Failure]"):
        return True
    if title.startswith("[Source Unavailable]"):
        # The report already proves a build succeeded with this patch
        # source, so its build tools were downloadable and usable again.
        return True
    if title.startswith("[Feature Failure]"):
        feature = _feature_issue_name(issue)
        return bool(feature) and feature not in actionable
    if title.startswith("[Partial Patch Failure]"):
        return not actionable
    return False


def _close_for_reports(
    successful: list[dict], run_url: str, *, download_only: bool = False
) -> int:
    issues = _open_auto_issues()
    closed: set[int] = set()
    for report in successful:
        app = str(report.get("app_name"))
        source = str(report.get("source_name") or report.get("source"))
        for issue in issues:
            number = int(issue.get("number") or 0)
            if (
                not number
                or number in closed
                or not _matches(issue, report)
                or not _issue_resolved(issue, report)
            ):
                continue
            if download_only:
                # A probe run only proves the download phase works; it
                # must never close patch-phase or feature issues.
                title = str(issue.get("title") or "")
                if not (
                    title.startswith("[Build Failure]") and " - Download - " in title
                ):
                    continue
            if str(issue.get("title") or "").startswith("[Source Unavailable]"):
                message = (
                    f"CI verified a later successful build for `{app}` with patch source `{source}`, "
                    "and the tool download failure tracked by this auto-generated issue is no "
                    "longer occurring. Closing it as resolved."
                )
            else:
                message = (
                    f"CI verified a later successful build for `{app}` with patch source `{source}`, "
                    "and the condition tracked by this auto-generated issue is no longer an "
                    "actionable failure. Closing it as resolved."
                )
            if run_url:
                message += f"\n\nSuccessful workflow run: {run_url}"
            subprocess.run(
                [
                    "gh", "issue", "close", str(number),
                    "--reason", "completed",
                    "--comment", message,
                ],
                check=True,
            )
            closed.add(number)
            print(f"Closed resolved auto issue #{number}: {issue.get('title')}")

    print(f"Closed {len(closed)} resolved auto-generated issue(s).")
    return len(closed)


def close_resolved(root: Path, run_url: str) -> int:
    successful = [report for report in _load_reports(root) if _build_succeeded(report)]
    if not successful:
        print("No successful app/source reports; no issues will be closed.")
        return 0
    return _close_for_reports(successful, run_url)


def _run_jobs(repository: str, run_id: str) -> list[dict]:
    jobs: list[dict] = []
    page = 1
    while True:
        result = subprocess.run(
            [
                "gh", "api",
                f"repos/{repository}/actions/runs/{run_id}/jobs?per_page=100&page={page}",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        payload = json.loads(result.stdout or "{}")
        batch = payload.get("jobs") if isinstance(payload, dict) else None
        if not isinstance(batch, list) or not batch:
            break
        jobs.extend(job for job in batch if isinstance(job, dict))
        total = payload.get("total_count")
        if not isinstance(total, int) or len(jobs) >= total:
            break
        page += 1
    return jobs


def _probe_reports(matrix_json: str, repository: str, run_id: str) -> list[dict]:
    """Synthesize success reports from this run's matrix job conclusions.

    In download-probe mode no build reports are produced, but a matrix
    job's conclusion is exactly the download result (every later step is
    gated off), so a successful job proves the download works again.
    """
    try:
        entries = json.loads(matrix_json or "[]")
    except json.JSONDecodeError:
        entries = []
    if not isinstance(entries, list) or not entries:
        return []
    conclusions = {
        str(job.get("name") or ""): str(job.get("conclusion") or "")
        for job in _run_jobs(repository, run_id)
    }
    reports: list[dict] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        app = str(entry.get("app_name") or "")
        source = str(entry.get("source") or "")
        label = str(entry.get("source_label") or source)
        if not app or not source:
            continue
        if conclusions.get(f"Build {app} with {label}") == "success":
            reports.append(
                {
                    "app_name": app,
                    "source": source,
                    "source_name": label,
                    "status": "success",
                }
            )
    return reports


def close_probe(run_url: str) -> int:
    reports = _probe_reports(
        os.environ.get("MATRIX", ""),
        os.environ.get("GITHUB_REPOSITORY", ""),
        os.environ.get("RUN_ID") or os.environ.get("GITHUB_RUN_ID", ""),
    )
    if not reports:
        print("No successful probe downloads; no issues will be closed.")
        return 0
    return _close_for_reports(reports, run_url, download_only=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, default=Path("build-results"))
    parser.add_argument("--run-url", default=os.environ.get("RUN_URL", ""))
    parser.add_argument(
        "--probe-run",
        action="store_true",
        help="Close download-phase issues resolved by a download-probe run.",
    )
    args = parser.parse_args()
    if args.probe_run:
        close_probe(args.run_url)
    else:
        close_resolved(args.directory, args.run_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
