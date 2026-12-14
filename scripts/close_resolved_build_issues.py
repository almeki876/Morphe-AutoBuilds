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

from scripts import report_build_failure
from scripts.report_build_failure import _feature_failures

AUTO_PREFIXES = (
    "[Build Failure]",
    "[Feature Failure]",
    "[Partial Patch Failure]",
    "[Source Unavailable]",
    # W2-36/C5-14: exclusion issues were filed but no path ever
    # closed them, so the tracker claimed "excluded" forever.
    "[VirusTotal Exclusion]",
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
            # VirusTotal exclusion bodies do not carry the machine
            # fields; their auto-generation marker is the acceptance
            # signal instead.  Accept the legacy Japanese marker too,
            # for issues filed before the text moved to English.
            or (
                str(issue.get("title") or "").startswith("[VirusTotal Exclusion]")
                and (
                    "This issue was created automatically."
                    in str(issue.get("body") or "")
                    or "このIssueは自動的に作成されました"
                    in str(issue.get("body") or "")
                )
            )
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
    if title.startswith("[VirusTotal Exclusion]"):
        return _matches_vt(issue, report)

    # Defensive fallback for older auto-generated title formats.
    return (
        f"`{app}`" in body
        and (
            any(f"`{name}`" in body for name in source_names)
            or f"{app} (" in body
        )
    )


VT_TITLE_RE = re.compile(r"^\[VirusTotal Exclusion\] (.+?) \((.+?)\) - ")


def _report_source_names(report: dict) -> set[str]:
    source = str(report.get("source") or "")
    source_name = str(report.get("source_name") or report.get("patch_source") or source)
    return {source, source_name, *SOURCE_ALIASES.get(source, set())}


def _matches_vt(issue: dict, report: dict) -> bool:
    """Match a VirusTotal exclusion issue by its title identity.

    The title is ``[VirusTotal Exclusion] {app} ({source}) - ...``
    with the source SLUG (the exclusions file's field), unlike the
    reporter's body labels which carry the human source name.
    """
    match = VT_TITLE_RE.match(str(issue.get("title") or ""))
    if not match:
        return False
    return (
        match.group(1) == str(report.get("app_name") or "")
        and match.group(2) in _report_source_names(report)
    )


def _excluded_pairs(exclusions: list[dict] | None) -> set[tuple[str, str]]:
    if exclusions is None:
        return set()
    return {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in exclusions
        if isinstance(item, dict)
    }


def _version_key(version: str) -> tuple[int, ...] | None:
    parts = re.findall(r"\d+", version or "")
    if not parts:
        return None
    return tuple(int(part) for part in parts)


def _body_field(body: str, label: str) -> str:
    match = re.search(
        rf"^- \*\*{re.escape(label)}:\*\* `(.+?)`$", body or "", re.MULTILINE
    )
    return match.group(1).strip() if match else ""


def _feature_accounted(report: dict, feature: str) -> bool:
    """True when the report positively accounts for the feature.

    W2-70/C9-08 A2: "not in the actionable failures" is not proof
    of resolution — the feature may have been dropped or renamed
    upstream, or simply not requested.  It is accounted for when
    this run applied it (alias-aware), or when this run's raw
    feature outcomes carry it as a report-only outcome (the patch
    machinery still knows it; it was runtime-skipped, the
    established close-worthy state).  Reports in the legacy shape
    (neither field present) fall back to the historical absence
    rule: nothing better can be proven from them.
    """
    if "applied_patches" not in report and "feature_failures" not in report:
        return True
    if report_build_failure._feature_applied(report, feature):
        return True
    return any(
        isinstance(item, dict)
        and str(item.get("name") or "").strip() == feature
        and report_build_failure._report_only_feature_outcome(item)
        for item in (report.get("feature_failures") or [])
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


def _issue_resolved(
    issue: dict, report: dict, *, exclusions: list[dict] | None = None
) -> bool:
    """Return whether this specific tracking issue is resolved by the new report.

    Feature issues are evaluated individually. A successful app/source can keep
    a real unsupported/failed feature open while stale [runtime-skipped*]
    report-only issues for other features are closed.

    W2-70/C9-08: resolution is cause-aware, not app+source only —
    a Build Failure is not closed by an OLDER version's success
    (A1), and a Feature Failure closes only when the new report
    positively accounts for the feature (A2).  A VirusTotal
    exclusion closes only when the pair is absent from the latest
    exclusions file (W2-36/C5-14); without that file there is no
    evidence, so nothing closes.
    """
    if not _build_succeeded(report):
        return False

    title = str(issue.get("title") or "")
    body = str(issue.get("body") or "")
    actionable = {
        str(failure.get("name") or "").strip()
        for failure in _feature_failures(report)
        if isinstance(failure, dict) and str(failure.get("name") or "").strip()
    }

    if title.startswith("[Build Failure]"):
        issue_version = _version_key(_body_field(body, "Attempted APK version"))
        report_version = _version_key(str(report.get("version") or ""))
        if (
            issue_version is not None
            and report_version is not None
            and report_version < issue_version
        ):
            # The success predates the failing version: it cannot
            # prove the tracked cause is gone.
            return False
        return True
    if title.startswith("[Source Unavailable]"):
        # The report already proves a build succeeded with this patch
        # source, so its build tools were downloadable and usable again.
        return True
    if title.startswith("[Feature Failure]"):
        feature = _feature_issue_name(issue)
        return (
            bool(feature)
            and feature not in actionable
            and _feature_accounted(report, feature)
        )
    if title.startswith("[Partial Patch Failure]"):
        return not actionable
    if title.startswith("[VirusTotal Exclusion]"):
        if exclusions is None:
            return False
        pair = (
            str(report.get("app_name") or ""),
            str(report.get("source") or ""),
        )
        return pair not in _excluded_pairs(exclusions)
    return False


def _close_for_reports(
    successful: list[dict],
    run_url: str,
    *,
    download_only: bool = False,
    exclusions: list[dict] | None = None,
    release_tag: str = "",
) -> int:
    issues = _open_auto_issues()
    closed: set[int] = set()
    for report in successful:
        app = str(report.get("app_name"))
        source = str(report.get("source_name") or report.get("source"))
        version = str(report.get("version") or "")
        for issue in issues:
            number = int(issue.get("number") or 0)
            if (
                not number
                or number in closed
                or not _matches(issue, report)
                or not _issue_resolved(issue, report, exclusions=exclusions)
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
            issue_title = str(issue.get("title") or "")
            # W2-70/C9-08 A7: closing comments cite the verifiable
            # evidence (version built, phase recovered, release
            # shipped), not just a conclusion.
            evidence = f"app version `{version}`" if version else "a later build"
            if issue_title.startswith("[Source Unavailable]"):
                message = (
                    f"CI verified a later successful build for `{app}` with patch source `{source}` "
                    f"({evidence}), "
                    "and the tool download failure tracked by this auto-generated issue is no "
                    "longer occurring. Closing it as resolved."
                )
            elif issue_title.startswith("[VirusTotal Exclusion]"):
                shipped = f" in release `{release_tag}`" if release_tag else ""
                message = (
                    f"CI verified that `{app}` with patch source `{source}` "
                    f"shipped clean{shipped} ({evidence}): the pair is absent "
                    "from the latest VirusTotal exclusions file. Closing it "
                    "as resolved."
                )
            elif issue_title.startswith("[Build Failure]"):
                phase = _body_field(str(issue.get("body") or ""), "Phase")
                phase_text = f"; the `{phase}` phase completed" if phase else ""
                message = (
                    f"CI verified a later successful build for `{app}` with patch source `{source}` "
                    f"({evidence}{phase_text}), "
                    "and the condition tracked by this auto-generated issue is no longer an "
                    "actionable failure. Closing it as resolved."
                )
            elif issue_title.startswith("[Feature Failure]"):
                feature = _feature_issue_name(issue)
                message = (
                    f"CI verified a later successful build for `{app}` with patch source `{source}` "
                    f"({evidence}), in which the patch feature `{feature}` was applied. "
                    "Closing it as resolved."
                )
            else:
                message = (
                    f"CI verified a later successful build for `{app}` with patch source `{source}` "
                    f"({evidence}), "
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


def _load_exclusions(
    root: Path, exclusions_file: Path | None
) -> tuple[list[dict] | None, str]:
    """Load the latest VirusTotal exclusions file, when one exists.

    Returns (exclusions, release_tag); exclusions is None when no
    file is found — absence of evidence, which must close nothing.
    Candidate locations: the explicit argument, next to the build
    reports, and the persist-inputs snapshot create-release saved
    (which is where the close-resolved-issues job restores it).
    """
    candidates = []
    if exclusions_file is not None:
        candidates.append(exclusions_file)
    candidates.extend(
        [
            root / "virustotal_exclusions.json",
            root.parent / "persist-inputs" / "virustotal_exclusions.json",
            Path("virustotal_exclusions.json"),
            Path("persist-inputs") / "virustotal_exclusions.json",
        ]
    )
    for candidate in candidates:
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        exclusions = payload.get("exclusions")
        if not isinstance(exclusions, list):
            continue
        return (
            [item for item in exclusions if isinstance(item, dict)],
            str(payload.get("release_tag") or ""),
        )
    return None, ""


_TITLE_APP_RES = (
    re.compile(r"^\[(?:Build Failure|Feature Failure)\] (.+?) - "),
    re.compile(r"^\[(?:Partial Patch Failure|VirusTotal Exclusion)\] (.+?) \("),
)


def _issue_app(issue: dict) -> str:
    app = _body_field(str(issue.get("body") or ""), "App")
    if app:
        return app
    title = str(issue.get("title") or "")
    for pattern in _TITLE_APP_RES:
        match = pattern.match(title)
        if match:
            return match.group(1).strip()
    return ""


def _app_configured(app: str) -> bool:
    if not app:
        return True  # Unparseable identity: never sweep on a guess.
    return any(Path("apps").rglob(f"{app}.json"))


def _close_deconfigured(run_url: str) -> int:
    """Sweep issues whose app has left the build configuration.

    W2-69/C9-07 F12: nothing closed issues for apps removed from
    the matrix; they stayed open forever, indistinguishable from
    live failures.  The ground truth is the configuration itself:
    an app with no apps/**/<app>.json is no longer built at all.
    These close as "not planned" — they were not fixed, they were
    de-configured, and the state reason must say so.
    """
    closed = 0
    for issue in _open_auto_issues():
        number = int(issue.get("number") or 0)
        if not number:
            continue
        app = _issue_app(issue)
        if _app_configured(app):
            continue
        message = (
            f"`{app}` is no longer present in the build configuration "
            "(no app config exists for it), so the condition tracked "
            "by this auto-generated issue is no longer attempted. "
            "Closing it as not planned (de-configured, not fixed)."
        )
        if run_url:
            message += f"\n\nSweep run: {run_url}"
        try:
            subprocess.run(
                [
                    "gh", "issue", "close", str(number),
                    "--reason", "not planned",
                    "--comment", message,
                ],
                check=True,
            )
        except (subprocess.CalledProcessError, OSError) as error:
            print(f"Warning: could not close de-configured issue #{number}: {error}")
            continue
        closed += 1
        print(f"Closed de-configured auto issue #{number}: {issue.get('title')}")
    if closed:
        print(f"Closed {closed} de-configured auto-generated issue(s).")
    return closed


def close_resolved(
    root: Path, run_url: str, exclusions_file: Path | None = None
) -> int:
    successful = [report for report in _load_reports(root) if _build_succeeded(report)]
    if not successful:
        print("No successful app/source reports; no issues will be closed.")
        return 0
    exclusions, release_tag = _load_exclusions(root, exclusions_file)
    closed = _close_for_reports(
        successful, run_url, exclusions=exclusions, release_tag=release_tag
    )
    return closed + _close_deconfigured(run_url)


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
        "--exclusions-file",
        type=Path,
        default=None,
        help="Path to the latest virustotal_exclusions.json "
        "(default: searched next to the reports and in persist-inputs).",
    )
    parser.add_argument(
        "--probe-run",
        action="store_true",
        help="Close download-phase issues resolved by a download-probe run.",
    )
    args = parser.parse_args()
    if args.probe_run:
        close_probe(args.run_url)
    else:
        close_resolved(args.directory, args.run_url, args.exclusions_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
