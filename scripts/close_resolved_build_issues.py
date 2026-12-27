"""Close stale auto-generated build issues after a successful workflow run.

P-84: no issue closes without a recorded evidence basis.  Every close
comment carries an Evidence block (rule, basis, app/source, version,
run), and a close whose basis cannot be stated concretely — a feature
the report does not account for, a VirusTotal exclusion without the
release tag that shipped clean, a build failure whose attempted
version cannot be compared — is skipped and logged instead of closed
on a thin "it succeeded later" claim.

Also hosts ``--sync-source-health`` (P-11): the post-dispatch step
that opens/updates the patch-source health issue while
check_upstream_sources.py reports failures and closes it, with
evidence, once every source resolves again.
"""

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

# The mass-failure incident ("Mass failure detected in automated
# APK builds", scripts/summarize_run_outcomes.py INCIDENT_TITLE) is
# deliberately NOT in AUTO_PREFIXES: this module closes per-app
# issues on per-app success evidence, and a single targeted build
# succeeding must never close a systemic incident.  Its lifecycle
# (file/update on threshold cross, evidence close only after a
# comparable-scale full run stays below the threshold) is owned by
# summarize_run_outcomes.py --report-incident.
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
# Must match SOURCE_HEALTH_ISSUE_TITLE in check_upstream_sources.py.
SOURCE_HEALTH_ISSUE_TITLE = "[Source Check] Patch source update check is failing"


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
            # VirusTotal exclusion and Partial Patch Failure bodies
            # do not carry the backticked machine fields; their
            # auto-generation marker is the acceptance signal
            # instead (PDCA P-71: Partial bodies carry the English
            # marker since the text moved to English, but acceptance
            # only followed for VT issues, so a Partial issue filed
            # by a non-bot token never auto-closed).  Accept the
            # legacy Japanese marker too, for issues filed before
            # the text moved to English.
            or (
                str(issue.get("title") or "").startswith(
                    ("[VirusTotal Exclusion]", "[Partial Patch Failure]")
                )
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


def _version_key(version: str) -> tuple | None:
    # Shared order key: a prerelease number (``-dev.1`` / ``-rc0``)
    # is not an extra version component, so a same-core stable
    # success is never read as older than a prerelease failure.
    from src.versioning import version_name_order_key

    return version_name_order_key(version or "")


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
    issue: dict,
    report: dict,
    *,
    exclusions: list[dict] | None = None,
    published: bool = False,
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
        # PDCA P-57: "absent from exclusions" is not proof the pair
        # shipped — upload-incomplete, partial, check and reconcile
        # exclusions can all drop a successfully built pair, and a
        # failed publish ships nothing.  Require the publish proof
        # (create-release published=true for this run) as well.
        if exclusions is None or not published:
            return False
        pair = (
            str(report.get("app_name") or ""),
            str(report.get("source") or ""),
        )
        return pair not in _excluded_pairs(exclusions)
    return False


def _resolution_evidence(
    issue: dict,
    report: dict,
    *,
    run_url: str = "",
    download_only: bool = False,
    exclusions: list[dict] | None = None,
    release_tag: str = "",
) -> tuple[str, str] | None:
    """Return (rule, basis) proving resolution, or None to not close.

    P-84: _issue_resolved decides the condition is gone; this decides
    whether that can be recorded concretely.  Without a basis the
    issue stays open — a mass close on "old, succeeded since" is
    exactly what must not happen again.
    """
    title = str(issue.get("title") or "")
    body = str(issue.get("body") or "")
    version = str(report.get("version") or "")

    if title.startswith("[VirusTotal Exclusion]"):
        if exclusions is None or not release_tag:
            return None
        return (
            "virustotal-exclusion-cleared",
            f"pair absent from the VirusTotal exclusions file for "
            f"release `{release_tag}`",
        )
    if title.startswith("[Feature Failure]"):
        feature = _feature_issue_name(issue)
        if not feature:
            return None
        if report_build_failure._feature_applied(report, feature):
            return ("feature-applied", f"patch feature `{feature}` was applied")
        if any(
            isinstance(item, dict)
            and str(item.get("name") or "").strip() == feature
            and report_build_failure._report_only_feature_outcome(item)
            for item in (report.get("feature_failures") or [])
        ):
            return (
                "feature-report-only",
                f"patch feature `{feature}` is a report-only outcome "
                "(runtime-skipped), not an actionable failure",
            )
        # Legacy report shape: absence of the feature proves nothing.
        return None
    if title.startswith("[Build Failure]"):
        issue_version = _body_field(body, "Attempted APK version")
        if download_only:
            return (
                "download-probe-success",
                "the download-probe matrix job for this app/source "
                "concluded success",
            )
        if issue_version and not version:
            return None
        basis = "later build succeeded"
        if issue_version and version:
            basis += (
                f" at version `{version}` (attempted `{issue_version}`)"
            )
        phase = _body_field(body, "Phase")
        if phase:
            basis += f"; the `{phase}` phase completed"
        return ("build-succeeded", basis)
    if title.startswith("[Partial Patch Failure]"):
        return (
            "partial-patch-cleared",
            "later build succeeded with no actionable feature failures",
        )
    if title.startswith("[Source Unavailable]"):
        return (
            "source-available-again",
            "later build succeeded with this patch source, so its "
            "build tools downloaded and were usable again",
        )
    return None


def _evidence_block(
    rule: str,
    basis: str,
    *,
    app: str = "",
    source: str = "",
    version: str = "",
    run_url: str = "",
) -> str:
    lines = ["", "Evidence:", f"- Rule: `{rule}`", f"- Basis: {basis}"]
    if app or source:
        lines.append(f"- App/source: `{app}` / `{source}`")
    lines.append(f"- Version: `{version}`" if version else "- Version: not recorded")
    lines.append(f"- Run: {run_url}" if run_url else "- Run: not recorded")
    return "\n".join(lines)


def _close_for_reports(
    successful: list[dict],
    run_url: str,
    *,
    download_only: bool = False,
    exclusions: list[dict] | None = None,
    release_tag: str = "",
    published: bool = False,
) -> int:
    issues = _open_auto_issues()
    closed: set[int] = set()
    skipped_no_evidence: set[int] = set()
    close_errors: list[str] = []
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
                or not _issue_resolved(
                    issue, report, exclusions=exclusions, published=published
                )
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
            evidence = _resolution_evidence(
                issue,
                report,
                run_url=run_url,
                download_only=download_only,
                exclusions=exclusions,
                release_tag=release_tag,
            )
            if evidence is None:
                # P-84: resolved-looking is not enough; without a
                # concrete basis the issue stays open and the skip
                # is logged, never silently closed.
                if number not in skipped_no_evidence:
                    skipped_no_evidence.add(number)
                    print(
                        f"Not closing issue #{number} "
                        f"({issue.get('title')}): no concrete resolution "
                        "evidence to record."
                    )
                continue
            rule, basis = evidence
            issue_title = str(issue.get("title") or "")
            if issue_title.startswith("[Source Unavailable]"):
                message = (
                    f"CI verified a later successful build for `{app}` with patch source `{source}`, "
                    "and the tool download failure tracked by this auto-generated issue is no "
                    "longer occurring. Closing it as resolved."
                )
            elif issue_title.startswith("[VirusTotal Exclusion]"):
                message = (
                    f"CI verified that `{app}` with patch source `{source}` "
                    f"shipped clean in release `{release_tag}`: the pair is absent "
                    "from the latest VirusTotal exclusions file. Closing it "
                    "as resolved."
                )
            elif issue_title.startswith("[Feature Failure]"):
                feature = _feature_issue_name(issue)
                detail = (
                    "was applied"
                    if rule == "feature-applied"
                    else "is a report-only (runtime-skipped) outcome, "
                    "not an actionable failure"
                )
                message = (
                    f"CI verified a later successful build for `{app}` with patch source `{source}`, "
                    f"in which the patch feature `{feature}` {detail}. "
                    "Closing it as resolved."
                )
            else:
                message = (
                    f"CI verified a later successful build for `{app}` with patch source `{source}`, "
                    "and the condition tracked by this auto-generated issue is no longer an "
                    "actionable failure. Closing it as resolved."
                )
            message += "\n" + _evidence_block(
                rule,
                basis,
                app=app,
                source=source,
                version=version,
                run_url=run_url,
            )
            try:
                subprocess.run(
                    [
                        "gh", "issue", "close", str(number),
                        "--reason", "completed",
                        "--comment", message,
                    ],
                    check=True,
                )
            except (subprocess.CalledProcessError, OSError) as error:
                # One failed close must not abort the rest, and must
                # not pass silently either: report after the loop.
                close_errors.append(f"#{number}: {error}")
                print(f"Warning: could not close issue #{number}: {error}")
                continue
            closed.add(number)
            print(f"Closed resolved auto issue #{number}: {issue.get('title')}")

    print(f"Closed {len(closed)} resolved auto-generated issue(s).")
    if skipped_no_evidence:
        print(
            f"Left {len(skipped_no_evidence)} issue(s) open for lack of "
            "recordable resolution evidence."
        )
    if close_errors:
        raise RuntimeError(
            "Failed to close resolved issue(s): " + "; ".join(close_errors)
        )
    return len(closed)

def _load_exclusions(
    root: Path,
    exclusions_file: Path | None,
    expected_tag: str = "",
) -> tuple[list[dict] | None, str]:
    """Load the latest VirusTotal exclusions file, when one exists.

    Returns (exclusions, release_tag); exclusions is None when no
    file is found — absence of evidence, which must close nothing.
    Candidate locations: the explicit argument, next to the build
    reports, and the persist-inputs snapshot create-release saved
    (which is where the close-resolved-issues job restores it).

    PDCA P-57: a candidate that exists but is malformed (not an
    object, no exclusions list, a malformed element) or recorded
    for a different release than ``expected_tag`` is not evidence
    either — the old loader adopted the first parseable candidate,
    dropped malformed elements silently, and never checked the
    tag, so a stale committed file could close issues for pairs
    still excluded in the current release.
    """
    expected_tag = (
        expected_tag or os.environ.get("RELEASE_TAG", "")
    ).strip()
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
        if not candidate.is_file():
            continue
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            print(
                f"Warning: exclusions file {candidate} is unreadable "
                f"({error}); it proves nothing and closes nothing."
            )
            continue
        if not isinstance(payload, dict):
            print(
                f"Warning: exclusions file {candidate} is not a JSON "
                "object; it proves nothing and closes nothing."
            )
            continue
        recorded_tag = str(payload.get("release_tag") or "")
        if expected_tag and recorded_tag != expected_tag:
            print(
                f"Warning: exclusions file {candidate} belongs to "
                f"release {recorded_tag or '<unknown>'}, not "
                f"{expected_tag}; ignoring it."
            )
            continue
        exclusions = payload.get("exclusions")
        if not isinstance(exclusions, list) or any(
            not isinstance(item, dict)
            or not str(item.get("app_name") or "")
            or not str(item.get("source") or "")
            for item in exclusions
        ):
            print(
                f"Warning: exclusions file {candidate} is malformed; "
                "it proves nothing and closes nothing."
            )
            continue
        return exclusions, recorded_tag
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


def _configured_apps(apps_root: Path) -> set[str]:
    return {path.stem for path in apps_root.rglob("*.json")}


def _app_configured(app: str, apps_root: Path | None = None) -> bool:
    if not app:
        return True  # Unparseable identity: never sweep on a guess.
    root = apps_root if apps_root is not None else REPOSITORY_ROOT / "apps"
    return app in _configured_apps(root)


def _close_deconfigured(run_url: str, apps_root: Path | None = None) -> int:
    """Sweep issues whose app has left the build configuration.

    W2-69/C9-07 F12: nothing closed issues for apps removed from
    the matrix; they stayed open forever, indistinguishable from
    live failures.  The ground truth is the configuration itself:
    an app with no apps/**/<app>.json is no longer built at all.
    These close as "not planned" — they were not fixed, they were
    de-configured, and the state reason must say so.

    P-84: the sweep needs config evidence.  The apps tree is read
    from the repository root (not the caller's cwd, where a wrong
    directory would make every app look de-configured), and a
    missing or empty tree closes nothing.
    """
    root = apps_root if apps_root is not None else REPOSITORY_ROOT / "apps"
    configured = _configured_apps(root) if root.is_dir() else set()
    if not configured:
        print(
            f"Warning: no app configs found under {root}; "
            "de-configured sweep skipped (no evidence to close on)."
        )
        return 0
    closed = 0
    close_errors: list[str] = []
    for issue in _open_auto_issues():
        number = int(issue.get("number") or 0)
        if not number:
            continue
        app = _issue_app(issue)
        if not app or app in configured:
            continue
        message = (
            f"`{app}` is no longer present in the build configuration "
            "(no app config exists for it), so the condition tracked "
            "by this auto-generated issue is no longer attempted. "
            "Closing it as not planned (de-configured, not fixed)."
        )
        message += "\n" + _evidence_block(
            "de-configured",
            f"checked {len(configured)} app config(s) under apps/; "
            f"none exists for `{app}`",
            app=app,
            run_url=run_url,
        )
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
            close_errors.append(f"#{number}: {error}")
            print(f"Warning: could not close de-configured issue #{number}: {error}")
            continue
        closed += 1
        print(f"Closed de-configured auto issue #{number}: {issue.get('title')}")
    if closed:
        print(f"Closed {closed} de-configured auto-generated issue(s).")
    if close_errors:
        raise RuntimeError(
            "Failed to close de-configured issue(s): "
            + "; ".join(close_errors)
        )
    return closed

def _close_scan_failure_issue(
    run_url: str, successful_count: int, release_tag: str = ""
) -> int:
    """Close the generic workflow-failure issue after a published run.

    The fallback issue ("Automated APK build workflow failed", filed
    by handle-build-failure in build.yml) promises "this issue
    closes after a successful retry", but nothing ever closed it:
    #1687 stayed open from 2026-12-15 through many successful
    releases.  A run that published a release with successful leg
    reports is that successful retry; a later stage failure in the
    same run re-files a fresh issue via handle-build-failure.
    """
    title = report_build_failure.SCAN_FAILURE_TITLE
    try:
        result = subprocess.run(
            [
                "gh", "issue", "list",
                "--state", "open",
                "--limit", "5000",
                "--json", "number,title",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        issues = json.loads(result.stdout or "[]")
    except (subprocess.CalledProcessError, OSError, ValueError) as error:
        print(f"Warning: could not list issues for scan-failure close: {error}")
        return 0
    closed = 0
    for issue in issues if isinstance(issues, list) else []:
        if not isinstance(issue, dict):
            continue
        if str(issue.get("title") or "") != title:
            continue
        number = int(issue.get("number") or 0)
        if not number:
            continue
        message = (
            "A later build run published a release successfully, "
            "so the workflow failure tracked here no longer "
            "reproduces. Closing as resolved."
        )
        message += "\n" + _evidence_block(
            "scan-failure-recovered",
            f"published release {release_tag or '(tag not recorded)'} "
            f"with {successful_count} successful leg report(s)",
            version=release_tag,
            run_url=run_url,
        )
        try:
            subprocess.run(
                [
                    "gh", "issue", "close", str(number),
                    "--comment", message,
                ],
                check=True,
            )
        except (subprocess.CalledProcessError, OSError) as error:
            print(f"Warning: could not close scan-failure issue #{number}: {error}")
            continue
        closed += 1
        print(f"Closed scan-failure issue #{number}.")
    return closed


EXCLUDED_ISSUE_RE = re.compile(
    r"^Legs excluded from release (?P<tag>[0-9][0-9A-Za-z.\-]*): (?P<pairs>.+)$"
)


def _parse_excluded_issue(issue: dict) -> tuple[str, list[tuple[str, str]]] | None:
    """(release_tag, [(app, source), ...]) from an excluded-legs issue.

    Returns None for anything unparseable (including the
    "all legs (...)" fallback title): an issue whose pairs cannot be
    stated concretely is never auto-closed.
    """
    match = EXCLUDED_ISSUE_RE.match(str(issue.get("title") or "").strip())
    if not match:
        return None
    pairs: list[tuple[str, str]] = []
    for chunk in match.group("pairs").split(","):
        chunk = chunk.strip()
        if "/" not in chunk:
            return None
        app, source = (part.strip() for part in chunk.split("/", 1))
        if not app or not source or " " in app or " " in source:
            return None
        pairs.append((app, source))
    return (match.group("tag"), pairs) if pairs else None


def _excluded_issue_evidence(
    issue: dict,
    *,
    release_tag: str,
    published_assets: dict[tuple[str, str], str] | None,
) -> str | None:
    """Evidence basis for closing an excluded-legs issue, or None.

    A7 (2026-12-27): closes only when a LATER published release
    actually carries an APK asset for every pair the issue names.
    Draft releases, a different source's asset, or a partial set
    prove nothing and leave the issue open.
    """
    if not release_tag or not published_assets:
        return None
    parsed = _parse_excluded_issue(issue)
    if parsed is None:
        return None
    issue_tag, pairs = parsed
    if issue_tag >= release_tag:
        return None
    assets = []
    for pair in pairs:
        asset = published_assets.get(pair)
        if not asset:
            return None
        assets.append(f"`{pair[0]}/{pair[1]}` -> `{asset}`")
    return (
        f"later published release `{release_tag}` carries APK assets "
        f"for every excluded pair: {'; '.join(assets)}"
    )


def _published_release_assets(release_tag: str) -> dict[tuple[str, str], str] | None:
    """{(app, source): asset_name} for a published release, else None.

    Fail-closed: a draft release, a lookup failure, or an unreadable
    configuration returns None and closes nothing.
    """
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repository or not release_tag:
        return None
    try:
        result = subprocess.run(
            [
                "gh", "api",
                f"repos/{repository}/releases/tags/{release_tag}",
                "--jq", "{draft: .draft, assets: [.assets[].name]}",
            ],
            check=True, capture_output=True, text=True,
        )
        payload = json.loads(result.stdout or "{}")
    except (subprocess.CalledProcessError, OSError, ValueError) as error:
        print(f"Warning: could not read release {release_tag}; closing no "
              f"excluded-legs issues: {error}")
        return None
    if not isinstance(payload, dict) or payload.get("draft") is not False:
        print(f"Release {release_tag} is not published; closing no "
              "excluded-legs issues.")
        return None
    try:
        from scripts.generate_direct_download_md import (
            configured_targets,
            parse_asset,
        )

        targets = configured_targets(REPOSITORY_ROOT / "my-patch-config.json")
    except Exception as error:
        print(f"Warning: could not load configuration; closing nothing: {error}")
        return None
    assets: dict[tuple[str, str], str] = {}
    for name in payload.get("assets") or []:
        parsed = parse_asset({"name": str(name), "browser_download_url": "x"})
        if parsed is not None and (parsed.app, parsed.source) in targets:
            assets.setdefault((parsed.app, parsed.source), str(name))
    return assets or None


def _close_excluded_legs_issues(
    run_url: str,
    *,
    release_tag: str,
    published_assets: dict[tuple[str, str], str] | None = None,
) -> int:
    """Close excluded-legs issues proven resolved by this release."""
    if published_assets is None:
        published_assets = _published_release_assets(release_tag)
    if not published_assets:
        return 0
    try:
        result = subprocess.run(
            [
                "gh", "issue", "list", "--state", "open", "--limit", "5000",
                "--json", "number,title,body,author",
            ],
            check=True, capture_output=True, text=True,
        )
        issues = json.loads(result.stdout or "[]")
    except (subprocess.CalledProcessError, OSError, ValueError) as error:
        print(f"Warning: could not list issues; closing nothing: {error}")
        return 0
    closed = 0
    for issue in issues if isinstance(issues, list) else []:
        if not isinstance(issue, dict):
            continue
        title = str(issue.get("title") or "")
        if not title.startswith("Legs excluded from release "):
            continue
        login = str((issue.get("author") or {}).get("login") or "")
        if login not in GITHUB_ACTIONS_BOT_LOGINS and (
            "must be re-run:" not in str(issue.get("body") or "")
        ):
            continue
        basis = _excluded_issue_evidence(
            issue, release_tag=release_tag, published_assets=published_assets
        )
        if basis is None:
            continue
        number = int(issue.get("number") or 0)
        if not number:
            continue
        message = (
            "CI verified that every leg excluded in this issue shipped "
            f"in the later published release `{release_tag}`. "
            "Closing it as resolved."
            + "\n"
            + _evidence_block(
                "excluded-legs-published", basis, run_url=run_url
            )
        )
        try:
            subprocess.run(
                ["gh", "issue", "close", str(number),
                 "--reason", "completed", "--comment", message],
                check=True,
            )
        except (subprocess.CalledProcessError, OSError) as error:
            print(f"Warning: could not close issue #{number}: {error}")
            continue
        closed += 1
        print(f"Closed resolved excluded-legs issue #{number}: {title}")
    return closed


def close_resolved(
    root: Path,
    run_url: str,
    exclusions_file: Path | None = None,
    *,
    published: bool | None = None,
    release_tag: str = "",
) -> int:
    if published is None:
        published = os.environ.get("RELEASE_PUBLISHED", "").strip().lower() in (
            "true",
            "1",
            "yes",
        )
    tag = release_tag or os.environ.get("RELEASE_TAG", "").strip()
    excluded_closed = 0
    if published and tag:
        # A7: excluded-legs issues close on published-asset evidence,
        # independent of this run's build reports.
        excluded_closed = _close_excluded_legs_issues(run_url, release_tag=tag)
    successful = [report for report in _load_reports(root) if _build_succeeded(report)]
    if not successful:
        print("No successful app/source reports; no report-based issues "
              "will be closed.")
        return excluded_closed
    exclusions, recorded_tag = _load_exclusions(
        root, exclusions_file, expected_tag=release_tag
    )
    closed = _close_for_reports(
        successful,
        run_url,
        exclusions=exclusions,
        release_tag=release_tag or recorded_tag,
        published=published,
    )
    if published:
        closed += _close_scan_failure_issue(
            run_url, len(successful),
            release_tag=release_tag or recorded_tag,
        )
    return excluded_closed + closed + _close_deconfigured(run_url)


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


def sync_source_health_issue(
    failures: list[dict],
    run_url: str = "",
    *,
    resolved_count: int | None = None,
    invalid_source_files: list[str] | None = None,
) -> int:
    """Open/update/close the patch-source health issue (P-11).

    While sources are failing the health issue is filed/updated either
    way.  The return code decides whether the slot itself fails:

    - 0 (degraded, recorded exclusion): at least one source resolved
      and no source file is invalid.  One dead upstream must not fail
      the whole 23:00 slot -- a failed external claimant lets the
      delayed backup schedule re-run the entire heavy check, and the
      health issue already carries the alert until recovery.
    - 1: no source resolved at all (detection effectively did not
      happen, so the backup schedule must retry), an invalid source
      file (our own configuration bug), or unknown context
      (``resolved_count is None`` keeps the old fail-closed default).
    - 2: the issue state itself could not be read or written --
      never green by accident.
    """
    try:
        result = subprocess.run(
            [
                "gh", "issue", "list",
                "--state", "open",
                "--limit", "5000",
                "--json", "number,title",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        issues = json.loads(result.stdout or "[]")
    except (subprocess.CalledProcessError, OSError, ValueError) as error:
        print(f"::error::Could not list issues for source health sync: {error}")
        return 2
    existing = next(
        (
            issue
            for issue in issues
            if isinstance(issue, dict)
            and str(issue.get("title") or "") == SOURCE_HEALTH_ISSUE_TITLE
        ),
        None,
    )

    if failures:
        lines = [
            "The patch source update check could not resolve these "
            "sources, so updates from them are not being detected:",
            "",
        ]
        lines += [
            f"- **{failure.get('source')}**: {failure.get('reason')}"
            for failure in failures
            if isinstance(failure, dict)
        ]
        lines += [
            "",
            "Detected updates from other sources are still dispatched. "
            "This issue updates while failures continue and closes "
            "automatically once every source resolves again.",
        ]
        if run_url:
            lines += ["", f"Workflow run: {run_url}"]
        body = "\n".join(lines)
        try:
            if existing:
                subprocess.run(
                    [
                        "gh", "issue", "comment", str(existing["number"]),
                        "--body", body,
                    ],
                    check=True,
                )
                print(f"Updated source health issue #{existing['number']}.")
            else:
                # Same label guard as operations.yml: a labeled create
                # against a missing label would lose the report.
                subprocess.run(
                    [
                        "gh", "label", "create", "bug",
                        "--color", "d73a4a",
                        "--description", "Automated failure reports",
                        "--force",
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                try:
                    subprocess.run(
                        [
                            "gh", "issue", "create",
                            "--title", SOURCE_HEALTH_ISSUE_TITLE,
                            "--body", body,
                            "--label", "bug",
                        ],
                        check=True,
                    )
                except (subprocess.CalledProcessError, OSError):
                    subprocess.run(
                        [
                            "gh", "issue", "create",
                            "--title", SOURCE_HEALTH_ISSUE_TITLE,
                            "--body", body,
                        ],
                        check=True,
                    )
                print("Opened source health issue.")
        except (subprocess.CalledProcessError, OSError) as error:
            print(f"::error::Could not report source health failure: {error}")
            return 2
        if resolved_count and not invalid_source_files:
            names = ", ".join(
                str(failure.get("source"))
                for failure in failures
                if isinstance(failure, dict)
            )
            print(
                f"::warning::Patch source(s) unreachable ({names}); "
                f"{resolved_count} source(s) resolved and dispatched. "
                "Recorded as an exclusion via the source health issue; "
                "the slot itself does not fail."
            )
            return 0
        return 1

    if existing:
        message = (
            "Every patch source resolved successfully again. "
            "Closing this tracking issue as resolved."
        )
        message += "\n" + _evidence_block(
            "source-health-recovered",
            "check_upstream_sources.py reported no failed sources",
            run_url=run_url,
        )
        try:
            subprocess.run(
                [
                    "gh", "issue", "close", str(existing["number"]),
                    "--reason", "completed",
                    "--comment", message,
                ],
                check=True,
            )
        except (subprocess.CalledProcessError, OSError) as error:
            print(f"::error::Could not close source health issue: {error}")
            return 2
        print(f"Closed recovered source health issue #{existing['number']}.")
    return 0


def _source_failures_from_env() -> list[dict]:
    raw = os.environ.get("SOURCE_FAILURES", "").strip()
    if raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        print("::error::SOURCE_FAILURES is not a JSON list; treating as failure.")
        return [{"source": "(unknown)", "reason": "unparseable SOURCE_FAILURES"}]
    names = [
        name.strip()
        for name in os.environ.get("FAILED_SOURCES", "").split(",")
        if name.strip()
    ]
    return [{"source": name, "reason": "source check failed"} for name in names]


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
    parser.add_argument(
        "--published",
        action="store_true",
        help="This run published its release (create-release "
        "published=true). Required to close VirusTotal exclusion "
        "issues; defaults to the RELEASE_PUBLISHED environment "
        "variable.",
    )
    parser.add_argument(
        "--release-tag",
        default=os.environ.get("RELEASE_TAG", ""),
        help="Tag this run published; the exclusions file must "
        "belong to it.",
    )
    parser.add_argument(
        "--sync-source-health",
        action="store_true",
        help="Sync the patch-source health issue from SOURCE_FAILURES "
        "(JSON) or FAILED_SOURCES (comma list). Exits 1 while failing "
        "with no source resolved or an invalid source file; a partial "
        "failure with SOURCE_RESOLVED_COUNT > 0 is alerted via the "
        "issue without failing the slot.",
    )
    args = parser.parse_args()
    if args.sync_source_health:
        resolved_raw = os.environ.get("SOURCE_RESOLVED_COUNT", "").strip()
        try:
            resolved_count = int(resolved_raw) if resolved_raw else None
        except ValueError:
            resolved_count = None
        invalid_raw = os.environ.get("INVALID_SOURCE_FILES", "").strip()
        try:
            invalid_parsed = json.loads(invalid_raw) if invalid_raw else []
        except json.JSONDecodeError:
            invalid_parsed = ["(unparseable INVALID_SOURCE_FILES)"]
        invalid_files = (
            [str(item) for item in invalid_parsed]
            if isinstance(invalid_parsed, list)
            else ["(unparseable INVALID_SOURCE_FILES)"]
        )
        return sync_source_health_issue(
            _source_failures_from_env(),
            args.run_url,
            resolved_count=resolved_count,
            invalid_source_files=invalid_files,
        )
    if args.probe_run:
        close_probe(args.run_url)
    else:
        close_resolved(
            args.directory,
            args.run_url,
            args.exclusions_file,
            published=True if args.published else None,
            release_tag=args.release_tag,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
