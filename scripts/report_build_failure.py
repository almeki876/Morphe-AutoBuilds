"""Create or update one GitHub issue per failing app and phase."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

DRY_RUN = False


def _load_redact_secrets():
    """Load src/redaction.py by path (this script deliberately does not
    import the src package -- see _configured_package)."""
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "src" / "redaction.py"
    spec = importlib.util.spec_from_file_location("_morphe_redaction", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.redact_secrets


redact_secrets = _load_redact_secrets()


def _load_write_text_atomic():
    """Load src/atomic_write.py by path (R7-B-10).

    Same by-path pattern as _load_redact_secrets above: this script
    deliberately does not import the ``src`` package.
    """
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "src" / "atomic_write.py"
    spec = importlib.util.spec_from_file_location("_morphe_atomic_write", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.write_text_atomic


write_text_atomic = _load_write_text_atomic()
# Title of the generic workflow-failure issue (shared with the
# handle-build-failure fallback in build.yml, which dedups on this
# exact title — the two paths comment on one issue, never a second).
SCAN_FAILURE_TITLE = "Automated APK build workflow failed"

# The shared failure taxonomy (W2-65): the category codes produced by
# src/__main__.py's BuildFailure, plus UNKNOWN for payloads recorded
# before codes existed or carrying an unrecognized value.
KNOWN_ERROR_CODES = frozenset({
    "APK_DOWNLOAD_FAILED",
    "APK_VALIDATION_FAILED",
    "PATCH_APPLY_FAILED",
    "REQUIRED_PATCH_FAILED",
    "APK_TOO_LARGE",
    "UNKNOWN",
})


def _error_code(status: dict[str, str], report: dict) -> str:
    """Machine-readable failure code for a status/report pair.

    Prefers the code recorded in the status payload (written by the
    record_*_status scripts from the build report), then the build
    report itself; anything missing or unrecognized is UNKNOWN.
    """
    for value in (
        status.get("category"),
        report.get("error_category"),
        report.get("category"),
    ):
        code = str(value or "").strip().upper()
        if code in KNOWN_ERROR_CODES:
            return code
    return "UNKNOWN"
CONFIG_SOURCE_PRIORITY = (
    "apkmirror",
    "apkpure",
    "uptodown",
    "aptoide",
    "github",
)


VERSION_PATTERNS = (
    re.compile(r"compatible version\s+([^\s]+)", re.IGNORECASE),
    re.compile(r"(?:version|v)[=:\s]+([0-9][^\s,)]*)", re.IGNORECASE),
)

# Anddea currently keeps these as separate formal patch/option owners in
# patches-list.json, while the CLI reports their successful application under
# aggregate names. These aliases are deliberately scoped to the exact app and
# source observed in workflow run 32552728764; do not apply fuzzy matching to
# unrelated patch sources.
_FEATURE_APPLIED_ALIASES: dict[tuple[str, str], dict[str, str]] = {
    ("youtube", "revanced-anddea"): {
        "Custom branding icon for YouTube": "Custom branding for YouTube",
        "Custom branding name for YouTube": "Custom branding for YouTube",
        "Custom header for YouTube": "Custom branding for YouTube",
    },
    ("youtube-music", "revanced-anddea"): {
        "Custom branding icon for YouTube Music": "Custom branding for YouTube Music",
        "Custom branding name for YouTube Music": "Custom branding for YouTube Music",
        "Custom header for YouTube Music": "Custom branding for YouTube Music",
        "Dark theme": "Theme",
    },
}

# These outcomes are intentionally preserved in Release Details as evidence,
# but they are not actionable feature failures.  When requested_patches metadata
# is available, unsupported/failed outcomes are actionable only for explicit
# repository-owned requested/required patches; upstream defaults are normal.
_REPORT_ONLY_FEATURE_PREFIXES = (
    "[runtime-skipped]",
    "[runtime-skipped-default]",
)

_OPEN_ISSUES_CACHE: list[dict] | None = None


def _report_only_feature_outcome(item: dict) -> bool:
    reason = str(item.get("reason") or "").strip().casefold()
    return any(reason.startswith(prefix) for prefix in _REPORT_ONLY_FEATURE_PREFIXES)


def _feature_failures(report: dict) -> list[dict]:
    """Return genuine feature failures after exact, evidence-backed aliases.

    The build report intentionally preserves the CLI's raw applied names. This
    normalization exists only for issue lifecycle decisions, where treating a
    formally named option patch as missing after its aggregate patch was
    reported as applied would create a false tracking issue. Runtime-only
    skips remain in the report for Release Details but are report-only here.
    """
    requested_values = report.get("requested_patches")
    requested: set[str] | None = None
    if isinstance(requested_values, list):
        requested = {
            str(name).strip()
            for name in requested_values
            if str(name).strip()
        }
        required_values = report.get("required_patches") or []
        if isinstance(required_values, list):
            requested.update(
                str(name).strip()
                for name in required_values
                if str(name).strip()
            )

    failures = [
        item for item in (report.get("feature_failures") or [])
        if (
            isinstance(item, dict)
            and not _report_only_feature_outcome(item)
            and (
                requested is None
                or str(item.get("name") or "").strip() in requested
            )
        )
    ]
    if not failures:
        return []

    key = (str(report.get("app_name") or ""), str(report.get("source") or ""))
    aliases = _FEATURE_APPLIED_ALIASES.get(key, {})
    if not aliases:
        return failures

    applied = {str(name) for name in (report.get("applied_patches") or [])}
    genuine: list[dict] = []
    for failure in failures:
        requested = str(failure.get("name") or "")
        aggregate = aliases.get(requested)
        if not aggregate or aggregate not in applied:
            genuine.append(failure)
    return genuine


def _feature_applied(report: dict, feature_name: str) -> bool:
    """True when the report positively shows the feature was applied.

    Used for cause-aware lifecycle decisions (W2-70/C9-08 A2): a
    feature is resolved only when this run's build actually applied
    it — absence from the failure list alone proves nothing, since
    the feature may have been dropped or renamed upstream.  The
    alias map resolves formally named features whose application
    the CLI reports under an aggregate name.
    """
    applied = {
        str(name).strip()
        for name in (report.get("applied_patches") or [])
        if str(name).strip()
    }
    if feature_name in applied:
        return True
    key = (str(report.get("app_name") or ""), str(report.get("source") or ""))
    aggregate = _FEATURE_APPLIED_ALIASES.get(key, {}).get(feature_name)
    return bool(aggregate and aggregate in applied)


def _configured_package(app_name: str) -> str | None:
    """Return the package ID from the app configs without importing src."""
    config_paths = [
        Path("apps") / provider / f"{app_name}.json"
        for provider in CONFIG_SOURCE_PRIORITY
    ]
    config_paths.extend(
        path
        for path in sorted(Path("apps").rglob("*.json"))
        if path not in config_paths and path.stem == app_name
    )

    found: list[tuple[Path, str]] = []
    for config_path in config_paths:
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(config, dict):
            continue
        package = config.get("package") or config.get("package_id")
        if package:
            found.append((config_path, str(package)))

    packages = {package for _, package in found}
    if len(packages) > 1:
        details = ", ".join(f"{path}={package}" for path, package in found)
        raise ValueError(f"conflicting package IDs for {app_name}: {details}")
    return found[0][1] if found else None


def _head_tail(text: str, limit: int = 16000) -> str:
    """Keep both ends of a long text; a tail-only cut drops the first failure."""
    if len(text) <= limit:
        return text
    half = limit // 2
    return (
        text[:half].rstrip()
        + "\n\u2026 [middle of the log omitted] \u2026\n"
        + text[-half:].lstrip()
    )


def _read_status(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    text = path.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        if not line.strip():
            break  # key=value header ends at the first blank line
        if "<<EOF" in line:
            # Everything past the first heredoc marker is free-form
            # log text, not key=value fields (R7-B-08: a log tail
            # containing "status=success"/"app=wrongapp" used to
            # overwrite the real header last-wins).  This matches the
            # other three status readers (save_successful_state,
            # draft_release, prepare_release_assets — AO-SCR-05).
            break
        if "=" in line and not line.startswith(
            ("traceback_or_error_tail", "error_lines")
        ):
            key, value = line.split("=", 1)
            values[key] = value
    marker = "traceback_or_error_tail<<EOF"
    if marker in text:
        captured = text.split(marker, 1)[1].split("\nEOF", 1)[0].strip()
        values["log"] = captured or _head_tail(text).strip()
    else:
        values["log"] = _head_tail(text).strip()
    error_marker = "error_lines<<EOF"
    if error_marker in text:
        captured_errors = (
            text.split(error_marker, 1)[1].split("\nEOF", 1)[0].strip()
        )
        if captured_errors:
            values["error_lines"] = captured_errors
    # Audit AC-04: log excerpts are copied into public issue bodies,
    # where GitHub's log masking does not apply.  Mask credential
    # shapes at this single choke point so titles and bodies built
    # from the status are safe; _publish redacts once more as a
    # belt-and-braces measure for report-derived fields.
    values["log"] = redact_secrets(values.get("log", ""))
    if "error_lines" in values:
        values["error_lines"] = redact_secrets(values["error_lines"])
    return values


def _report(report_root: Path, app: str, source: str) -> dict:
    report = report_root / f"{app}-{source}.json"
    try:
        value = json.loads(report.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError) as error:
        print(f"report_build_failure: unreadable build report {report}: {error}", file=sys.stderr)
        return {}


def _patch_source_url(source: str) -> str:
    config_path = Path("sources") / f"{source}.json"
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "unknown"
    if isinstance(config, dict) and config.get("bundle_url"):
        return str(config["bundle_url"])
    if isinstance(config, list):
        for item in config:
            if isinstance(item, dict) and item.get("user") and item.get("repo"):
                return f"https://github.com/{item['user']}/{item['repo']}"
    return "unknown"


def _version(status: dict[str, str], report_root: Path, app: str, source: str) -> str:
    # The download status file records the attempted version as a
    # structured field; prefer it over regexing the log.
    recorded = str(status.get("version") or "").strip()
    if recorded:
        return recorded
    value = _report(report_root, app, source).get("version")
    if value:
        return str(value)
    for pattern in VERSION_PATTERNS:
        match = pattern.search(status.get("log", ""))
        if match:
            return match.group(1)
    return "unknown"


def _hypothesis(log: str, phase: str) -> str:
    """Diagnose from the diagnostic text only (error summary, error lines,
    final exception lines) — never from the whole log, where an unrelated
    403/429 warning would otherwise be misread as the cause. When several
    specific signatures match at once, do not assert a single cause."""
    lowered = log.casefold()
    specific: list[tuple[str, str]] = []
    if "missing required entry" in lowered or "libisvideoengine.so" in lowered:
        specific.append((
            "incomplete APK",
            "The downloaded APK is incomplete for this patch: a required native "
            "library is absent. Use a merged universal APK containing the reported entry.",
        ))
    if "403" in lowered or "429" in lowered or "bot protection" in lowered:
        specific.append((
            "rate limiting / bot protection",
            "APK provider rate limiting or bot protection prevented the download.",
        ))
    if "404" in lowered or "no download link" in lowered:
        specific.append((
            "missing asset",
            "The provider or upstream release may have removed or renamed the requested asset.",
        ))
    if "fingerprint mismatch" in lowered or "failed to match the fingerprint" in lowered:
        specific.append((
            "fingerprint mismatch",
            "Patch fingerprint mismatch detected. Possible causes include an "
            "unsupported upstream patch, wrong APK variant or versionCode, an "
            "incomplete split bundle, or APK preparation failure.",
        ))
    if "apksigner" in lowered or "signing" in lowered:
        specific.append((
            "signing",
            "APK signing or keystore/tool compatibility failed.",
        ))
    if len(specific) > 1:
        names = ", ".join(name for name, _ in specific)
        return (
            f"Multiple failure signatures were detected ({names}); no single "
            "cause is asserted automatically. Inspect the error lines and the "
            "raw log excerpt to determine which one applies."
        )
    if specific:
        return specific[0][1]
    if phase.casefold() in {"patch", "build"} and "patch" in lowered:
        return (
            "The patch bundle and APK may be incompatible, or the APK may be "
            "the wrong variant or incomplete split bundle; inspect preparation "
            "metadata before assigning the cause to upstream."
        )
    return "The failure needs inspection of the attached raw log excerpt."


def _open_issues() -> list[dict]:
    global _OPEN_ISSUES_CACHE
    if _OPEN_ISSUES_CACHE is None:
        try:
            result = subprocess.run(
                [
                    "gh", "issue", "list", "--state", "open", "--limit", "5000",
                    "--json", "number,title,body",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            value = json.loads(result.stdout or "[]")
            if not isinstance(value, list):
                raise ValueError("gh issue list returned an unexpected JSON value")
            _OPEN_ISSUES_CACHE = [item for item in value if isinstance(item, dict)]
        except (subprocess.CalledProcessError, OSError, ValueError) as error:
            # One gh failure must not take down reporting for every app:
            # degrade to an empty snapshot (issues may be duplicated, but
            # no failure goes unreported).
            details = ""
            if isinstance(error, subprocess.CalledProcessError):
                details = (error.stderr or error.stdout or "").strip()
            print(
                "Warning: could not list open issues; continuing without "
                f"the open-issue snapshot: {details or error}",
                file=sys.stderr,
            )
            _OPEN_ISSUES_CACHE = []
    return _OPEN_ISSUES_CACHE


def _issue_number(title: str) -> str | None:
    for item in _open_issues():
        if item.get("title") == title:
            return str(item["number"])
    return None


def _find_build_failure_issue(
    app: str, source_name: str, phase: str
) -> str | None:
    """Find the open build-failure issue for (app, source, phase).

    Matching on the exact title breaks whenever the failure summary wording
    shifts slightly, which used to spawn a duplicate issue per run. The key
    is the same target identity _same_target already uses for closures.
    """
    for item in _open_issues():
        title = str(item.get("title") or "")
        if not title.startswith("[Build Failure]"):
            continue
        body = str(item.get("body") or "")
        if _same_target(body, app, source_name) and (
            f"- **Phase:** `{phase}`" in body
        ):
            return str(item["number"])
    return None


_FEATURE_NAME_RE = re.compile(
    r"^- \*\*Failed patch feature:\*\* `(.+?)`$", re.MULTILINE
)


def _find_feature_issue(
    app: str, source_name: str, patch_name: str
) -> str | None:
    """Find the open feature-failure issue for (app, source, feature).

    W2-69/C9-07 F2: feature dedup used to be an exact-title match,
    and the title embedded the APK version, so every version bump
    filed a duplicate.  Match on the structured body identity
    instead (the same key the build-failure finder uses, plus the
    feature name), which also adopts legacy versioned titles: the
    recurrence path rewrites the title to the canonical
    version-less form.
    """
    for item in _open_issues():
        title = str(item.get("title") or "")
        if not title.startswith("[Feature Failure]"):
            continue
        body = str(item.get("body") or "")
        if not _same_target(body, app, source_name):
            continue
        match = _FEATURE_NAME_RE.search(body)
        feature = match.group(1).strip() if match else ""
        if not feature and " - " in title:
            feature = title.rsplit(" - ", 1)[-1].strip()
        if feature == patch_name:
            return str(item["number"])
    return None


def _failure_summary(log: str, report: dict | None = None) -> str:
    # The build report's structured error summary is authoritative: it is
    # written by the build itself, while the status log tail is a truncated
    # excerpt where the real error line may be missing entirely.
    if report:
        structured = str(report.get("error_summary") or "").strip()
        if structured:
            return re.sub(r"\s+", " ", structured)[:100]
    patterns = (
        r"(?:FAILED|ERROR|FATAL):\s*(.+)",
        # Morphe CLI failures arrive as java.util.logging SEVERE lines;
        # this must precede the generic Exception pattern so the whole
        # SEVERE payload (not just the text after "Exception:") is kept.
        r"SEVERE:\s*(.+)",
        r"(?:Error|Exception):\s*(.+)",
        # The download scripts log through "%(levelname)s %(message)s",
        # so their final failure line is "ERROR <msg>" with no colon.
        r"^(?:ERROR|FATAL)\s+(.+)",
    )
    for pattern in patterns:
        match = re.search(pattern, log, re.IGNORECASE | re.MULTILINE)
        if match:
            summary = re.sub(r"\s+", " ", match.group(1)).strip()
            if summary:
                return summary[:100]
    return "unspecified error"


def _providers_tried(status: dict[str, str], report: dict) -> str:
    """Provider names the download chain actually attempted (E7-O2).

    ``download_apks.py`` aggregates the per-provider outcomes into
    its final error as ``Provider errors: <platform>: <reason>; …``
    (and ``Identity errors: <platform>: <reason>; …`` for providers
    that delivered mislabeled bytes); that line survives in the
    status payload's ``error_summary`` and in the log tail.  Only
    names from those markers are reported — anything else would be
    invented.  No marker means the attempts were not recorded.
    """
    text = "\n".join(
        part
        for part in (
            str(status.get("error_summary") or ""),
            str(status.get("log") or ""),
            str(report.get("error_summary") or ""),
        )
        if part
    )
    providers: list[str] = []
    for segment in re.findall(
        r"(?:Provider|Identity) errors:\s*([^\n]*?)"
        r"(?=\n?(?:Provider|Identity) errors:|\n|$)",
        text,
    ):
        for entry in segment.split(";"):
            name = entry.split(":", 1)[0].strip()
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", name):
                if name not in providers:
                    providers.append(name)
    return ", ".join(providers) if providers else "not recorded"


_RUN_ID_RE = re.compile(r"/actions/runs/(\d+)")
# One jobs listing per run id: the reporter files one issue per
# failing leg of the same run, and the listing is identical for all
# of them.  Only successful listings are cached; a failed lookup
# falls back to the run URL and retries on the next leg.
_JOBS_CACHE: dict[str, list[tuple[str, str]]] = {}


def _resolve_job_url(status: dict[str, str], phase: str, source_name: str) -> str:
    """Job-level link for this leg, or the run URL as fallback (E7-O2).

    Resolves via ``gh api repos/{repo}/actions/runs/{run_id}/jobs``
    matching the leg job name (``Download {app} with {source_name}``
    for the Download phase, ``Build {app} with {source_name}``
    otherwise — the names build.yml gives the matrix jobs).  On ANY
    failure (no ``gh``, no match, dry-run, no run id) the run URL is
    returned: the reporter must never fail over a link.
    """
    run_url = str(status.get("run") or "").strip()
    if DRY_RUN:
        return run_url or "unknown"
    match = _RUN_ID_RE.search(run_url)
    repository = (
        os.environ.get("GITHUB_REPOSITORY", "").strip()
        or os.environ.get("GH_REPO", "").strip()
    )
    if not match or not repository:
        return run_url or "unknown"
    run_id = match.group(1)
    app = str(status.get("app") or "")
    if str(phase).casefold() == "download":
        job_name = f"Download {app} with {source_name}"
    else:
        job_name = f"Build {app} with {source_name}"
    try:
        if run_id not in _JOBS_CACHE:
            result = subprocess.run(
                [
                    "gh", "api", "--paginate",
                    f"repos/{repository}/actions/runs/{run_id}/jobs"
                    "?per_page=100",
                    "--jq", r'.jobs[] | "\(.name)\t\(.html_url)"',
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            )
            jobs: list[tuple[str, str]] = []
            for line in (result.stdout or "").splitlines():
                if "\t" not in line:
                    continue
                name, url = line.split("\t", 1)
                if name and url:
                    jobs.append((name, url))
            _JOBS_CACHE[run_id] = jobs
        for name, url in _JOBS_CACHE[run_id]:
            if name == job_name:
                return url
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
        details = ""
        if isinstance(error, subprocess.CalledProcessError):
            details = (error.stderr or error.stdout or "").strip()
        print(
            "Warning: could not resolve the job-level link; "
            f"falling back to the run URL: {details or error}",
            file=sys.stderr,
        )
    return run_url or "unknown"


def _same_target(body: str, app: str, source_name: str) -> bool:
    return (
        f"- **App:** `{app}`" in body
        and f"- **Patch source:** `{source_name}`" in body
    )


def _publish(
    title: str,
    body: str,
    existing_number: str | None = None,
    label: str | None = None,
) -> None:
    # Audit AC-04: nothing leaves for a public issue unredacted.
    title = redact_secrets(title)
    body = redact_secrets(body)
    if DRY_RUN:
        print(f"\n--- DRY RUN: {title} ---\n{body}\n--- END DRY RUN ---")
        return
    body_path = Path("build-failure-issue.md")
    write_text_atomic(body_path, body)
    existing = existing_number or _issue_number(title)
    if existing:
        # W2-69/C9-07 F1: a recurrence used to be a comment only, so
        # the title and body kept the FIRST occurrence's version,
        # hypothesis, excerpt, and timestamp forever.  Refresh the
        # title and body in place with the latest occurrence, then
        # comment so watchers are notified of the recurrence.
        subprocess.run(
            [
                "gh", "issue", "edit", existing,
                "--title", title, "--body-file", str(body_path),
            ],
            check=True,
        )
        subprocess.run(
            [
                "gh", "issue", "comment", existing,
                "--body",
                "This failure recurred; the issue title and body "
                "have been refreshed with the latest occurrence.",
            ],
            check=True,
        )
        print(f"Updated existing issue #{existing}: {title}")
        return
    if label:
        # The "bug" label is created nowhere else in this repo, and gh
        # refuses to file an issue against a label that does not exist
        # (A2-F03) — create it best-effort, and if the labeled create
        # still fails, fall back to filing without a label: a filed
        # unlabeled issue beats a lost report.  Mirrors the
        # handle-build-failure shell in build.yml.
        subprocess.run(
            [
                "gh", "label", "create", label, "--color", "d73a4a",
                "--description", "Automated failure reports", "--force",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        try:
            result = subprocess.run(
                [
                    "gh", "issue", "create", "--title", title,
                    "--body-file", str(body_path), "--label", label,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
        except subprocess.CalledProcessError as error:
            details = (error.stderr or error.stdout or str(error)).strip()
            print(
                f"Warning: creating the failure issue with label '{label}' "
                f"failed ({details}); retrying without a label.",
                file=sys.stderr,
            )
            result = subprocess.run(
                ["gh", "issue", "create", "--title", title, "--body-file", str(body_path)],
                check=True,
                capture_output=True,
                text=True,
            )
    else:
        result = subprocess.run(
            ["gh", "issue", "create", "--title", title, "--body-file", str(body_path)],
            check=True,
            capture_output=True,
            text=True,
        )
    match = re.search(r"/issues/(\d+)\s*$", result.stdout.strip())
    if match:
        _open_issues().append(
            {"number": int(match.group(1)), "title": title, "body": body}
        )
    else:
        global _OPEN_ISSUES_CACHE
        _OPEN_ISSUES_CACHE = None
    print(f"Created issue: {title}")


def _feature_body(
    report: dict,
    status: dict[str, str],
    patch: dict,
) -> str:
    app = str(report.get("app_name") or status.get("app"))
    source = str(report.get("source_name") or status.get("source"))
    version = report.get("version") or _version(
        status, Path("."), app, str(report.get("source") or status.get("source"))
    )
    log = _head_tail(status.get("log", "No raw log excerpt was captured."))
    options = [
        f"- `{item.get('patch')}`: `{item.get('key')}={item.get('value')}`"
        for item in report.get("requested_options", [])
        if isinstance(item, dict)
    ]
    options_text = "\n".join(options) or "- None recorded"
    return f"""# Feature patch failure

- **App:** `{app}`
- **Package:** `{_configured_package(app) or 'unknown'}`
- **Patch source:** `{source}`
- **Failed patch feature:** `{patch.get('name', 'unknown')}`
- **APK version:** `{version}`
- **Workflow run:** {status.get('run', 'unknown')}

## Required follow-up

This patch was temporarily disabled or could not be selected so the build could complete, but it is intended to be applied. This is a feature failure, not a permanent waiver. Restore the patch after the upstream patch or APK compatibility problem is fixed.

## Reason

{patch.get('reason', 'The requested patch was not applied.')}

## Requested patch options

{options_text}

## Raw build log

```text
{log}
```
"""


def _close_related(prefix: str, app: str, source_name: str, message: str) -> None:
    if DRY_RUN:
        return
    try:
        issues = _open_issues()
    except subprocess.CalledProcessError as error:
        details = (error.stderr or error.stdout or str(error)).strip()
        print(
            f"Warning: could not list open issues for {prefix} {app}; "
            f"skipping automatic issue closure: {details}",
            file=sys.stderr,
        )
        return
    for issue in list(issues):
        number = str(issue.get("number"))
        title = str(issue.get("title") or "")
        if not title.startswith(prefix) or not _same_target(
            str(issue.get("body") or ""), app, source_name
        ):
            continue
        subprocess.run(
            ["gh", "issue", "close", number, "--comment", message],
            check=True,
        )
        issues.remove(issue)
        print(f"Closed issue #{number}: {title}")


def _manage_feature_lifecycle(
    report: dict,
    status: dict[str, str],
) -> None:
    app = str(report.get("app_name") or status.get("app"))
    source_name = str(report.get("source_name") or status.get("source"))
    failures = _feature_failures(report)
    if failures:
        for patch in failures:
            patch_name = str(patch.get("name") or "unknown")
            source = str(report.get("source_name") or status.get("source"))
            # W2-69/C9-07 F2: the version is deliberately NOT in
            # the title — it made every version bump a duplicate.
            # The version lives in the body, which the recurrence
            # path refreshes (F1).
            title = f"[Feature Failure] {app} - {source} - {patch_name}"
            _publish(
                title,
                _feature_body(report, status, patch),
                existing_number=_find_feature_issue(app, source, patch_name),
            )
        return

    # A report produced before alias normalization can carry fully_applied=false
    # solely because of one of the aggregate-name cases above. If the build
    # itself succeeded and there are no genuine feature/patch failures, treat
    # the tracking lifecycle as fully applied and close stale false positives.
    tracking_fully_applied = (
        report.get("status") == "success"
        and not failures
        and not (report.get("failed_patches") or [])
    )
    if report.get("fully_applied") is True or tracking_fully_applied:
        message = (
            f"CI verified that all requested patches are applied for {app} "
            f"with source {source_name}. Closing this resolved tracking issue."
        )
        _close_related("[Feature Failure]", app, source_name, message)
    if report.get("fully_applied") is True:
        # W2-70/C9-08 A3: this reporter-side path used to close
        # [Build Failure] issues on the same signal as feature
        # issues.  fully_applied is the strict signal (build success
        # with no failed patches and no feature failures); anything
        # weaker is left for the dedicated closer, which evaluates
        # build reports against its own success criteria.
        message = (
            f"CI verified that all requested patches are applied for {app} "
            f"with source {source_name}. Closing this resolved tracking issue."
        )
        _close_related("[Build Failure]", app, source_name, message)


def _partial_patch_body(report: dict, status: dict[str, str]) -> str:
    app = str(report.get("app_name") or status.get("app") or "unknown")
    package = _configured_package(app) or "unknown"
    source = str(report.get("source") or status.get("source") or "unknown")
    source_url = str(report.get("patch_source_url") or _patch_source_url(source))
    failed = [str(item) for item in report.get("failed_patches", []) if str(item).strip()]
    failed_lines = "\n".join(f"  - `{name}`" for name in failed)
    return f"""## 概要
ビルドとリリースは完了しましたが、パッチ適用時に以下のパッチが指紋不一致等の理由でスキップされました。上流のパッチソース（リポジトリ）の対応状況を確認してください。

- **対象アプリ**: {app} ({package})
- **パッチソース**: {source_url}
- **適用に失敗したパッチ**:
{failed_lines}

※このIssueは自動的に作成されました。
"""


def _manage_partial_patch_failures(report_root: Path) -> int:
    statuses = {
        (status.get("app"), status.get("source")): status
        for path in report_root.rglob("*.txt")
        for status in [_read_status(path)]
    }
    created = 0
    for path in sorted(report_root.glob("*.json")):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(report, dict) or report.get("status") != "success":
            continue
        failed = report.get("failed_patches") or []
        if not failed:
            continue
        app = str(report.get("app_name") or "unknown")
        source_name = str(report.get("source_name") or report.get("source") or "unknown")
        title = f"[Partial Patch Failure] {app} ({source_name}) - 一部パッチ適用失敗"
        _publish(title, _partial_patch_body(report, statuses.get((report.get("app_name"), report.get("source")), {})))
        created += 1
    return created


def _body(status: dict[str, str], report_root: Path, commit_sha: str | None = None) -> str:
    app = status["app"]
    source = status["source"]
    phase = status.get("phase", "Build")
    package = _configured_package(app) or "unknown"
    version = _version(status, report_root, app, source)
    report = _report(report_root, app, source)
    source_name = status.get("source_name") or report.get("source_name") or source
    # E7-O2: structured diagnostic fields in the header — providers
    # tried (Download phase only; the download chain records them),
    # the job-level link (falls back to the run URL), and the commit
    # SHA the run built from.
    if str(phase).casefold() == "download":
        providers_tried = _providers_tried(status, report)
    else:
        providers_tried = "not applicable"
    job_url = _resolve_job_url(status, phase, str(source_name))
    sha = (commit_sha or os.environ.get("GITHUB_SHA") or "").strip() or "unknown"
    log = _head_tail(
        status.get("log", "No raw log excerpt was captured."), 12000
    )
    error_lines = status.get("error_lines", "")
    error_section = ""
    if error_lines:
        error_section = f"""
## Error lines

```text
{error_lines}
```
"""
    diagnostic_parts = [
        str(report.get("error_summary") or ""),
        error_lines,
        "\n".join(log.splitlines()[-20:]),
    ]
    # errors_by_arch is written by the build for every arch attempt; surface
    # it here so the per-arch reasons are read by someone (previously the
    # field was written but never consumed anywhere).
    arch_errors = report.get("errors_by_arch")
    if isinstance(arch_errors, dict):
        for arch_name, entry in sorted(arch_errors.items()):
            if isinstance(entry, dict) and entry.get("error_summary"):
                diagnostic_parts.append(
                    f"{arch_name}: {entry['error_summary']}"
                )
    diagnostic = "\n".join(part for part in diagnostic_parts if part)
    skipped = report.get("excluded_patches") or report.get("feature_failures") or []
    skipped_lines = []
    for item in skipped:
        if isinstance(item, dict):
            name = item.get("name", "unknown")
            reason = item.get("reason", "excluded by configuration or patch defaults")
            skipped_lines.append(f"- `{name}`: {reason}")
        else:
            skipped_lines.append(f"- `{item}`")
    skipped_text = "\n".join(skipped_lines) or "- None recorded"
    return f"""# Build failure report

- **App:** `{app}`
- **Package:** `{package}`
- **Patch source:** `{source_name}`
- **Phase:** `{phase}`
- **Error code:** `{_error_code(status, report)}`
- **Attempted APK version:** `{version}`
- **Occurred at (UTC):** `{datetime.now(timezone.utc).isoformat()}`
- **Workflow run:** {status.get('run', 'unknown')}
- **Providers tried:** {providers_tried}
- **Job:** {job_url}
- **Commit:** `{sha}`

## 概要

`{app}`（パッチソース: {source_name}）の {phase} フェーズでビルドが失敗しました。

- **対応が必要か:** 通常は不要です。次回の定期実行（2日に1回）で自動的に再試行されます。
- **次に起きること:** 再試行に成功すると、このIssueは自動的にクローズされます。失敗が続く場合は、重複して起票せずこのIssueが更新されます。
- **詳しく知りたい場合:** 原因の推定は下の「Hypothesis」、生ログは「Raw log excerpt」を参照してください。

## Hypothesis

{_hypothesis(diagnostic, phase)}
{error_section}
## Raw log excerpt

```text
{log}
```

## Skipped or excluded patches

{skipped_text}

This issue is updated instead of duplicated when the same app, source, and phase recur.
"""


def _failure_title(status: dict[str, str], report_root: Path) -> str:
    app = status["app"]
    source = status.get("source", "unknown")
    phase = status.get("phase", "Build")
    version = _version(status, report_root, app, source)
    report = _report(report_root, app, source)
    # A structured error_summary recorded in the status file beats any
    # summary regexed out of the truncated log excerpt.
    recorded = str(status.get("error_summary") or "").strip()
    if recorded:
        summary = re.sub(r"\s+", " ", recorded)[:100]
    else:
        summary = _failure_summary(status.get("log", ""), report)
    return f"[Build Failure] {app} - {source} - {phase} - v{version} - {summary}"


def _scan_failure_body(run_url: str) -> str:
    """Body for the generic failure issue when only the final VT scan failed.

    The per-app reporter exits 0 when every app built green, so without
    this mode a VirusTotal outage / missing key / scanner failure leaves
    a red run with no issue at all (AO2-WF-02).  The body says so
    explicitly: no per-app build failure was recorded for this run.
    """
    return f"""# Automated APK Build Failure Report

## 概要

各アプリのビルドは成功しましたが、最終APKのVirusTotalスキャンが失敗したため、リリースは公開されませんでした。

- **対応が必要か:** 通常は不要です。VirusTotal側の障害や一時的なエラーの場合は、次回の定期実行（2日に1回）で自動的に再試行されます。
- **次に起きること:** 再試行に成功すると、このIssueは自動的にクローズされます。

The final VirusTotal scan of the patched APKs failed, so the release was blocked even though no per-app build failure was recorded for this run.

- **Final VirusTotal Scan:** `failure`
- **Workflow Run:** {run_url or "unknown"}

## What failed

The `scan-final-apks` job failed (VirusTotal outage, missing `VIRUSTOTAL_API_KEY`, scanner error, or missing result files). The per-app builds themselves were green — this issue exists because the detailed per-app reporter has nothing to file when no app failed, and a red run with no issue would otherwise go unnoticed.

## Follow-up

Inspect the `scan-final-apks` job log for this run, then re-run the workflow once VirusTotal is reachable (or dispatch with `final_vt_scan=false` for emergency use only).

This issue is updated instead of duplicated when the scan fails again.
"""


def _report_scan_failure(scan_result: str, run_url: str) -> int:
    """File/update the generic failure issue for a scan-only failure.

    No-op (exit 0, no `gh` call) unless the final scan actually failed:
    `success` means the scan passed, `skipped`/`cancelled` mean it never
    ran (disabled via `final_vt_scan=false`, download-probe mode, or no
    final APKs to scan) — none of those is a scan failure to report.
    Filing is best-effort like the per-app path: a `gh` failure warns
    and exits 0, and the handle-build-failure fallback in build.yml
    remains the backstop for the red run.
    """
    result = (scan_result or "").strip().lower()
    if result != "failure":
        print(
            "Final VirusTotal scan result is "
            f"'{scan_result or 'unknown'}'; no scan-failure issue to file."
        )
        return 0
    try:
        _publish(SCAN_FAILURE_TITLE, _scan_failure_body(run_url), label="bug")
    except subprocess.CalledProcessError as error:
        details = (error.stderr or error.stdout or str(error)).strip()
        print(
            "Warning: could not file the scan-failure issue; the "
            f"handle-build-failure fallback covers this run: {details}",
            file=sys.stderr,
        )
    return 0


def main() -> int:
    global DRY_RUN
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, default=Path("failure-results"))
    parser.add_argument("--report-root", type=Path, default=Path("failure-results"))
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Render issue updates without calling GitHub CLI.",
    )
    parser.add_argument(
        "--partial-only",
        action="store_true",
        help="Report successful releases with silently failed patches only.",
    )
    parser.add_argument(
        "--scan-result",
        default=None,
        help="Result of the scan-final-apks job (success/failure/skipped/"
        "cancelled). When 'failure', files/updates the generic "
        "'Automated APK build workflow failed' issue even though no "
        "per-app build failed. Defaults to the FINAL_VT_RESULT "
        "environment variable.",
    )
    parser.add_argument(
        "--run-url",
        default=None,
        help="URL of this workflow run, included in the scan-failure "
        "issue. Defaults to the RUN_URL environment variable.",
    )
    parser.add_argument(
        "--commit-sha",
        default=None,
        help="Commit SHA the run built from, rendered in failure "
        "issue bodies. Defaults to the GITHUB_SHA environment "
        "variable (build.yml passes it explicitly).",
    )
    args = parser.parse_args()
    DRY_RUN = args.dry_run
    if args.partial_only:
        print(f"Processed {_manage_partial_patch_failures(args.directory)} partial patch failure(s).")
        return 0
    if args.scan_result is not None or "FINAL_VT_RESULT" in os.environ:
        scan_result = (
            args.scan_result
            if args.scan_result is not None
            else os.environ.get("FINAL_VT_RESULT", "")
        )
        run_url = (
            args.run_url
            if args.run_url is not None
            else os.environ.get("RUN_URL", "")
        )
        return _report_scan_failure(scan_result, run_url)
    statuses = sorted(args.directory.rglob("*.txt"))
    failures = []
    cancelled = 0
    for path in statuses:
        status = _read_status(path)
        if status.get("status") == "failure":
            failures.append(status)
        elif status.get("status") == "cancelled":
            # Cancelled phases are not failures, but they must not vanish
            # silently either: count them in the final summary.
            cancelled += 1
    for status in failures:
        try:
            title = _failure_title(status, args.report_root)
            report = _report(args.report_root, status["app"], status["source"])
            source_name = (
                status.get("source_name") or report.get("source_name") or status["source"]
            )
            existing = _find_build_failure_issue(
                status["app"], source_name, status.get("phase", "Build")
            )
            _publish(
                title,
                _body(status, args.report_root, args.commit_sha),
                existing,
            )
        except subprocess.CalledProcessError as error:
            details = (error.stderr or error.stdout or str(error)).strip()
            print(
                f"Warning: could not publish the failure issue for "
                f"{status.get('app')}; continuing with the remaining "
                f"apps: {details}",
                file=sys.stderr,
            )

    status_by_target = {
        (item.get("app"), item.get("source")): item
        for item in (_read_status(path) for path in statuses)
    }
    for path in sorted(args.report_root.glob("*.json")):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(report, dict) or "app_name" not in report:
            continue
        key = (report.get("app_name"), report.get("source"))
        _manage_feature_lifecycle(report, status_by_target.get(key, {}))
    print(
        f"Processed {len(failures)} failed app phase(s); "
        f"{cancelled} cancelled phase(s) were not reported."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
