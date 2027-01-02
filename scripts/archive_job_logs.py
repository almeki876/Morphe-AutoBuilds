"""Archive one build job's full logs to the long-lived evidence draft.

Implements the minimum of W2-66 / W2-67 / W2-71 (C9-03/C9-04/C9-09).

Full job logs (``download-primary.log``, ``download-japan.log``,
``build.log``, ...) previously existed only in the GitHub run record:
the per-run draft carries just an 80-line status tail, finalization
deletes those payloads, and a failed run's leftover draft is swept
after 24 h — against a 2-day cadence the evidence was gone before
the next run, and when the twitch job record itself 404'd its log
was unrecoverable.

``actions/upload-artifact`` is deliberately NOT used: the artifact
storage quota is exhausted (see draft_release.py's module docstring).
Release assets do not count toward that quota, and a DRAFT release
is visible only to collaborators, so the logs live on a dedicated
never-published draft, ``job-log-archive-v1`` — the same pattern as
the functional cache drafts.  Log bundles are pruned once they are
``RETENTION_DAYS`` old; structured per-leg build reports are
archived as a separate ``job-reports-…`` bundle and pruned once
they are ``REPORT_RETENTION_DAYS`` old (unknown-age assets are
never pruned).

The structured reports matter because the raw log alone cannot
answer "which patch failed on which arch": ``build-metadata/``
(the per-leg ``build-report.json`` the build itself writes, with
patch-level outcomes and ``errors_by_arch``), the ``build-status/``
payloads, the ``build-handover.txt`` manifest, and any
``build-results/*.json`` reports present in the workspace are
archived with the logs instead of travelling only as draft
transfer assets that finalization deletes (or as a handover
artifact with ``retention-days: 1``).

Archival is best-effort housekeeping: any failure prints a
``::warning::`` and exits 0, so evidence collection can never fail
a build leg — including a cancelled one (the workflow step uses
``if: always()``).

This script also runs in the no-deps ``upload-build-outputs`` job
(build.yml), so it must stay importable with the standard library
only.  ``src/cache_policy.py`` is therefore loaded by path below
(it is stdlib-only) instead of ``from src import ...``, which would
pull in curl_cffi/PyGithub through ``src/__init__.py`` and die at
import time in that job (R9-B-01 / R9-E-01).  Keep this script's
top-level imports stdlib-only; the repository validator
(``scripts/validate_repository.py``) probes every script a no-deps
job runs and fails the build if one stops importing bare.

FC-H-02 (code half): every file is redacted through
``src/redaction.py`` (also loaded by path -- it is stdlib-only)
BEFORE it enters a bundle.  GitHub's log-UI masking does not apply
to artifacts or archives, so the raw log must never be tarred up
unredacted; the archive holds the redacted copy only, and the
workspace originals are left untouched.
"""

from __future__ import annotations

import os
import sys
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:  # invoked as `python3 -m scripts.archive_job_logs`
    from scripts import draft_release
except ImportError:  # invoked as `python3 scripts/archive_job_logs.py`
    import draft_release  # type: ignore[no-redef]


def _load_cache_policy():
    """Load src/cache_policy.py by path (R9-B-01 / R9-E-01).

    This script runs from a pristine checkout in a job with no project
    dependencies installed, so it deliberately does not import the
    ``src`` package — ``src/__init__.py`` pulls in curl_cffi/PyGithub.
    ``cache_policy.py`` itself is stdlib-only (os/re/dataclasses),
    so loading it by path keeps the only use here
    (``validate_cache_tag``) available in the no-deps job.  Same
    by-path pattern as record_build_status's atomic-write loader.
    """
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "src" / "cache_policy.py"
    spec = importlib.util.spec_from_file_location("_morphe_cache_policy", path)
    module = importlib.util.module_from_spec(spec)
    # Register before exec: cache_policy.py uses @dataclass with
    # postponed annotations, and dataclass processing resolves
    # sys.modules[cls.__module__] — without this it is None and
    # exec fails with AttributeError.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


cache_policy = _load_cache_policy()


def _load_redact_secrets():
    """Load src/redaction.py by path (FC-H-02).

    Same by-path pattern as :func:`_load_cache_policy`:
    ``redaction.py`` is stdlib-only (re/sys), so the no-deps job can
    use the shared redactor without importing the ``src`` package.
    """
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "src" / "redaction.py"
    spec = importlib.util.spec_from_file_location("_morphe_redaction", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.redact_secrets


redact_secrets = _load_redact_secrets()

ARCHIVE_TAG = "job-log-archive-v1"
ARCHIVE_TITLE = "Automated job log archive"
# E7-O1: log bundles are kept 45 days (≈22 runs at the 2-day
# cadence); structured per-leg build reports are kilobytes, so
# their bundles are kept 60 days.
RETENTION_DAYS = 45
REPORT_RETENTION_DAYS = 60
# GitHub caps a release at 1,000 assets.  Age-only pruning let the
# archive reach the cap (2026-12-11): every leg's upload then got a
# permanent file_count 422 and the evidence was lost.  Cap pruning
# keeps the newest MAX_ARCHIVE_ASSETS regardless of age; 800 leaves
# headroom for one split run's ~184 bundles (2 per leg x ~92 legs)
# before the next run's --prune.
MAX_ARCHIVE_ASSETS = 800

LOG_FILES = (
    "download-primary.log",
    "download-japan.log",
    "download-provider-rescue.log",
    "download.log",
    "build.log",
    "vt-scan.log",
)
STATUS_DIRS = ("build-status", "download-status")
# Structured per-leg build reports (E7-O1): the build report the
# build itself writes, the handover manifest, and any per-leg
# report JSONs present in the workspace.  These are archived as a
# SEPARATE bundle (``job-reports-…``) so pruning can tier them
# apart from the log bundles.
REPORT_FILES = ("build-handover.txt",)
REPORT_DIRS = ("build-metadata",)
REPORT_RESULTS_DIR = "build-results"


def collect_log_files(root: Path) -> list[Path]:
    """Log + status files of this job that actually exist."""
    found: list[Path] = []
    for name in LOG_FILES:
        path = root / name
        if path.is_file():
            found.append(path)
    for dirname in STATUS_DIRS:
        directory = root / dirname
        if directory.is_dir():
            found.extend(sorted(p for p in directory.rglob("*") if p.is_file()))
    return found


def collect_report_files(root: Path) -> list[Path]:
    """Structured per-leg build reports of this job that exist.

    ``build-metadata/`` holds the build's own ``build-report.json``
    (written by ``src/__main__`` and enriched by
    ``record_build_status.py``); ``build-handover.txt`` is the leg's
    outcome manifest; ``build-results/*.json`` are per-leg report
    JSONs when the workspace already holds them.  Files already
    covered by :func:`collect_log_files` (the ``build-status/``
    payloads) are deliberately NOT repeated here: the report bundle
    carries only the structured reports the log bundle omits.
    """
    found: list[Path] = []
    for name in REPORT_FILES:
        path = root / name
        if path.is_file():
            found.append(path)
    for dirname in REPORT_DIRS:
        directory = root / dirname
        if directory.is_dir():
            found.extend(sorted(p for p in directory.rglob("*") if p.is_file()))
    results_dir = root / REPORT_RESULTS_DIR
    if results_dir.is_dir():
        found.extend(sorted(p for p in results_dir.glob("*.json") if p.is_file()))
    return found


def _retention_days_for_asset(
    name: str,
    *,
    retention_days: int,
    report_retention_days: int,
) -> int:
    """Per-asset retention: report bundles outlive log bundles."""
    if name.startswith("job-reports-"):
        return report_retention_days
    return retention_days


def _parse_created_at(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def assets_to_prune(
    assets: list[dict],
    *,
    now: datetime,
    retention_days: int = RETENTION_DAYS,
    report_retention_days: int = REPORT_RETENTION_DAYS,
    keep: set[str] | None = None,
    max_assets: int = MAX_ARCHIVE_ASSETS,
) -> list[str]:
    """Names of archive assets to delete: expired, then over-cap.

    Retention is tiered by bundle name (E7-O1): ``job-reports-…``
    bundles live ``report_retention_days``; every other bundle
    (``job-logs-…`` and anything unrecognised) lives
    ``retention_days``.  Assets whose creation time cannot be
    parsed are never age-pruned: unknown age must not delete what
    might be the only copy of a recent run's evidence.

    Count cap (2026-12-11): after age pruning, if more than
    ``max_assets`` remain, the oldest survivors are pruned too,
    regardless of age, so the draft stays below GitHub's
    1,000-asset release cap and uploads stop hitting permanent
    file_count 422s.  Unknown-age assets sort oldest for the cap
    only — the cap must hold even when ages are unparseable, and
    release_info assets carry createdAt in practice.  ``keep``
    assets count toward the cap but are never pruned.
    """
    keep = keep or set()
    doomed: list[str] = []
    survivors: list[dict] = []
    for asset in assets:
        name = str(asset.get("name") or "")
        if not name:
            continue
        if name in keep:
            survivors.append(asset)
            continue
        retention = _retention_days_for_asset(
            name,
            retention_days=retention_days,
            report_retention_days=report_retention_days,
        )
        created = _parse_created_at(asset.get("createdAt"))
        if created is not None and created < now - timedelta(days=retention):
            doomed.append(name)
        else:
            survivors.append(asset)
    excess = len(survivors) - max_assets
    if excess > 0:
        def _age_key(asset: dict) -> tuple[bool, datetime]:
            created = _parse_created_at(asset.get("createdAt"))
            return (created is not None, created or now)

        prunable = sorted(
            (a for a in survivors if str(a.get("name") or "") not in keep),
            key=_age_key,
        )
        doomed.extend(str(a.get("name")) for a in prunable[:excess])
    return doomed


def _redacted_member_name(path: Path) -> str:
    """Bundle member name for ``path`` (its workspace-relative path).

    Collected paths are workspace-relative in production; an
    absolute path is rebased to a relative member name so the
    staging join in :func:`_add_redacted` can never escape the
    staging directory and overwrite the original file.
    """
    try:
        return str(path.relative_to(Path.cwd()))
    except ValueError:
        return path.as_posix().lstrip("/")


def _add_redacted(tar: tarfile.TarFile, staging: Path, path: Path) -> None:
    """Write the REDACTED copy of ``path`` into ``tar`` (FC-H-02).

    The file is decoded as UTF-8 with replacement (the same way the
    status tooling reads logs), passed through the shared redactor,
    staged under its arcname inside ``staging``, and added from
    there -- the raw bytes never enter the bundle.  Binary payloads
    (none are collected today; the collectors only gather logs,
    status text and JSON reports) would be lossily decoded, which is
    the safe direction for an evidence archive.
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    staged = staging / _redacted_member_name(path)
    staged.parent.mkdir(parents=True, exist_ok=True)
    staged.write_text(redact_secrets(text), encoding="utf-8")
    tar.add(staged, arcname=_redacted_member_name(path))


def _archive() -> None:
    if not cache_policy.validate_cache_tag(ARCHIVE_TAG):
        raise ValueError(
            f"job-log archive tag {ARCHIVE_TAG!r} violates the "
            "cache key naming standard (W2-46)"
        )
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repository:
        raise RuntimeError("GITHUB_REPOSITORY is required")
    app = os.environ.get("APP_NAME", "").strip() or "unknown-app"
    source = os.environ.get("SOURCE", "").strip() or "unknown-source"
    run_id = os.environ.get("GITHUB_RUN_ID", "").strip() or "unknown-run"
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "").strip() or "1"

    files = collect_log_files(Path("."))
    reports = collect_report_files(Path("."))
    if not files and not reports:
        print("No job log files found; nothing to archive.")
        return

    # One ensure for both bundles, and NO per-leg pruning: every
    # leg used to re-ensure the draft twice, then list the archive's
    # full asset set and race the other legs' prunes — pure API
    # churn against the hourly installation quota, multiplied by
    # ~92 legs per split run until legs slept in rate-limit retry
    # and the job timeout cancelled real uploads (2026-12-11 front
    # run 48649207823).  Pruning runs once per run via --prune
    # (report-build-failures job).
    # No run_owner: this draft is shared by every run on purpose.
    draft_release.ensure_draft(ARCHIVE_TAG, repository, title=ARCHIVE_TITLE)
    with tempfile.TemporaryDirectory(prefix="morphe-log-archive-") as tmp:
        # Both bundles in ONE gh invocation (API reduction); the
        # report bundle stays a separate ASSET so pruning can tier
        # structured reports (60 d) apart from logs (45 d, E7-O1).
        items: list[tuple[Path, str | None]] = []
        if files:
            bundle_name = f"job-logs-{run_id}-{attempt}-{app}-{source}.tar.gz"
            bundle = Path(tmp) / bundle_name
            with tarfile.open(bundle, "w:gz") as tar:
                for path in files:
                    _add_redacted(tar, Path(tmp) / "redacted-logs", path)
            items.append((bundle, None))
        if reports:
            report_bundle_name = (
                f"job-reports-{run_id}-{attempt}-{app}-{source}.tar.gz"
            )
            bundle = Path(tmp) / report_bundle_name
            with tarfile.open(bundle, "w:gz") as tar:
                for path in reports:
                    _add_redacted(tar, Path(tmp) / "redacted-reports", path)
            items.append((bundle, None))
        draft_release.upload_assets(ARCHIVE_TAG, repository, items)
        for bundle, _name in items:
            print(f"Archived {bundle.name} on {ARCHIVE_TAG}.")


def prune_archive() -> None:
    """Prune expired archive bundles once (not per leg; see _archive)."""
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repository:
        raise RuntimeError("GITHUB_REPOSITORY is required")
    # Paginated listing, NOT release_info(): its embedded assets
    # array is never paginated, which hid the over-cap excess and
    # left the archive at 801 assets for 4 days (2027-01-02 audit).
    assets = draft_release.list_release_asset_records(
        ARCHIVE_TAG, repository, fresh=True
    )
    # Age + count-cap pruning (MAX_ARCHIVE_ASSETS) in one pass;
    # this --prune step (report-build-failures, once per run) is
    # what keeps the archive below GitHub's 1,000-asset cap.
    doomed = assets_to_prune(assets, now=datetime.now(timezone.utc), keep=set())
    if doomed:
        draft_release.delete_assets(ARCHIVE_TAG, repository, doomed)
        print(f"Pruned {len(doomed)} expired/over-cap job-log bundle(s).")
    # W2-46: the archive footprint is accounted in the run record
    # (asset sizes come from the release view).
    total = sum(int(asset.get("size") or 0) for asset in assets)
    print(
        f"Job-log archive footprint: {len(assets)} asset(s), "
        f"{total} byte(s) before pruning."
    )
    remaining = len(assets) - len(doomed)
    print(
        f"Job-log archive after pruning: {remaining} asset(s) "
        f"(cap {MAX_ARCHIVE_ASSETS})."
    )
    if remaining > MAX_ARCHIVE_ASSETS:
        print(
            "::warning::Job-log archive still over its asset cap "
            f"after pruning: {remaining} > {MAX_ARCHIVE_ASSETS}."
        )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        if "--prune" in args:
            prune_archive()
        else:
            _archive()
    except Exception as exc:  # noqa: BLE001 - evidence must never fail a build
        print(f"::warning::Job log archival skipped: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
