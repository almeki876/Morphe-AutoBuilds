"""Create or update one GitHub issue per VirusTotal-excluded app.

Reads ``virustotal_exclusions.json`` (produced by the VirusTotal release
gate in the create-release job, and archived per release under
``release-details/<tag>/virustotal-exclusions.json``) and files one tracking
issue per excluded app/source pair, in the same style as the partial patch
failure reports from ``scripts/report_build_failure.py``.

Usage:
    python3 scripts/report_virustotal_exclusions.py \
        --file release-details/<tag>/virustotal-exclusions.json [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts import report_build_failure, virustotal_gate, vt_recheck_requests


class ExclusionReportError(RuntimeError):
    """Exclusions that cannot be reported as recorded (B-5).

    A corrupt/missing/tag- or count-mismatched exclusions file
    when exclusions are expected must fail the job: the old
    lenient load collapsed every defect to "no exclusions", so
    excluded apps stayed excluded with no tracking issue and a
    green job.
    """


def _load_exclusions_strict(
    exclusions_path: Path,
    *,
    expected_tag: str = "",
    expected_count: int | None = None,
) -> tuple[list[dict], str]:
    """Parse the exclusions file strictly; any defect raises.

    ``expected_tag`` given means the gate ran for that release and
    wrote this file: it must exist and name that tag.
    ``expected_count`` given means the caller knows how many pairs
    were withheld: the file must record exactly that many.
    A corrupt file raises even with no expectations -- corruption
    is never a legitimate "no exclusions" state.  Only a missing
    file with no expectations at all reads as zero (standalone
    manual invocation against a workspace the gate never ran in).
    """
    expected = bool(expected_tag) or expected_count is not None
    try:
        payload = json.loads(
            exclusions_path.read_text(encoding="utf-8")
        )
    except FileNotFoundError as error:
        if expected:
            raise ExclusionReportError(
                f"Exclusions file {exclusions_path} is missing "
                "although VirusTotal exclusions are expected "
                f"(tag={expected_tag or '<any>'}, "
                f"count={expected_count}); the excluded app(s) "
                "would get no tracking issue."
            ) from error
        return [], ""
    except (OSError, ValueError) as error:
        raise ExclusionReportError(
            f"Exclusions file {exclusions_path} is unreadable: "
            f"{error}; refusing to report it as no exclusions."
        ) from error
    if not isinstance(payload, dict):
        raise ExclusionReportError(
            f"Exclusions file {exclusions_path} is not a JSON "
            "object; refusing to report it as no exclusions."
        )
    release_tag = payload.get("release_tag")
    if not isinstance(release_tag, str) or not release_tag:
        raise ExclusionReportError(
            f"Exclusions file {exclusions_path} carries no "
            "release_tag; it cannot be tied to a release."
        )
    if expected_tag and release_tag != expected_tag:
        raise ExclusionReportError(
            f"Exclusions file {exclusions_path} belongs to "
            f"release {release_tag}, not {expected_tag}; "
            "refusing to file issues from another release's "
            "exclusions."
        )
    items = payload.get("exclusions")
    if not isinstance(items, list) or not all(
        isinstance(item, dict)
        and isinstance(item.get("app_name"), str)
        and item.get("app_name")
        and isinstance(item.get("source"), str)
        and item.get("source")
        for item in items
    ):
        raise ExclusionReportError(
            f"Exclusions file {exclusions_path} has no exclusions "
            "list of app/source objects; refusing to report it "
            "as no exclusions."
        )
    if expected_count is not None and len(items) != expected_count:
        raise ExclusionReportError(
            f"Exclusions file {exclusions_path} records "
            f"{len(items)} exclusion(s) but {expected_count} "
            "were withheld; the record and the gate decision "
            "disagree, so some excluded app would get no "
            "tracking issue."
        )
    return items, release_tag


def _issue_title(app: str, source: str) -> str:
    return f"[VirusTotal Exclusion] {app} ({source}) - withheld from release"


def _issue_body(exclusion: dict, release_tag: str) -> str:
    app = str(exclusion.get("app_name") or "unknown")
    source = str(exclusion.get("source") or "unknown")
    package = report_build_failure._configured_package(app) or "unknown"
    source_url = report_build_failure._patch_source_url(source)
    base_files = [str(name) for name in exclusion.get("base_files") or []]
    base_lines = "\n".join(f"  - `{name}`" for name in base_files) or "  - (not recorded)"
    sha256 = [str(value) for value in exclusion.get("sha256") or []]
    sha_lines = "\n".join(f"  - `{value}`" for value in sha256) or "  - (not recorded)"
    permalinks = [str(value) for value in exclusion.get("permalinks") or []]
    permalink_lines = (
        "\n".join(f"  - {value}" for value in permalinks) or "  - (not recorded)"
    )
    apk_files = [str(name) for name in exclusion.get("apk_files") or []]
    apk_lines = "\n".join(f"  - `{name}`" for name in apk_files) or "  - (not recorded)"
    failures = [str(value) for value in exclusion.get("failures") or []]
    failure_section = ""
    if failures:
        failure_lines = "\n".join(f"  - {value}" for value in failures)
        failure_section = f"\n- **Scan failures:**\n{failure_lines}\n"
    return f"""The build completed, but this app was withheld from the release because the base APK did not get a clean VirusTotal verdict. Check the source APK and the patch source.

- **App:** {app} ({package})
- **Patch source:** {source_url}
- **VirusTotal verdict:** `{exclusion.get('verdict') or 'unknown'}` (malicious: {int(exclusion.get('malicious') or 0)} / suspicious: {int(exclusion.get('suspicious') or 0)})
- **Reason:** {exclusion.get('reason') or 'unknown'}
- **Base APK:**
{base_lines}
- **SHA-256:**
{sha_lines}
- **VirusTotal reports:**
{permalink_lines}
- **Withheld release assets:**
{apk_lines}
- **Release:** {release_tag or 'unknown'}
{failure_section}
This issue was created automatically.
"""


def report(
    exclusions_path: Path,
    *,
    dry_run: bool = False,
    expected_tag: str = "",
    expected_count: int | None = None,
) -> int:
    exclusions, release_tag = _load_exclusions_strict(
        exclusions_path,
        expected_tag=expected_tag,
        expected_count=expected_count,
    )
    if not exclusions:
        print(f"No VirusTotal exclusions recorded in {exclusions_path}.")
        return 0

    # report_build_failure.DRY_RUN is a process-global consumed by
    # _publish; set it for this report only and restore the caller's
    # value, so importing/calling report() never leaks dry-run state
    # into unrelated reporters sharing the process.
    previous_dry_run = report_build_failure.DRY_RUN
    report_build_failure.DRY_RUN = dry_run
    try:
        for exclusion in exclusions:
            app = str(exclusion.get("app_name") or "unknown")
            source = str(exclusion.get("source") or "unknown")
            report_build_failure._publish(
                _issue_title(app, source),
                _issue_body(exclusion, release_tag),
            )
    finally:
        report_build_failure.DRY_RUN = previous_dry_run
    # Record one verdict-recheck draft per (sha256, engine), ever.
    # Drafts are recorded as issues only; mail is never sent here
    # (see scripts/vt_recheck_requests.py send safety conditions).
    vt_recheck_requests.record_requests(
        exclusions, release_tag, dry_run=dry_run
    )
    print(f"Processed {len(exclusions)} VirusTotal exclusion(s).")
    return len(exclusions)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--file",
        type=Path,
        default=virustotal_gate.DEFAULT_EXCLUSIONS_PATH,
        help="Path to virustotal_exclusions.json",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Render issue updates without calling GitHub CLI.",
    )
    parser.add_argument(
        "--expected-tag",
        default="",
        help="Release tag the exclusions file must name; the "
        "file must exist (B-5).",
    )
    parser.add_argument(
        "--expected-count",
        type=int,
        default=None,
        help="Number of exclusions the file must record (B-5).",
    )
    args = parser.parse_args()
    # ExclusionReportError propagates: a corrupt/missing expected
    # exclusions file turns the job red instead of green (B-5).
    report(
        args.file,
        dry_run=args.dry_run,
        expected_tag=args.expected_tag,
        expected_count=args.expected_count,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
