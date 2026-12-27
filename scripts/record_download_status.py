"""Write the per-matrix APK download status artifact and job summary entry."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.atomic_write import write_text_atomic

ERROR_LINE_MARKERS = ("❌", "error", "exception", "traceback", "failed", "fatal")
_VERSION_RE = re.compile(r"compatible version\s+([^\s]+)")
_FINAL_ERROR_RE = re.compile(r"^(?:ERROR|FATAL|SEVERE)[:\s]+(.+)$")
_CODE_MARKER_RE = re.compile(r"download_error_code=([A-Z][A-Z0-9_]*)")
# Versions may contain spaces ("13.0.1 build 25028"); a \S+ capture
# silently dropped the whole marker for those legs.  The published
# value ends at the compatible_maximum= key and the maximum runs
# to end of line (the marker is the log line's tail).
_BELOW_MAXIMUM_RE = re.compile(
    r"below_compatible_maximum=(.+?) compatible_maximum=(.+?)\s*$",
    re.MULTILINE,
)
_CATEGORY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def error_lines(path: Path, limit: int = 60) -> list[str]:
    """Collect error-bearing lines, keeping both ends of the log.

    The log order is fixed (primary -> Japan -> final rescue), so a
    head-only scan systematically drops the decisive rescue attempt's
    errors. When the matches exceed the limit, keep the first and last
    halves with an explicit omission marker between them.
    """
    if not path.is_file():
        return []
    found: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        lowered = line.casefold()
        if any(marker in lowered for marker in ERROR_LINE_MARKERS):
            found.append(line[:500])
    if len(found) <= limit:
        return found
    head = limit // 2
    tail = limit - head
    omitted = len(found) - head - tail
    return [
        *found[:head],
        f"… [{omitted} error line(s) omitted from the middle of the log] …",
        *found[-tail:],
    ]


def failure_fields(path: Path) -> dict[str, str]:
    """Extract structured failure facts (version, final error) from the log.

    Download failures previously produced only free-form text, forcing the
    issue reporter to regex the log tail and fall back to "unspecified
    error" / "vunknown". Recording the attempted version and the final
    error line as fields keeps the failure diagnosable end to end.
    """
    if not path.is_file():
        return {}
    version: str | None = None
    error_summary: str | None = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = _VERSION_RE.search(line)
        if match and version is None:
            version = match.group(1).strip("()")
        stripped = line.strip()
        final = _FINAL_ERROR_RE.match(stripped)
        if final:
            error_summary = final.group(1).lstrip("❌ ").strip()
        elif "❌" in stripped:
            error_summary = stripped.lstrip("❌ ").strip()
    fields: dict[str, str] = {}
    if version:
        fields["version"] = version
    if error_summary:
        fields["error_summary"] = error_summary[:300]
    return fields


def failure_category(path: Path) -> str:
    """Structured error code for a failed download (W2-65 full scope).

    download_apks.py aggregates the per-provider structured codes
    and logs a ``download_error_code=<CODE>`` marker with its final
    verdict; the LAST marker in the combined log is the outermost
    (post-retry) verdict.  Without a marker -- older logs, or a
    failure before the chain ran -- the blanket download code
    applies.
    """
    if path.is_file():
        matches = _CODE_MARKER_RE.findall(
            path.read_text(encoding="utf-8", errors="replace")
        )
        if matches and _CATEGORY_RE.match(matches[-1]):
            return matches[-1]
    return "APK_DOWNLOAD_FAILED"


def below_compatible_maximum_fields(path: Path) -> dict[str, str]:
    """Published-below-maximum note from the download log marker.

    download_apks.py logs a machine-readable marker when the
    cache-first hybrid falls back to an older cached version (or a
    round otherwise publishes below the bundle-specified latest
    compatible version).  Copying it into the status artifact keeps
    that fact visible after the job log is gone; the last marker
    wins because later stages supersede earlier attempts.
    """
    if not path.is_file():
        return {}
    matches = _BELOW_MAXIMUM_RE.findall(
        path.read_text(encoding="utf-8", errors="replace")
    )
    if not matches:
        return {}
    published, maximum = matches[-1]
    return {
        "below_compatible_maximum": published,
        "compatible_maximum": maximum,
        "note": (
            f"published below compatible maximum: {published} < {maximum} "
            "(cache-first hybrid fallback)"
        ),
    }


def tail_text(path: Path, lines: int) -> str:
    if not path.is_file():
        return "Download step did not start."
    content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(content[-lines:])


def main() -> int:
    app = os.environ["APP_NAME"]
    source = os.environ["SOURCE"]
    source_name = os.environ["SOURCE_NAME"]
    status = os.environ.get("DOWNLOAD_STATUS", "unknown")
    run_url = os.environ["RUN_URL"]

    directory = Path("download-status")
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{app}-{source}-download.txt"
    fields = [
        f"app={app}",
        f"source={source}",
        f"source_name={source_name}",
        "phase=Download",
        f"status={status}",
        # Structured error code (W2-65): the aggregated per-provider
        # code download_apks.py computed, read from its marker in
        # the combined log (blanket APK_DOWNLOAD_FAILED fallback).
        *(
            [f"category={failure_category(Path('download.log'))}"]
            if status == "failure"
            else []
        ),
        f"run={run_url}",
    ]
    if status == "failure":
        for key, value in failure_fields(Path("download.log")).items():
            fields.append(f"{key}={value}")
    for key, value in below_compatible_maximum_fields(
        Path("download.log")
    ).items():
        fields.append(f"{key}={value}")
    fields.extend([
        "",
        "traceback_or_error_tail<<EOF",
        tail_text(Path("download.log"), 120),
        "EOF",
    ])
    errors = error_lines(Path("download.log"))
    if errors:
        fields.extend(["", "error_lines<<EOF", *errors, "EOF"])
    fields.append("")
    body = "\n".join(fields)
    write_text_atomic(path, body)

    summary = os.getenv("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
