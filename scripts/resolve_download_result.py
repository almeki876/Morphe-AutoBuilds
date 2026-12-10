"""Combine APK download attempt logs and resolve the matrix step outcome."""

from __future__ import annotations

import os
import sys
from pathlib import Path


ATTEMPTS = (
    ("Primary download", "download-primary.log"),
    ("Japan fallback download", "download-japan.log"),
    ("Final provider rescue", "download-provider-rescue.log"),
)

# Lines that carry a failure's root reason in the attempt logs:
# the ❌ verdict lines download_apks.py emits (including its
# machine-readable ``download_error_code=<CODE>`` marker), traceback
# headers, and exception / error summary lines.
_ERROR_MARKERS = ("❌", "download_error_code=", "Traceback", "ERROR", "Error")


def combine_logs(output: Path = Path("download.log")) -> None:
    with output.open("w", encoding="utf-8") as destination:
        for title, filename in ATTEMPTS:
            path = Path(filename)
            if not path.is_file():
                continue
            content = path.read_text(encoding="utf-8", errors="replace")
            destination.write(f"===== {title} =====\n")
            destination.write(content)
            if content and not content.endswith("\n"):
                destination.write("\n")


def failure_details(log_path: Path = Path("download.log"), limit: int = 20) -> list[str]:
    """Root-reason lines from the combined log, oldest first.

    This step is where the job's download verdict becomes a failure;
    if its own output were only the generic outcome sentence, the
    root reasons recorded by the attempt steps would stay buried in
    an artifact log and the failed step would show no cause at all
    (run 48503848673).  Surfacing the decisive lines here keeps the
    reason attached to the failure itself.
    """
    if not log_path.is_file():
        return []
    found = [
        line.strip()
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if any(marker in line for marker in _ERROR_MARKERS)
    ]
    return found[-limit:]


def outcome_message(primary: str, japan: str, rescue: str) -> tuple[bool, str]:
    if primary == "success":
        return True, "Primary download succeeded; fallbacks were not used."
    if japan == "success":
        return True, "Primary download failed; Japanese Tailscale fallback succeeded."
    if rescue == "success":
        return True, "Google Play/Japan path did not succeed; final provider rescue succeeded."
    return False, "Primary, Japanese Tailscale, and final provider rescue did not succeed."


def main() -> int:
    combine_logs()
    success, message = outcome_message(
        os.getenv("PRIMARY_OUTCOME", ""),
        os.getenv("JAPAN_OUTCOME", ""),
        os.getenv("PROVIDER_RESCUE_OUTCOME", ""),
    )
    print(message, file=sys.stdout if success else sys.stderr)
    if not success:
        details = failure_details()
        if details:
            print("Download failure details from download.log:", file=sys.stderr)
            for line in details:
                print(line, file=sys.stderr)
        else:
            print(
                "Download failure details: no error lines found in "
                "download.log (attempt logs missing or empty).",
                file=sys.stderr,
            )
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
