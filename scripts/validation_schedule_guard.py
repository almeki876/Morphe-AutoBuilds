#!/usr/bin/env python3
"""Decide whether a scheduled Repository Validation may skip.

Efficiency audit 2027-01-02: the daily schedule validation ran the
full ~10-minute suite even when its head was an ordinary push that
the push-triggered validation had already covered (the GitHub
schedule arrives hours late, so it usually retests a validated
SHA).  The schedule exists for bot state commits carrying
[skip ci], which never trigger push validation.  So: a scheduled
run whose head subject does NOT contain [skip ci] skips the suite;
a [skip ci] head, and every non-schedule event, validates in full.
Fail-safe: an unreadable head subject validates (never skip blind).
"""

from __future__ import annotations

import os
import subprocess
import sys


SKIP_MARKERS = ("[skip ci]", "[ci skip]", "[no ci]", "[skip actions]")


def should_skip(event_name: str, head_message: str | None) -> bool:
    if event_name != "schedule":
        return False
    if head_message is None:
        return False
    lowered = head_message.lower()
    return not any(marker in lowered for marker in SKIP_MARKERS)


def head_subject() -> str | None:
    try:
        result = subprocess.run(
            ["git", "log", "-1", "--format=%B"],
            check=True, capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip()


def main() -> int:
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    subject = head_subject()
    skip = should_skip(event, subject)
    print(
        f"validation schedule guard: event={event or '?'} "
        f"head_subject={subject!r} skip={str(skip).lower()}"
    )
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"skip={str(skip).lower()}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
