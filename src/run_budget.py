"""One shared time budget for a whole download run.

The download phase used to budget each chain separately: every
provider platform restarted the same 900 s chain budget, so a single
``download_apks`` invocation could legally spend ~6 x 900 s before any
outer timeout intervened, and paths outside those chains (the Play
transfer, the justapk fallback) had no common bound at all (audit
C1-03 / C7-01).  The workflow job cap (60 min) was the only real limit,
and hitting it destroyed all progress and produced no diagnosable
reason.

This module holds the single deadline for one download run.  Entry
points (``scripts/download_apks.py``, ``src/__main__.py``) anchor it
once via :func:`begin_download_run`; every chain, attempt and transfer
then consults :func:`run_remaining` and caps itself at whatever is
left.  The budget is tunable through ``DOWNLOAD_RUN_TIMEOUT``
(default 1200 s; ``0`` disables it, restoring per-chain budgets only).

State is process-global by design: a download run *is* one process
(one app per ``download_apks`` invocation).  Tests reset it with
:func:`reset_download_run`.
"""

from __future__ import annotations

import contextlib
import os
import time
from typing import Iterator

_deadline: float | None = None


def _env_seconds(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, "").strip() or default)
    except ValueError:
        return default
    # Reject non-finite values: ``inf`` would silently disable the
    # budget (deadline at infinity) and ``nan`` poisons comparisons.
    if value != value or value in (float("inf"), float("-inf")):
        return default
    return value if value >= 0 else default


def run_timeout() -> float:
    """Configured whole-run download budget in seconds (0 disables)."""
    return _env_seconds("DOWNLOAD_RUN_TIMEOUT", 1200.0)


def begin_download_run(seconds: float | None = None) -> float | None:
    """Anchor the run deadline; the first anchor in a process wins.

    Returns the active deadline (monotonic clock), or None when the
    budget is disabled.  Later calls are no-ops so a recursive retry
    inside the same run (the Tailscale provider retry re-enters the
    download function) shares the original budget instead of silently
    extending it.
    """
    global _deadline
    if _deadline is not None:
        return _deadline
    budget = run_timeout() if seconds is None else seconds
    if budget <= 0:
        return None
    _deadline = time.monotonic() + budget
    return _deadline


def download_deadline() -> float | None:
    return _deadline


def run_remaining() -> float | None:
    """Seconds left in the run budget; None when no budget is active.

    May be <= 0 when the budget is exhausted; callers treat that as
    "do not start (or continue) further work".
    """
    if _deadline is None:
        return None
    return _deadline - time.monotonic()


def reset_download_run() -> None:
    """Clear the anchored deadline (test isolation)."""
    global _deadline
    _deadline = None


@contextlib.contextmanager
def download_run_budget(seconds: float | None = None) -> Iterator[None]:
    """Scope a run budget, restoring any previous deadline afterwards.

    Unlike :func:`begin_download_run` this always applies the given
    budget for the block (keeping an earlier existing deadline if it
    is sooner), which makes it safe for tests and nested callers.
    """
    global _deadline
    previous = _deadline
    budget = run_timeout() if seconds is None else seconds
    if budget > 0:
        candidate = time.monotonic() + budget
        _deadline = candidate if previous is None else min(previous, candidate)
    try:
        yield
    finally:
        _deadline = previous
