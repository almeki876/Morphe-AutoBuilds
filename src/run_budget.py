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
import json
import os
import time
from pathlib import Path
from typing import Iterator

_deadline: float | None = None
_build_deadline: float | None = None


class BuildBudgetExhausted(RuntimeError):
    """Recorded build-budget exhaustion (HQ-C-11).

    Raised instead of starting/capping a subprocess when the build
    leg budget is spent, so the failure is classified and recorded
    (category ``BUILD_BUDGET_EXHAUSTED``) rather than surfacing as an
    unrecorded job hard-kill.
    """

    code = "BUILD_BUDGET_EXHAUSTED"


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


#: Env var carrying the leg-level (all download stages of one job)
#: wall-clock deadline, as a Unix epoch float.  The primary stage
#: sets it; the Japan and rescue stages receive it unchanged, so the
#: total across stages stays within one leg budget (HQ-C-03).
LEG_DEADLINE_ENV = "DOWNLOAD_LEG_DEADLINE_UNIX"
#: Workspace file fallback for the same deadline: the three stages
#: of one matrix leg are separate processes sharing one workspace,
#: so the first stage can leave the deadline on disk for the later
#: ones even when the workflow does not forward the env var.
LEG_DEADLINE_FILENAME = "download-leg-deadline.json"


def leg_deadline_unix() -> float | None:
    """Leg-level wall-clock deadline (epoch seconds), if one is set.

    Read from ``DOWNLOAD_LEG_DEADLINE_UNIX`` first, then from the
    workspace deadline file.  Non-finite / unparsable values are
    ignored (never treated as a deadline).
    """
    raw = os.getenv(LEG_DEADLINE_ENV, "").strip()
    if raw:
        try:
            value = float(raw)
        except ValueError:
            value = None
        if value is not None and value == value and value not in (
            float("inf"),
            float("-inf"),
        ):
            return value
    if not os.getenv("GITHUB_RUN_ID", "").strip():
        return None  # the workspace file only has meaning inside a CI leg
    try:
        recorded = json.loads(
            Path(LEG_DEADLINE_FILENAME).read_text(encoding="utf-8")
        )
        value = float(recorded["deadline_unix"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if value != value or value in (float("inf"), float("-inf")):
        return None
    return value


def _record_leg_deadline(deadline_unix: float) -> None:
    """Persist the leg deadline for later stages sharing the workspace."""
    if os.getenv(LEG_DEADLINE_ENV, "").strip():
        return  # an explicit env deadline already spans the stages
    if not os.getenv("GITHUB_RUN_ID", "").strip():
        return  # outside CI there are no later stages to hand off to
    try:
        Path(LEG_DEADLINE_FILENAME).write_text(
            json.dumps({"deadline_unix": deadline_unix}) + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass  # best-effort: the in-process budget still applies


def begin_download_run(seconds: float | None = None) -> float | None:
    """Anchor the run deadline; the first anchor in a process wins.

    Returns the active deadline (monotonic clock), or None when the
    budget is disabled.  Later calls are no-ops so a recursive retry
    inside the same run (the Tailscale provider retry re-enters the
    download function) shares the original budget instead of silently
    extending it.

    HQ-C-03: when a leg-level deadline is already set (env var or
    workspace file, left by the primary stage), this stage anchors
    to whatever remains of the *leg* budget instead of starting a
    fresh per-stage budget -- the three stages together, not each
    stage separately, are bounded by the leg budget.  When no leg
    deadline exists yet, this stage's budget becomes the leg
    deadline and is recorded for the later stages.
    """
    global _deadline
    if _deadline is not None:
        return _deadline
    leg_unix = leg_deadline_unix()
    if leg_unix is not None:
        remaining = leg_unix - time.time()
        if remaining <= 0:
            # Anchor an already-exhausted deadline so callers see
            # "do not start" instead of a fresh budget.
            _deadline = time.monotonic()
            return _deadline
        _deadline = time.monotonic() + remaining
        return _deadline
    budget = run_timeout() if seconds is None else seconds
    if budget <= 0:
        return None
    _deadline = time.monotonic() + budget
    _record_leg_deadline(time.time() + budget)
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


# --- Build leg budget (HQ-C-11) -------------------------------------------
#: Mirrors the download leg pattern (HQ-C-03 / HQ-A1): one anchored
#: wall-clock deadline for the whole build leg, propagated via env.
BUILD_LEG_DEADLINE_ENV = "BUILD_LEG_DEADLINE_UNIX"
BUILD_LEG_DEADLINE_FILENAME = "build-leg-deadline.json"


def build_timeout() -> float:
    """Configured whole-build budget in seconds (0 disables)."""
    return _env_seconds("BUILD_RUN_TIMEOUT", 2700.0)


def build_leg_deadline_unix() -> float | None:
    raw = os.getenv(BUILD_LEG_DEADLINE_ENV, "").strip()
    if raw:
        try:
            value = float(raw)
        except ValueError:
            value = None
        if value is not None and value == value and value not in (float("inf"), float("-inf")):
            return value
    if not os.getenv("GITHUB_RUN_ID", "").strip():
        return None
    try:
        recorded = json.loads(Path(BUILD_LEG_DEADLINE_FILENAME).read_text(encoding="utf-8"))
        value = float(recorded["deadline_unix"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if value != value or value in (float("inf"), float("-inf")):
        return None
    return value


def begin_build_run(seconds: float | None = None) -> float | None:
    """Anchor the build deadline; first anchor wins (like download)."""
    global _build_deadline
    if _build_deadline is not None:
        return _build_deadline
    leg_unix = build_leg_deadline_unix()
    if leg_unix is not None:
        remaining = leg_unix - time.time()
        _build_deadline = time.monotonic() + max(remaining, 0.0)
        return _build_deadline
    budget = build_timeout() if seconds is None else seconds
    if budget <= 0:
        return None
    _build_deadline = time.monotonic() + budget
    if os.getenv("GITHUB_RUN_ID", "").strip() and not os.getenv(BUILD_LEG_DEADLINE_ENV, "").strip():
        try:
            Path(BUILD_LEG_DEADLINE_FILENAME).write_text(json.dumps({"deadline_unix": time.time() + budget}) + "\n", encoding="utf-8")
        except OSError:
            pass
    return _build_deadline


def build_remaining() -> float | None:
    if _build_deadline is None:
        return None
    return _build_deadline - time.monotonic()


def reset_build_run() -> None:
    global _build_deadline
    _build_deadline = None


def cap_build_timeout(requested: float | None) -> float | None:
    """Cap a subprocess timeout at the remaining build budget.

    Raises :class:`BuildBudgetExhausted` when the budget is spent --
    a new subprocess must not start. Returns ``requested`` unchanged
    when no build budget is active.
    """
    remaining = build_remaining()
    if remaining is None:
        return requested
    if remaining <= 0:
        raise BuildBudgetExhausted("build budget exhausted; refusing to start a new subprocess")
    if requested is None or requested <= 0:
        return remaining
    return min(requested, remaining)


@contextlib.contextmanager
def build_run_budget(seconds: float | None = None) -> Iterator[None]:
    global _build_deadline
    previous = _build_deadline
    budget = build_timeout() if seconds is None else seconds
    if budget > 0:
        candidate = time.monotonic() + budget
        _build_deadline = candidate if previous is None else min(previous, candidate)
    try:
        yield
    finally:
        _build_deadline = previous
