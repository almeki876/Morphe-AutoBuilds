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
import logging
import os
import time
from pathlib import Path
from typing import Iterator

_deadline: float | None = None
_build_deadline: float | None = None
_budget_seconds: float | None = None
_anchored_monotonic: float | None = None
_ledger: list[dict] = []


class DownloadBudgetExhausted(RuntimeError):
    """Recorded download-budget exhaustion (budget-stall fix).

    Raised instead of starting/capping a subprocess when the download
    run budget is spent, so the failure is classified and recorded
    (category ``DOWNLOAD_BUDGET_EXHAUSTED``) rather than surfacing as
    a silent hang or an unrecorded job hard-kill.  Mirror of
    :class:`BuildBudgetExhausted` for the download leg.
    """

    code = "DOWNLOAD_BUDGET_EXHAUSTED"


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


def leg_remaining() -> float | None:
    """Seconds left before the download leg deadline, if one is set.

    ``None`` when no leg deadline is set (local / manual runs), so
    callers keep their own per-run budgets unchanged.  May be <= 0
    when the leg budget is exhausted.  This is the getter the Play
    version resolver (Fresh-A A-F5) consults: ``leg_deadline_unix``
    alone gives an epoch, and every consumer would otherwise have to
    re-derive (and could mis-derive) the remaining wall-clock time.
    """
    deadline = leg_deadline_unix()
    if deadline is None:
        return None
    return deadline - time.time()


def _record_leg_deadline(
    deadline_unix: float,
    budget_seconds: float | None = None,
    started_unix: float | None = None,
) -> None:
    """Persist the leg deadline for later stages sharing the workspace.

    The record also carries the leg's total budget and start epoch so
    later stages can enforce their minimum-share guarantee (below)
    instead of merely inheriting whatever time is left.
    """
    if os.getenv(LEG_DEADLINE_ENV, "").strip():
        return  # an explicit env deadline already spans the stages
    if not os.getenv("GITHUB_RUN_ID", "").strip():
        return  # outside CI there are no later stages to hand off to
    record: dict = {"deadline_unix": deadline_unix}
    if budget_seconds is not None:
        record["budget_seconds"] = budget_seconds
    if started_unix is not None:
        record["started_unix"] = started_unix
    try:
        Path(LEG_DEADLINE_FILENAME).write_text(
            json.dumps(record) + "\n",
            encoding="utf-8",
        )
    except OSError as error:
        # Best-effort for THIS process, but later legs lose the shared
        # deadline when the handoff file cannot be written -- surface it.
        logging.warning("run_budget: could not write leg deadline file: %s", error)


def _leg_record() -> dict | None:
    """Parsed workspace leg-deadline record, if one is readable."""
    if not os.getenv("GITHUB_RUN_ID", "").strip():
        return None
    try:
        recorded = json.loads(
            Path(LEG_DEADLINE_FILENAME).read_text(encoding="utf-8")
        )
    except (OSError, ValueError, TypeError):
        return None
    return recorded if isinstance(recorded, dict) else None


# --- Per-stage minimum guarantees -------------------------------------------
#: Env var naming the download stage of this process.  The workflow
#: sets it on the primary / Japan / rescue steps; the three stages
#: share ONE leg deadline (HQ-C-03), which let an early stage consume
#: the entire leg and starve the later ones (run 48503848673: the
#: primary stage's silent stall left the Japan and rescue stages with
#: nothing).  Each stage now caps its own run at a cumulative share
#: of the leg budget, so later stages keep a guaranteed minimum:
#: Japan always has at least (japan - primary) of the leg, rescue at
#: least (1 - japan).
STAGE_ENV = "DOWNLOAD_STAGE"
_STAGE_CUMULATIVE_SHARES = {
    "primary": ("DOWNLOAD_STAGE_SHARE_PRIMARY", 0.50),
    "japan": ("DOWNLOAD_STAGE_SHARE_JAPAN", 0.80),
    "rescue": ("DOWNLOAD_STAGE_SHARE_RESCUE", 1.00),
}


def download_stage() -> str | None:
    """This process's download stage, if the workflow named one."""
    stage = os.getenv(STAGE_ENV, "").strip().casefold()
    return stage if stage in _STAGE_CUMULATIVE_SHARES else None


def _stage_cumulative_share(stage: str | None) -> float | None:
    if stage is None:
        return None
    env_name, default = _STAGE_CUMULATIVE_SHARES[stage]
    share = _env_seconds(env_name, default)
    return share if 0 < share <= 1 else default


def _stage_cap_remaining(
    stage: str | None,
    leg_started_unix: float | None,
    leg_budget_seconds: float | None,
) -> float | None:
    """Seconds this stage may still use under its cumulative share.

    ``None`` when the share cannot be computed (unknown stage, or the
    leg's start/total were not recorded) -- callers then fall back to
    the plain leg remainder.
    """
    share = _stage_cumulative_share(stage)
    if share is None or leg_started_unix is None or not leg_budget_seconds:
        return None
    return leg_started_unix + share * leg_budget_seconds - time.time()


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

    Budget-stall fix: when the workflow names this process's stage
    (``DOWNLOAD_STAGE``), the stage's own run is additionally capped
    at its cumulative share of the leg budget, so an early stage can
    no longer starve the later stages of their guaranteed minimum.
    """
    global _deadline, _budget_seconds, _anchored_monotonic
    if _deadline is not None:
        return _deadline
    stage = download_stage()
    leg_unix = leg_deadline_unix()
    if leg_unix is not None:
        remaining = leg_unix - time.time()
        if remaining <= 0:
            # Anchor an already-exhausted deadline so callers see
            # "do not start" instead of a fresh budget.
            _deadline = time.monotonic()
            _budget_seconds = 0.0
            _anchored_monotonic = _deadline
            record_consumption("begin")
            return _deadline
        effective = remaining
        record = _leg_record()
        if record is not None:
            cap = _stage_cap_remaining(
                stage,
                _finite_or_none(record.get("started_unix")),
                _finite_or_none(record.get("budget_seconds")),
            )
            # Only cap when the share still leaves time; if a previous
            # stage already overran its share (possible only when the
            # share was not yet enforced), fall back to the plain leg
            # remainder rather than starving this stage to zero.
            if cap is not None and cap > 0:
                effective = min(remaining, cap)
        _deadline = time.monotonic() + effective
        _budget_seconds = effective
        _anchored_monotonic = time.monotonic()
        record_consumption("begin")
        return _deadline
    budget = run_timeout() if seconds is None else seconds
    if budget <= 0:
        return None
    started_unix = time.time()
    _record_leg_deadline(started_unix + budget, budget, started_unix)
    effective = budget
    cap = _stage_cap_remaining(stage, started_unix, budget)
    if cap is not None and cap > 0:
        effective = min(budget, cap)
    _deadline = time.monotonic() + effective
    _budget_seconds = effective
    _anchored_monotonic = time.monotonic()
    record_consumption("begin")
    return _deadline


def _finite_or_none(value: object) -> float | None:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    return number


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
    global _deadline, _budget_seconds, _anchored_monotonic
    _deadline = None
    _budget_seconds = None
    _anchored_monotonic = None
    _ledger.clear()


def record_consumption(label: str) -> None:
    """Append a labeled snapshot to the budget consumption ledger.

    No-op when no download budget is active, so callers on hot paths
    (CLI version resolution, HTTP layer) can record unconditionally.
    """
    if _deadline is None or _anchored_monotonic is None:
        return
    _ledger.append(
        {
            "label": label,
            "elapsed_seconds": round(time.monotonic() - _anchored_monotonic, 3),
            "remaining_seconds": round(_deadline - time.monotonic(), 3),
        }
    )


def budget_ledger() -> dict:
    """Budget consumption ledger for the leg result file.

    Shows the stage's effective budget, how much is consumed so far,
    and the labeled checkpoints recorded along the way -- the record
    whose absence made run 48503848673's 16-minute stall invisible.
    """
    if _deadline is None or _anchored_monotonic is None:
        return {"budget_active": False, "entries": list(_ledger)}
    return {
        "budget_active": True,
        "stage": download_stage(),
        "budget_seconds": _budget_seconds,
        "elapsed_seconds": round(time.monotonic() - _anchored_monotonic, 3),
        "remaining_seconds": round(_deadline - time.monotonic(), 3),
        "leg_deadline_unix": leg_deadline_unix(),
        "entries": list(_ledger),
    }


def cap_download_timeout(requested: float | None) -> float | None:
    """Cap a subprocess timeout at the remaining download budget.

    Mirror of :func:`cap_build_timeout` for the download leg: raises
    :class:`DownloadBudgetExhausted` when the budget is spent, so a
    subprocess (e.g. the CLI version-list call) can never hang past
    the budget that governs the run it serves.
    """
    remaining = run_remaining()
    if remaining is None:
        return requested
    if remaining <= 0:
        raise DownloadBudgetExhausted(
            "download budget exhausted; refusing to start a new subprocess"
        )
    if requested is None or requested <= 0:
        return remaining
    return min(requested, remaining)


@contextlib.contextmanager
def download_run_budget(seconds: float | None = None) -> Iterator[None]:
    """Scope a run budget, restoring any previous deadline afterwards.

    Unlike :func:`begin_download_run` this always applies the given
    budget for the block (keeping an earlier existing deadline if it
    is sooner), which makes it safe for tests and nested callers.
    """
    global _deadline, _budget_seconds, _anchored_monotonic
    previous = _deadline
    previous_budget = _budget_seconds
    previous_anchor = _anchored_monotonic
    budget = run_timeout() if seconds is None else seconds
    if budget > 0:
        candidate = time.monotonic() + budget
        _deadline = candidate if previous is None else min(previous, candidate)
        _budget_seconds = _deadline - time.monotonic()
        _anchored_monotonic = time.monotonic()
    try:
        yield
    finally:
        _deadline = previous
        _budget_seconds = previous_budget
        _anchored_monotonic = previous_anchor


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
        except OSError as error:
            logging.warning("run_budget: could not write build leg deadline file: %s", error)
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
