#!/usr/bin/env python3
"""Pre-dispatch GitHub API budget check for a build run.

The installation API quota is the binding constraint on a split
run: 2026-12-11 the back run lost legs when the quota ran dry
mid-run, and waiting out the hourly reset is only a backstop.
This check estimates a run's API cost from its leg count BEFORE
dispatch and defers the dispatch when the visible headroom cannot
cover the budget, so the run starts into a fresh quota window
instead of dying inside one.

Cost model (measured from the call sites in
scripts/draft_release.py with MORPHE_API_COUNT_FILE, after the
2026-12-11 reduction; one "call" = one gh/API invocation, with
paginated listings counted per page and gh-internal per-file
upload POSTs counted per file):

- download leg: seeded draft id (ensure job output) -> by-id
  draft proof 1 + one batched upload invocation carrying
  leg-meta bundle + base APK (gh lookup + 2 file POSTs) = 4.
  The leg-meta bundle also rides a workflow artifact (runtime
  token, not core quota) for same-run tail collects.
- build leg collect: by-id proof 1 + asset listing pages
  (assets/100) + base-APK download 1 = 2 + pages.  Download
  results restore from the leg-meta artifact.
- upload leg: by-id proof 1 + APK upload (lookup + 1 POST) = 3.
  (Success legs no longer archive job logs.)
- tail (collect/publish/report/persist): patched-APK download
  1/leg, transfer deletes 2/leg (leg-meta + base, REST, one
  listing), listings/integrity/publish/issues/state ~ 100 fixed
  + pages.  Leg-meta payloads restore from artifacts; the draft
  copy is the resume-from-draft fallback only.

A run spans more than one hourly window, so the budget that must
fit in the CURRENT window is capped: deferring until headroom
covers a whole 92-leg run would defer forever when the budget
exceeds the hourly limit.  The required headroom is therefore
min(estimated total, HEADROOM_CAP_FRACTION * limit) -- enough
that the first window's legs are not dispatched into a nearly
dry quota; later windows refill while the run proceeds.

Headroom source: ``gh api rate_limit`` core remaining/limit.
That endpoint does not consume quota.  It is a PROXY: the
installation quota that actually binds matrix legs is not
directly readable, and core remaining for the dispatch token may
not be the same bucket the legs spend from.  Treat a defer as
"quota visibly low", not as an exact prediction.  An unreadable
quota does not defer (exit 2): low headroom must be proven, not
assumed -- the in-run wait-out remains the backstop.

Exit codes: 0 = dispatch may proceed, 3 = defer (headroom below
budget), 2 = quota unreadable (caller proceeds with a warning).

Manual dispatch: run before dispatching build.yml by hand, e.g.
``python3 scripts/check_dispatch_quota.py --legs 92`` (add
``--remaining``/``--limit`` to evaluate known values offline).
operations.yml runs this automatically before its dispatch.
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys

# Per-leg and tail costs; see the module docstring for derivation.
DOWNLOAD_LEG_CALLS = 4
UPLOAD_LEG_CALLS = 3
BUILD_COLLECT_FIXED_CALLS = 2  # + asset-listing pages, shared below
TAIL_PER_LEG_CALLS = 3  # 1 APK download + 2 transfer deletes
TAIL_FIXED_CALLS = 100
# Assets per leg on the draft after aggregation: leg-meta bundle,
# base APK, patched APK (build-status rides an artifact).
ASSETS_PER_LEG = 3
HEADROOM_CAP_FRACTION = 0.8
# Never dispatch into less than this, however small the run: the
# old flat guard (operations.yml E-B1) is the floor of the budget.
MIN_HEADROOM = 500


def estimate_run_calls(legs: int) -> int:
    """Estimated total GitHub API calls for a run of ``legs`` legs."""
    if legs < 0:
        raise ValueError("legs must be >= 0")
    # At build-collect time the draft holds leg-meta + base APK
    # (2/leg); by the tail it also holds the patched APK (3/leg).
    build_pages = math.ceil(2 * legs / 100) if legs else 0
    tail_pages = math.ceil(ASSETS_PER_LEG * legs / 100) if legs else 0
    per_leg = (
        DOWNLOAD_LEG_CALLS
        + UPLOAD_LEG_CALLS
        + BUILD_COLLECT_FIXED_CALLS
        + TAIL_PER_LEG_CALLS
    )
    # Build-collect listing pages are paid once per build leg.
    return (
        per_leg * legs + build_pages * legs
        + TAIL_FIXED_CALLS + 4 * tail_pages
    )


def required_headroom(legs: int, limit: int | None) -> int:
    """Headroom that must be visible before dispatching."""
    budget = estimate_run_calls(legs)
    if limit:
        budget = min(budget, int(HEADROOM_CAP_FRACTION * limit))
    return max(MIN_HEADROOM, budget)


def read_core_quota() -> tuple[int, int] | None:
    """(remaining, limit) from `gh api rate_limit`, or None."""
    try:
        result = subprocess.run(
            ["gh", "api", "rate_limit"],
            check=False, text=True, capture_output=True, timeout=60,
        )
        if result.returncode != 0:
            return None
        core = json.loads(result.stdout or "{}")["resources"]["core"]
        return int(core["remaining"]), int(core["limit"])
    except Exception:  # noqa: BLE001 - unreadable quota, see docstring
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--legs", type=int, default=92,
        help="Matrix legs the run will execute (default: full run)",
    )
    parser.add_argument("--remaining", type=int, default=None,
                        help="Known core remaining (skip the gh call)")
    parser.add_argument("--limit", type=int, default=None,
                        help="Known core limit (skip the gh call)")
    args = parser.parse_args(argv)

    estimate = estimate_run_calls(args.legs)
    if args.remaining is not None:
        remaining, limit = args.remaining, args.limit
    else:
        quota = read_core_quota()
        if quota is None:
            print(
                "::warning::Could not read API rate-limit headroom; "
                "proceeding with dispatch (in-run wait-out is the "
                "backstop)."
            )
            return 2
        remaining, limit = quota
    required = required_headroom(args.legs, limit)
    print(
        f"API budget: {args.legs} leg(s) estimated at {estimate} "
        f"call(s) for the whole run; required headroom {required}; "
        f"core remaining {remaining}"
        + (f" of {limit}" if limit else "")
        + " (installation quota is not directly readable; core is "
        "a proxy)."
    )
    if remaining < required:
        print(
            f"::warning::API headroom {remaining} is below the "
            f"dispatch budget {required} for {args.legs} leg(s); "
            "deferring dispatch to a fresher quota window instead "
            "of dispatching into an exhausted quota."
        )
        return 3
    print("API headroom covers the dispatch budget.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
