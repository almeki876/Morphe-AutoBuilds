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
  leg-meta bundle + base APK + build-status bundle (gh lookup +
  3 file POSTs) = 5.  The leg-meta bundle also rides a workflow
  artifact (runtime token, not core quota) for same-run tail
  collects.
- build leg collect: by-id proof 1 + asset listing pages
  (assets/100) + base-APK download 1 = 2 + pages.  Download
  results restore from the leg-meta artifact.
- upload leg: by-id proof 1 + APK upload (lookup + 1 POST) = 3.
  (Success legs no longer archive job logs.)
- tail (collect/publish/report/persist): patched-APK download
  1/leg, transfer deletes 3/leg (leg-meta + base + build-status,
  REST, one listing), listings/integrity/publish/issues/state
  ~ 100 fixed + pages.  Leg-meta payloads restore from
  artifacts; the draft copy is the resume-from-draft fallback
  only.

PDCA P-15: the model above counted only the draft_release.py
surface.  The uncounted spend is now modelled explicitly instead
of being waved at:

- base-APK cache: the asset listing is taken once per run by the
  ensure job (releases list + asset pages at per_page=100, asset
  count capped at 800 by cache policy) and shared to download
  legs as an artifact snapshot; each leg then spends at most one
  cache-hit download.  (Before the snapshot, every leg paged the
  whole cache release itself: up to ~27 pages/leg at the old
  per_page=30, ~830 calls for 92 legs at 200 assets, all outside
  the model.)
- patch-bundle cache restore in build legs: listing + download
  ~ 2/leg.
- fixed uncounted: upstream source checks (one per sources/*.json),
  issue listing/close/report surfaces and state persistence.

PDCA reaudit2 (P-15) found the cache UPDATE jobs still outside
the model, and they are candidate-proportional, not fixed:

- base-APK cache update (``update-base-apk-cache`` job, behind
  the upload matrix): collecting the shared base inputs from the
  draft (listing pages + 1 download/leg), then
  ``scripts/update_base_apk_cache.py`` -- 2 listing walks (the
  shared snapshot + the one batched post-upload verification;
  per-candidate verification walks were removed in the same fix,
  they cost up to ~8 pages x 184 candidates), 1 upload per
  candidate (APK + origin sidecar = 2/leg worst case) and up to
  1 prune delete per incoming candidate at the 800-asset cap.
- patch-bundle cache update (in the download-tools job, i.e.
  the first minutes of the run): 1 listing walk at the cap plus
  per-source uploads (bundle files + integrity manifest) for
  every configured source in the worst case where all changed.
- tripwire monitor polls: one ``gh run view`` per 120 s for up
  to its 6 h cap ~= 180 calls.

``estimate_breakdown`` exposes the parts so the run summary's
api-count partial total can be reconciled against the model
instead of compared to a single opaque number.

Window model (PDCA reaudit2): a run spans several hourly
windows, so requiring the whole-run total in the CURRENT window
both over-defers (a 92-leg run at remaining 1,500/5,000 was
refused although its first window spends far less) and -- via
the old ``min(total, 0.8 * limit)`` cap -- under-requires when
the limit is small (at limit 1,000 it waved a run through at
800 although the early phases alone spend more).  The required
headroom is therefore the FIRST-WINDOW spend, estimated by
phase from the job needs-chain: download-tools (patch-bundle
cache update) -> download matrix (12 parallel) -> build matrix
(12 parallel; collect + patch-bundle restore) can all land in
the first hour when legs are fast, so they are counted whole.
The upload matrix (4 parallel, behind both matrices), the tail
and the base-APK cache update sit behind two full matrices and
cannot also fit that hour; they spend from later windows while
the quota refills.  The one cap that remains is the limit
itself: when the first-window estimate exceeds the hourly
limit, requiring more than a full window would defer forever,
so a full window is required instead -- the maximum headroom
that can ever be visible, never a fraction of it.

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
``python3 scripts/check_dispatch_quota.py --legs 138`` (add
``--remaining``/``--limit`` to evaluate known values offline).
operations.yml runs this automatically before its dispatch.
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
from pathlib import Path

# Per-leg and tail costs; see the module docstring for derivation.
DOWNLOAD_LEG_CALLS = 5
UPLOAD_LEG_CALLS = 3
BUILD_COLLECT_FIXED_CALLS = 2  # + asset-listing pages, shared below
TAIL_PER_LEG_CALLS = 4  # 1 APK download + 3 transfer deletes
TAIL_FIXED_CALLS = 100
# Assets per leg on the draft after aggregation: leg-meta bundle,
# base APK, build-status bundle, patched APK (PDCA P-15: the
# build-status bundle joined the draft in the draft-resume fix;
# the old coefficient of 3 undercounted every listing page).
ASSETS_PER_LEG = 4
# Uncounted per-leg spend (PDCA P-15): one base-APK cache-hit
# download in the download leg, patch-bundle cache listing +
# download in the build leg.
CACHE_HIT_DOWNLOAD_CALLS = 1
PATCH_BUNDLE_RESTORE_CALLS = 2
# Base-APK cache listing, once per run via the shared snapshot:
# releases list (1 page at per_page=100 covers the cache draft
# among recent releases; the producer falls back to the API in
# legs when it cannot find it) + asset pages.  The asset count is
# capped at 800 by cache policy (P-22), so 8 pages bound it.
CACHE_ASSETS_ESTIMATE = 800
CACHE_LISTING_FIXED_CALLS = 2  # releases list + release lookup
# Fixed uncounted spend: one upstream check per configured source
# plus issue/state surfaces (~50). Counted from sources/ so adding a
# source cannot silently stale the estimate.
PATCH_SOURCES = len(
    list((Path(__file__).resolve().parent.parent / "sources").glob("*.json"))
)
UNCOUNTED_FIXED_CALLS = PATCH_SOURCES + 50
# Cache-update spend (PDCA reaudit2, P-15).  Base-APK candidates
# are the APK plus its origin sidecar; each is uploaded once and
# can force one prune delete at the asset cap.  Patch-bundle
# updates are per configured source (sources/*.json): bundle
# files + integrity manifest uploads in the all-changed worst
# case.  Tripwire polls every 120 s up to its 6 h cap.
CACHE_UPDATE_CANDIDATES_PER_LEG = 2
PATCH_UPDATE_CALLS_PER_SOURCE = 3
TRIPWIRE_POLL_CALLS = 180  # 6 h / 120 s
TRIPWIRE_FIRST_WINDOW_POLLS = 30  # 1 h / 120 s
# Never dispatch into less than this, however small the run: the
# old flat guard (operations.yml E-B1) is the floor of the budget.
MIN_HEADROOM = 500


def estimate_breakdown(legs: int) -> dict[str, int]:
    """Modelled API calls by surface, for reconciliation (P-15)."""
    if legs < 0:
        raise ValueError("legs must be >= 0")
    # At build-collect time the draft holds leg-meta + base APK +
    # build-status bundle (3/leg); by the tail it also holds the
    # patched APK (ASSETS_PER_LEG/leg).
    build_pages = math.ceil(3 * legs / 100) if legs else 0
    tail_pages = math.ceil(ASSETS_PER_LEG * legs / 100) if legs else 0
    cache_pages = math.ceil(CACHE_ASSETS_ESTIMATE / 100)
    return {
        # Counted draft_release surface.
        "download_legs": DOWNLOAD_LEG_CALLS * legs,
        "upload_legs": UPLOAD_LEG_CALLS * legs,
        # Build-collect listing pages are paid once per build leg.
        "build_collect": (BUILD_COLLECT_FIXED_CALLS + build_pages) * legs,
        "tail": TAIL_PER_LEG_CALLS * legs + TAIL_FIXED_CALLS + 4 * tail_pages,
        # Previously uncounted surfaces, now modelled (P-15).
        "base_apk_cache": (
            CACHE_LISTING_FIXED_CALLS + cache_pages
            + CACHE_HIT_DOWNLOAD_CALLS * legs
        ),
        "patch_bundle_cache": PATCH_BUNDLE_RESTORE_CALLS * legs,
        "uncounted_fixed": UNCOUNTED_FIXED_CALLS,
        # Cache-update jobs (PDCA reaudit2, P-15).  Base-APK:
        # draft collect (listing pages + 1 download/leg) + 2
        # listing walks at the cap (shared snapshot, batched
        # verification) + 1 upload and up to 1 prune delete per
        # candidate.  Patch-bundle: 1 listing walk at the cap +
        # per-source uploads.  Tripwire: polls to its 6 h cap.
        "base_apk_cache_update": (
            tail_pages + legs
            + 2 * cache_pages
            + 2 * CACHE_UPDATE_CANDIDATES_PER_LEG * legs
        ),
        "patch_bundle_cache_update": (
            cache_pages + PATCH_SOURCES * PATCH_UPDATE_CALLS_PER_SOURCE
        ),
        "tripwire_poll": TRIPWIRE_POLL_CALLS,
    }


def estimate_run_calls(legs: int) -> int:
    """Estimated total GitHub API calls for a run of ``legs`` legs."""
    return sum(estimate_breakdown(legs).values())


# Breakdown terms that can land in the first hourly window, by
# the job needs-chain (see the module docstring): everything up
# to and including the build matrix.  Upload, tail, base-APK
# cache update and the fixed issue/state surfaces sit behind
# both matrices and spend from later windows.
_FIRST_WINDOW_TERMS = (
    "download_legs",
    "build_collect",
    "base_apk_cache",
    "patch_bundle_cache",
    "patch_bundle_cache_update",
)


def first_window_calls(legs: int) -> int:
    """Estimated spend in the first hourly quota window."""
    breakdown = estimate_breakdown(legs)
    return (
        sum(breakdown[term] for term in _FIRST_WINDOW_TERMS)
        + TRIPWIRE_FIRST_WINDOW_POLLS
    )


def required_headroom(legs: int, limit: int | None) -> int:
    """Headroom that must be visible before dispatching.

    The first-window estimate (floored at MIN_HEADROOM), capped
    only by the limit itself: requiring more than a full window
    would defer forever, and requiring a fraction of the limit
    waved runs through below their early-phase spend.
    """
    required = max(MIN_HEADROOM, first_window_calls(legs))
    if limit:
        required = min(required, limit)
    return required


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
        "--legs", type=int, default=138,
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
        f"call(s) for the whole run, {first_window_calls(args.legs)} "
        f"in the first quota window; required headroom {required}; "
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
