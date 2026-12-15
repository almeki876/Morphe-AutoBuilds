#!/usr/bin/env python3
"""Expiry and runtime-review ledger for Morphe-AutoBuilds (PDCA P-62/P-94).

This module is the single source for *when* credentials, certificates and
runtime pins need human attention.  It deliberately contains no secret
values: only names, expiry dates (or ``None`` when the expiry has not been
recorded yet), a review-by date, and where to renew.

SETUP.md / SETUP.ja.md mirror the tables below for humans;
``scripts/check_docs_consistency.py`` fails if a ledger entry disappears
from the docs.  The weekly reminder job in
``.github/workflows/dependabot-automerge.yml`` runs this script and opens
or updates one issue when anything is due within the warning window.

An item is "due" when its expiry date or its review-by date falls within
``WARNING_DAYS`` of today (or has already passed).  Items whose expiry is
unknown carry a review-by date instead: by that date a person must record
the real expiry here and in SETUP, or rotate the credential.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import date, timedelta

WARNING_DAYS = 30


@dataclass(frozen=True)
class LedgerItem:
    name: str
    kind: str  # "credential", "certificate" or "runtime"
    expires: date | None  # None = expiry not recorded yet
    review_by: date
    renew_at: str  # where a person renews / reviews it (no secret values)
    note: str = ""


# Credential expiries were not recorded anywhere before 2026-12-15
# (PDCA J-06).  Unknown expiries therefore get a review-by date six
# months out: record the real expiry then, or rotate.
_UNKNOWN_REVIEW = date(2027, 6, 15)

LEDGER: tuple[LedgerItem, ...] = (
    LedgerItem(
        name="PAT",
        kind="credential",
        expires=None,
        review_by=_UNKNOWN_REVIEW,
        renew_at="GitHub account settings -> Developer settings -> "
        "Personal access tokens; then update the PAT repository secret",
        note="Private patch sources, secret updates, backup repository",
    ),
    LedgerItem(
        name="TS_OAUTH_SECRET",
        kind="credential",
        expires=None,
        review_by=_UNKNOWN_REVIEW,
        renew_at="Tailscale admin console -> Settings -> OAuth clients; "
        "then update the TS_OAUTH_CLIENT_ID / TS_OAUTH_SECRET secrets",
        note="GitHub Actions to Tailscale connection",
    ),
    LedgerItem(
        name="GPLAY_AAS_TOKEN",
        kind="credential",
        expires=None,
        review_by=_UNKNOWN_REVIEW,
        renew_at="Repository Operations -> register-google-play task "
        "(re-registration rewrites GPLAY_EMAIL / GPLAY_AAS_TOKEN)",
        note="Google Play download account",
    ),
    LedgerItem(
        name="GPLAYDL_API_KEY",
        kind="credential",
        expires=None,
        review_by=_UNKNOWN_REVIEW,
        renew_at="gplaydl account/API key page; then update the "
        "GPLAYDL_API_KEY repository secret",
        note="Google Play downloads via gplaydl",
    ),
    LedgerItem(
        name="VIRUSTOTAL_API_KEY",
        kind="credential",
        expires=None,
        review_by=_UNKNOWN_REVIEW,
        renew_at="VirusTotal account -> API key; then update the "
        "VIRUSTOTAL_API_KEY repository secret",
        note="Original-APK scans; daily quota is tracked separately",
    ),
    LedgerItem(
        name="keystore/public.jks signing certificate",
        kind="certificate",
        # Verified locally with keytool on 2026-12-15:
        # Valid from 2021-12-16 until 3021-04-18 (alias "public").
        expires=date(3021, 4, 18),
        review_by=date(3020, 4, 18),
        renew_at="Replace keystore/public.jks and re-sign; every installed "
        "APK would stop updating in place, so treat as a migration",
        note="Public signing keystore (publishing the key is by design)",
    ),
    # Runtime pins Dependabot cannot raise (workflow input values).
    # Review at least once a year; review_by dates sit before the
    # expected end-of-life of each pin so migration is not rushed.
    LedgerItem(
        name="Python 3.11",
        kind="runtime",
        expires=None,
        review_by=date(2027, 6, 1),
        renew_at=".github/actions/setup-python-project/action.yml "
        "(python-version input)",
        note="Python 3.11 end-of-life is expected in autumn 2027",
    ),
    LedgerItem(
        name="ubuntu-24.04 runner image",
        kind="runtime",
        expires=None,
        review_by=date(2027, 12, 1),
        renew_at="runs-on values in .github/workflows/*.yml",
        note="Annual runtime inventory",
    ),
    LedgerItem(
        name="Temurin JDK 21",
        kind="runtime",
        expires=None,
        review_by=date(2027, 12, 1),
        renew_at="java-version input in .github/workflows/build.yml",
        note="Annual runtime inventory",
    ),
    LedgerItem(
        name="Go 1.26.11",
        kind="runtime",
        expires=None,
        review_by=date(2027, 12, 1),
        renew_at="go-version inputs in .github/workflows/operations.yml "
        "(both occurrences must stay equal; check_docs_consistency.py "
        "enforces this)",
        note="Annual runtime inventory",
    ),
)


def due_items(today: date, warning_days: int = WARNING_DAYS) -> list[dict]:
    """Ledger items needing attention within the warning window."""
    horizon = today + timedelta(days=warning_days)
    due: list[dict] = []
    for item in LEDGER:
        deadline = item.expires if item.expires is not None else item.review_by
        # A recorded expiry far in the future still gets its review_by
        # honoured when that is earlier (certificate migration runway).
        deadline = min(deadline, item.review_by) if item.expires else deadline
        if deadline <= horizon:
            due.append(
                {
                    "name": item.name,
                    "kind": item.kind,
                    "expires": item.expires.isoformat() if item.expires else None,
                    "review_by": item.review_by.isoformat(),
                    "deadline": deadline.isoformat(),
                    "overdue": deadline < today,
                    "renew_at": item.renew_at,
                    "note": item.note,
                }
            )
    return due


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--today",
        help="override today's date (YYYY-MM-DD), for tests",
    )
    parser.add_argument(
        "--warning-days",
        type=int,
        default=WARNING_DAYS,
        help="warn this many days before a deadline (default %(default)s)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
    )
    args = parser.parse_args(argv)
    today = date.fromisoformat(args.today) if args.today else date.today()
    due = due_items(today, args.warning_days)
    if args.format == "json":
        print(json.dumps({"today": today.isoformat(), "due": due}, indent=2))
    elif due:
        for item in due:
            state = "OVERDUE" if item["overdue"] else "due"
            print(
                f"{state}: {item['name']} ({item['kind']}) "
                f"deadline {item['deadline']} "
                f"expires={item['expires'] or 'unrecorded'} "
                f"review_by={item['review_by']}"
            )
            print(f"  renew/review at: {item['renew_at']}")
            if item["note"]:
                print(f"  note: {item['note']}")
    else:
        print(f"No ledger items due within {args.warning_days} days of {today}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
