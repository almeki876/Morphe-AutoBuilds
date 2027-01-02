#!/usr/bin/env python3
"""Release tags that must never be resumed or re-folded.

On 2027-01-01 the VT usage ledger / signer registry commit paths
were found to have silently lost every fold since 2026-12-26
(the create-release ledger commit rebased without --autostash
over unstaged signer changes, and the persist state publisher's
``git reset --hard`` wiped the unpacked copies).  The lost folds
were recovered on 2027-01-02 (commit 0ee75c2) from the original
create-release logs as tag-level synthetic deltas: VT 470
requests and 303 signer observations across the 17 tags below
were folded under their original release tags, but under
synthetic delta file keys, because the per-leg breakdown no
longer exists in the logs.  (Recovery totals were VT 478 =
470 scan + 8 recovery, all under these 17 tags, and signer
339, of which 303 sit under these tags and 36 under tags
whose pushes had not failed.)

That makes resuming any of these tags a double-count: a resume
collects the draft's original per-leg deltas and folds them
under the same tag, and the fold-history idempotence keys
(tag + file) do not match the synthetic recovery keys, so the
original amounts would land a second time.  The recovery commit
message recorded "do not resume these tags", but a commit
message stops nobody; this module is the machine guard.

Every path that can fold ledger / registry deltas under a
release tag must refuse these tags before folding:

- the resume-draft-release job (early workflow step, CLI here),
- scripts/aggregate_vt_usage.py and
  scripts/aggregate_signer_observations.py (fold_tag check),
- scripts/recover_virustotal_results.py direct recovery record
  (warns and skips the ledger record instead of double-counting;
  the resume job itself already failed at the early step).

Removing a tag from this list re-opens the double-count and
needs the same evidence standard as the recovery itself.
"""

from __future__ import annotations

import os
import sys

# The 17 tags whose VT / signer folds were lost by the commit
# paths and recovered as synthetic tag-level deltas on
# 2027-01-02.  Sorted chronologically; do not trim.
RESUME_FORBIDDEN_TAGS = frozenset({
    "2026.12.26.1614",
    "2026.12.26.1847",
    "2026.12.26.2035",
    "2026.12.26.2313",
    "2026.12.27.1042",
    "2026.12.27.1901",
    "2026.12.27.2316",
    "2026.12.28.0247",
    "2026.12.28.2045",
    "2026.12.28.2315",
    "2026.12.29.0841",
    "2026.12.29.0918",
    "2026.12.29.2316",
    "2026.12.30.2319",
    "2026.12.31.2317",
    "2027.01.01.1102",
    "2027.01.01.1443",
})


class ResumeForbiddenTagError(RuntimeError):
    """A resume / fold was attempted under a recovered tag."""


def is_resume_forbidden(tag: str | None) -> bool:
    return bool(tag) and tag.strip() in RESUME_FORBIDDEN_TAGS


def assert_tag_may_fold(tag: str | None, context: str) -> None:
    """Raise before any fold under a recovered (forbidden) tag."""
    if is_resume_forbidden(tag):
        raise ResumeForbiddenTagError(
            f"{context}: release tag {tag.strip()} must not be "
            "resumed or re-folded. Its VT usage / signer folds "
            "were lost by the ledger commit paths and recovered "
            "on 2027-01-02 as synthetic tag-level deltas "
            "(commit 0ee75c2); folding the original per-leg "
            "deltas under this tag would double-count them. "
            "See scripts/resume_forbidden_tags.py."
        )


def main(argv: list[str] | None = None) -> int:
    """CLI guard for the resume-draft-release workflow step.

    Tag comes from the first argument, else RESUME_DRAFT_TAG,
    else RELEASE_TAG.  An empty tag fails closed: this guard is
    only wired into the resume job, where the tag is required,
    so empty means misconfiguration, not "nothing to check".
    """
    args = list(sys.argv[1:] if argv is None else argv)
    tag = ""
    if args:
        tag = args[0].strip()
    if not tag:
        tag = os.environ.get("RESUME_DRAFT_TAG", "").strip()
    if not tag:
        tag = os.environ.get("RELEASE_TAG", "").strip()
    if not tag:
        print(
            "::error::Resume forbidden-tag guard got no tag "
            "(argument, RESUME_DRAFT_TAG and RELEASE_TAG all "
            "empty); refusing to proceed (fail-closed)."
        )
        return 1
    try:
        assert_tag_may_fold(tag, "resume-draft-release")
    except ResumeForbiddenTagError as error:
        print(f"::error::{error}")
        return 1
    print(f"Resume forbidden-tag guard: {tag} may proceed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
