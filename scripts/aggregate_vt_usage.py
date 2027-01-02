#!/usr/bin/env python3
"""Fold per-leg VirusTotal scan deltas into the daily usage ledger.

PDCA P-63: each download leg records its scan-side VT consumption
as ``vt-usage-delta.json`` (see scripts/scan_virustotal.py), which
rides the leg-meta bundle into the create-release job under
``vt-usage/``.  Every leg starts from the same committed ledger,
so legs cannot commit it themselves; this step sums the deltas
into ``virustotal-api-usage.json`` once, and the persist job
commits the result.  Recovery-side consumption is recorded
directly by scripts/recover_virustotal_results.py.

A malformed delta raises (like the signer fold), and a positive
delta that does not land in the ledger raises: on 2027-01-01 the fold
succeeded (+46) and the commit paths then silently lost it, so
"delta present, ledger unchanged" must fail loudly instead of
publishing green with the accounting gone.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.resume_forbidden_tags import (  # noqa: E402
    assert_tag_may_fold,
)
from scripts.virustotal_report import record_vt_api_usage  # noqa: E402

LEDGER = Path("virustotal-api-usage.json")
DELTA_DIR = Path("vt-usage")


def _load_delta_entries(
    delta_dir: Path,
) -> list[tuple[str, str, str, int]]:
    """Validate every delta up front: (relpath, day, source, count).

    All-or-nothing: a malformed delta (including a bad day) raises
    before anything is folded, so a partial fold can never be
    committed and then re-folded on re-run.
    """
    import datetime

    entries: list[tuple[str, str, str, int]] = []
    for path in sorted(delta_dir.rglob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            raw_entries = (
                payload.get("entries")
                if isinstance(payload, dict)
                else None
            )
            if isinstance(raw_entries, list):
                iterable = raw_entries
            elif isinstance(payload, dict) and "requests" in payload:
                iterable = [payload]  # legacy version-1 shape
            else:
                raise ValueError("unknown delta shape")
            for item in iterable:
                if not isinstance(item, dict):
                    raise ValueError("delta entry is not an object")
                requests = item["requests"]
                day = str(item["day"])
                datetime.date.fromisoformat(day)
                source = str(item.get("source") or "scan")
                if (
                    isinstance(requests, bool)
                    or not isinstance(requests, int)
                    or requests < 0
                ):
                    raise ValueError(f"bad requests value {requests!r}")
                entries.append(
                    (
                        str(path.relative_to(delta_dir)),
                        day,
                        source,
                        requests,
                    )
                )
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise RuntimeError(
                f"VT usage delta {path} is malformed: {error}"
            ) from error
    return entries


def aggregate(
    delta_dir: Path = DELTA_DIR,
    ledger: Path = LEDGER,
    fold_tag: str | None = None,
) -> int:
    """Sum deltas into the ledger; return total requests folded.

    Idempotence is per delta, not per tag: the ledger carries a
    ``fold_history`` of {tag, file, day, source, count} records.
    A re-run / resume re-dispatch folds only the increment above
    what history already recorded for that delta, so the same
    tag with a genuinely new delta still lands, and a concurrent
    run's larger count never reads as "already landed".  The
    fold is atomic: validate everything, fold into a temp copy,
    stamp history, verify landing, then replace.
    """
    if fold_tag is None:
        fold_tag = os.environ.get("RELEASE_TAG", "").strip()
    # Recovered tags (2027-01-02 synthetic-delta recovery) must
    # never fold again: the original per-leg deltas would land
    # a second time under non-matching idempotence keys.
    assert_tag_may_fold(fold_tag, "aggregate_vt_usage")
    if not delta_dir.is_dir():
        print("No VT usage deltas collected; ledger untouched.")
        return 0
    entries = _load_delta_entries(delta_dir)
    if not fold_tag and any(count > 0 for *_, count in entries):
        # History keys are tag-scoped; an empty tag would collide
        # across runs and silently skip a later run's delta.
        raise RuntimeError(
            "RELEASE_TAG is unset but positive VT usage deltas "
            "exist; refusing to fold without a fold tag "
            "(fail-closed accounting)."
        )
    payload: dict = {}
    if ledger.is_file():
        try:
            loaded = json.loads(ledger.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise RuntimeError(
                f"VT usage ledger {ledger} is unreadable: {error}"
            ) from error
        if isinstance(loaded, dict):
            payload = loaded
    history = payload.get("fold_history")
    if not isinstance(history, list):
        history = []
    recorded: dict[tuple[str, str, str, str], int] = {}
    for record in history:
        if not isinstance(record, dict):
            continue
        key = (
            str(record.get("tag") or ""),
            str(record.get("file") or ""),
            str(record.get("day") or ""),
            str(record.get("source") or ""),
        )
        count = record.get("count")
        if isinstance(count, int) and not isinstance(count, bool):
            recorded[key] = max(recorded.get(key, 0), count)
    increments: dict[tuple[str, str], int] = {}
    new_history = list(history)
    for relpath, day, source, count in entries:
        if count <= 0:
            continue
        already = recorded.get((fold_tag, relpath, day, source), 0)
        increment = count - already
        if increment <= 0:
            continue
        increments[(day, source)] = (
            increments.get((day, source), 0) + increment
        )
        new_history.append(
            {
                "tag": fold_tag,
                "file": relpath,
                "day": day,
                "source": source,
                "count": count,
            }
        )
    if not increments:
        print(
            "No un-folded VT usage deltas; ledger untouched "
            "(idempotent re-run)."
        )
        return 0
    before = _ledger_counts(ledger)
    temporary = ledger.with_name(ledger.name + ".fold-tmp")
    if ledger.is_file():
        temporary.write_text(
            ledger.read_text(encoding="utf-8"), encoding="utf-8"
        )
    elif temporary.exists():
        temporary.unlink()
    total = 0
    try:
        for (day, source), requests in sorted(increments.items()):
            try:
                summary = record_vt_api_usage(
                    temporary, requests, source=source, day=day
                )
            except Exception as error:
                raise RuntimeError(
                    f"VT usage delta of {requests} {source} "
                    f"request(s) on {day} did not land in "
                    f"{ledger}: {error}"
                ) from error
            total += requests
            print(
                f"VT usage ledger: +{requests} {source} "
                f"request(s) on {day} (total {summary['total']})"
            )
            if summary.get("over_threshold"):
                print(
                    "::warning::VirusTotal daily API usage reached "
                    "the warning threshold; see the usage ledger."
                )
        if not temporary.is_file():
            raise RuntimeError(
                f"VT usage delta did not land in {ledger}: "
                "recorder wrote nothing"
            )
        folded = json.loads(temporary.read_text(encoding="utf-8"))
        folded["fold_history"] = new_history[-500:]
        if fold_tag:
            folded["last_fold_tag"] = fold_tag
        temporary.write_text(
            json.dumps(folded, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        # Landing check, excluding days retention legitimately
        # pruned (older than 30 days before the newest day).
        import datetime

        after = _ledger_counts(temporary)
        all_days = [day for day, _ in increments] + [
            day for day, _ in after
        ]
        newest = max(
            datetime.date.fromisoformat(day) for day in all_days
        )
        cutoff = (newest - datetime.timedelta(days=30)).isoformat()
        for (day, source), requests in sorted(increments.items()):
            if day < cutoff:
                continue
            landed = after.get((day, source), 0) - before.get(
                (day, source), 0
            )
            if landed < requests:
                raise RuntimeError(
                    f"VT usage delta of {requests} {source} "
                    f"request(s) on {day} did not land in {ledger} "
                    f"(ledger grew by {landed}); refusing to "
                    "report the fold as done."
                )
        temporary.replace(ledger)
    except BaseException:
        if temporary.exists():
            temporary.unlink()
        raise
    return total

def _ledger_counts(
    ledger: Path,
) -> dict[tuple[str, str], int]:
    """Per-(day, source) counts currently in the ledger ({} if none)."""
    if not ledger.is_file():
        return {}
    try:
        payload = json.loads(ledger.read_text(encoding="utf-8"))
        days = payload["days"]
        if not isinstance(days, dict):
            raise ValueError("ledger days is not an object")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise RuntimeError(
            f"VT usage ledger {ledger} is unreadable: {error}"
        ) from error
    counts: dict[tuple[str, str], int] = {}
    for day, entry in days.items():
        if not isinstance(entry, dict):
            continue
        by_source = entry.get("by_source")
        if not isinstance(by_source, dict):
            continue
        for source, count in by_source.items():
            if isinstance(count, int) and not isinstance(count, bool):
                counts[(str(day), str(source))] = count
    return counts


def main() -> int:
    try:
        aggregate()
    except RuntimeError as error:
        print(f"::error::{error}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
