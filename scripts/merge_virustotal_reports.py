"""Merge individual per-app VirusTotal scan reports into a single consolidated report."""

from __future__ import annotations

import argparse
from dataclasses import asdict, fields
import json
import math
from pathlib import Path
import sys
import time
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts.virustotal_report import (
    ScanResult,
    analysis_date_in_run,
    derive_verdict,
    effective_max_age_seconds,
    is_fresh_analysis_in_run,
    markdown_report,
    provenance_scan_started_at,
)

CACHE_VERSION = 1
SCAN_RESULT_FIELDS = {field.name for field in fields(ScanResult)}


def _analysis_date(item: dict[str, Any]) -> float:
    date = item.get("last_analysis_date")
    if isinstance(date, bool) or not isinstance(date, (int, float)):
        return float("-inf")
    return float(date)


_VERDICT_SEVERITY = {"clean": 0, "clean-tolerated": 1, "unknown": 2, "unsafe": 3}


def _is_cache_only(data: dict[str, Any]) -> bool:
    """A portable-cache file sharing the chunk directory, not a report.

    Cache files are ``{"version": 1, "results": {sha: entry}}`` with
    no failures/provenance; report chunks carry a results *list*.
    Cache-only files must not poison report provenance, and report
    chunks must not be mistaken for cache files.
    """
    return (
        "version" in data
        and isinstance(data.get("results"), dict)
        and "failures" not in data
        and "provenance" not in data
    )


def _valid_provenance(data: dict[str, Any]) -> dict[str, Any] | None:
    provenance = data.get("provenance")
    if not isinstance(provenance, dict):
        return None
    for key in ("run_id", "run_attempt", "release_tag"):
        value = provenance.get(key)
        if not isinstance(value, str) or not value.strip():
            return None
    return provenance


def _chunk_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(
        p for p in directory.rglob("*.json")
        if p.is_file() and not p.name.startswith(".")
    )


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.part")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Merge per-app VirusTotal JSON reports.")
    parser.add_argument(
        "--directory",
        type=Path,
        default=Path("vt-chunks"),
        help="Directory containing per-app virustotal report files",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=Path("virustotal_base_results.json"),
        help="Path for consolidated JSON report",
    )
    parser.add_argument(
        "--output-markdown",
        type=Path,
        default=Path("virustotal_base_results.md"),
        help="Path for consolidated Markdown report",
    )
    parser.add_argument(
        "--title",
        default="VirusTotal base APK scan results (before patching)",
        help="Heading title used in the Markdown report",
    )
    return parser.parse_args()


def load_chunk_results(directory: Path) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    # Results are keyed by (sha256, file), not by sha256 alone: the same
    # base APK (identical SHA-256) is scanned under a different file name by
    # each source's build job (e.g. "youtube-music-morphe-arm64-v8a.apk" and
    # "youtube-music-revanced-anddea-arm64-v8a.apk").  Keying by SHA-256
    # alone silently kept only one chunk's entry, and downstream consumers
    # (the release gate, the release-details generator) match results by
    # file-name prefix, so the overwritten names looked like they were
    # never scanned at all.
    #
    # HQ2 #4: only validated results enter the merged payload.  An
    # unparseable result, a future-dated/expired analysis, or a
    # broken chunk is recorded as a failure (naming the file when
    # known, so the gate withholds that pair; an unnamed chunk
    # failure also voids provenance, so the gate withholds every
    # pair) instead of vanishing from the markdown while remaining
    # in the gate JSON, or vice versa.
    combined_results: dict[tuple[str, str], dict[str, Any]] = {}
    combined_failures: set[str] = set()
    combined_cache: dict[str, Any] = {}
    now = time.time()

    for path in _chunk_files(directory):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"::warning::Invalid VirusTotal chunk {path}: {error}", flush=True)
            combined_failures.add(
                f"{path.name}: unreadable VirusTotal chunk ({error})"
            )
            continue

        if not isinstance(data, dict):
            print(
                f"::warning::Invalid VirusTotal chunk {path}: "
                f"expected a JSON object, got {type(data).__name__}",
                flush=True,
            )
            combined_failures.add(
                f"{path.name}: VirusTotal chunk is not a JSON object"
            )
            continue

        if not _is_cache_only(data):
            # Fresh date proof is per chunk: rows must date at or
            # after THIS chunk's scan start (minus clock skew).
            # A chunk whose provenance carries no scan_started_at
            # proves nothing about when its analyses started, so
            # every row in it drops as a failure (withhold).
            scan_started_at = provenance_scan_started_at(data)
            raw_results = data.get("results")
            if not isinstance(raw_results, list):
                combined_failures.add(
                    f"{path.name}: VirusTotal chunk has no results list"
                )
                raw_results = []
            for item in raw_results:
                label = (
                    str(item.get("file"))
                    if isinstance(item, dict) and item.get("file")
                    else path.name
                )
                obj = dict_to_scan_result(item) if isinstance(item, dict) else None
                date = item.get("last_analysis_date") if isinstance(item, dict) else None
                fresh = (
                    isinstance(date, (int, float))
                    and not isinstance(date, bool)
                    and math.isfinite(float(date))
                    and 0 <= float(date) <= now + 300
                    and obj is not None
                    # Fresh rule: only rows proving an analysis
                    # started this run (uploaded/reanalyzed +
                    # analysis_id + last_analysis_date at/after
                    # the chunk's scan_started_at minus skew)
                    # enter the merged report; hash-lookup, cache,
                    # previous-run and scan-start-less rows drop
                    # as failures so the gate withholds unknown.
                    and is_fresh_analysis_in_run(item, scan_started_at)
                    and now - float(date)
                    # Evidence window (separate from zero reuse):
                    # same-run rows survive merge/gate for 2 days
                    # (unsafe 1 day) as withholding/passing proof.
                    <= effective_max_age_seconds(
                        obj.verdict, evidence=True
                    )
                )
                if obj is None or not fresh:
                    reason = (
                        "unparseable scan result"
                        if obj is None
                        else "scan result has no fresh-analysis proof "
                        "(method/analysis_id/scan-start date) or its "
                        "date is missing, future-dated or past the "
                        "evidence window"
                    )
                    print(
                        f"::warning::Dropping {reason} for {label} "
                        f"from {path}; recording a scan failure.",
                        flush=True,
                    )
                    combined_failures.add(f"{label}: {reason} in merged report")
                    continue
                # Store the recomputed verdict: the payload must be
                # self-consistent before the gate re-derives it.
                validated = dict(item)
                validated["verdict"] = obj.verdict
                key = (obj.sha256, obj.file)
                existing = combined_results.get(key)
                if existing is None:
                    combined_results[key] = validated
                else:
                    # HQ2 #4/#20: on conflict the worse verdict wins
                    # (a fresh clean must not erase a malicious
                    # result for the same bytes; future-dated cleans
                    # are already rejected above), then the fresher
                    # analysis, then the later-sorted chunk.
                    new_rank = (
                        _VERDICT_SEVERITY.get(obj.verdict, 2),
                        _analysis_date(validated),
                    )
                    old_rank = (
                        _VERDICT_SEVERITY.get(str(existing.get("verdict")), 2),
                        _analysis_date(existing),
                    )
                    if new_rank >= old_rank:
                        combined_results[key] = validated

            raw_failures = data.get("failures")
            if not isinstance(raw_failures, list) or any(
                not isinstance(failure, str) for failure in raw_failures
            ):
                combined_failures.add(
                    f"{path.name}: VirusTotal chunk failures are malformed"
                )
            else:
                for failure in raw_failures:
                    if failure.strip():
                        combined_failures.add(failure.strip())

        # Verdict cache is never perpetuated (fresh rule): any
        # cache object in a chunk is ignored, so combined_cache
        # stays empty and no later run can reuse these verdicts.

    sorted_results = sorted(
        combined_results.values(),
        key=lambda r: (str(r.get("file") or ""), str(r.get("sha256") or "")),
    )
    return sorted_results, sorted(combined_failures), combined_cache


def dict_to_scan_result(raw: dict[str, Any]) -> ScanResult | None:
    """Validate one raw result dict strictly; None when unparseable.

    HQ2 #3/#4: the old version coerced with int()/str()/bool(), so
    malicious=0.9 truncated to a clean 0 and a malformed engines
    value was replaced with {} for the verdict while the original
    stayed in the gate JSON.  Counts must be non-negative ints
    (bool excluded), engines a dict of dicts, and every production
    field present with its production type.
    """
    if not isinstance(raw, dict):
        return None
    count_keys = (
        "size", "malicious", "suspicious", "harmless", "undetected",
        "timeout", "failure", "unsupported",
    )
    for key in count_keys:
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
    for key in ("file", "sha256", "analysis_id", "method", "permalink"):
        if not isinstance(raw.get(key), str):
            return None
    if not raw["file"].strip():
        return None
    sha = raw["sha256"]
    if len(sha) != 64 or any(c not in "0123456789abcdefABCDEF" for c in sha):
        return None
    engines = raw.get("engines")
    if not isinstance(engines, dict) or any(
        not isinstance(details, dict) for details in engines.values()
    ):
        return None
    date = raw.get("last_analysis_date")
    if date is not None and (
        isinstance(date, bool)
        or not isinstance(date, (int, float))
        or not math.isfinite(float(date))
        or float(date) < 0
    ):
        return None
    if not isinstance(raw.get("reanalyzed"), bool):
        return None
    kwargs = {key: raw[key] for key in SCAN_RESULT_FIELDS if key != "verdict"}
    if set(kwargs) != SCAN_RESULT_FIELDS - {"verdict"}:
        return None
    # Never trust the stored verdict string: recompute it from the
    # counts with the one shared rule.
    kwargs["verdict"] = derive_verdict(
        malicious=kwargs["malicious"],
        suspicious=kwargs["suspicious"],
        harmless=kwargs["harmless"],
        undetected=kwargs["undetected"],
        engines=kwargs["engines"],
        failure=kwargs["failure"],
        timeout=kwargs["timeout"],
    )
    return ScanResult(**kwargs)


def load_chunk_provenance(directory: Path) -> dict[str, Any] | None:
    """Consensus provenance of the scan chunks (audit D4, HQ2 #5).

    Every report chunk must carry complete provenance
    (run_id/run_attempt/release_tag/scan_started_at) and all
    chunks must agree on run/attempt/tag.
    Missing, partial, mixed, or unreadable-chunk provenance returns
    None, and the gate withholds every pair for a provenance-less
    merged report — chunks from different runs/attempts, or of
    unknown origin, are never silently trusted.  Cache-only files
    sharing the directory are not report chunks and are ignored.
    """
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    report_chunks = 0
    for path in _chunk_files(directory):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        if _is_cache_only(data):
            continue
        report_chunks += 1
        provenance = _valid_provenance(data)
        if provenance is None:
            print(
                f"::warning::VirusTotal chunk {path} carries missing "
                "or incomplete provenance; the merged report will "
                "carry none and the gate will withhold every pair.",
                flush=True,
            )
            return None
        key = (
            provenance["run_id"],
            provenance["run_attempt"],
            provenance["release_tag"],
        )
        seen[key] = provenance
    if report_chunks and len(seen) == 1:
        provenance = dict(next(iter(seen.values())))
        # Carry the earliest scan start.  A chunk without a
        # valid scan_started_at makes the whole provenance
        # incomplete (its rows already dropped in
        # load_chunk_results); returning provenance without the
        # field would let the gate judge rows with no scan-start
        # proof, so return None and withhold every pair.
        starts = []
        for path in _chunk_files(directory):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            if not isinstance(data, dict) or _is_cache_only(data):
                continue
            start = provenance_scan_started_at(data)
            if start is None:
                print(
                    f"::warning::VirusTotal chunk {path} carries no "
                    "valid provenance.scan_started_at; the merged "
                    "report will carry no provenance and the gate "
                    "will withhold every pair.",
                    flush=True,
                )
                return None
            starts.append(int(start))
        if starts:
            provenance["scan_started_at"] = min(starts)
        return provenance
    if len(seen) > 1:
        print(
            "::warning::VirusTotal chunks carry conflicting "
            "provenance; the merged report will carry none and the "
            "gate will withhold every pair.",
            flush=True,
        )
    return None


def load_chunk_pending(directory: Path) -> dict[str, Any]:
    """Pending analyses (hash -> analysis_id) from scan chunks.

    A leg terminated before polling leaves a pending chunk; the
    merged report carries those IDs so release-gate recovery polls
    the analyses this run started instead of re-analysing.  Only
    records proving they were queued in this run
    (first_queued_at at/after the chunk's scan_started_at minus
    clock skew) are carried: a previous run's pending analysis_id
    must never be seeded into recovery (2027-01-01 judicial
    order), and malformed records are dropped the same way --
    recovery then starts a fresh reanalysis instead.
    """
    pending: dict[str, Any] = {}
    for path in _chunk_files(directory):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or _is_cache_only(data):
            continue
        raw = data.get("pending_analyses")
        if not isinstance(raw, dict):
            continue
        scan_started_at = provenance_scan_started_at(data)
        for sha, record in raw.items():
            if (
                isinstance(sha, str)
                and len(sha) == 64
                and isinstance(record, dict)
                and isinstance(record.get("analysis_id"), str)
                and record["analysis_id"].strip()
                and analysis_date_in_run(
                    record.get("first_queued_at"), scan_started_at
                )
            ):
                pending.setdefault(sha, record)
            elif isinstance(record, dict) and record.get("analysis_id"):
                print(
                    "::warning::Dropping pending VirusTotal analysis "
                    f"for {str(sha)[:12]}... from {path}: no proof "
                    "it was queued in this run (first_queued_at "
                    "missing or before scan_started_at); recovery "
                    "will reanalyse instead of polling it.",
                    flush=True,
                )
    return pending


def merge_reports(
    directory: Path,
    output_json: Path,
    output_markdown: Path,
    title: str,
) -> int:
    results, failures, cache = load_chunk_results(directory)
    pending = load_chunk_pending(directory)
    if not results and not failures and not pending:
        # Remove stale outputs: a previous report left in place
        # would be uploaded/trusted as this run's verdicts.
        for stale in (output_json, output_markdown):
            if stale.is_file():
                stale.unlink()
                print(f"Removed stale consolidated report {stale}.", flush=True)
        print(f"No VirusTotal scan reports found in {directory}; skipping consolidated report.", flush=True)
        return 0

    # HQ2 #4: the gate JSON and the markdown must describe the same
    # validated set.  load_chunk_results already validated and
    # recorded failures for anything it dropped; this is a backstop
    # so an unparseable result can never re-enter the payload here.
    scan_results: list[ScanResult] = []
    validated_results: list[dict[str, Any]] = []
    for r in results:
        obj = dict_to_scan_result(r)
        if obj is None:
            label = str(r.get("file") or "unknown")
            print(
                "::warning::merge_virustotal_reports: dropped unparseable "
                f"scan result for {label}; recording a scan failure",
                file=sys.stderr,
            )
            failures = sorted(
                set(failures) | {f"{label}: unparseable scan result in merged report"}
            )
            continue
        scan_results.append(obj)
        r["verdict"] = obj.verdict
        validated_results.append(r)
    results = validated_results

    markdown = markdown_report(scan_results).replace("## VirusTotal scan results", f"## {title}", 1)

    payload: dict[str, Any] = {
        "results": results,
        "failures": failures,
        "cache": {
            "version": CACHE_VERSION,
            "results": cache,
        },
    }
    provenance = load_chunk_provenance(directory)
    if provenance is not None:
        payload["provenance"] = provenance
    if pending:
        payload["pending_analyses"] = pending

    _atomic_write_text(
        output_json,
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    )
    _atomic_write_text(output_markdown, markdown)

    print(
        f"Successfully merged {len(results)} VirusTotal result(s) into {output_json} and {output_markdown}",
        flush=True,
    )
    return 0


def main() -> int:
    args = parse_args()
    return merge_reports(
        args.directory,
        args.output_json,
        args.output_markdown,
        args.title,
    )


if __name__ == "__main__":
    raise SystemExit(main())
