"""Merge individual per-app VirusTotal scan reports into a single consolidated report."""

from __future__ import annotations

import argparse
from dataclasses import asdict, fields
import json
from pathlib import Path
import sys
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts.virustotal_report import ScanResult, derive_verdict, markdown_report

CACHE_VERSION = 1
SCAN_RESULT_FIELDS = {field.name for field in fields(ScanResult)}


def _analysis_date(item: dict[str, Any]) -> float:
    date = item.get("last_analysis_date")
    return float(date) if isinstance(date, (int, float)) else float("-inf")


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
    combined_results: dict[tuple[str, str], dict[str, Any]] = {}
    combined_failures: set[str] = set()
    combined_cache: dict[str, Any] = {}

    if not directory.is_dir():
        return [], [], {}

    json_files = sorted(
        p for p in directory.rglob("*.json")
        if p.is_file() and not p.name.startswith(".")
    )

    for path in json_files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"::warning::Skipping invalid VirusTotal chunk {path}: {error}", flush=True)
            continue

        if not isinstance(data, dict):
            continue

        for item in data.get("results") or []:
            if isinstance(item, dict) and item.get("sha256"):
                sha = str(item["sha256"])
                key = (sha, str(item.get("file") or ""))
                existing = combined_results.get(key)
                # The same (sha, file) can be reported by two chunks
                # (e.g. a retried job); keep the freshest analysis
                # instead of whichever chunk sorts last.
                if existing is None or _analysis_date(item) >= _analysis_date(existing):
                    combined_results[key] = item

        for failure in data.get("failures") or []:
            if isinstance(failure, str) and failure.strip():
                combined_failures.add(failure.strip())

        cache_data = data.get("cache")
        if isinstance(cache_data, dict):
            if cache_data.get("version") != CACHE_VERSION:
                print(
                    f"::warning::Ignoring VirusTotal cache in {path}: "
                    f"unsupported version {cache_data.get('version')!r}",
                    flush=True,
                )
                continue
            cache_results = cache_data.get("results")
            if isinstance(cache_results, dict):
                for sha, entry in cache_results.items():
                    if not isinstance(entry, dict):
                        continue
                    existing = combined_cache.get(sha)
                    if existing is None or _analysis_date(entry) >= _analysis_date(existing):
                        combined_cache[sha] = entry

    # Sort results by file name, then sha256
    sorted_results = sorted(
        combined_results.values(),
        key=lambda r: (str(r.get("file") or ""), str(r.get("sha256") or "")),
    )
    return sorted_results, sorted(combined_failures), combined_cache


def dict_to_scan_result(raw: dict[str, Any]) -> ScanResult | None:
    try:
        kwargs: dict[str, Any] = {
            "file": str(raw.get("file", "unknown.apk")),
            "sha256": str(raw.get("sha256", "")),
            "size": int(raw.get("size", 0)),
            "analysis_id": str(raw.get("analysis_id", "")),
            "malicious": int(raw.get("malicious", 0)),
            "suspicious": int(raw.get("suspicious", 0)),
            "harmless": int(raw.get("harmless", 0)),
            "undetected": int(raw.get("undetected", 0)),
            "timeout": int(raw.get("timeout", 0)),
            "failure": int(raw.get("failure", 0)),
            "unsupported": int(raw.get("unsupported", 0)),
            "method": str(raw.get("method", "sha256")),
            "engines": dict(raw.get("engines", {})),
            "permalink": str(raw.get("permalink", "")),
            "last_analysis_date": raw.get("last_analysis_date"),
            "reanalyzed": bool(raw.get("reanalyzed", False)),
        }
        for k in SCAN_RESULT_FIELDS:
            if k in raw and k != "verdict":
                kwargs[k] = raw[k]
        # Never trust the stored verdict string (a missing one used to
        # default to "clean" here): recompute it from the counts with
        # the one shared rule.
        kwargs["verdict"] = derive_verdict(
            malicious=int(kwargs["malicious"]),
            suspicious=int(kwargs["suspicious"]),
            harmless=int(kwargs["harmless"]),
            undetected=int(kwargs["undetected"]),
            engines=kwargs["engines"] if isinstance(kwargs["engines"], dict) else {},
        )
        return ScanResult(**kwargs)
    except (TypeError, ValueError, KeyError):
        return None


def merge_reports(
    directory: Path,
    output_json: Path,
    output_markdown: Path,
    title: str,
) -> int:
    results, failures, cache = load_chunk_results(directory)
    if not results and not failures:
        print(f"No VirusTotal scan reports found in {directory}; skipping consolidated report.", flush=True)
        return 0

    scan_results: list[ScanResult] = []
    for r in results:
        obj = dict_to_scan_result(r)
        if obj is not None:
            scan_results.append(obj)
            # Store the recomputed verdict in the consolidated payload
            # so the report is self-consistent even before the gate
            # re-derives it.
            r["verdict"] = obj.verdict

    markdown = markdown_report(scan_results).replace("## VirusTotal scan results", f"## {title}", 1)

    payload: dict[str, Any] = {
        "results": results,
        "failures": failures,
        "cache": {
            "version": CACHE_VERSION,
            "results": cache,
        },
    }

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
