"""Recover missing VirusTotal verdicts at the release gate.

The per-leg base-APK scan runs concurrently in the download job with a
capped in-job wait (VT_IN_JOB_WAIT_SECONDS).  A leg whose base APK hash
is new to VirusTotal needs an upload plus a fresh analysis, which
routinely takes longer than that cap for large APKs; the scanner is
then terminated at finalization and no result chunk reaches the
integrated release, so the gate withholds the pair as ``unknown``
even though the analysis itself was started and usually completes
server-side while the build legs run.

This step runs in the Create Integrated Release job after the chunk
merge, where the base-input manifests (file name + SHA-256 per pair)
are already collected.  When every leg's scan was cut off (the
single-leg case) the merge produces no report at all; recovery then
starts from an empty report stamped with this run's provenance, so
the manifest hashes alone are enough to re-query.  Every entry in
such a report was recovered in this job, which is what the
provenance attests.  For every expected base file that has neither
a scan entry nor a recorded failure in the merged report, it re-queries
VirusTotal by hash -- no base APK bytes are present in this job, and
none are needed: the download leg already uploaded the file.  A
conclusive, fresh verdict is appended to the merged report (and its
portable cache) in the same schema the merge produces, so the gate,
the release notes and the cache export all see it.  Anything still
inconclusive after the bounded budget is left missing and the gate
withholds the pair exactly as before (fail-closed); this script never
fabricates a verdict and never fails the job.

Standard library only: the Create Integrated Release job does not
install third-party dependencies.
"""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import sys
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts import virustotal_gate
from scripts.merge_virustotal_reports import dict_to_scan_result
from scripts.virustotal_report import (
    ScanResult,
    cache_max_age_seconds,
    derive_verdict,
    markdown_report,
)

API_BASE = "https://www.virustotal.com/api/v3"
CACHE_VERSION = 1
CACHE_ENGINE_CATEGORIES = frozenset({"malicious", "suspicious"})
# VirusTotal file records use the raw stat names on the right; the
# merged report and ScanResult use the normalized names on the left.
# In particular, a real record carries "type-unsupported", never
# "unsupported", and confirmed timeouts are a separate raw count.
STAT_ALIASES = {
    "malicious": ("malicious",),
    "suspicious": ("suspicious",),
    "harmless": ("harmless",),
    "undetected": ("undetected",),
    "timeout": ("timeout", "confirmed-timeout"),
    "failure": ("failure",),
    "unsupported": ("type-unsupported",),
}


def _atomic_write_text(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def _stats(attributes: dict[str, Any]) -> dict[str, int]:
    raw = attributes.get("last_analysis_stats")
    if not isinstance(raw, dict) or not raw:
        return {}
    # A partial record must not default a missing detection count to
    # zero.  The remaining counts may be absent, as in the scan client.
    if any(
        key not in raw
        for key in ("malicious", "suspicious", "harmless", "undetected")
    ):
        return {}
    stats: dict[str, int] = {}
    for key, aliases in STAT_ALIASES.items():
        total = 0
        for alias in aliases:
            if alias not in raw:
                continue
            value = raw[alias]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return {}
            total += value
        stats[key] = total
    return stats


def _engines(attributes: dict[str, Any]) -> dict[str, dict[str, object]]:
    raw = attributes.get("last_analysis_results")
    if not isinstance(raw, dict):
        return {}
    engines: dict[str, dict[str, object]] = {}
    for engine, details in raw.items():
        if not isinstance(details, dict):
            # Mirror the scan client: a malformed engine entry could be
            # hiding a detection; keep it visible so derive_verdict
            # returns unknown instead of silently dropping it.
            engines[str(engine)] = {"category": "__malformed__"}
            continue
        engines[str(engine)] = {
            str(field): value
            for field, value in details.items()
            if isinstance(value, (str, int, float, bool)) or value is None
        }
    return engines


def _fresh_date(attributes: dict[str, Any], *, now: float, max_age: float) -> int | None:
    date = attributes.get("last_analysis_date")
    if isinstance(date, bool) or not isinstance(date, (int, float)):
        return None
    if not math.isfinite(float(date)):
        return None
    if float(date) < 0 or float(date) > now + 300:
        return None
    if now - float(date) > max_age:
        return None
    return int(date)


class VirusTotalLookup:
    """Minimal hash-lookup client (stdlib only)."""

    def __init__(
        self,
        api_key: str,
        *,
        request_interval: float,
        opener: Callable[..., Any] = urlopen,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._api_key = api_key
        self._interval = max(0.0, request_interval)
        self._opener = opener
        self._sleep = sleeper
        self._clock = clock
        self._last_request_at: float | None = None

    def _request(self, method: str, url: str) -> tuple[int, dict[str, Any]]:
        if self._last_request_at is not None and self._interval > 0:
            wait = self._interval - (self._clock() - self._last_request_at)
            if wait > 0:
                self._sleep(wait)
        request = Request(url, method=method)
        request.add_header("x-apikey", self._api_key)
        request.add_header("Accept", "application/json")
        self._last_request_at = self._clock()
        try:
            with self._opener(request, timeout=60) as response:
                body = response.read()
                status = int(getattr(response, "status", 200))
        except HTTPError as error:
            body = error.read() if hasattr(error, "read") else b""
            status = int(error.code)
            if status == 429:
                retry_after = error.headers.get("Retry-After") if error.headers else None
                try:
                    delay = float(retry_after) if retry_after else 60.0
                except (TypeError, ValueError):
                    delay = 60.0
                self._sleep(min(max(delay, 0.0), 300.0))
        try:
            payload = json.loads(body.decode("utf-8", "replace")) if body else {}
        except (ValueError, UnicodeDecodeError):
            payload = {}
        return status, payload if isinstance(payload, dict) else {}

    def lookup(self, sha256: str) -> dict[str, Any] | None:
        """File attributes for ``sha256``, or None when VT has no record."""
        status, payload = self._request(
            "GET", f"{API_BASE}/files/{quote(sha256)}"
        )
        if status == 404:
            return None
        if status != 200:
            raise RuntimeError(f"VirusTotal lookup HTTP {status} for {sha256[:12]}")
        attributes = payload.get("data", {}).get("attributes", {})
        return attributes if isinstance(attributes, dict) else {}

    def reanalyze(self, sha256: str) -> str:
        status, payload = self._request(
            "POST", f"{API_BASE}/files/{quote(sha256)}/analyse"
        )
        if status not in (200, 201):
            raise RuntimeError(
                f"VirusTotal reanalysis HTTP {status} for {sha256[:12]}"
            )
        analysis_id = payload.get("data", {}).get("id")
        if not isinstance(analysis_id, str) or not analysis_id:
            raise RuntimeError(
                f"VirusTotal reanalysis returned no analysis ID for {sha256[:12]}"
            )
        return analysis_id

    def analysis(self, analysis_id: str) -> dict[str, Any] | None:
        """Analysis attributes, or None while VT cannot see it yet."""
        status, payload = self._request(
            "GET", f"{API_BASE}/analyses/{quote(analysis_id, safe='')}"
        )
        if status == 404:
            return None
        if status != 200:
            raise RuntimeError(f"VirusTotal analysis HTTP {status}")
        attributes = payload.get("data", {}).get("attributes", {})
        return attributes if isinstance(attributes, dict) else {}


def _entry_for(
    filename: str,
    sha256: str,
    attributes: dict[str, Any],
    *,
    now: float,
    max_age: float,
    reanalyzed: bool,
    analysis_id: str = "",
) -> dict[str, Any] | None:
    """A merged-report result entry, or None when not conclusive/fresh."""
    stats = _stats(attributes)
    if not stats or sum(stats.values()) == 0:
        return None
    date = _fresh_date(attributes, now=now, max_age=max_age)
    if date is None:
        return None
    engines = _engines(attributes)
    size = attributes.get("size")
    entry = {
        "file": filename,
        "sha256": sha256,
        "size": size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else 0,
        "analysis_id": analysis_id,
        **stats,
        "verdict": derive_verdict(
            malicious=stats["malicious"],
            suspicious=stats["suspicious"],
            harmless=stats["harmless"],
            undetected=stats["undetected"],
            engines=engines,
            failure=stats["failure"],
            timeout=stats["timeout"],
        ),
        "method": "hash lookup (recovered at release gate)",
        "engines": engines,
        "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
        "last_analysis_date": date,
        "reanalyzed": reanalyzed,
    }
    # Same strict validation the merge applies to chunk results; a
    # recovered entry that would not survive the merge never lands.
    if dict_to_scan_result(entry) is None:
        return None
    return entry


def _missing_files(
    payload: dict[str, Any], base_inputs: Path
) -> dict[str, list[str]]:
    """Expected base files with no entry/failure, grouped by SHA-256."""
    expected_files = virustotal_gate.expected_base_files(base_inputs)
    expected_hashes = virustotal_gate.expected_base_hashes(base_inputs)
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    failures = payload.get("failures") if isinstance(payload.get("failures"), list) else []
    recorded = {
        (str(item.get("file") or ""), str(item.get("sha256") or "").casefold())
        for item in results
        if isinstance(item, dict)
    }
    missing: dict[str, list[str]] = {}
    for pair, names in expected_files.items():
        pair_hashes = expected_hashes.get(pair) or {}
        for name in names:
            sha256 = pair_hashes.get(name)
            if not sha256 or (name, sha256) in recorded:
                continue
            if any(
                isinstance(failure, str) and name in failure
                for failure in failures
            ):
                # A recorded scan failure withholds the pair regardless
                # of a recovered entry; do not spend API quota on it.
                continue
            missing.setdefault(sha256, []).append(name)
    return missing


def _provenance_from_env() -> dict[str, str] | None:
    """This run's provenance, or None when any part is unknown."""
    provenance = {
        "run_id": os.environ.get("GITHUB_RUN_ID", "").strip(),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "").strip(),
        "release_tag": os.environ.get("RELEASE_TAG", "").strip(),
    }
    if not all(provenance.values()):
        return None
    return provenance


def _write_report(
    payload: dict[str, Any],
    report_path: Path,
    markdown_path: Path | None,
    title: str,
) -> None:
    _atomic_write_text(
        report_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    )
    if markdown_path is not None:
        results = payload.get("results")
        scan_results: list[ScanResult] = []
        if isinstance(results, list):
            for item in results:
                if isinstance(item, dict):
                    obj = dict_to_scan_result(item)
                    if obj is not None:
                        scan_results.append(obj)
        markdown = markdown_report(scan_results).replace(
            "## VirusTotal scan results", f"## {title}", 1
        )
        _atomic_write_text(markdown_path, markdown)


def _inconclusive_reason(
    attributes: dict[str, Any], *, now: float, max_age: float
) -> str:
    """Why a hash lookup did not yield a verdict (for the job log).

    Run 49295497240 polled for the full 600s budget with no log
    line explaining what VirusTotal was returning, so the next
    operator could not tell a queued analysis from a rejected
    entry.  Every inconclusive state now names itself.
    """
    stats = _stats(attributes)
    if not stats:
        return "no last_analysis_stats in the file record yet"
    if sum(stats.values()) == 0:
        return "analysis queued or running (stats all zero)"
    date = attributes.get("last_analysis_date")
    if _fresh_date(attributes, now=now, max_age=max_age) is None:
        return f"last analysis date {date!r} is missing, stale, or invalid"
    return (
        "fresh stats present but the entry failed validation "
        f"(stats={stats})"
    )


def recover(
    report_path: Path,
    markdown_path: Path | None,
    base_inputs: Path,
    *,
    api_key: str,
    budget_seconds: float,
    request_interval: float,
    title: str,
    lookup_factory: Callable[[], VirusTotalLookup] | None = None,
    provenance: dict[str, str] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    wall_clock: Callable[[], float] = time.time,
) -> int:
    """Append recovered verdicts to the merged report; returns count."""
    payload = virustotal_gate.load_report(report_path)
    synthesized = False
    if payload is None:
        # No chunk survived the merge (e.g. a single leg whose scan
        # wait was cut off): the manifests still carry every expected
        # file name + SHA-256, so recover from an empty report
        # instead of skipping.  Provenance is stamped from this run
        # because every entry this report will hold is recovered
        # here; without complete provenance the gate withholds the
        # pairs exactly as before (fail-closed).
        if not base_inputs.is_dir():
            print(
                "::warning::VirusTotal recovery skipped: merged report "
                "unavailable and no base-input manifests."
            )
            return 0
        payload = {
            "results": [],
            "failures": [],
            "cache": {"version": CACHE_VERSION, "results": {}},
        }
        stamp = provenance if provenance is not None else _provenance_from_env()
        if stamp:
            payload["provenance"] = dict(stamp)
        else:
            print(
                "::warning::VirusTotal recovery: run provenance is "
                "incomplete (GITHUB_RUN_ID/GITHUB_RUN_ATTEMPT/"
                "RELEASE_TAG); a recovered report will be withheld "
                "by the gate."
            )
        synthesized = True
        print(
            "VirusTotal recovery: merged report unavailable; "
            "recovering from base-input manifests."
        )
    if not base_inputs.is_dir():
        print("::warning::VirusTotal recovery skipped: no base-input manifests.")
        return 0
    missing = _missing_files(payload, base_inputs)
    if not missing:
        print("VirusTotal recovery: no missing scan results.")
        if synthesized:
            _write_report(payload, report_path, markdown_path, title)
        return 0
    if not api_key:
        print(
            "::warning::VirusTotal recovery skipped: VIRUSTOTAL_API_KEY "
            f"is not configured; {sum(len(v) for v in missing.values())} "
            "base file(s) remain unscanned and will be withheld."
        )
        if synthesized:
            _write_report(payload, report_path, markdown_path, title)
        return 0

    print(
        "VirusTotal recovery: re-querying "
        f"{len(missing)} missing base-APK hash(es) "
        f"({sum(len(v) for v in missing.values())} file(s)) "
        f"within a {budget_seconds:.0f}s budget.",
        flush=True,
    )
    for sha256 in sorted(missing):
        print(
            f"VirusTotal recovery: {sha256} "
            f"({', '.join(sorted(missing[sha256]))})",
            flush=True,
        )
    client = (
        lookup_factory()
        if lookup_factory is not None
        else VirusTotalLookup(api_key, request_interval=request_interval)
    )
    max_age = cache_max_age_seconds()
    deadline = clock() + max(0.0, budget_seconds)
    recovered: dict[str, dict[str, Any]] = {}
    reanalysis_requested: set[str] = set()
    analysis_ids: dict[str, str] = {}
    last_attributes: dict[str, dict[str, Any]] = {}
    last_reason: dict[str, str] = {}
    pending = dict(missing)

    while pending:
        for sha256 in sorted(pending):
            if clock() >= deadline and recovered:
                break
            analysis_id = analysis_ids.get(sha256)
            if analysis_id:
                # Poll the analysis we requested, as the download-leg
                # scanner does.  The file record can lag a completed
                # analysis; discarding the ID left recovery unable to
                # tell queued from completed-but-not-yet-reflected.
                try:
                    analysis = client.analysis(analysis_id)
                except (RuntimeError, URLError, OSError) as error:
                    print(
                        f"::warning::VirusTotal recovery analysis lookup "
                        f"failed for {sha256[:12]}...: {error}",
                        flush=True,
                    )
                    continue
                if analysis is None:
                    reason = "requested analysis is not visible yet"
                elif analysis.get("status") == "completed":
                    attributes = dict(last_attributes.get(sha256, {}))
                    attributes["last_analysis_date"] = analysis.get("date")
                    attributes["last_analysis_stats"] = analysis.get("stats")
                    attributes["last_analysis_results"] = analysis.get("results")
                    entry = _entry_for(
                        sorted(pending[sha256])[0],
                        sha256,
                        attributes,
                        now=wall_clock(),
                        max_age=max_age,
                        reanalyzed=True,
                        analysis_id=analysis_id,
                    )
                    if entry is not None:
                        recovered[sha256] = entry
                        del pending[sha256]
                        continue
                    reason = (
                        "requested analysis completed but its stats/date "
                        "were not conclusive; polling the file record"
                    )
                    del analysis_ids[sha256]
                elif analysis.get("status") in {"queued", "in-progress"}:
                    reason = f"requested analysis is {analysis['status']}"
                else:
                    reason = (
                        "requested analysis returned unexpected status "
                        f"{analysis.get('status')!r}; polling the file record"
                    )
                    del analysis_ids[sha256]
                if last_reason.get(sha256) != reason:
                    last_reason[sha256] = reason
                    print(
                        f"VirusTotal recovery: {sha256[:12]}... not "
                        f"conclusive yet: {reason}; still polling.",
                        flush=True,
                    )
                continue
            try:
                attributes = client.lookup(sha256)
            except (RuntimeError, URLError, OSError) as error:
                print(
                    f"::warning::VirusTotal recovery lookup failed for "
                    f"{sha256[:12]}...: {error}",
                    flush=True,
                )
                attributes = None
                # A lookup error is not evidence either way; keep the
                # hash pending for a later round within the budget.
                continue
            if attributes is None:
                # VT has no record: the download leg's upload never
                # completed.  No base bytes exist in this job to
                # upload, so this hash cannot be recovered here.
                print(
                    f"VirusTotal recovery: no record for {sha256[:12]}... "
                    f"({', '.join(sorted(pending[sha256]))}); the base "
                    "APK upload did not complete in the download leg.",
                    flush=True,
                )
                del pending[sha256]
                continue
            last_attributes[sha256] = attributes
            entry = _entry_for(
                sorted(pending[sha256])[0],
                sha256,
                attributes,
                now=wall_clock(),
                max_age=max_age,
                reanalyzed=sha256 in reanalysis_requested,
            )
            if entry is not None:
                recovered[sha256] = entry
                del pending[sha256]
                continue
            # Record exists but the analysis is queued or stale.
            reason = _inconclusive_reason(
                attributes, now=wall_clock(), max_age=max_age
            )
            if last_reason.get(sha256) != reason:
                last_reason[sha256] = reason
                print(
                    f"VirusTotal recovery: {sha256[:12]}... not "
                    f"conclusive yet: {reason}; still polling.",
                    flush=True,
                )
            date = _fresh_date(attributes, now=wall_clock(), max_age=max_age)
            # A missing or stale verdict never becomes fresh by
            # polling the file record alone, so request an analysis
            # explicitly and poll that analysis by ID.
            if date is None and sha256 not in reanalysis_requested:
                try:
                    analysis_ids[sha256] = client.reanalyze(sha256)
                    reanalysis_requested.add(sha256)
                    print(
                        f"VirusTotal recovery: requested fresh analysis "
                        f"for {sha256[:12]}...",
                        flush=True,
                    )
                except (RuntimeError, URLError, OSError) as error:
                    print(
                        f"::warning::VirusTotal reanalysis request failed "
                        f"for {sha256[:12]}...: {error}",
                        flush=True,
                    )
                    # Do not ask again, but keep polling within the
                    # budget: the analysis may still be queued
                    # server-side even though the request failed.
                    reanalysis_requested.add(sha256)
        if not pending or clock() >= deadline:
            break
        sleeper(min(30.0, max(0.0, deadline - clock())))

    if pending:
        print(
            "::warning::VirusTotal recovery budget exhausted; still "
            f"missing verdicts for {sum(len(v) for v in pending.values())} "
            "base file(s); the gate will withhold those pairs."
        )
    if not recovered:
        if synthesized:
            # Leave a truthful empty report (with provenance) so the
            # gate/notes report "unknown verdict" for the expected
            # files instead of "report unavailable"; still withheld.
            _write_report(payload, report_path, markdown_path, title)
        return 0

    results = payload.get("results")
    if not isinstance(results, list):
        results = []
        payload["results"] = results
    cache = payload.get("cache")
    if not isinstance(cache, dict) or cache.get("version") != CACHE_VERSION:
        cache = {"version": CACHE_VERSION, "results": {}}
        payload["cache"] = cache
    cache_results = cache.get("results")
    if not isinstance(cache_results, dict):
        cache_results = {}
        cache["results"] = cache_results

    appended = 0
    for sha256, entry in sorted(recovered.items()):
        for filename in sorted(missing[sha256]):
            file_entry = dict(entry, file=filename)
            results.append(file_entry)
            appended += 1
            print(
                f"VirusTotal recovery: {filename} verdict="
                f"{entry['verdict']} (malicious={entry['malicious']} "
                f"suspicious={entry['suspicious']})",
                flush=True,
            )
        if entry["verdict"] != "unknown":
            # Same shape the scanner persists: detected engines only,
            # never an inconclusive verdict (HQ2 #19).
            cache_entry = dict(entry)
            cache_entry["engines"] = {
                engine: details
                for engine, details in entry["engines"].items()
                if details.get("category") in CACHE_ENGINE_CATEGORIES
            }
            cache_results[sha256] = cache_entry

    _write_report(payload, report_path, markdown_path, title)
    print(
        f"VirusTotal recovery: appended {appended} recovered result(s) "
        f"to {report_path}."
    )
    return appended


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Recover missing VirusTotal verdicts by hash lookup."
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("virustotal_base_results.json"),
    )
    parser.add_argument(
        "--markdown",
        type=Path,
        default=Path("virustotal_base_results.md"),
    )
    parser.add_argument(
        "--base-inputs",
        type=Path,
        default=Path("base-apk-inputs"),
    )
    parser.add_argument(
        "--title",
        default="VirusTotal base APK scan results (before patching)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    raw_budget = os.environ.get("VT_RECOVERY_BUDGET_SECONDS", "600")
    try:
        budget = float(raw_budget)
    except ValueError:
        print(
            f"::warning::VT_RECOVERY_BUDGET_SECONDS is not a number: "
            f"{raw_budget!r}; using 600s."
        )
        budget = 600.0
    raw_interval = os.environ.get("VT_REQUEST_INTERVAL_SECONDS", "8")
    try:
        interval = float(raw_interval)
    except ValueError:
        interval = 8.0
    try:
        recover(
            args.report,
            args.markdown,
            args.base_inputs,
            api_key=os.environ.get("VIRUSTOTAL_API_KEY", ""),
            budget_seconds=budget,
            request_interval=interval,
            title=args.title,
        )
    except Exception as error:  # never fail finalization over recovery
        print(f"::warning::VirusTotal recovery failed: {error}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
